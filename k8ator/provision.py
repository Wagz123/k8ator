"""Whole-batch quota checks and scheduler-driven placement of new PVCs."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from hashlib import sha256
import time
from .image_pull import worker_spec
from .mount_gate import GateClient, arm, review_and_release, MountGateRefusal
from .quantity import quantity_bytes


class PreparationError(ValueError):
    pass


def check_quota(quotas, claims):
    demand = Counter()
    for item in claims:
        spec = item["spec"]
        size = quantity_bytes(spec["resources"]["requests"]["storage"])
        demand["count/persistentvolumeclaims"] += 1
        for prefix in ("", spec["storageClassName"] + ".storageclass.storage.k8s.io/"):
            demand[prefix + "requests.storage"] += size
            demand[prefix + "persistentvolumeclaims"] += 1
    if not isinstance(quotas.get("items"), list) or quotas.get("metadata", {}).get(
        "continue"
    ):
        raise PreparationError(
            "Cannot read complete namespace quotas. Check the controller's ResourceQuota access."
        )
    for q in quotas["items"]:
        status = q.get("status", {})
        for key, limit in q["spec"]["hard"].items():
            if key not in demand:
                continue
            used = status.get("used", {}).get(key)
            if used is None or status.get("hard", {}).get(key) != limit:
                raise PreparationError(
                    "Quota accounting is still updating. Refresh and retry."
                )
            if quantity_bytes(used) + demand[key] > quantity_bytes(limit):
                raise PreparationError(
                    f"Quota {q['metadata']['name']} limits {key} to {limit}. Already used {used}. The batch needs {demand[key]} more"
                    + (" bytes." if key.endswith(".storage") else " claims.")
                )


def placement(source, pv):
    if (
        not source.get("pvUid")
        or pv.get("metadata", {}).get("uid") != source["pvUid"]
        or (pv.get("spec", {}).get("claimRef", {}).get("uid") != source["uid"])
    ):
        raise PreparationError(
            f"{source['name']} no longer has the reviewed PV identity."
        )
    required = deepcopy((pv["spec"].get("nodeAffinity") or {}).get("required"))
    nodes = {
        c.get("node")
        for c in source.get("consumers", [])
        if c.get("node") not in (None, "", "Unscheduled")
    }
    if nodes:
        if not required:
            required = {"nodeSelectorTerms": [{}]}
        for term in required["nodeSelectorTerms"]:
            term.setdefault("matchFields", []).append(
                {"key": "metadata.name", "operator": "In", "values": sorted(nodes)}
            )
    return (
        {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": required}}
        if required
        else {}
    )


# A delayed-binding StorageClass needs a schedulable consumer. Let the scheduler select
# topology instead of guessing a node from a StorageClass name.
def placement_pod(ns, name, uid, image, affinity):
    # An unmounted claim participates in VolumeBinding. No customer device or directory reaches this container.
    spec = worker_spec({
        "automountServiceAccountToken": False,
        "restartPolicy": "Never",
        "activeDeadlineSeconds": 120,
        "terminationGracePeriodSeconds": 1,
        "volumes": [
            {
                "name": "target",
                "persistentVolumeClaim": {"claimName": name, "readOnly": True},
            }
        ],
        "containers": [
            {
                "name": "place",
                "image": image,
                "command": ["python", "-c", "pass"],
                "securityContext": {
                    "runAsNonRoot": True,
                    "runAsUser": 65532,
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
            }
        ],
    })
    from .worker_policy import configure_nonroot
    configure_nonroot(spec)
    if affinity:
        spec["affinity"] = affinity
    return arm(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "namespace": ns,
                "name": "k8ator-place-" + sha256(uid.encode()).hexdigest()[:24],
                "ownerReferences": [
                    {
                        "apiVersion": "v1",
                        "kind": "PersistentVolumeClaim",
                        "name": name,
                        "uid": uid,
                    }
                ],
            },
            "spec": spec,
        }
    )


def bind_targets(ns, targets, kube, token, image):
    root = f"/api/v1/namespaces/{ns}"

    client = GateClient(kube, token)

    def bind(task):
        name, uid, affinity = task
        pod = placement_pod(ns, name, uid, image, affinity)
        path = root + "/pods/" + pod["metadata"]["name"]
        claimpath = root + "/persistentvolumeclaims/" + name
        created_uid = None
        problem = None
        try:
            created_uid = (
                kube("POST", root + "/pods", pod, token).get("metadata", {}).get("uid")
            )
            if not created_uid:
                raise PreparationError("cannot create the placement pod")

            def bound():
                obj = client.get(claimpath)
                if obj.get("metadata", {}).get("uid") != uid or obj["metadata"].get(
                    "deletionTimestamp"
                ):
                    raise PreparationError("target identity changed")
                return obj.get("status", {}).get("phase") == "Bound"

            if not bound():
                live = client.get(path)
                if (live.get("spec", {}).get("affinity") or {}) != affinity or live[
                    "spec"
                ].get("schedulerName", "default-scheduler") != "default-scheduler":
                    raise PreparationError("placement rules changed during admission")
                review_and_release(client, ns, pod, created_uid)
                for _ in range(75):
                    if bound():
                        break
                    time.sleep(1)
                else:
                    raise PreparationError(
                        "still pending after 75 seconds. Check node affinity, capacity and provisioner events"
                    )
        except (
            OSError,
            MountGateRefusal,
            PreparationError,
            KeyError,
            ValueError,
        ) as exc:
            problem = (
                str(exc)
                if isinstance(exc, PreparationError)
                else "placement could not be confirmed"
            )
        finally:
            if created_uid:
                try:
                    result = client.delete(
                        path,
                        {
                            "preconditions": {"uid": created_uid},
                            "gracePeriodSeconds": 0,
                        },
                    )
                except OSError:
                    result = {"code": 503}
                if result.get("code", 200) not in (200, 202, 404):
                    problem = "review placement pod cleanup"
        return {"claim": name, "issue": problem} if problem else None

    with ThreadPoolExecutor(max_workers=6) as pool:
        return [warning for warning in pool.map(bind, targets) if warning]
