import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from k8ator.block_cutover import CutoverError
from k8ator.fresh_read import DIGEST_FORMAT
from k8ator.group_cutover import (
    ELIGIBILITY_CONTRACT, GroupEngine, copy_tree, evaluate_cutover_receipt, journal_config_name, normalize_plan, render_bundle,
    reservation_decision,
)
from k8ator import transfer


def claim(name, uid, pv, owner=None, ref_uid=None):
    return {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": name, "namespace": "lab", "uid": uid, "resourceVersion": "4",
            "annotations": {"k8ator.example/group-cutover": "opt-in"},
            "ownerReferences": [{"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "db", "uid": owner}] if owner else [],
        },
        "spec": {
            "volumeMode": "Filesystem", "accessModes": ["ReadWriteOnce"], "storageClassName": "example-storage-iscsi",
            "volumeName": pv, "resources": {"requests": {"storage": "64Mi"}},
        },
        "status": {"phase": "Bound"},
    }


def volume(name, uid, claim_name, claim_uid):
    return {
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": name, "uid": uid, "resourceVersion": "4", "annotations": {"pv.kubernetes.io/provisioned-by": "csi.trident.netapp.io"}},
        "spec": {
            "capacity": {"storage": "64Mi"}, "volumeMode": "Filesystem", "accessModes": ["ReadWriteOnce"],
            "storageClassName": "example-storage-iscsi", "persistentVolumeReclaimPolicy": "Delete",
            "claimRef": {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "namespace": "lab", "name": claim_name, "uid": claim_uid},
            "csi": {"driver": "csi.trident.netapp.io", "volumeHandle": "handle-" + name},
        },
        "status": {"phase": "Bound"},
    }


def stateful_set(when_scaled="Delete", replicas=2):
    return {
        "apiVersion": "apps/v1", "kind": "StatefulSet",
        "metadata": {"name": "db", "namespace": "lab", "uid": "sts-uid", "resourceVersion": "7"},
        "spec": {
            "replicas": replicas,
            "serviceName": "db",
            "persistentVolumeClaimRetentionPolicy": {"whenDeleted": "Retain", "whenScaled": when_scaled},
            "volumeClaimTemplates": [{"metadata": {"name": "data"}, "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "64Mi"}}}}],
            "selector": {"matchLabels": {"app": "db"}},
            "template": {"metadata": {"labels": {"app": "db"}}, "spec": {"containers": [{"name": "app", "image": "example"}]}},
        },
    }


class Clock:
    def __init__(self):
        self.t = 0

    def now(self):
        return self.t

    def sleep(self, seconds):
        self.t += seconds


class MemoryApi:
    def __init__(self):
        self.store = {}
        self.logs = {}
        self.writes = []
        self.rv = 20
        self.scripted_log = None

    def add(self, path, obj):
        self.store[path] = obj

    def get(self, path):
        path = path.split("?")[0]
        if path.endswith("/log"):
            return {"log": self.logs.get(path[:-4], self.scripted_log or "")}
        if path.endswith("/scale") and path not in self.store and path[: -len("/scale")] in self.store:
            parent = self.store[path[: -len("/scale")]]
            self.store[path] = {
                "apiVersion": "autoscaling/v1", "kind": "Scale",
                "metadata": {"name": parent["metadata"]["name"], "namespace": parent["metadata"].get("namespace"), "uid": parent["metadata"]["uid"], "resourceVersion": parent["metadata"]["resourceVersion"]},
                "spec": {"replicas": parent["spec"].get("replicas", 1)},
            }
        if path in self.store:
            return json.loads(json.dumps(self.store[path]))
        prefix = path.rstrip("/") + "/"
        items = [json.loads(json.dumps(value)) for key, value in self.store.items() if key.startswith(prefix) and "/" not in key[len(prefix):]]
        if items or path.rsplit("/", 1)[-1] in {"pods", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs", "cronjobs", "horizontalpodautoscalers", "persistentvolumeclaims", "persistentvolumes", "configmaps", "volumeattachments"}:
            return {"items": items}
        raise CutoverError([f"GET {path} returned HTTP 404: not found"])

    def create(self, path, body):
        self.writes.append(("create", path, body.get("kind")))
        body = json.loads(json.dumps(body))
        dest = path.rstrip("/") + "/" + body["metadata"]["name"]
        if dest in self.store:
            raise CutoverError([f"POST {path} returned HTTP 409: AlreadyExists"])
        body["metadata"].setdefault("uid", "uid-" + body["metadata"]["name"])
        self._bump(body)
        if body.get("kind") == "PersistentVolumeClaim" and not body["spec"].get("volumeName"):
            self._provision(body)
        if body.get("kind") == "Pod":
            body.setdefault("status", {})["phase"] = "Succeeded"
            if body["spec"]["containers"][0].get("command") == ["python", "-m", "k8ator.destination_access"]:
                self.logs[dest] = json.dumps({"access": getattr(self, "destination_access", "ready")})
            else:
                self.logs[dest] = self.scripted_log or _receipt_from_pod(body)
        self.store[dest] = body
        return json.loads(json.dumps(body))

    def replace(self, path, body):
        self.writes.append(("replace", path, body.get("kind")))
        if path not in self.store:
            raise CutoverError([f"PUT {path} returned HTTP 404: not found"])
        current = self.store[path]
        if str(body["metadata"].get("resourceVersion")) != str(current["metadata"].get("resourceVersion")):
            raise CutoverError([f"PUT {path} returned HTTP 409: Conflict"])
        body = json.loads(json.dumps(body))
        body["metadata"]["uid"] = current["metadata"]["uid"]
        self._bump(body)
        if path.endswith("/scale"):
            parent = self.store[path[: -len("/scale")]]
            parent["spec"]["replicas"] = body["spec"]["replicas"]
            self._bump(parent)
        if body.get("kind") == "PersistentVolume":
            ref = (body.get("spec") or {}).get("claimRef") or {}
            for obj in self.store.values():
                if obj.get("kind") == "PersistentVolumeClaim" and obj["metadata"]["uid"] == ref.get("uid"):
                    obj.setdefault("status", {})["phase"] = "Bound"
                    body.setdefault("status", {})["phase"] = "Bound"
        self.store[path] = body
        return json.loads(json.dumps(body))

    def patch(self, path, body):
        self.writes.append(("patch", path, "Pod"))
        if path not in self.store:
            raise CutoverError([f"PATCH {path} returned HTTP 404: not found"])
        current = self.store[path]
        if str(body["metadata"].get("resourceVersion")) != str(current["metadata"].get("resourceVersion")):
            raise CutoverError([f"PATCH {path} returned HTTP 409: Conflict"])
        if body.get("spec", {}).get("schedulingGates") is None:
            current.setdefault("spec", {}).pop("schedulingGates", None)
        self._bump(current)
        return json.loads(json.dumps(current))

    def delete(self, path, body):
        self.writes.append(("delete", path, self.store.get(path, {}).get("kind")))
        current = self.store[path]
        pre = body["preconditions"]
        if current["metadata"]["uid"] != pre["uid"] or str(current["metadata"]["resourceVersion"]) != str(pre["resourceVersion"]):
            raise CutoverError([f"DELETE {path} returned HTTP 409: Conflict"])
        uid = current["metadata"]["uid"]
        del self.store[path]
        if current.get("kind") == "PersistentVolumeClaim":
            for obj in self.store.values():
                ref = (obj.get("spec") or {}).get("claimRef") or {}
                if obj.get("kind") == "PersistentVolume" and ref.get("uid") == uid:
                    obj.setdefault("status", {})["phase"] = "Released"

    def _bump(self, obj):
        self.rv += 1
        obj.setdefault("metadata", {})["resourceVersion"] = str(self.rv)

    def _provision(self, pvc):
        name = "pv-" + pvc["metadata"]["name"]
        uid = "pvuid-" + pvc["metadata"]["uid"]
        pvc["spec"]["volumeName"] = name
        pvc.setdefault("status", {})["phase"] = "Bound"
        self.store["/api/v1/persistentvolumes/" + name] = volume(name, uid, pvc["metadata"]["name"], pvc["metadata"]["uid"])
        self.store["/api/v1/persistentvolumes/" + name]["spec"]["storageClassName"] = pvc["spec"]["storageClassName"]


def _receipt_from_pod(pod):
    command = pod["spec"]["containers"][0]["command"]

    def flag(name):
        return command[command.index(name) + 1]

    mode = flag("--mode")
    metadata = {"mode": "preserved", "uid": "preserved", "gid": "preserved", "posixAcl": "preserved"} if mode == "Filesystem" else {"geometry": "equal", "fullDeviceDigest": True}
    return json.dumps({
        "contract": ELIGIBILITY_CONTRACT, "cutoverEligible": True, "pass": "final-quiesced", "consistency": "quiesced-final",
        "exactFullTree": True, "readbackDigest": "ab" * 32, "mtimeDigest": "cd" * 32, "digestFormat": DIGEST_FORMAT,
        "quiesced": True, "writersStopped": True, "runId": flag("--run-id"), "generation": int(flag("--generation")),
        "namespace": flag("--namespace"), "volumeMode": mode, "bytes": 4, "sha256": "ab" * 32,
        "source": {"claimUid": flag("--source-uid"), "pvUid": flag("--source-pv-uid")},
        "destination": {"claimUid": flag("--destination-uid"), "pvUid": flag("--destination-pv-uid")},
        "fidelity": {"profile": "posix" if mode == "Filesystem" else "block", "qualified": True, "metadata": metadata},
    })


def sts_plan(quiesce="selected"):
    plan = {
        "contract": "k8ator.group-cutover.v1", "namespace": "lab", "runId": "run-sts", "fidelity": "posix",
        "quiesce": quiesce, "confirmOverwriteDestination": True, "allowSetRetain": True,
        "members": [{"sourceClaim": "data-db-0", "destinationClaim": "data-db-0-nvme", "targetStorageClass": "example-storage-nvme"}],
    }
    if quiesce == "selected":
        plan["scale"] = [{"apiVersion": "apps/v1", "kind": "StatefulSet", "name": "db"}]
    return plan


def sts_world(api, replicas=2, ref_uid="pvc-0"):
    api.add("/apis/apps/v1/namespaces/lab/statefulsets/db", stateful_set(replicas=replicas))
    api.add("/api/v1/namespaces/lab/persistentvolumeclaims/data-db-0", claim("data-db-0", "pvc-0", "pv-0", owner="sts-uid"))
    api.add("/api/v1/namespaces/lab/persistentvolumeclaims/data-db-1", claim("data-db-1", "pvc-1", "pv-1", owner="sts-uid"))
    api.add("/api/v1/persistentvolumes/pv-0", volume("pv-0", "pvu-0", "data-db-0", ref_uid))
    api.add("/api/v1/persistentvolumes/pv-1", volume("pv-1", "pvu-1", "data-db-1", "pvc-1"))


class GreedyBinder(MemoryApi):
    """If a PV is Available or has no claimRef, a matching Pending claim takes it immediately."""

    def __init__(self):
        super().__init__()
        self.observations = []

    def delete(self, path, body):
        super().delete(path, body)
        self._observe_volumes()

    def replace(self, path, body):
        result = super().replace(path, body)
        self._observe_volumes()
        return result

    def _observe_volumes(self):
        for obj in list(self.store.values()):
            if obj.get("kind") != "PersistentVolume":
                continue
            ref = ((obj.get("spec") or {}).get("claimRef") or {}).get("uid")
            phase = (obj.get("status") or {}).get("phase")
            self.observations.append((obj["metadata"]["name"], phase, ref))
            if phase == "Available" or not ref:
                self._steal(obj)

    def _steal(self, pv):
        for obj in self.store.values():
            if obj.get("kind") == "PersistentVolumeClaim" and obj["metadata"]["name"] == "stranger":
                obj.setdefault("spec", {})["volumeName"] = pv["metadata"]["name"]
                obj.setdefault("status", {})["phase"] = "Bound"
                pv.setdefault("spec", {})["claimRef"] = {"uid": obj["metadata"]["uid"], "name": "stranger", "namespace": "lab"}
                pv.setdefault("status", {})["phase"] = "Bound"


class GroupCutoverTests(unittest.TestCase):

    def test_native_list_items_without_kind_still_fence_a_terminating_writer(self):
        from k8ator.group_cutover import workload_blockers
        pod = {"metadata": {"name": "writer", "uid": "pod-uid", "deletionTimestamp": "2026-01-01T00:00:00Z",
                            "labels": {"k8ator.example/group-cutover-run": "r", "app.kubernetes.io/name": "k8ator-group-cutover-helper"}},
               "spec": {"volumes": [{"name": "data", "persistentVolumeClaim": {"claimName": "alpha"}}]}}
        class Api:
            def get(self, path):
                return {"items": [pod] if path.endswith("/pods") else []}
        engine = GroupEngine(Api(), sts_plan(), "writer")
        listed = engine.list_objects()
        blocked = workload_blockers({"alpha"}, listed, {"runId": "r"}, "write")
        self.assertIn("Pod/writer still consumes a group claim", blocked)
        self.assertEqual(listed[0]["kind"], "Pod")

    def test_when_scaled_delete_refuses_before_any_write(self):
        api = MemoryApi()
        sts_world(api)
        engine = GroupEngine(api, sts_plan(), "writer-new", sleep=Clock().sleep, now=Clock().now, adopt_wait=0)
        preview = engine.preview()
        self.assertEqual(preview["writes"], False)
        self.assertEqual(preview["orchestration"], "manual")
        self.assertIn("data-db-1", preview["refusals"][0])
        self.assertIn("whenScaled=Delete", preview["refusals"][0])
        self.assertIn("does not protect", preview["refusals"][0])
        names = [item["name"] for item in preview["identities"][0]["claims"]]
        self.assertEqual(names, ["data-db-0", "data-db-1"])
        with self.assertRaises(CutoverError):
            engine.run()
        self.assertEqual(api.writes, [])
        self.assertFalse(any("eviction" in item[1] for item in api.writes))

    def test_resume_revalidates_and_still_does_not_write(self):
        api = MemoryApi()
        sts_world(api)
        name = journal_config_name("lab", "run-sts")
        api.add("/api/v1/namespaces/lab/configmaps/" + name, {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": name, "namespace": "lab", "uid": "journal-uid", "resourceVersion": "4"},
            "data": {"journal": json.dumps({
                "generation": 3, "writerPodUid": "writer-old", "scaleAllowed": True,
                "statefulFamilies": [{"name": "db", "uid": "sts-uid", "whenScaled": "Retain", "claims": [{"name": "data-db-1", "uid": "stale"}]}],
            })},
        })
        engine = GroupEngine(api, sts_plan(), "writer-new", sleep=Clock().sleep, now=Clock().now, adopt_wait=0)
        with self.assertRaises(CutoverError) as caught:
            engine.run()
        self.assertTrue(any("ordinal identities changed" in reason or "whenScaled=Delete" in reason for reason in caught.exception.reasons))
        self.assertEqual(api.writes, [])
        self.assertEqual(api.store["/api/v1/namespaces/lab/configmaps/" + name]["metadata"]["resourceVersion"], "4")

    def test_manual_path_verifies_selected_and_unselected_identities(self):
        api = MemoryApi()
        sts_world(api, replicas=0)
        clock = Clock()
        engine = GroupEngine(api, sts_plan("manual"), "writer-new", sleep=clock.sleep, now=clock.now, adopt_wait=0)
        preview = engine.preview()
        self.assertEqual(preview["refusals"], [])
        self.assertEqual({item["uid"] for item in preview["identities"][0]["claims"]}, {"pvc-0", "pvc-1"})
        self.assertEqual(api.writes, [])
        api.store["/api/v1/persistentvolumes/pv-1"]["spec"]["claimRef"]["uid"] = "someone-else"
        refused = engine.preview()
        self.assertTrue(any("data-db-1" in reason for reason in refused["refusals"]))
        with self.assertRaises(CutoverError):
            engine.run()
        self.assertEqual(api.writes, [])

    def test_warm_verified_receipt_deletes_no_pvc(self):
        root = Path(tempfile.mkdtemp())
        source = root / "source"
        source.mkdir()
        (source / "marker").write_bytes(b"warm")
        plan = {"name": "warm", "parallelism": 1, "claims": [
            {"namespace": "lab", "name": "data", "mode": "Filesystem", "fidelity": "posix", "source": str(source)},
        ]}
        run = transfer.run_pass(plan, root / "staging", root / "state", "copy")
        self.assertEqual(run["status"], "Complete")
        self.assertEqual(run["consistency"], "read-compare")
        self.assertEqual(run["claims"][0]["phase"], "Verified")
        binding = {
            "runId": "run-warm", "generation": 2, "namespace": "lab", "bytes": 4, "volumeMode": "Filesystem",
            "source": {"claimUid": "src", "pvUid": "src-pv"}, "destination": {"claimUid": "dst", "pvUid": "dst-pv"},
        }
        posed = dict(run)
        posed["phase"] = "Verified"
        posed["bytes"] = 4
        posed["sha256"] = "ab" * 32
        posed["securityResult"] = "Not a cutover"
        self.assertTrue(evaluate_cutover_receipt(posed, binding))
        self.assertTrue(any("not eligibility" in reason or "cutoverEligible" in reason for reason in evaluate_cutover_receipt(posed, binding)))
        api = MemoryApi()
        api.scripted_log = json.dumps(posed)
        api.add("/apis/apps/v1/namespaces/lab/deployments/web", {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "lab", "uid": "dep-uid", "resourceVersion": "3"},
            "spec": {"replicas": 1, "template": {"spec": {"volumes": [
                {"name": "a", "persistentVolumeClaim": {"claimName": "alpha"}},
                {"name": "b", "persistentVolumeClaim": {"claimName": "beta"}},
            ]}}},
        })
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/alpha", claim("alpha", "src-a", "pv-a"))
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/beta", claim("beta", "src-b", "pv-b"))
        api.add("/api/v1/persistentvolumes/pv-a", volume("pv-a", "pvu-a", "alpha", "src-a"))
        api.add("/api/v1/persistentvolumes/pv-b", volume("pv-b", "pvu-b", "beta", "src-b"))
        group = {
            "contract": "k8ator.group-cutover.v1", "namespace": "lab", "runId": "run-warm", "fidelity": "posix",
            "quiesce": "selected", "confirmOverwriteDestination": True, "allowSetRetain": True,
            "scale": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}],
            "members": [
                {"sourceClaim": "alpha", "destinationClaim": "alpha-nvme", "targetStorageClass": "example-storage-nvme"},
                {"sourceClaim": "beta", "destinationClaim": "beta-nvme", "targetStorageClass": "example-storage-nvme"},
            ],
        }
        clock = Clock()
        engine = GroupEngine(api, group, "writer-warm", sleep=clock.sleep, now=clock.now)
        with self.assertRaises(CutoverError) as caught:
            engine.run()
        self.assertTrue(any("cutoverEligible" in reason or "not eligibility" in reason for reason in caught.exception.reasons))
        self.assertFalse(any(kind == "delete" and "persistentvolumeclaims" in path for kind, path, _type in api.writes))
        self.assertFalse(any("eviction" in path for _kind, path, _type in api.writes))

    def test_stale_generation_does_not_write(self):
        api = MemoryApi()
        api.add("/apis/apps/v1/namespaces/lab/deployments/web", {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "lab", "uid": "dep-uid", "resourceVersion": "3"},
            "spec": {"replicas": 1, "template": {"spec": {"volumes": [{"name": "a", "persistentVolumeClaim": {"claimName": "alpha"}}]}}},
        })
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/alpha", claim("alpha", "src-a", "pv-a"))
        api.add("/api/v1/persistentvolumes/pv-a", volume("pv-a", "pvu-a", "alpha", "src-a"))
        group = {
            "contract": "k8ator.group-cutover.v1", "namespace": "lab", "runId": "run-stale", "fidelity": "posix",
            "quiesce": "selected", "confirmOverwriteDestination": True, "allowSetRetain": True,
            "scale": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}],
            "members": [{"sourceClaim": "alpha", "destinationClaim": "alpha-nvme", "targetStorageClass": "example-storage-nvme"}],
        }
        clock = Clock()
        engine = GroupEngine(api, group, "writer-stale", sleep=clock.sleep, now=clock.now)
        name = journal_config_name("lab", "run-stale")
        path = "/api/v1/namespaces/lab/configmaps/" + name

        def bump():
            engine.mark = len(api.writes)
            data = json.loads(api.store[path]["data"]["journal"])
            data["generation"] += 1
            api.store[path]["data"]["journal"] = json.dumps(data)

        engine.before_copy = bump
        with self.assertRaises(CutoverError) as caught:
            engine.run()
        self.assertTrue(any("generation" in reason for reason in caught.exception.reasons))
        self.assertEqual(api.writes[engine.mark:], [])

    def test_expired_lease_does_not_authorize_a_running_writer(self):
        api = MemoryApi()
        name = journal_config_name("lab", "run-lease")
        api.add("/api/v1/namespaces/lab/configmaps/" + name, {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": name, "namespace": "lab", "uid": "journal", "resourceVersion": "2"},
            "data": {"journal": json.dumps({"generation": 1, "writerPodUid": "pod-old", "leaseExpires": "1970-01-01T00:00:00Z", "members": {}})},
        })
        api.add("/api/v1/namespaces/lab/pods/old", {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "old", "namespace": "lab", "uid": "pod-old", "resourceVersion": "2"},
            "spec": {"containers": [{"name": "cutover"}]},
            "status": {"phase": "Running"},
        })
        plan = {
            "contract": "k8ator.group-cutover.v1", "namespace": "lab", "runId": "run-lease", "fidelity": "block",
            "quiesce": "manual", "members": [{"sourceClaim": "alpha", "destinationClaim": "alpha-nvme", "targetStorageClass": "example-storage-nvme", "volumeMode": "Block"}],
        }
        clock = Clock()
        engine = GroupEngine(api, plan, "pod-new", sleep=clock.sleep, now=clock.now, adopt_wait=0)
        with self.assertRaises(CutoverError) as caught:
            engine.adopt_writer()
        self.assertIn("lease expiry is not exclusion", caught.exception.reasons[0])
        self.assertEqual(api.writes, [])
        del api.store["/api/v1/namespaces/lab/pods/old"]
        engine.adopt_writer()
        self.assertEqual(json.loads(api.store["/api/v1/namespaces/lab/configmaps/" + name]["data"]["journal"])["writerPodUid"], "pod-new")

    def test_raw_wait_can_read_only_the_two_namespace_identities(self):
        plan = dict(namespace="lab", runId="run-rbac", fidelity="block", quiesce="manual",
                    confirmOverwriteDestination=True,
                    members=[dict(sourceClaim="a", destinationClaim="b", targetStorageClass="sc",
                                  volumeMode="Block", sourcePv="pv-a", destinationPv="pv-b")])
        for mode in ("1", "auto", "0"):
            with patch.dict(os.environ, K8ATOR_RAW_COPY_GATE=mode):
                for extra in ({}, dict(clusterUid="cluster", namespaceUid="target"), dict(confirmOverwriteDestination=False)):
                    bundle = render_bundle(dict(plan, **extra))
                    rules = next(o["rules"] for o in bundle if o["kind"] == "ClusterRole")
                    self.assertEqual([r for r in rules if "namespaces" in r["resources"]],
                        [] if mode == "0" or "confirmOverwriteDestination" in extra else
                        [dict(apiGroups=[""], resources=["namespaces"], resourceNames=["kube-system", "lab"],
                              verbs=["get"])])

    def test_pinned_filesystem_wait_can_recheck_only_named_namespaces(self):
        plan = dict(sts_plan(), clusterUid="cluster", namespaceUid="target")
        plan["members"][0].update(sourcePv="pv-a", destinationPv="pv-b")
        for mode in ("1", "auto", "0"):
            with patch.dict(os.environ, K8ATOR_FILE_STARTUP_RECOVERY=mode):
                rules = next(o["rules"] for o in render_bundle(plan) if o["kind"] == "ClusterRole")
                self.assertEqual([r for r in rules if "namespaces" in r["resources"]],
                    [] if mode == "0" else [dict(apiGroups=[""], resources=["namespaces"],
                                                resourceNames=["kube-system", "lab"], verbs=["get"])])
                for r in rules:
                    if "persistentvolumes" in r["resources"] and "patch" in r["verbs"]:
                        self.assertEqual(r["resourceNames"], ["pv-a", "pv-b"])

    def test_render_lists_claims_but_deletes_only_named_ones(self):
        plan = {
            "namespace": "lab", "runId": "run-rbac", "fidelity": "posix", "quiesce": "manual",
            "members": [{"sourceClaim": "alpha", "destinationClaim": "alpha-nvme", "targetStorageClass": "sc"}],
        }
        role = next(item for item in render_bundle(plan) if item["kind"] == "Role")
        listed = [rule for rule in role["rules"] if rule["resources"] == ["persistentvolumeclaims"] and "list" in rule["verbs"]]
        self.assertTrue(listed and all("resourceNames" not in rule for rule in listed))
        deleted = [rule for rule in role["rules"] if rule["resources"] == ["persistentvolumeclaims"] and "delete" in rule["verbs"]]
        self.assertEqual(deleted[0]["resourceNames"], ["alpha", "alpha-nvme"])

    def test_detach_is_waited_before_the_next_write(self):
        api = MemoryApi()
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/alpha", claim("alpha", "src-a", "pv-a"))
        pv = volume("pv-a", "pvu-a", "alpha", "src-a")
        pv["metadata"]["annotations"]["k8ator.example/group-lock"] = "lab/run-detach"
        api.add("/api/v1/persistentvolumes/pv-a", pv)
        pv2 = volume("pv-a-nvme", "pvu-a2", "alpha-nvme", "dst-a")
        pv2["metadata"]["annotations"]["k8ator.example/group-lock"] = "lab/run-detach"
        api.add("/api/v1/persistentvolumes/pv-a-nvme", pv2)
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/alpha-nvme", claim("alpha-nvme", "dst-a", "pv-a-nvme"))
        name = journal_config_name("lab", "run-detach")
        journal = {
            "generation": 4, "writerPodUid": "writer-detach", "members": {
                "alpha": {
                    "sourceClaim": "alpha", "destinationClaim": "alpha-nvme",
                    "sourcePv": "pv-a", "sourcePvUid": "pvu-a", "destinationPv": "pv-a-nvme", "destinationPvUid": "pvu-a2",
                    "step": "copied", "written": True,
                }
            }
        }
        api.add("/api/v1/namespaces/lab/configmaps/" + name, {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": name, "namespace": "lab", "uid": "journal-detach", "resourceVersion": "4"},
            "data": {"journal": json.dumps(journal)},
        })
        api.add("/apis/storage.k8s.io/v1/volumeattachments/attach-1", {
            "apiVersion": "storage.k8s.io/v1", "kind": "VolumeAttachment",
            "metadata": {"name": "attach-1", "uid": "att-1", "resourceVersion": "1"},
            "spec": {"source": {"persistentVolumeName": "pv-a"}, "nodeName": "node-a"},
            "status": {"attached": True},
        })
        clock = Clock()
        plan = {
            "namespace": "lab", "runId": "run-detach", "fidelity": "posix", "quiesce": "manual",
            "members": [{"sourceClaim": "alpha", "destinationClaim": "alpha-nvme", "targetStorageClass": "sc"}],
        }
        engine = GroupEngine(api, plan, "writer-detach", sleep=clock.sleep, now=clock.now, idle_wait=6)
        engine.journal = journal
        engine.generation = 4
        original = clock.sleep

        def release_then_sleep(seconds):
            del api.store["/apis/storage.k8s.io/v1/volumeattachments/attach-1"]
            original(seconds)

        clock.sleep = release_then_sleep
        engine.sleep = clock.sleep
        self.assertEqual(engine.before_write()["writerPodUid"], "writer-detach")
        self.assertFalse(any(item[0] == "delete" and "persistentvolumeclaims" in item[1] for item in api.writes))

    def test_unrelated_pending_claim_cannot_take_either_volume(self):
        self.assertEqual(reservation_decision({"spec": {"claimRef": {"uid": "rebuilt"}}, "status": {"phase": "Released"}}, "staging", "rebuilt"), "keep")
        self.assertEqual(reservation_decision({"spec": {"claimRef": {"uid": "staging"}}, "status": {"phase": "Released"}}, "staging", "rebuilt"), "replace")
        with self.assertRaises(CutoverError):
            reservation_decision({"spec": {"claimRef": {}}, "status": {"phase": "Released"}}, "staging", "rebuilt")
        with self.assertRaises(CutoverError):
            reservation_decision({"spec": {"claimRef": {"uid": "stranger"}}, "status": {"phase": "Available"}}, "staging", "rebuilt")
        stale = volume("pv-a", "pvu-a", "alpha", "src-a")
        api = GreedyBinder()
        with self.assertRaises(CutoverError):
            api.replace("/api/v1/persistentvolumes/missing", stale)
        api.add("/api/v1/persistentvolumes/pv-a", json.loads(json.dumps(stale)))
        stale["metadata"]["resourceVersion"] = "1"
        with self.assertRaises(CutoverError):
            api.replace("/api/v1/persistentvolumes/pv-a", stale)
        self.assertEqual(api.store["/api/v1/persistentvolumes/pv-a"]["spec"]["claimRef"]["uid"], "src-a")
        source = claim("alpha", "src-a", "pv-a")
        source["metadata"]["annotations"].update({
            "example.com/operator": "nightly",
            "pv.kubernetes.io/bind-completed": "yes",
            "volume.kubernetes.io/storage-provisioner": "csi.trident.netapp.io",
        })
        source_pv = volume("pv-a", "pvu-a", "alpha", "src-a")
        source_pv["metadata"]["labels"] = {"example.com/dataset": "ledger"}
        api.store["/api/v1/persistentvolumes/pv-a"] = source_pv
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/alpha", source)
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/stranger", {
            "apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": "stranger", "namespace": "lab", "uid": "stranger-uid", "resourceVersion": "3"},
            "spec": {"accessModes": ["ReadWriteOnce"], "storageClassName": "example-storage-nvme", "volumeMode": "Filesystem", "resources": {"requests": {"storage": "64Mi"}}},
            "status": {"phase": "Pending"},
        })
        api.add("/apis/apps/v1/namespaces/lab/deployments/web", {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "lab", "uid": "dep-uid", "resourceVersion": "3"},
            "spec": {"replicas": 1, "template": {"spec": {"volumes": [{"name": "a", "persistentVolumeClaim": {"claimName": "alpha"}}]}}},
        })
        clock = Clock()
        engine = GroupEngine(api, {
            "namespace": "lab", "runId": "run-race", "fidelity": "posix", "quiesce": "selected",
            "confirmOverwriteDestination": True, "allowSetRetain": True,
            "scale": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}],
            "members": [{"sourceClaim": "alpha", "destinationClaim": "alpha-nvme", "targetStorageClass": "example-storage-nvme"}],
        }, "writer-race", sleep=clock.sleep, now=clock.now)
        engine.run()
        stranger = api.store["/api/v1/namespaces/lab/persistentvolumeclaims/stranger"]
        self.assertEqual(stranger["status"]["phase"], "Pending")
        self.assertNotIn("volumeName", stranger["spec"])
        self.assertFalse(any(phase == "Available" or not ref for _name, phase, ref in api.observations))
        source_left = api.store["/api/v1/persistentvolumes/pv-a"]
        self.assertEqual(source_left["spec"]["claimRef"]["uid"], "src-a")
        self.assertNotEqual(source_left["status"]["phase"], "Available")
        rebuilt = api.store["/api/v1/namespaces/lab/persistentvolumeclaims/alpha"]
        dest = api.store["/api/v1/persistentvolumes/" + rebuilt["spec"]["volumeName"]]
        self.assertEqual(dest["spec"]["claimRef"]["uid"], rebuilt["metadata"]["uid"])
        self.assertNotEqual(rebuilt["metadata"]["uid"], "src-a")
        self.assertEqual(rebuilt["metadata"]["annotations"]["example.com/operator"], "nightly")
        self.assertNotIn("pv.kubernetes.io/bind-completed", rebuilt["metadata"]["annotations"])
        self.assertNotIn("volume.kubernetes.io/storage-provisioner", rebuilt["metadata"]["annotations"])
        self.assertEqual(dest["metadata"]["annotations"]["pv.kubernetes.io/provisioned-by"], "csi.trident.netapp.io")
        self.assertEqual(dest["metadata"]["labels"]["example.com/dataset"], "ledger")
        self.assertFalse(any(item[0] == "delete" and item[1].endswith("/stranger") for item in api.writes))

    def test_copy_tree_accepts_string_paths(self):
        root = Path(tempfile.mkdtemp())
        source = root / "src"
        dest = root / "dst"
        source.mkdir()
        dest.mkdir()
        (source / "marker").write_bytes(b"alpha-v1\n")
        mountinfo = "\n".join([
            f"10 1 98:0 /data/src {source} rw - ext4 /dev/loop10 rw",
            f"11 1 98:0 /data/other {dest} rw - ext4 /dev/loop10 rw",
        ])
        report = copy_tree(str(source), str(dest), "posix", mountinfo)
        self.assertEqual((dest / "marker").read_bytes(), b"alpha-v1\n")
        self.assertEqual(len(report["sha256"]), 64)

    def test_normalize_refuses_unqualified_fidelity(self):
        with self.assertRaises(CutoverError) as caught:
            normalize_plan({"namespace": "lab", "runId": "x", "fidelity": "nfs4", "quiesce": "manual", "members": [
                {"sourceClaim": "a", "destinationClaim": "b", "targetStorageClass": "sc"},
            ]})
        self.assertTrue(any("nfs4" in reason for reason in caught.exception.reasons))


if __name__ == "__main__":
    unittest.main()
