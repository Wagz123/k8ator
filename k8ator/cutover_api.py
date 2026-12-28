"""Admit a same-name ext4, XFS or raw block cutover and submit only the rendered Job.

The web process never swaps a PV or PVC and never accepts an image, command, or
pod spec. The caller bearer token must already be allowed to create the exact
rendered objects. A missing or different token is denied.
"""

import hashlib
import json
from .image_pull import worker_spec
from .worker_policy import configure_device, configure_nonroot
from . import discovery, journal_codec
import os
import re
import time
from urllib.parse import quote

from .quantity import quantity_bytes
from . import ownership
from .schedule import ScheduleError, _identities
from .block_cutover import hashed_name, handoff_pv_metadata
from .mount_gate import GateClient, MountGateRefusal, arm, review_and_release
from .static_volume import classify, effective_storage_class, pair_problems, reservation_confirmed, reserve_decision
from .group_cutover import (
    OPT_IN,
    OPT_IN_VALUE,
    RESERVATION_MARK,
    STAGING_MARK,
    reservation_bundle,
    CutoverError,
    normalize_plan,
    plan_config_name,
    bulk_inventory_enabled,
    coordinator_account,
    same_node_affinity,
    source_worker,
    render_bundle,
    run_object_name,
)

DNS = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,38}[a-z0-9])?")
SUBDOMAIN = re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)*")
QUALIFIED_FILESYSTEMS = frozenset(("ext4", "xfs"))
SHARED_PROTOCOL = {"nfs", "nfs4", "cifs", "smb", "smb3"}
REQUEST_KEYS = {"volumeAccess", "namespace", "runId", "sourceClaim", "destinationClaim", "targetStorageClass", "quiesce", "scale", "pauseManager", "blockGeometry", "externalWriterExclusion"}
RESTORE_KEYS = {"namespace", "runId"}
SCALE_KEYS = {"apiVersion", "kind", "name"}
FORBIDDEN = {
    "image", "imagePullPolicy", "imagePullSecrets", "command", "args", "podSpec", "spec", "volumeMounts",
    "volumeDevices", "volumes", "hostPath", "path", "mountPath", "devicePath", "subPath",
    "securityContext", "containers", "initContainers", "ephemeralContainers",
    "serviceAccount", "serviceAccountName", "nodeName", "affinity", "tolerations", "env",
    "resources", "privileged", "source", "staging", "state",
}
FIXED_COMMAND = ["python", "-m", "k8ator.group_cutover"]
FIXED_EXECUTE = ["execute", "--plan", "/plan/plan.json"]
FIXED_RESTORE = ["restore", "--plan", "/plan/plan.json"]


class CutoverAdmissionError(ValueError):
    def __init__(self, message, status=400, code="invalid", trace=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.trace = trace


def _reject_shape(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in FORBIDDEN:
                raise CutoverAdmissionError(f"Client-provided {key} is not accepted", code="client-field")
            _reject_shape(item)
    elif isinstance(value, list):
        for item in value:
            _reject_shape(item)


def _token(token):
    if not isinstance(token, str) or len(token) < 20 or any(char.isspace() for char in token):
        raise CutoverAdmissionError("Mutating requests require the caller bearer token", status=401, code="unauthenticated")


def _names(payload, keys):
    if type(payload) is not dict:
        raise CutoverAdmissionError("Plan body must be a JSON object", code="invalid-request")
    extra = set(payload) - keys
    forbidden = extra & FORBIDDEN
    if forbidden:
        raise CutoverAdmissionError("Client-provided " + ", ".join(sorted(forbidden)) + " is not accepted", code="client-field")
    if extra:
        raise CutoverAdmissionError("Unexpected plan field: " + ", ".join(sorted(map(str, extra))), code="invalid-request")
    _reject_shape(payload)
    for field in ("namespace", "runId", "sourceClaim", "destinationClaim", "targetStorageClass", "quiesce", "pauseManager", "blockGeometry", "externalWriterExclusion"):
        if field in payload and type(payload[field]) is not str:
            raise CutoverAdmissionError(f"{field} must be a string", code="invalid-request")
    namespace, run_id = payload.get("namespace"), payload.get("runId")
    if not isinstance(namespace, str) or not DNS.fullmatch(namespace):
        raise CutoverAdmissionError("namespace must be a DNS label", code="invalid-request")
    if not isinstance(run_id, str) or not DNS.fullmatch(run_id):
        raise CutoverAdmissionError("runId must be a DNS label of at most 40 characters", code="invalid-request")
    return namespace, run_id


def k8s_subdomain(value):
    """A Kubernetes object name: DNS-1123 subdomain, at most 253 characters."""
    return isinstance(value, str) and len(value) <= 253 and bool(SUBDOMAIN.fullmatch(value))


def kubernetes_bytes(value):
    try:
        return quantity_bytes(value)
    except ValueError as error:
        raise CutoverAdmissionError(str(error), code="quantity-unreadable") from error


def _unescape_mount(text):
    """Undo the kernel's three-digit octal escapes in a mountinfo field."""
    return re.sub(r"\\([0-7]{3})", lambda item: chr(int(item.group(1), 8)), text)


def mount_observation(text, mount_path):
    """Exact mountpoint only. A stack must have one visible top; an ancestor does not count."""
    target = _unescape_mount(str(mount_path)).rstrip("/") or "/"
    found = []
    for line in str(text or "").splitlines():
        left, separator, right = line.partition(" - ")
        if not separator:
            continue
        fields = left.split()
        right_fields = right.split()
        if len(fields) < 5 or not right_fields:
            continue
        try:
            mount_id, parent_id = int(fields[0]), int(fields[1])
        except ValueError:
            continue
        where = _unescape_mount(fields[4]).rstrip("/") or "/"
        if where == target:
            found.append((mount_id, parent_id, right_fields[0]))
    if not found:
        return "", "missing"
    ids = {item[0] for item in found}
    covered = {item[1] for item in found if item[1] in ids}
    leaves = [item for item in found if item[0] not in covered]
    if len(leaves) != 1:
        return "", "ambiguous"
    return leaves[0][2], ""


def fstype_from_mountinfo(text, mount_path):
    """The visible fstype at this exact mountpoint, or empty when missing or ambiguous."""
    fstype, _problem = mount_observation(text, mount_path)
    return fstype


def qualify_side(side, observed, probe, *, verify_labels=False):
    """Qualify one volume. Driver, handle, and StorageClass name are ignored as filesystem proof."""
    observed = observed or {}
    hint = observed.get("csiFsType") or None
    mounted = (probe or {}).get("fstype") or ""
    reasons = []
    result, code = "qualified", "qualified"
    if observed.get("volumeMode") != "Filesystem":
        reasons.append("volumeMode is not Filesystem")
        result, code = "missing", "missing-evidence"
    if observed.get("hintConflict"):
        reasons.append("CSI fsType fields disagree")
        result, code = "conflict", "conflicting-evidence"
    if not mounted:
        reasons.append("mount probe is missing")
        result, code = "missing", "missing-evidence"
    elif mounted in SHARED_PROTOCOL:
        reasons.append(f"mounted {mounted} keeps the shared-protocol metadata gate closed")
        result, code = "unqualified", "unqualified-profile"
    elif hint and hint != mounted:
        reasons.append(f"CSI fsType hint {hint} conflicts with mounted {mounted}")
        result, code = "conflict", "conflicting-evidence"
    elif mounted not in QUALIFIED_FILESYSTEMS:
        reasons.append(f"mounted {mounted} has no qualified profile")
        result, code = "unqualified", "unqualified-profile"
    metadata = (probe or {}).get("rootMetadata")
    if verify_labels and metadata != "verified-label":
        reasons.append("The read-only probe could not verify the mounted root and its SELinux label. "
                       "Check the worker security policy and whether the volume is initialized.")
        result, code = "unqualified", "unqualified-profile"
    elif not verify_labels and metadata == "verified-label":
        reasons.append("The installed file workers must also verify SELinux labels")
        result, code = "unqualified", "unqualified-profile"
    elif metadata == "selinux":
        reasons.append("The mounted volume exposes SELinux labels that the POSIX cutover cannot verify")
        result, code = "unqualified", "unqualified-profile"
    elif (probe or {}).get("rootMetadata") == "unassessed":
        reasons.append("The volume root metadata is unreadable or outside the supported POSIX profile")
        result, code = "missing", "missing-evidence"
    return {
        "side": side,
        "claim": observed.get("name"),
        "pv": observed.get("pv"),
        "volumeMode": observed.get("volumeMode"),
        "requestBytes": observed.get("requestBytes"),
        "capacityBytes": observed.get("capacityBytes"),
        "csiFsType": hint,
        "probe": {"fstype": mounted, "source": probe.get("source") or "",
                  "inspection": probe.get("inspection", "direct")} if probe else None,
        "ignored": {
            "driverPresent": bool(observed.get("driver")),
            "handlePresent": bool(observed.get("handle")),
            "storageClassPresent": bool(observed.get("storageClass")),
        },
        "result": result,
        "code": code,
        "reasons": reasons,
        "writes": False,
    }


def qualify_pair(source, destination, source_probe, destination_probe, *, verify_labels=False):
    traces = [
        qualify_side("source", source, source_probe, verify_labels=verify_labels),
        qualify_side("target", destination, destination_probe, verify_labels=verify_labels),
    ]
    failed = [item for item in traces if item["result"] != "qualified"]
    if failed:
        raise CutoverAdmissionError(
            "Filesystem qualification failed before any cutover write. "
            + ". ".join(item["side"] + ": " + ", ".join(item["reasons"]) for item in failed),
            code=failed[0]["code"],
            trace={"sides": traces, "writes": False},
        )
    return traces


def same_volume_reason(source, destination):
    if source.get("name") == destination.get("name") or source.get("uid") == destination.get("uid"):
        return "source and destination are the same PVC"
    if source.get("pv") == destination.get("pv") or (source.get("pvUid") and source.get("pvUid") == destination.get("pvUid")):
        return "source and destination are the same PV"
    if source.get("driver") and source.get("handle") and source.get("driver") == destination.get("driver") and source.get("handle") == destination.get("handle"):
        return "source and destination use the same CSI volume handle"
    if source.get("staticKey") and source.get("staticKey") == destination.get("staticKey"):
        return "source and destination use the same static volume"
    return ""


def _root_metadata(path):
    from . import worker_labels
    from .fidelity import unqualified_xattrs
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            names = set(os.listxattr(fd))
            if os.getenv("K8ATOR_CHECK_FILE_LABELS") == "1":
                worker_labels.start([(path, True)])
                worker_labels.check_inode(fd, names)
                names.discard(worker_labels.LABEL)
                if unqualified_xattrs(names, "posix"):
                    return "unassessed"
                return "verified-label"
            if worker_labels.LABEL in names:
                return "selinux"
            return "unassessed" if unqualified_xattrs(names, "posix") else "inspected"
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return "unassessed"


def probe_main(argv):
    """Print mount or raw-device evidence. Neither command writes."""
    if argv[:2] == ["probe-block", "--device"] and len(argv) == 3:
        return _probe_block(argv[2])
    if len(argv) != 3 or argv[0] != "probe" or argv[1] != "--mount":
        print(json.dumps({"fstype": "", "source": "mountinfo", "error": "probe arguments are fixed"}))
        return 2
    with open("/proc/self/mountinfo", encoding="utf-8") as handle:
        fstype, problem = mount_observation(handle.read(), argv[2])
    report = {"fstype": fstype, "source": "mountinfo"}
    if fstype in QUALIFIED_FILESYSTEMS and not problem:
        report["rootMetadata"] = _root_metadata(argv[2])
    if problem:
        report["error"] = problem
    print(json.dumps(report))
    return 0 if fstype and not problem else 1


def _probe_block(path):
    """Read the block device size. The descriptor is opened read-only."""
    from .block_cutover import device_size
    try:
        size = device_size(path)
    except OSError as error:
        print(json.dumps({"bytes": None, "source": "blkgetsize64", "error": error.strerror or "unreadable"}))
        return 1
    print(json.dumps({"bytes": size, "source": "blkgetsize64"}))
    return 0 if size > 0 else 1


def _object(result):
    if not isinstance(result, dict) or result.get("code") or "metadata" not in result:
        return None
    return result


def _static_alias(spec):
    """Identity of a non-CSI volume. Opaque CSI attributes are not an alias."""
    host = spec.get("hostPath") or {}
    if isinstance(host, dict) and host.get("path"):
        return ("hostPath", host.get("path"))
    local = spec.get("local") or {}
    if isinstance(local, dict) and local.get("path"):
        return ("local", local.get("path"))
    nfs = spec.get("nfs") or {}
    if isinstance(nfs, dict) and nfs.get("server") and nfs.get("path"):
        return ("nfs", nfs.get("server"), nfs.get("path"))
    iscsi = spec.get("iscsi") or {}
    if isinstance(iscsi, dict) and iscsi.get("iqn") and iscsi.get("lun") is not None:
        return ("iscsi", iscsi.get("targetPortal") or "", iscsi.get("iqn"), iscsi.get("lun"))
    return None


def _live_claim(kube, token, namespace, name, *, with_pv=False):
    claim = kube("GET", f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims/{quote(name)}", None, token)
    if not isinstance(claim, dict) or claim.get("code") or "metadata" not in claim:
        raise CutoverAdmissionError(f"Caller cannot read PVC {name}", status=403, code="forbidden")
    from .inventory import replacement_risk
    meta = claim["metadata"]
    risk = replacement_risk(meta)
    if risk:
        raise CutoverAdmissionError(f"{name} · {risk}", code="protected-claim")
    if meta.get("deletionTimestamp"):
        raise CutoverAdmissionError(f"{name} is terminating", code="terminating")
    if (claim.get("status") or {}).get("phase") != "Bound":
        raise CutoverAdmissionError(f"{name} is not Bound", code="unstable-binding")
    mode = (claim.get("spec") or {}).get("volumeMode") or "Filesystem"
    if mode not in {"Filesystem", "Block"}:
        raise CutoverAdmissionError(f"{name} volumeMode {mode} is not supported", code="unqualified-profile")
    if (meta.get("annotations") or {}).get(OPT_IN) != OPT_IN_VALUE:
        raise CutoverAdmissionError(f"{name} is not opted in", code="not-opted-in")
    volume = (claim.get("spec") or {}).get("volumeName") or ""
    pv = kube("GET", f"/api/v1/persistentvolumes/{quote(volume)}", None, token) if volume else {}
    pv = pv if isinstance(pv, dict) else {}
    if pv.get("code") or "metadata" not in pv:
        raise CutoverAdmissionError(f"Caller cannot read PV for {name}", status=403, code="forbidden")
    if (pv.get("metadata") or {}).get("deletionTimestamp") or (pv.get("status") or {}).get("phase") != "Bound":
        raise CutoverAdmissionError(f"PV for {name} is not a stable Bound volume", code="unstable-binding")
    ref = (pv.get("spec") or {}).get("claimRef") or {}
    if ref.get("uid") != meta.get("uid") or ref.get("name") != name or ref.get("namespace") != namespace:
        raise CutoverAdmissionError(f"PV claimRef for {name} does not match the claim", code="identity-stale")
    spec = pv.get("spec") or {}
    csi = spec.get("csi") or {}
    hint = csi.get("fsType") or ""
    pvc_capacity = ((claim.get("status") or {}).get("capacity") or {}).get("storage")
    pv_capacity = (spec.get("capacity") or {}).get("storage")
    result = {
        "name": name,
        "uid": meta.get("uid"),
        "resourceVersion": meta.get("resourceVersion"),
        "storageClass": (claim.get("spec") or {}).get("storageClassName") or "",
        "volumeMode": (claim.get("spec") or {}).get("volumeMode") or "Filesystem",
        "accessModes": list((claim.get("spec") or {}).get("accessModes") or []),
        "request": ((claim.get("spec") or {}).get("resources") or {}).get("requests", {}).get("storage"),
        "capacity": pv_capacity,
        "pvcCapacity": pvc_capacity,
        "pvCapacity": pv_capacity,
        "pv": volume,
        "pvUid": pv["metadata"].get("uid"),
        "pvClass": spec.get("storageClassName") or "",
        "csiFsType": hint or None,
        "hintConflict": False,
        "driver": csi.get("driver") or "",
        "handle": csi.get("volumeHandle") or "",
        "staticKey": _static_alias(spec),
        "pvMode": spec.get("volumeMode") or "Filesystem",
        "pvAccessModes": list(spec.get("accessModes") or []),
        "staticReadOnly": (spec.get("nfs") or {}).get("readOnly") is True,
    }
    if str((meta.get("annotations") or {}).get(STAGING_MARK,"")).startswith("batch-"):
        result["batchReservation"]=True
    return (result, pv) if with_pv else result


def _scale_targets(payload, source):
    quiesce = payload.get("quiesce")
    scale = payload.get("scale", [])
    if quiesce not in {"manual", "selected"}:
        raise CutoverAdmissionError("quiesce must be manual or selected", code="invalid-request")
    if type(scale) is not list:
        raise CutoverAdmissionError("scale must be a list", code="invalid-request")
    if quiesce == "manual" and scale:
        raise CutoverAdmissionError("manual quiesce does not accept scale actions", code="invalid-request")
    if quiesce == "selected" and not scale:
        raise CutoverAdmissionError("selected quiesce needs at least one scale action", code="invalid-request")
    actions = []
    for item in scale:
        if type(item) is not dict or set(item) - SCALE_KEYS:
            raise CutoverAdmissionError("scale actions only name apiVersion, kind, and name", code="invalid-request")
        if (item.get("kind"), item.get("apiVersion")) not in {("Deployment", "apps/v1"), ("StatefulSet", "apps/v1"), ("ReplicaSet", "apps/v1")}:
            raise CutoverAdmissionError("scale actions must name a Deployment or StatefulSet or a standalone ReplicaSet", code="invalid-request")
        if not isinstance(item.get("name"), str) or not DNS.fullmatch(item["name"]):
            raise CutoverAdmissionError("scale name must be a DNS label", code="invalid-request")
        actions.append({"apiVersion": item["apiVersion"], "kind": item["kind"], "name": item["name"]})
    if len({(item["kind"], item["name"]) for item in actions}) != len(actions):
        raise CutoverAdmissionError("scale actions must be unique", code="invalid-request")
    if source == payload.get("destinationClaim"):
        raise CutoverAdmissionError("source and destination claims must differ; the source name is what remains", code="same-claim", trace={"writes": False})
    return quiesce, actions


def _namespace_uid(kube, token, name):
    found = kube("GET", "/api/v1/namespaces/" + quote(name), None, token)
    if isinstance(found, dict) and found.get("kind") == "Namespace":
        uid = (found.get("metadata") or {}).get("uid")
        if uid:
            return uid
    raise CutoverAdmissionError("Namespace identity is not visible", status=403, code="missing-evidence")


# Construct the plan from selected inputs and server observations. In particular the image,
# PV names and scale actions determine what a privileged worker can touch.
def _server_plan(payload, image, actions, source_pv, destination_pv, volume_mode="Filesystem", supplemental_group=None, classless=False):
    if not isinstance(image, str) or not image or len(image) > 255 or any(char.isspace() for char in image):
        raise CutoverAdmissionError("Server cutover image is not configured", status=403, code="disabled")
    if volume_mode not in {"Filesystem", "Block"}:
        raise CutoverAdmissionError("volumeMode is not supported", code="unqualified-profile")
    try:
        return normalize_plan({
            "namespace": payload["namespace"],
            "runId": payload["runId"],
            "fidelity": "block" if volume_mode == "Block" else "posix",
            "quiesce": payload["quiesce"],
            "externalWriterExclusion": payload.get("externalWriterExclusion", "none"),
            "confirmOverwriteDestination": True,
            "allowSetRetain": True,
            "image": image,
            "scale": actions,
            "members": [{
                "sourceClaim": payload["sourceClaim"],
                "destinationClaim": payload["destinationClaim"],
                "targetStorageClass": "" if classless else payload["targetStorageClass"],
                "classless": bool(classless),
                "volumeMode": volume_mode,
                "sourcePv": source_pv,
                "destinationPv": destination_pv,
            }],
            **({"supplementalGroup": supplemental_group} if supplemental_group is not None else {}),
        })
    except CutoverError as error:
        raise CutoverAdmissionError("; ".join(error.reasons), code="invalid-plan") from error


def _fixed_job(obj, image, args):
    containers = (((obj.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
    if len(containers) != 1:
        raise CutoverAdmissionError("Rendered Job does not have the one fixed container", code="unexpected-object")
    container = containers[0]
    if container.get("command") != FIXED_COMMAND or container.get("args") != args or container.get("image") != image:
        raise CutoverAdmissionError("Refusing a Job whose command or image is not the server value", code="unexpected-object")
    return {"name": obj["metadata"]["name"], "namespace": obj["metadata"]["namespace"], "command": FIXED_COMMAND, "args": args, "image": image}


def _object_path(obj):
    kind = obj.get("kind")
    name = (obj.get("metadata") or {}).get("name")
    namespace = (obj.get("metadata") or {}).get("namespace")
    routes = {
        "ServiceAccount": f"/api/v1/namespaces/{namespace}/serviceaccounts",
        "ConfigMap": f"/api/v1/namespaces/{namespace}/configmaps",
        "Role": f"/apis/rbac.authorization.k8s.io/v1/namespaces/{namespace}/roles",
        "RoleBinding": f"/apis/rbac.authorization.k8s.io/v1/namespaces/{namespace}/rolebindings",
        "ClusterRole": "/apis/rbac.authorization.k8s.io/v1/clusterroles",
        "ClusterRoleBinding": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
        "Job": f"/apis/batch/v1/namespaces/{namespace}/jobs",
    }
    if kind not in routes or not name:
        raise CutoverAdmissionError("Refusing to apply an unexpected object", code="unexpected-object")
    return routes[kind], name


def _ssar(kube, token, namespace, verb, group, resource, name=None):
    from .controller import attributes as review_attributes
    attributes = review_attributes(group, resource, verb, namespace, name)
    review = kube("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", {
        "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
        "spec": {"resourceAttributes": attributes},
    }, token)
    if not ((review or {}).get("status") or {}).get("allowed"):
        target = f"{group}/{resource}" if group else resource
        raise CutoverAdmissionError(f"Caller cannot {verb} {target}", status=403, code="forbidden")


# Check the permissions for the rendered resource set before making the first change. The
# API still enforces authorization on each request if permissions change later.
def _authorize_bundle(kube, token, namespace, objects, claims, actions, pv_names):
    for claim in claims:
        _ssar(kube, token, namespace, "get", "", "persistentvolumeclaims", claim)
    for name in pv_names:
        for verb in ("get", "update", "patch"):
            _ssar(kube, token, "", verb, "", "persistentvolumes", name)
    for action in actions:
        plural = {"Deployment":"deployments", "StatefulSet":"statefulsets", "ReplicaSet":"replicasets"}.get(action["kind"])
        if not plural:
            raise CutoverAdmissionError("Unsupported scale target")
        _ssar(kube, token, namespace, "get", "apps", plural, action["name"])
        _ssar(kube, token, namespace, "patch", "apps", plural + "/scale", action["name"])
    _authorize_objects(kube, token, namespace, objects)


def _authorize_objects(kube, token, namespace, objects):
    mapping = {
        "ServiceAccount": ("", "serviceaccounts", True),
        "ConfigMap": ("", "configmaps", True),
        "Role": ("rbac.authorization.k8s.io", "roles", True),
        "RoleBinding": ("rbac.authorization.k8s.io", "rolebindings", True),
        "ClusterRole": ("rbac.authorization.k8s.io", "clusterroles", False),
        "ClusterRoleBinding": ("rbac.authorization.k8s.io", "clusterrolebindings", False),
        "Job": ("batch", "jobs", True),
    }
    for obj in objects:
        group, resource, namespaced = mapping[obj["kind"]]
        scope = namespace if namespaced else ""
        collection, name = _object_path(obj)
        _ssar(kube, token, scope, "get", group, resource, name)
        observed = kube("GET", collection + "/" + quote(name), None, token)
        if isinstance(observed, dict) and observed.get("code") == 404:
            _ssar(kube, token, scope, "create", group, resource)
        elif _object(observed) is not None:
            _require_adoption(observed, obj)
        else:
            raise CutoverAdmissionError("Cannot check existing " + obj["kind"], status=403, code="forbidden")


def _owner_uids(obj):
    return [(ref.get("apiVersion"), ref.get("kind"), ref.get("name"), ref.get("uid")) for ref in ((obj.get("metadata") or {}).get("ownerReferences") or [])]


# Compare execution intent across attempts. Cluster admission may default pull settings and
# registry credentials may rotate while a failed Job is retained for recovery.
def _job_identity(obj):
    spec = (((obj.get("spec") or {}).get("template") or {}).get("spec") or {})
    containers = spec.get("containers") or []
    container = containers[0] if len(containers) == 1 else {}
    return {
        "namespace": (obj.get("metadata") or {}).get("namespace"),
        "serviceAccountName": spec.get("serviceAccountName"),
        "image": container.get("image"),
        "command": container.get("command"),
        "args": container.get("args"),
    }


def _require_named_pv_rules(objects, pv_names, *, inventory=False):
    expected = sorted(pv_names)
    cluster = next(obj for obj in objects if obj["kind"] == "ClusterRole")
    mutations = []
    listing = False
    for rule in cluster.get("rules") or []:
        resources = rule.get("resources") or []
        if "persistentvolumes" not in resources and "*" not in resources:
            continue
        if resources != ["persistentvolumes"] or rule.get("apiGroups") != [""]:
            raise CutoverAdmissionError("PV access requires a dedicated core rule", code="pv-unscoped")
        verbs = set(rule.get("verbs") or [])
        if verbs == {"list"} and inventory and not listing and "resourceNames" not in rule:
            listing = True
        elif verbs != {"get"}:
            mutations.append(rule)
    if inventory != listing:
        raise CutoverAdmissionError("Bulk inventory requires one separate list-only PV rule", code="pv-unscoped")
    verbs = set((mutations[0].get("verbs") if len(mutations) == 1 else None) or [])
    if len(mutations) != 1 or mutations[0].get("resourceNames") != expected or verbs != {"get", "update", "patch"}:
        raise CutoverAdmissionError("PV mutation is not limited to the captured volumes", code="pv-unscoped")
    attachments = [rule for rule in cluster.get("rules") or [] if rule.get("resources") == ["volumeattachments"]]
    if len(attachments) != 1 or set(attachments[0].get("verbs") or []) & {"update", "patch", "delete", "create"}:
        raise CutoverAdmissionError("Volume attachment access is not read-only", code="pv-unscoped")
    return expected


def _require_adoption(current, desired):
    """A retry may keep only the object this plan rendered. It must not widen it."""
    if current.get("apiVersion") != desired.get("apiVersion") or current.get("kind") != desired.get("kind"):
        raise CutoverAdmissionError("Existing object GVK does not match this plan", status=409, code="adopt-unrelated")
    current_meta, desired_meta = current.get("metadata") or {}, desired.get("metadata") or {}
    if current_meta.get("name") != desired_meta.get("name") or current_meta.get("namespace") != desired_meta.get("namespace"):
        raise CutoverAdmissionError("Existing object name or namespace does not match this plan", status=409, code="adopt-unrelated")
    if _owner_uids(current) != _owner_uids(desired):
        raise CutoverAdmissionError("Existing object owner UID does not match this plan", status=409, code="adopt-unrelated")
    kind = desired["kind"]
    if kind == "ClusterRole" and (desired_meta.get("annotations") or {}).get("k8ator.example/plan-sha256") != (
            current_meta.get("annotations") or {}).get("k8ator.example/plan-sha256"):
        raise CutoverAdmissionError("Stored access approval differs from this run", status=409, code="plan-conflict")
    if kind == "ConfigMap" and desired.get("immutable") and not current.get("immutable"):
        raise CutoverAdmissionError("The reservation plan must be immutable", status=409, code="plan-conflict")
    if kind == "ConfigMap" and (current.get("data") or {}) != (desired.get("data") or {}):
        raise CutoverAdmissionError("Stored plan does not match this submission", status=409, code="plan-conflict")
    if kind == "Job" and _job_identity(current) != _job_identity(desired):
        raise CutoverAdmissionError("Existing Job command, image, or service account does not match", status=409, code="adopt-unrelated")
    if kind in {"Role", "ClusterRole"} and (current.get("rules") or []) != (desired.get("rules") or []):
        raise CutoverAdmissionError("Existing role is not limited to the captured rules", status=409, code="adopt-broader")
    if kind in {"RoleBinding", "ClusterRoleBinding"} and (current.get("roleRef") != desired.get("roleRef") or current.get("subjects") != desired.get("subjects")):
        raise CutoverAdmissionError("Existing binding does not match the per-run subject", status=409, code="adopt-broader")


def _apply(kube, token, obj):
    collection, name = _object_path(obj)
    current = _object(kube("GET", collection + "/" + quote(name), None, token))
    if current is not None:
        _require_adoption(current, obj)
        return False
    created = kube("POST", collection, obj, token)
    if isinstance(created, dict) and created.get("code") == 409:
        current = _object(kube("GET", collection + "/" + quote(name), None, token))
        if current is None:
            raise CutoverAdmissionError("Concurrent create did not leave the expected object", status=409, code="adopt-unrelated")
        _require_adoption(current, obj)
        return False
    if isinstance(created, dict) and created.get("code"):
        raise CutoverAdmissionError("Caller was not allowed to create " + obj["kind"], status=403, code="forbidden")
    return True


def _bound_bytes(side, label):
    """Claim status capacity and PV spec capacity are separate evidence and must agree."""
    pvc, pv = side.get("pvcCapacity"), side.get("pvCapacity")
    if pvc in (None, "") or pv in (None, ""):
        raise CutoverAdmissionError(
            f"{label} bound capacity is missing",
            code="missing-evidence",
            trace={"writes": False, "side": label},
        )
    pvc_bytes, pv_bytes = kubernetes_bytes(pvc), kubernetes_bytes(pv)
    if pvc_bytes != pv_bytes or pvc_bytes < 0:
        raise CutoverAdmissionError(
            f"{label} claim status capacity and PV spec capacity disagree",
            code="conflicting-evidence",
            trace={"writes": False, "side": label, "claim": pvc_bytes, "pv": pv_bytes},
        )
    return pvc_bytes


# Keep both sides of the comparison in the admission result. Provisioners can round a
# request up, so the requested quantity alone cannot establish device size.
def _capacity_trace(source, destination, geometry="exact"):
    source_bytes, target_bytes = _bound_bytes(source, "source"), _bound_bytes(destination, "target")
    source_request, target_request = kubernetes_bytes(source.get("request")), kubernetes_bytes(destination.get("request"))
    if source_request < 0 or target_request < 0:
        raise CutoverAdmissionError("Storage request is negative", code="quantity-unreadable", trace={"writes": False})
    compared = {
        "request": {"source": source_request, "target": target_request},
        "capacity": {"source": source_bytes, "target": target_bytes},
    }
    block = source.get("volumeMode") == "Block" or destination.get("volumeMode") == "Block"
    if block:
        if geometry == "zero-tail":
            valid = 0 < source_request <= source_bytes < target_bytes and source_request <= target_request <= target_bytes
        else:
            valid = source_request == target_request and 0 < source_request <= source_bytes == target_bytes
        if not valid:
            raise CutoverAdmissionError(
                "Raw block requests and bound capacities do not match the selected geometry",
                code="capacity-mismatch",
                trace={"quantities": compared, "writes": False, "tailPolicy": geometry == "zero-tail", "blockGeometry": geometry},
            )
    if not block and (target_request < source_request or target_bytes < source_bytes):
        raise CutoverAdmissionError(
            "Target storage is smaller than the source",
            code="capacity-mismatch",
            trace={"quantities": compared, "writes": False},
        )
    return compared


def _same_binding(before, after):
    fields = ("name", "uid", "pv", "pvUid", "driver", "handle", "staticKey", "volumeMode", "storageClass", "pvClass")
    if any(before.get(field) != after.get(field) for field in fields):
        return False
    for field in ("request", "pvcCapacity", "pvCapacity"):
        if kubernetes_bytes(before.get(field)) != kubernetes_bytes(after.get(field)):
            return False
    return True


PROBE_COMMAND = ["python", "-m", "k8ator.cutover_api", "probe", "--mount", "/volume"]
BLOCK_PROBE_COMMAND = ["python", "-m", "k8ator.cutover_api", "probe-block", "--device", "/dev/volume"]


def probe_pod(namespace, name, claim_name, image):
    """One read-only mount of one claim. No service-account token and no other volume."""
    from .fidelity import file_owner_enabled
    pod = {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace},
        "spec": configure_nonroot(worker_spec({
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{
                "name": "probe",
                "image": image,
                "imagePullPolicy": "IfNotPresent",
                "command": list(PROBE_COMMAND),
                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                "volumeMounts": [{"name": "volume", "mountPath": "/volume", "readOnly": True}],
            }],
            "volumes": [{"name": "volume", "persistentVolumeClaim": {"claimName": claim_name, "readOnly": True}}],
        })),
    }
    if file_owner_enabled(namespace) and os.getenv("K8ATOR_VERIFY_VOLUME_LABELS") == "1":
        pod["spec"]["containers"][0]["env"] = [{"name": "K8ATOR_CHECK_FILE_LABELS", "value": "1"}]
    return pod


def block_device_group():
    """Operator-declared device gid. Empty means no supplemental group and no assumed disk gid."""
    raw = os.environ.get("K8ATOR_BLOCK_DEVICE_GROUP", "")
    if raw == "":
        return None
    if not raw.isdigit():
        raise CutoverAdmissionError("Block device group is not a numeric gid", code="invalid-request", trace={"writes": False})
    return int(raw)


def block_access_detail(log):
    if not isinstance(log, dict):
        return ""
    return str(log.get("error") or log.get("log") or "")


def block_probe_pod(namespace, name, claim_name, image, group=None):
    """One read-only raw device. No mount, no fsGroup, and no other volume."""
    security = {"runAsNonRoot": True, "runAsUser": 65532, "seccompProfile": {"type": "RuntimeDefault"}}
    if group is not None:
        security["supplementalGroups"] = [int(group)]
    return {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": name, "namespace": namespace},
        "spec": configure_device(namespace, worker_spec({
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "securityContext": security,
            "containers": [{
                "name": "probe",
                "image": image,
                "imagePullPolicy": "IfNotPresent",
                "command": list(BLOCK_PROBE_COMMAND),
                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                "volumeDevices": [{"name": "volume", "devicePath": "/dev/volume"}],
            }],
            "volumes": [{"name": "volume", "persistentVolumeClaim": {"claimName": claim_name, "readOnly": True}}],
        })),
    }


def probe_identity_reasons(current, claim_name, image):
    """Why an existing pod cannot be trusted as this probe. Empty means the identity matches."""
    spec = (current or {}).get("spec") or {}
    reasons = []
    if spec.get("restartPolicy") != "Never" or spec.get("automountServiceAccountToken") is not False:
        reasons.append("pod scope")
    pod_security = spec.get("securityContext") or {}
    if "fsGroup" in pod_security or pod_security.get("fsGroupChangePolicy"):
        reasons.append("fsGroup")
    if spec.get("initContainers") or spec.get("ephemeralContainers"):
        reasons.append("extra containers")
    containers = spec.get("containers") or []
    if len(containers) != 1:
        reasons.append("container count")
    else:
        container = containers[0]
        if container.get("name") != "probe" or container.get("image") != image or container.get("command") != PROBE_COMMAND:
            reasons.append("command")
        mounts = container.get("volumeMounts") or []
        mount_ok = (
            len(mounts) == 1 and mounts[0].get("name") == "volume" and mounts[0].get("mountPath") == "/volume"
            and mounts[0].get("readOnly") is True and not mounts[0].get("subPath")
        )
        if not mount_ok:
            reasons.append("mount")
        security = container.get("securityContext") or {}
        if security.get("readOnlyRootFilesystem") is not True or security.get("allowPrivilegeEscalation") is not False:
            reasons.append("security")
    volumes = spec.get("volumes") or []
    if len(volumes) != 1:
        reasons.append("volume count")
    else:
        claim = volumes[0].get("persistentVolumeClaim") or {}
        if volumes[0].get("name") != "volume" or claim.get("claimName") != claim_name or claim.get("readOnly") is not True:
            reasons.append("claim")
        if any(key != "persistentVolumeClaim" and key != "name" for key in volumes[0]):
            reasons.append("extra volume source")
    return reasons


def _probe_owned(current, created_uid, claim_name, claim_uid, image):
    """None means the created pod is not visible yet. A different UID is foreign."""
    if current is None:
        return None
    meta = current.get("metadata") or {}
    if meta.get("uid") != created_uid:
        return ["uid"]
    if (meta.get("annotations") or {}).get("k8ator.example/probe-claim-uid") != claim_uid:
        return ["claim uid"]
    return probe_identity_reasons(current, claim_name, image)


def source_probe_node(kube, token, namespace, source, *, block_target=None, include_exclusive=False):
    """A read-only check still needs the live RWO attachment's node."""
    if source["accessModes"] not in (["ReadWriteOnce"], ["ReadWriteOncePod"]) or (
            source["accessModes"] == ["ReadWriteOncePod"] and not include_exclusive):
        return None
    result = kube("GET", f"/api/v1/namespaces/{quote(namespace)}/pods", None, token)
    if (not isinstance(result, dict) or result.get("code") or not isinstance(result.get("items"), list)
            or (result.get("metadata") or {}).get("continue")):
        raise CutoverAdmissionError("Cannot check which node is using the source. Check access to list Pods.",
                                    code="placement-unknown", trace={"writes": False})
    try:
        node = source_worker(result["items"], source["name"])
        if block_target and source_worker(result["items"], block_target):
            raise CutoverError(["The destination disk is in use. Stop its Pods before checking this pair."])
        return node
    except CutoverError as error:
        raise CutoverAdmissionError(str(error), code="placement-unknown", trace={"writes": False}) from error


def _remove_probe(kube, token, path, uid):
    """A name collision or lost DELETE response never authorizes deleting another Pod."""
    for _ in range(3):
        obj = kube("GET", path, None, token)
        if isinstance(obj, dict) and obj.get("code") == 404:
            return
        meta = (_object(obj) or {}).get("metadata") or {}
        if not uid or meta.get("uid") != uid or not meta.get("resourceVersion"):
            break
        body = {"preconditions": {"uid": uid, "resourceVersion": meta["resourceVersion"]}}
        result = kube("DELETE", path, body, token)
        if not isinstance(result, dict):
            break
        if result.get("code") == 404 or (result.get("code", 200) in (200, 202)
                                         and result.get("status") != "Failure"):
            return
        if result.get("code") != 409:
            break
    raise CutoverAdmissionError("Could not confirm removal of the original read-only probe. Check its Pod before retrying.",
                                code="probe-cleanup", trace={"writes": False})


def cluster_probe(kube, token, namespace, claim_name, image, run_id, claim_uid, *, node=None, confirm=None):
    """Create one read-only probe and delete only that UID. A foreign pod is left alone."""
    del run_id
    if not claim_uid:
        raise CutoverAdmissionError("Probe requires the bound claim UID", code="identity-stale", trace={"writes": False})
    pod = probe_pod(namespace, None, claim_name, image)
    if node:
        pod["spec"]["affinity"] = same_node_affinity(node)
    pod["metadata"] = {
        "generateName": "k8ator-gpq-",
        "namespace": namespace,
        "labels": {"app.kubernetes.io/name": "k8ator-fs-probe"},
        "annotations": {"k8ator.example/probe-claim-uid": claim_uid},
    }
    pod = arm(pod)
    created = kube("POST", f"/api/v1/namespaces/{quote(namespace)}/pods", pod, token)
    created_meta = (created or {}).get("metadata") or {} if isinstance(created, dict) else {}
    created_uid, created_name = created_meta.get("uid"), created_meta.get("name")
    if not created_uid or not created_name or (isinstance(created, dict) and created.get("code")):
        raise CutoverAdmissionError(
            "Caller cannot run the read-only filesystem probe",
            status=403,
            code="forbidden",
            trace={"claim": claim_name, "writes": False},
        )
    path = f"/api/v1/namespaces/{quote(namespace)}/pods/{quote(created_name)}"
    try:
        pod["metadata"]["name"] = created_name

        if confirm:
            confirm()
        try:
            review_and_release(GateClient(kube, token), namespace, pod, created_uid)
        except MountGateRefusal as error:
            discarded = any("does not prove" in reason for reason in error.reasons)
            raise CutoverAdmissionError(
                ("Customer-volume barrier was discarded: " if discarded else "Filesystem probe was not mounted: ") + "; ".join(error.reasons),
                status=409,
                code="barrier-discarded" if discarded else "unsafe-mount",
                trace={"claim": claim_name, "pod": created_name, "uid": created_uid, "reasons": error.reasons, "writes": False,
                       "deletionPreventsMount": False},
            ) from error

        def owned():
            current = _object(kube("GET", path, None, token))
            reasons = _probe_owned(current, created_uid, claim_name, claim_uid, image)
            return current, reasons

        deadline = time.monotonic() + 120
        phase, reasons = "", None
        while time.monotonic() < deadline:
            current, reasons = owned()
            if reasons:
                break
            if current is None:
                time.sleep(2)
                continue
            phase = (current.get("status") or {}).get("phase") or ""
            if phase in {"Succeeded", "Failed"}:
                break
            time.sleep(2)
        if reasons:
            raise CutoverAdmissionError(
                f"Probe pod {created_name} is not the pod this call created",
                status=409,
                code="stale-probe",
                trace={"claim": claim_name, "pod": created_name, "uid": created_uid, "reasons": reasons, "writes": False},
            )
        log = kube("GET", path + "/log", None, token)
        current, reasons = owned()
        report = log if isinstance(log, dict) and "fstype" in log and not reasons else {}
        if reasons or phase != "Succeeded" or not report.get("fstype"):
            raise CutoverAdmissionError(
                f"Filesystem probe for {claim_name} did not report a mount."
                + (" The volume is in use. Check Pod events for a conflicting read-only mount before retrying."
                   if node and phase == "Pending" else ""),
                code="stale-probe" if reasons else "missing-evidence",
                trace={"claim": claim_name, "pod": created_name, "uid": created_uid, "phase": phase or "unfinished", "reasons": reasons, "writes": False},
            )
        return {"fstype": report["fstype"], "source": "mountinfo", "pod": created_name, "uid": created_uid,
                "rootMetadata": report.get("rootMetadata", "unassessed")}
    finally:
        _remove_probe(kube, token, path, created_uid)


def block_probe_identity_reasons(current, claim_name, image):
    """A block probe is one read-only volumeDevice and nothing mounted."""
    spec = (current or {}).get("spec") or {}
    reasons = []
    if spec.get("restartPolicy") != "Never" or spec.get("automountServiceAccountToken") is not False:
        reasons.append("pod scope")
    security = spec.get("securityContext") or {}
    if "fsGroup" in security or security.get("fsGroupChangePolicy"):
        reasons.append("fsGroup")
    containers = spec.get("containers") or []
    if spec.get("initContainers") or spec.get("ephemeralContainers") or len(containers) != 1:
        reasons.append("containers")
    else:
        container = containers[0]
        if container.get("command") != BLOCK_PROBE_COMMAND or container.get("image") != image:
            reasons.append("command")
        if container.get("volumeMounts"):
            reasons.append("filesystem mount")
        devices = container.get("volumeDevices") or []
        if len(devices) != 1 or devices[0].get("devicePath") != "/dev/volume" or devices[0].get("name") != "volume":
            reasons.append("device")
    volumes = spec.get("volumes") or []
    if len(volumes) != 1:
        reasons.append("volume count")
    else:
        claim = volumes[0].get("persistentVolumeClaim") or {}
        if claim.get("claimName") != claim_name or claim.get("readOnly") is not True:
            reasons.append("claim")
        if set(volumes[0]) - {"name", "persistentVolumeClaim"}:
            reasons.append("extra volume source")
    return reasons


def cluster_block_probe(kube, token, namespace, claim_name, image, run_id, claim_uid, group=None, *, node=None, topology=None):
    """Read one device size through a gated read-only volumeDevice. No mount and no write."""
    del run_id
    if not claim_uid:
        raise CutoverAdmissionError("Probe requires the bound claim UID", code="identity-stale", trace={"writes": False})
    pod = arm(block_probe_pod(namespace, None, claim_name, image, group))
    if node:
        pod["spec"]["affinity"] = same_node_affinity(node)
    elif topology:
        # For an idle source, let the scheduler intersect both PVs' constraints.
        pod["spec"]["affinity"] = {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": topology}}
    pod["metadata"] = {
        "generateName": "k8ator-bpq-",
        "namespace": namespace,
        "labels": {"app.kubernetes.io/name": "k8ator-block-probe"},
        "annotations": {"k8ator.example/probe-claim-uid": claim_uid},
    }
    created = kube("POST", f"/api/v1/namespaces/{quote(namespace)}/pods", pod, token)
    created_meta = (created or {}).get("metadata") or {} if isinstance(created, dict) else {}
    created_uid, created_name = created_meta.get("uid"), created_meta.get("name")
    if not created_uid or not created_name or (isinstance(created, dict) and created.get("code")):
        raise CutoverAdmissionError(
            "Caller cannot run the read-only block probe",
            status=403, code="forbidden", trace={"claim": claim_name, "writes": False},
        )
    path = f"/api/v1/namespaces/{quote(namespace)}/pods/{quote(created_name)}"
    try:
        pod["metadata"]["name"] = created_name

        try:
            review_and_release(GateClient(kube, token), namespace, pod, created_uid)
        except MountGateRefusal as error:
            discarded = any("does not prove" in reason for reason in error.reasons)
            raise CutoverAdmissionError(
                ("Customer-volume barrier was discarded: " if discarded else "Block probe was not released: ") + "; ".join(error.reasons),
                status=409,
                code="barrier-discarded" if discarded else "unsafe-mount",
                trace={"claim": claim_name, "pod": created_name, "uid": created_uid, "reasons": error.reasons, "writes": False, "deletionPreventsMount": False},
            ) from error

        def owned():
            current = _object(kube("GET", path, None, token))
            if current is None:
                return None, None
            if (current.get("metadata") or {}).get("uid") != created_uid:
                return current, ["uid"]
            return current, block_probe_identity_reasons(current, claim_name, image)

        deadline = time.monotonic() + 120
        phase, reasons = "", None
        while time.monotonic() < deadline:
            current, reasons = owned()
            if reasons:
                break
            if current is None:
                time.sleep(2)
                continue
            phase = (current.get("status") or {}).get("phase") or ""
            if phase in {"Succeeded", "Failed"}:
                break
            time.sleep(2)
        if reasons:
            raise CutoverAdmissionError(
                f"Block probe {created_name} is not the pod this call created",
                status=409, code="stale-probe",
                trace={"claim": claim_name, "pod": created_name, "uid": created_uid, "reasons": reasons, "writes": False},
            )
        if phase == "Pending" and (node or topology) and not ((current or {}).get("spec") or {}).get("nodeName"):
            raise CutoverAdmissionError(
                "Kubernetes could not place both disks together. Check node availability, taints and volume topology.",
                code="placement-unknown", trace={"claim": claim_name, "writes": False})
        log = kube("GET", path + "/log", None, token)
        detail = block_access_detail(log)
        if "Permission denied" in detail or "EACCES" in detail:
            declared = "unset" if group is None else str(group)
            raise CutoverAdmissionError(
                f"Block probe for {claim_name} cannot read the device. Declared supplemental group is {declared}. The device node mode and group were not changed.",
                status=403,
                code="access-refused",
                trace={"claim": claim_name, "pod": created_name, "uid": created_uid, "writes": False, "deviceGroup": group, "changedDeviceNode": False},
            )
        report = log if isinstance(log, dict) and isinstance(log.get("bytes"), int) else {}
        if phase != "Succeeded" or not report:
            raise CutoverAdmissionError(
                f"Block probe for {claim_name} did not report a device size",
                code="missing-evidence",
                trace={"claim": claim_name, "pod": created_name, "uid": created_uid, "phase": phase or "unfinished", "writes": False},
            )
        assigned = (current.get("spec") or {}).get("nodeName")
        if not k8s_subdomain(assigned) or (node and assigned != node):
            raise CutoverAdmissionError("Cannot confirm the worker used by the block probe",
                                        code="placement-unknown", trace={"writes": False})
        return {"bytes": report["bytes"], "source": "blkgetsize64", "pod": created_name, "uid": created_uid,
                "node": assigned}
    finally:
        _remove_probe(kube, token, path, created_uid)


def _qualify_block(side, observed, report):
    got = report.get("bytes") if isinstance(report, dict) else None
    if not got or got != observed.get("capacityBytes"):
        raise CutoverAdmissionError(
            f"{side} device size does not match the bound capacity; the destination was not opened for write",
            code="geometry-mismatch",
            trace={"writes": False, "side": side, "device": got, "capacity": observed.get("capacityBytes"), "request": observed.get("requestBytes"), "tailPolicy": False},
        )
    return {
        "side": side, "claim": observed["name"], "bytes": got, "source": "blkgetsize64", "fstype": None,
        "result": "qualified", "code": "qualified", "reasons": [], "writes": False,
    }


def reservation_for_pair(kube, token, namespace, member, claim, volume):
    """Verify an earlier immutable reservation before attaching it to a new execution."""
    annotations = claim.get("metadata",{}).get("annotations") or {}
    run = annotations.get(STAGING_MARK)
    if not run or not run.startswith("batch-"):
        return {}
    from .group_cutover import reservation_run
    handle = annotations.get(RESERVATION_MARK)
    key = plan_config_name(namespace,reservation_run(namespace,run))
    config = kube("GET",f"/api/v1/namespaces/{quote(namespace)}/configmaps/{quote(key)}",None,token)
    if (not handle or handle!=(volume["metadata"].get("annotations") or {}).get(RESERVATION_MARK)
            or not config.get("immutable") or config.get("metadata",{}).get("uid")!=handle
            or not reservation_confirmed(volume,claim)):
        raise CutoverAdmissionError("The batch reservation identity is no longer confirmed",status=409,code="reservation-conflict")
    plan = json.loads(config["data"]["plan.json"])
    rows = plan.get("members",[])
    if (plan.get("runId")!=run or plan.get("namespace")!=namespace or len(rows)!=1 or
        rows[0].get("sourceIdentity")!=member["expected"]["source"] or
        rows[0].get("destinationPvUid")!=member["expected"]["destination"]["pvUid"] or
        any(rows[0].get(k)!=member.get(k) for k in ("sourceClaim","destinationClaim","sourcePv","destinationPv"))):
        raise CutoverAdmissionError("The reserved PV belongs to a different migration pair",status=409,code="reservation-conflict")
    return {"batchReservation":{"uid":handle,"runId":run}}


def _volume_id(pv):
    spec=pv["spec"]
    csi=spec.get("csi") or {}
    key=_static_alias(spec)
    if key and key[0]=="iscsi":
        return ("iscsi",*key[-2:])
    if key:return key
    if csi.get("driver") and csi.get("volumeHandle"):
        return ("csi",csi["driver"],csi["volumeHandle"])
    raise CutoverAdmissionError("Cannot establish the underlying PV identity",code="identity-stale")


def admit_manual_batch(token,payload,*,image,kube):
    """Validate all destinations before issuing any reservation. Each accepted row is replayable."""
    _token(token)
    namespace,run_id=_names(payload,{"namespace","runId","rows","execute"})
    rows=payload.get("rows")
    execute=payload.get("execute")
    if type(execute) is not bool or not isinstance(rows,list) or not 1<=len(rows)<=200:
        raise CutoverAdmissionError("Provide 1 to 200 manual PV mappings and an explicit execution choice",code="invalid-request")
    fields={"sourceClaim","sourceUid","sourcePvUid","destinationClaim","destinationPv","destinationPvUid","destinationPvResourceVersion"}
    claims=set()
    volumes=set()
    reviewed=[]
    for row in rows:
        if (not isinstance(row,dict) or set(row)!=fields or
            not all(isinstance(value,str) and value and len(value)<=253 for value in row.values()) or
            not all(k8s_subdomain(row[k]) for k in ("sourceClaim","destinationClaim","destinationPv"))):
            raise CutoverAdmissionError("Each mapping needs names and pinned source and destination identities",code="invalid-request")
        for k in ("sourceClaim","destinationClaim"):
            if row[k] in claims:
                raise CutoverAdmissionError("A PVC appears twice in this batch",code="reservation-conflict")
            claims.add(row[k])
        suffix=hashlib.sha256(json.dumps([namespace,run_id,row["sourceUid"],row["destinationPvUid"]]).encode()).hexdigest()[:28]
        request={k:v for k,v in row.items() if k!="sourcePvUid"}
        request.update(namespace=namespace,runId="batch-"+suffix)
        admit_manual_stage(token,request,image=image,kube=kube,review=(volumes,row["sourcePvUid"]))
        reviewed.append((request,row["sourcePvUid"]))
    results=[]
    if execute:
        for request,source_uid in reviewed:
            try:
                result=admit_manual_stage(token,request,image=image,kube=kube,pinned=source_uid)
            except (CutoverAdmissionError,OSError) as exc:
                raise CutoverAdmissionError(f"Stopped at {request['destinationPv']} after {len(results)} confirmed requests. Inspect bindings and retry the same batch. {exc}",
                    status=409,code="partial-batch") from exc
            results.append(dict(result,runId=request["runId"]))
    return {"accepted":len(reviewed),"created":any(item["created"] for item in results),"reservations":results}


def check_manual_pair(source,source_pv,pv,review):
    volumes,uid=review
    spec=pv.get("spec") or {}
    if (source["pvUid"]!=uid or spec.get("volumeMode","Filesystem")!=source["volumeMode"] or
        not set(source["accessModes"])<=set(spec.get("accessModes",[])) or
        kubernetes_bytes((spec.get("capacity") or {}).get("storage"))<max(kubernetes_bytes(source[k]) for k in ("capacity","pvcCapacity","request"))):
        raise CutoverAdmissionError("Check source PV identity, volume mode, access modes and destination capacity",status=409,code="reservation-conflict")
    shape=lambda sc:{"spec":{"storageClassName":sc,"volumeMode":source["volumeMode"]}}
    problems=pair_problems(source_pv,pv,shape(source["storageClass"]),shape(spec.get("storageClassName","")),
        "block" if source["volumeMode"]=="Block" else "posix")
    if problems:
        raise CutoverAdmissionError("; ".join(problems),status=409,code="reservation-conflict")
    for obj in (source_pv,pv):
        key=_volume_id(obj)
        if key in volumes:
            raise CutoverAdmissionError("Mappings overlap on the same storage device or export",status=409,code="reservation-conflict")
        volumes.add(key)



def admit_manual_stage(token, payload, *, image, kube, review=None, pinned=None):
    if isinstance(payload,dict) and "rows" in payload:
        return admit_manual_batch(token,payload,image=image,kube=kube)
    """Create a fixed reservation Job or report the observed binding of its staged claim."""
    _token(token)
    keys = {"namespace", "runId", "sourceClaim", "sourceUid", "destinationClaim", "destinationPv",
            "destinationPvUid", "destinationPvResourceVersion"}
    namespace, run_id = _names(payload, keys)
    if set(payload) != keys or not all(isinstance(v, str) and v and len(v) <= 253 for v in payload.values()):
        raise CutoverAdmissionError("A complete manual PV selection is required", code="invalid-request")
    for field in ("sourceClaim", "destinationClaim", "destinationPv"):
        if not k8s_subdomain(payload[field]):
            raise CutoverAdmissionError(f"Invalid {field}", code="invalid-request")
    source, source_pv = _live_claim(kube, token, namespace, payload["sourceClaim"],with_pv=True)
    name, stage = payload["destinationPv"], payload["destinationClaim"]
    uid, version = payload["destinationPvUid"], payload["destinationPvResourceVersion"]
    if source["uid"] != payload["sourceUid"] or name == source["pv"] or stage == source["name"]:
        raise CutoverAdmissionError("Source identity changed or overlaps the selected target", status=409, code="identity-stale")
    pv = _object(kube("GET", "/api/v1/persistentvolumes/" + quote(name), None, token))
    if not pv:
        raise CutoverAdmissionError("Caller cannot read the selected PV", status=403, code="forbidden")
    if pv["metadata"].get("uid") != uid:
        raise CutoverAdmissionError("The selected manual PV UID changed", status=409, code="identity-stale")
    if review is not None or pinned:
        check_manual_pair(source,source_pv,pv,review or (set(),pinned))
    target_class = effective_storage_class(pv)["effective"] or ""
    plan = _server_plan(dict(payload, targetStorageClass=target_class, quiesce="manual"), image, [],
                        source["pv"], name, source["volumeMode"], classless=not target_class)
    member = plan["members"][0]
    member.update(destinationBinding="available-pv", destinationPvUid=uid, destinationPvResourceVersion=version,
                  sourceIdentity={"claimUid": source["uid"], "pvUid": source["pvUid"]})
    objects = reservation_bundle(plan)
    config = next(item for item in objects if item["kind"] == "ConfigMap")
    path, config_name = _object_path(config)
    installed = _object(kube("GET", path + "/" + quote(config_name), None, token))
    intent = None
    if installed:
        _require_adoption(installed, config)
        intent = installed["metadata"]["uid"]
    marker = (pv["metadata"].get("annotations") or {}).get(RESERVATION_MARK)
    decision, problems = reserve_decision(pv, uid, version, namespace, stage, bool(intent and marker == intent))
    if problems:
        raise CutoverAdmissionError("; ".join(problems), status=409, code="reservation-conflict")
    result = kube("GET", f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims/{quote(stage)}", None, token)
    claim = _object(result)
    job = next(obj for obj in objects if obj["kind"] == "Job")
    details = {"namespace": namespace, "claim": stage, "pv": name, "pvUid": uid, "storageClass": target_class,
               "job": job["metadata"]["name"], "created": False}
    if claim:
        notes = claim["metadata"].get("annotations") or {}
        if (decision != "resume" or not intent or notes.get(RESERVATION_MARK) != intent or notes.get(STAGING_MARK) != run_id
                or claim["spec"].get("volumeName") != name or claim["metadata"].get("deletionTimestamp")):
            raise CutoverAdmissionError("The staging PVC name is occupied", status=409, code="reservation-conflict")
        if reservation_confirmed(pv, claim) and claim.get("status", {}).get("phase") == "Bound":
            return dict(details, phase="Bound", claimUid=claim["metadata"]["uid"])
    elif not isinstance(result, dict) or result.get("code") != 404:
        raise CutoverAdmissionError("Caller cannot check the staging claim", status=403, code="forbidden")
    _ssar(kube, token, "", "update", "", "persistentvolumes", name)
    _ssar(kube, token, namespace, "create", "", "persistentvolumeclaims")
    _authorize_objects(kube, token, namespace, objects)
    if review is not None:
        return dict(details,phase="Reviewed")
    changes = [_apply(kube, token, obj) for obj in objects]
    path, job_name = _object_path(job)
    observed = _object(kube("GET", path + "/" + quote(job_name), None, token)) or {}
    if any(item.get("type") == "Failed" and item.get("status") == "True" for item in observed.get("status", {}).get("conditions", [])):
        raise CutoverAdmissionError(f"Reservation Job {job_name} failed. Inspect its worker log.", status=409, code="reservation-failed")
    return dict(details, phase="Pending", created=any(changes))


def admit(token, payload, *, image, kube, read_class, execute, probe=None, capture_plan=None):
    """Validate, recheck the caller, and on execute create only the rendered bundle."""
    del read_class  # StorageClass parameters are not filesystem evidence.
    _token(token)
    expected = None
    if isinstance(payload, dict) and "expected" in payload:
        try:
            expected = _identities(payload["expected"])
        except ScheduleError as error:
            raise CutoverAdmissionError(str(error), code="invalid-request") from error
        payload = {key: value for key, value in payload.items() if key != "expected"}
    namespace, run_id = _names(payload, REQUEST_KEYS)
    for field in ("sourceClaim", "destinationClaim", "targetStorageClass"):
        if field == "targetStorageClass" and payload.get(field) == "":
            continue
        if not k8s_subdomain(payload.get(field)):
            raise CutoverAdmissionError(f"{field} must be a Kubernetes DNS-1123 subdomain", code="invalid-request")
    quiesce, actions = _scale_targets(payload, payload["sourceClaim"])
    source, source_pv = _live_claim(kube, token, namespace, payload["sourceClaim"], with_pv=True)
    destination, dest_pv = _live_claim(kube, token, namespace, payload["destinationClaim"], with_pv=True)
    try:
        handoff_pv_metadata(source_pv, dest_pv)
    except CutoverError as error:
        raise CutoverAdmissionError("PV application metadata needs reconciliation before handoff",
                                   status=409, code="pv-metadata-conflict", trace={"writes": False}) from error
    live_uids = {
        side: {"claimUid": observed["uid"], "pvUid": observed["pvUid"]}
        for side, observed in (("source", source), ("destination", destination))
    }
    if expected is not None and expected != live_uids:
        raise CutoverAdmissionError("The selected PVC or PV identity changed", status=409, code="identity-stale")
    same = same_volume_reason(source, destination)
    if same:
        raise CutoverAdmissionError(same + "; no cutover object was created", code="same-volume", trace={"writes": False})
    if source["volumeMode"] != destination["volumeMode"]:
        raise CutoverAdmissionError("source and destination volume modes differ", code="unqualified-profile", trace={"writes": False})
    block = source["volumeMode"] == "Block"
    manual_san = any(isinstance(pv.get("spec", {}).get("iscsi"), dict) for pv in (source_pv, dest_pv))
    if manual_san and (not block or payload.get("externalWriterExclusion") != "operator-asserted"):
        raise CutoverAdmissionError("Manual iSCSI needs a raw block pair and confirmed external writer exclusion",
                                   code="external-writers", trace={"writes":False})
    if payload.get("externalWriterExclusion", "none") != "none" and not manual_san:
        raise CutoverAdmissionError("External writer confirmation applies to manual iSCSI", code="invalid-request")
    if not block and "blockGeometry" in payload:
        raise CutoverAdmissionError("blockGeometry applies only to a raw block pair", code="invalid-request", trace={"writes": False})
    if block:
        if payload.get("blockGeometry", "exact") not in ("exact","zero-tail"):
            raise CutoverAdmissionError(
                "choose exact geometry or a larger destination with an explicitly zeroed tail",
                code="geometry-unimplemented",
                trace={"writes": False, "tailPolicy": False, "blockGeometry": payload.get("blockGeometry")},
            )
        missing_csi = [label for label, side in (("source", source), ("target", destination)) if not side.get("driver") or not side.get("handle")]
        if missing_csi:
            for label, obj, observed in (("source", source_pv, source), ("target", dest_pv, destination)):
                info = classify(obj)
                managed = info.get("kind") == "csi" and observed.get("driver") and observed.get("handle")
                if not info.get("ok") or not (managed or info.get("kind") in {"local", "iscsi"}):
                    raise CutoverAdmissionError(
                        f"{label} raw block needs a pinned local or iSCSI PV, or a CSI driver and handle",
                        code="non-csi-raw", trace={"writes": False, "sides": missing_csi},
                    )
            claim_view = lambda observed: {"spec": {"volumeMode": observed["volumeMode"], "storageClassName": observed.get("storageClass") or ""}}
            reasons = pair_problems(source_pv, dest_pv, claim_view(source), claim_view(destination), "block")
            if reasons:
                raise CutoverAdmissionError(
                    "; ".join(reasons),
                    code="static-unqualified",
                    trace={"writes": False, "reasons": reasons},
                )
    device_group = block_device_group() if block else None
    if "volumeAccess" in payload:
        from .run_access import request, RAW
        if not block or not expected or device_group is not None or not execute or capture_plan is not None:
            raise CutoverAdmissionError("Device approval needs a direct, pinned raw migration.", code="invalid-request")
        try:
            device_group = request(payload, RAW)["group"]
        except ValueError as error:
            raise CutoverAdmissionError(str(error), code="invalid-request") from error
    geometry = payload.get("blockGeometry", "exact")
    compared = _capacity_trace(source, destination, geometry)
    plan = _server_plan(payload, image, actions, source["pv"], destination["pv"], "Block" if block else "Filesystem", device_group, not payload["targetStorageClass"])
    plan["members"][0]["expected"] = live_uids
    if destination.get("batchReservation"):
        plan["members"][0].update(reservation_for_pair(kube,token,namespace,plan["members"][0],
            kube("GET",f"/api/v1/namespaces/{namespace}/persistentvolumeclaims/"+destination["name"],None,token),
            kube("GET","/api/v1/persistentvolumes/"+destination["pv"],None,token)))
    if block and "volumeAccess" in payload:
        plan["namespaceUid"] = _namespace_uid(kube, token, namespace)
        if not discovery.matches_operation(plan):
            raise CutoverAdmissionError("The namespace changed during device approval.", status=409, code="plan-conflict")
        plan["runDeviceAccess"] = True
    if block and geometry == "zero-tail":
        plan["members"][0].update(blockGeometry=geometry, blockCapacities=compared["capacity"])
    from .fidelity import file_owner_enabled
    if not block and file_owner_enabled(namespace):
        plan["fileOwners"] = True
    scratch_class = os.getenv("K8ATOR_STATE_STORAGE_CLASS")
    if not block and scratch_class:
        if not k8s_subdomain(scratch_class):
            raise CutoverAdmissionError("Configured run-state StorageClass is invalid", code="invalid-plan")
        plan["stateStorageClass"] = scratch_class
    if (execute or capture_plan is not None) and not block:
        plan["clusterUid"] = _namespace_uid(kube, token, "kube-system")
        plan["namespaceUid"] = _namespace_uid(kube, token, namespace)
    try:
        ownership.pick(plan, kube, token, payload.get("pauseManager"))
    except CutoverError as error:
        raise CutoverAdmissionError(str(error), status=409, code="owner-policy") from error
    from .worker_policy import check_admission, pin_restart_groups
    try:
        pin_restart_groups(plan, kube, token)
        objects = render_bundle(plan)
        check_admission(objects, kube, token)
    except ValueError as error:
        raise CutoverAdmissionError(str(error), status=409, code="worker-admission") from error
    pv_names = _require_named_pv_rules(objects, [source["pv"], destination["pv"]])
    job = next(obj for obj in objects if obj["kind"] == "Job")
    fixed = _fixed_job(job, image, FIXED_EXECUTE)
    if any(obj["kind"] in {"PersistentVolume", "PersistentVolumeClaim"} for obj in objects):
        raise CutoverAdmissionError("The web bundle must not swap or create claims", code="unexpected-object")
    if (destination["storageClass"] != payload["targetStorageClass"] or destination["pvClass"] != payload["targetStorageClass"]):
        raise CutoverAdmissionError("Destination class does not match the requested target", code="destination-mismatch")
    collection, job_name = _object_path(job)
    existing_job = _object(kube("GET", collection + "/" + quote(job_name), None, token))
    traces = []
    if existing_job is not None:
        _require_adoption(existing_job, job)
    else:
        def one_probe(side, observed, *, node=None):
            if probe is not None:
                return probe(side, observed)
            if side == "source":
                node = source_probe_node(kube, token, namespace, observed,
                                         block_target=destination["name"] if block else None,
                                         include_exclusive=not block)
                if node and not block:
                    from . import preflight_clone
                    if preflight_clone.enabled(source):
                        return preflight_clone.inspect_active(kube, token, namespace, source, destination, image, run_id)
                    if source["accessModes"] == ["ReadWriteOncePod"]:
                        raise CutoverAdmissionError("An active single-Pod claim requires an approved CSI clone for online checks.",
                                                    status=409, code="online-preflight")
            if block:
                topology = (dest_pv["spec"].get("nodeAffinity") or {}).get("required") if side == "source" else None
                return cluster_block_probe(kube, token, namespace, observed["name"], image, run_id,
                                           observed.get("uid"), device_group, node=node, topology=topology)
            return cluster_probe(kube, token, namespace, observed["name"], image, run_id, observed.get("uid"), node=node)
        source["requestBytes"] = compared["request"]["source"]
        source["capacityBytes"] = compared["capacity"]["source"]
        destination["requestBytes"] = compared["request"]["target"]
        destination["capacityBytes"] = compared["capacity"]["target"]
        if block:
            first = one_probe("source", source)
            traces = [_qualify_block("source", source, first)]
            node = first.get("node")
            traces.append(_qualify_block("target", destination, one_probe("target", destination, node=node)))
            if node and execute:
                # Execution context only. Keep plan hashes stable and never freeze a future schedule here.
                container, = job["spec"]["template"]["spec"]["containers"]
                container.setdefault("env", []).append({"name": "K8ATOR_BLOCK_PROBE_NODE", "value": node})
        else:
            traces = qualify_pair(source, destination, one_probe("source", source), one_probe("target", destination),
                                  verify_labels="restartGroups" in plan)
        fresh_source = _live_claim(kube, token, namespace, payload["sourceClaim"])
        fresh_destination = _live_claim(kube, token, namespace, payload["destinationClaim"])
        if not _same_binding(source, fresh_source) or not _same_binding(destination, fresh_destination):
            raise CutoverAdmissionError(
                "PVC or PV identity changed during qualification",
                status=409,
                code="identity-stale",
                trace={"writes": False},
            )
        same = same_volume_reason(fresh_source, fresh_destination)
        if same:
            raise CutoverAdmissionError(same + "; no cutover object was created", code="same-volume", trace={"writes": False})
        source, destination = fresh_source, fresh_destination
    def published(observed):
        return {key: value for key, value in observed.items() if key not in {"driver", "handle"}}
    identities = {"source": published(source), "destination": published(destination), "quiesce": quiesce, "quantities": compared}
    result = {
        "eligible": True, "generalEligibility": False, "profile": "block" if block else "posix",
        "fsType": None if block or not traces else traces[0]["probe"]["fstype"],
        "targetFsType": None if block or not traces else traces[1]["probe"]["fstype"], "blockGeometry": geometry if block else None,
        "sameName": payload["sourceClaim"],
        "sourceClass": source["storageClass"], "targetClass": payload["targetStorageClass"], "pvNames": pv_names,
        "qualification": traces, "identities": identities, "job": fixed, "created": False, "objects": [],
    }
    if capture_plan is not None:
        config = next(obj for obj in objects if obj["kind"] == "ConfigMap")
        capture_plan(json.loads(config["data"]["plan.json"]))
    if not execute:
        return result
    _authorize_bundle(kube, token, namespace, objects, [payload["sourceClaim"], payload["destinationClaim"]], actions, pv_names)
    created = []
    for obj in objects:
        if _apply(kube, token, obj):
            created.append(obj["kind"] + "/" + obj["metadata"]["name"])
    result["created"] = bool(created)
    result["objects"] = created
    return result


def restore_job_name(namespace, run_id):
    return hashed_name("k8ator-grs", run_id, "group-restore", namespace, run_id)


def _check_ownership_policy(plan):
    from .fidelity import file_owner_enabled
    from .run_access import allowed
    approved = allowed(plan)
    if "restartGroups" in plan and not approved and os.environ.get("K8ATOR_VERIFY_VOLUME_LABELS") != "1":
        raise CutoverAdmissionError("This plan requires SELinux label checks", status=409, code="owner-policy")
    if plan.get("fileOwners") and not approved and not file_owner_enabled(plan["namespace"]):
        raise CutoverAdmissionError("File ownership access is no longer enabled here",status=409,code="owner-policy")
    configured = json.loads(os.getenv("K8ATOR_WORKLOAD_POLICIES") or "[]")
    for observed in plan.get("observedOwners", []):
        if not any(all(observed[k] == candidate.get(k) for k in ("namespace", "kind", "name", "manager"))
                   for candidate in configured):
            raise CutoverAdmissionError("Managed workload policy changed", status=409, code="owner-policy")
    rule = plan.get("ownership")
    if not rule:
        return
    if "git" in rule or not any({k:rule.get(k) for k in candidate} == candidate
               and rule.get("manager")==candidate.get("manager") for candidate in configured):
        raise CutoverAdmissionError("Stored ownership policy is no longer authorized",status=409,code="owner-policy")


def admit_resume(token, payload, *, image, kube):
    """Resume a failed executor from its saved journal and original plan bytes."""
    _token(token)
    namespace, run_id = _names(payload, RESTORE_KEYS)
    def read(kind, name, collection):
        row = kube("GET", collection + "/" + quote(name), None, token)
        if isinstance(row, dict) and row.get("code") == 404:
            return None
        if not _object(row):
            raise CutoverAdmissionError("Caller cannot read " + kind, status=403, code="forbidden")
        return row
    configs = f"/api/v1/namespaces/{quote(namespace)}/configmaps"
    plan_name = plan_config_name(namespace, run_id)
    stored = read("the saved plan", plan_name, configs)
    if stored is None:
        raise CutoverAdmissionError("Saved cutover plan is missing", status=404, code="plan-missing")
    raw = (stored.get("data") or {}).get("plan.json")
    try:
        plan = json.loads(raw)
    except (ValueError, TypeError) as error:
        raise CutoverAdmissionError("Saved cutover plan is invalid", code="plan-conflict") from error
    if (not isinstance(plan, dict) or not discovery.matches_operation(plan) or not image or plan.get("image") != image
            or plan.get("namespace") != namespace or plan.get("runId") != run_id):
        raise CutoverAdmissionError("Saved cutover identities or worker image differ", status=409, code="plan-conflict")
    from .run_access import check_stored
    try:
        check_stored(plan, stored, lambda: read("run grant", run_object_name(namespace, run_id),
                                                "/apis/rbac.authorization.k8s.io/v1/clusterroles"),
                     lambda: read("run binding", run_object_name(namespace, run_id),
                                  "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"))
    except ValueError as error:
        raise CutoverAdmissionError(str(error), status=409, code="plan-conflict") from error
    _check_ownership_policy(plan)
    objects = render_bundle(plan, saved=True)
    from .worker_policy import check_admission
    try:
        check_admission(objects, kube, token)
    except ValueError as error:
        raise CutoverAdmissionError(str(error), status=409, code="worker-admission") from error
    member_names = [m[key] for m in plan["members"] for key in ("sourceClaim", "destinationClaim")]
    pv_names = [m[key] for m in plan["members"] for key in ("sourcePv", "destinationPv")]
    inventory = bulk_inventory_enabled(plan)
    _require_named_pv_rules(objects, pv_names, inventory=inventory)
    if inventory:
        _ssar(kube, token, "", "list", "", "persistentvolumes")
    _authorize_bundle(kube, token, namespace, objects, member_names, plan["scale"], pv_names)
    job = next(obj for obj in objects if obj["kind"] == "Job")
    collection, name = _object_path(job)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    if digest != job["metadata"]["annotations"]["k8ator.example/plan-sha256"]:
        raise CutoverAdmissionError("Saved cutover plan differs from its canonical rendering", status=409, code="plan-conflict")
    snapshot_name = hashed_name("k8ator-retryplan", run_id, "snapshot", namespace, run_id, digest)
    snapshot = {"apiVersion":"v1", "kind":"ConfigMap", "metadata":{"name":snapshot_name,"namespace":namespace},
                "immutable":True, "data":{"plan.json":raw}}
    for attempt in range(33):
        current = read("the executor Job", name, collection)
        if current is None:
            if not attempt:
                raise CutoverAdmissionError("Original executor Job is missing", status=409, code="executor-missing")
            _authorize_objects(kube, token, namespace, [snapshot, job])
            _apply(kube, token, snapshot)
            return {"created":_apply(kube, token, job), "job":name, "attempt":attempt}
        _require_adoption(current, job)
        meta = current.get("metadata") or {}
        actual_hash = (meta.get("annotations") or {}).get("k8ator.example/plan-sha256")
        if not meta.get("uid") or actual_hash != digest or meta.get("deletionTimestamp"):
            raise CutoverAdmissionError("Executor identity or saved plan cannot be verified", status=409, code="plan-conflict")
        terminal = {c.get("type") for c in (current.get("status") or {}).get("conditions", []) if c.get("status") == "True"}
        if "Failed" not in terminal or "Complete" in terminal:
            return {"created":False, "job":name, "attempt":attempt, "phase":"Complete" if "Complete" in terminal else "Active"}
        name = hashed_name("k8ator-retry", run_id, "resume", namespace, run_id, meta["uid"])
        job["metadata"]["name"] = name
        job["spec"]["template"]["spec"]["volumes"][0]["configMap"]["name"] = snapshot_name
    raise CutoverAdmissionError("Executor retry history requires operator review", status=409, code="retry-limit")


def admit_restore(token, payload, *, image, kube, abort=False):
    """Submit the fixed restore command for a plan this API already stored."""
    _token(token)
    namespace, run_id = _names(payload, RESTORE_KEYS)
    if not isinstance(image, str) or not image:
        raise CutoverAdmissionError("Server cutover image is not configured", status=403, code="disabled")
    _ssar(kube, token, namespace, "get", "", "configmaps")
    plan_name = plan_config_name(namespace, run_id)
    found = kube("GET", f"/api/v1/namespaces/{quote(namespace)}/configmaps/{quote(plan_name)}", None, token)
    if isinstance(found, dict) and found.get("code") in {401, 403}:
        raise CutoverAdmissionError("Caller cannot get the stored plan", status=403, code="forbidden")
    stored = _object(found)
    if stored is None:
        raise CutoverAdmissionError("Stored plan is missing", status=404, code="plan-missing")
    try:
        plan = json.loads((stored.get("data") or {}).get("plan.json") or "")
    except json.JSONDecodeError as error:
        raise CutoverAdmissionError("Stored plan is unreadable", code="plan-missing") from error
    if (not discovery.matches_operation(plan) or plan.get("namespace") != namespace
            or plan.get("runId") != run_id or plan.get("image") != image):
        raise CutoverAdmissionError("Stored plan does not match this server", status=409, code="plan-conflict")
    args=FIXED_RESTORE
    name=restore_job_name(namespace,run_id)
    if abort:
        from .group_cutover import journal_config_name
        from .progress import group_status
        path=f"/api/v1/namespaces/{namespace}/configmaps/{journal_config_name(namespace,run_id)}"
        state=_object(kube("GET",path,None,token))
        journal=journal_codec.decode((state or {}).get("data",{}).get("journal","{}"))
        if (plan.get("fidelity")!="posix" or journal.get("runId")!=run_id
                or journal.get("namespace")!=namespace or not group_status(journal).get("canCancel")):
            raise CutoverAdmissionError("Only an interrupted file copy with its original bindings can be cancelled",status=409,code="cancel-refused")
        name=hashed_name("k8ator-cancel",run_id,"abort",namespace,run_id)
        args=["cancel","--plan","/plan/plan.json"]
    job = {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": name, "namespace": namespace, "labels": {"k8ator.example/group-cutover-run": run_id}},
        "spec": {
            "backoffLimit": 0, "ttlSecondsAfterFinished": 86400,
            "template": {
                "metadata": {"labels": {"k8ator.example/group-cutover-run": run_id}},
                "spec": worker_spec({
                    "restartPolicy": "Never",
                    "serviceAccountName": coordinator_account(plan),
                    "automountServiceAccountToken": True,
                    "containers": [{
                        "name": "cutover", "image": image, "imagePullPolicy": "IfNotPresent",
                        "command": list(FIXED_COMMAND), "args": list(args),
                        "env": [{"name": "K8ATOR_WRITER_POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}}],
                        "securityContext": {
                            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                            "runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}, "capabilities": {"drop": ["ALL"]},
                        },
                        "volumeMounts": [{"name": "plan", "mountPath": "/plan", "readOnly": True}],
                    }],
                    "volumes": [{"name": "plan", "configMap": {"name": plan_name}}],
                }, coordinator=True),
            },
        },
    }
    if any(m.get("volumeMode") == "Block" for m in plan["members"]):
        from . import raw_policy
        raw_policy.configure(job, os.getenv(raw_policy.MODE) in ("1", "auto"))
    from .run_access import check_stored, shared_policy
    shared_policy(job["spec"]["template"]["spec"], plan)
    try:
        check_stored(plan, stored, lambda: kube("GET", "/apis/rbac.authorization.k8s.io/v1/clusterroles/"
                                               + run_object_name(namespace, run_id), None, token),
                     lambda: kube("GET", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/"
                                  + run_object_name(namespace, run_id), None, token))
    except ValueError as error:
        raise CutoverAdmissionError(str(error), status=409, code="plan-conflict") from error
    if plan.get("runVolumeInventory"):
        _ssar(kube, token, "", "list", "", "persistentvolumes")
    if plan.get("ownership") or plan.get("observedOwners") or plan.get("runFileAccess"):
        _check_ownership_policy(plan)
    if plan.get("ownership"):
        ownership.pod_access(job["spec"]["template"]["spec"],plan["ownership"])
    # Concurrent requests derive one replacement Job name from the same terminal, failed UID.
    # Never reuse the name of a deleted or still-running writer.
    if (abort or plan.get("ownership") or plan.get("fidelity") == "block"
            or plan.get("fidelity") == "posix"):
        for _ in range(12):
            path,job_name=_object_path(job)
            response=kube("GET",path+"/"+quote(job_name),None,token)
            if response.get("code")==404:
                break
            _require_adoption(response,job)
            conditions=response.get("status",{}).get("conditions") or []
            if not any(c.get("type")=="Failed" and c.get("status")=="True" for c in conditions):
                break
            name=hashed_name("k8ator-grs",run_id,"retry",namespace,run_id,response["metadata"]["uid"])
            job["metadata"]["name"]=name
        else:
            raise CutoverAdmissionError("Repeated restore failures require review",status=409,code="restore-limit")
    fixed = _fixed_job(job, image, args)
    _ssar(kube, token, namespace, "create", "batch", "jobs")
    created = _apply(kube, token, job)
    return {"job": fixed, "created": created, "objects": [f"Job/{name}"] if created else []}


def admit_rollback(token, payload, *, image, kube):
    """Reject the retired command before issuing a Job with the run account."""
    _token(token)
    _names(payload, RESTORE_KEYS)
    raise CutoverAdmissionError(
        "A direct switch to the retained disk is unavailable. It could hide newer writes. "
        "Keep both disks, back up the active claim and plan a return migration from the current data.",
        status=409, code="return-migration-required", trace={"writes": False},
    )


if __name__ == "__main__":
    import sys
    sys.exit(probe_main(sys.argv[1:]))
