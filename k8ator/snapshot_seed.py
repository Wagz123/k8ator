"""Read-only planning for a same-class, snapshot-derived CSI source claim."""
import hashlib

from .cutover_api import CutoverAdmissionError, _live_claim, _names, _token, k8s_subdomain
from .group_cutover import hashed_name
from .quantity import quantity_bytes

GROUP = "snapshot.storage.k8s.io"
BASE = "/apis/" + GROUP + "/v1"
PREFIX = "k8ator.example/"
FIELDS = {"namespace", "runId", "sourceClaim", "snapshotClass", "action", "snapshotUid", "restoreUid", "sourceUid"}


def _refuse(message, code="snapshot-identity", status=409):
    raise CutoverAdmissionError(message, code=code, status=status)


def _read(kube, token, path):
    obj = kube("GET", path, None, token)
    if not isinstance(obj, dict) or not obj.get("metadata", {}).get("uid"):
        code = obj.get("code") if isinstance(obj, dict) else None
        _refuse("Snapshot planning could not read the requested Kubernetes object",
                "missing-evidence", code if code in (401, 403, 404) else 409)
    if obj["metadata"].get("deletionTimestamp"):
        _refuse("A selected Kubernetes object is terminating")
    return obj


def _annotations_match(meta, expected):
    actual = meta.get("annotations") or {}
    return all(actual.get(k) == v for k,v in expected.items())


def _storage_size(value):
    try:
        size = quantity_bytes(value)
        if size > 0:
            return size
    except ValueError:
        pass
    _refuse("Snapshot restore requires a positive, exact storage quantity", "snapshot-size")


def seed_plan(kube, token, payload):
    _token(token)
    return plan_with_reader(kube, token, payload)


# A snapshot name is reusable. Resolve the live snapshot and its source before calculating
# which restored claim can safely act as an online seed.
def plan_with_reader(kube, token, payload, *, pinned_name=None):
    """The in-cluster job supplies its own authenticated read client."""
    namespace, run = _names(payload, FIELDS)
    name, class_name = payload.get("sourceClaim"), payload.get("snapshotClass")
    if not k8s_subdomain(name) or not k8s_subdomain(class_name):
        _refuse("A source PVC and VolumeSnapshotClass are required", "invalid-request", 400)
    action = payload.get("action", "snapshot")
    if action not in ("snapshot", "restore", "inspect"):
        _refuse("Unsupported snapshot plan action", "invalid-request", 400)
    source = _live_claim(kube, token, namespace, name)
    if "sourceUid" in payload and payload["sourceUid"] != source["uid"]:
        _refuse("The selected source claim UID has changed")
    driver, handle = source["driver"], source["handle"]
    if not driver or not handle or not source["storageClass"] or source["storageClass"] != source["pvClass"]:
        _refuse("The source needs a CSI handle and matching PVC and PV storage classes")
    sc = _read(kube, token, "/apis/storage.k8s.io/v1/storageclasses/" + source["storageClass"])
    cls = _read(kube, token, BASE + "/volumesnapshotclasses/" + class_name)
    if sc.get("provisioner") != driver or cls.get("driver") != driver:
        _refuse("The source PV, StorageClass and VolumeSnapshotClass drivers must agree")
    trace = {PREFIX+"source-uid":source["uid"], PREFIX+"source-pv-uid":source["pvUid"],
             PREFIX+"snapshot-class-uid":cls["metadata"]["uid"], PREFIX+"storage-class-uid":sc["metadata"]["uid"],
             PREFIX+"source-handle-hash":hashlib.sha256(handle.encode()).hexdigest()}
    snap_name = pinned_name or hashed_name("k8ator-ss", run, namespace, run, source["uid"], class_name)
    restored_name = hashed_name("k8ator-sr", run, namespace, run, source["uid"], class_name)
    names = {"namespace":namespace,"sourceClaim":name,"snapshot":snap_name,"restoredClaim":restored_name}
    result = {**names, "driver":driver, "writes":False, "cutoverEligible":False,
              "sourceUid":source["uid"], "sourcePvUid":source["pvUid"]}
    def meta(n, annotations):return {"name":n, "namespace":namespace, "annotations":annotations}
    if action == "snapshot":
        result["manifest"] = {"apiVersion":GROUP+"/v1", "kind":"VolumeSnapshot", "metadata":meta(snap_name,trace),
                              "spec":{"volumeSnapshotClassName":class_name,"source":{"persistentVolumeClaimName":name}}}
        return result
    snap = _read(kube, token, BASE+"/namespaces/"+namespace+"/volumesnapshots/"+snap_name)
    uid = snap["metadata"]["uid"]
    spec, status = snap.get("spec",{}), snap.get("status",{})
    if (uid != payload.get("snapshotUid") or not _annotations_match(snap["metadata"],trace)
            or spec.get("source") != {"persistentVolumeClaimName":name} or spec.get("volumeSnapshotClassName") != class_name):
        _refuse("Snapshot UID, origin, class or recorded source binding changed")
    content_name = status.get("boundVolumeSnapshotContentName")
    if not k8s_subdomain(content_name) or status.get("readyToUse") is not True or status.get("error"):
        _refuse("The source snapshot is not ready for restore", "snapshot-not-ready")
    content = _read(kube,token,BASE+"/volumesnapshotcontents/"+content_name)
    cs, ct = content.get("spec",{}), content.get("status",{})
    ref = cs.get("volumeSnapshotRef") or {}
    if (cs.get("driver") != driver or cs.get("volumeSnapshotClassName") != class_name
            or cs.get("source",{}).get("volumeHandle") != handle or cs.get("sourceVolumeMode") != source["volumeMode"]
            or (ref.get("namespace"),ref.get("name"),ref.get("uid")) != (namespace,snap_name,uid)
            or ct.get("readyToUse") is not True or ct.get("error") or not ct.get("snapshotHandle")):
        _refuse("Snapshot content does not prove the original CSI volume handle, mode and snapshot binding")
    size = status.get("restoreSize")
    if _storage_size(size) != _storage_size(ct.get("restoreSize")):
        _refuse("Snapshot and content restore sizes disagree", "snapshot-size")
    request = source["request"] if _storage_size(source["request"]) >= _storage_size(size) else size
    trace = {**trace, PREFIX+"snapshot-uid":uid, PREFIX+"snapshot-content-uid":content["metadata"]["uid"]}
    ref = {"apiGroup":GROUP, "kind":"VolumeSnapshot", "name":snap_name}
    result.update(snapshotUid=uid, snapshotContentUid=content["metadata"]["uid"], restoreSize=size)
    if action == "restore":
        result["manifest"] = {"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":meta(restored_name,trace),
                              "spec":{"storageClassName":source["storageClass"],"volumeMode":source["volumeMode"],
                                      "accessModes":source["accessModes"],"resources":{"requests":{"storage":request}},
                                      "dataSource":ref}}
        return result
    path = "/api/v1/namespaces/"+namespace+"/persistentvolumeclaims/"+restored_name
    restored = _read(kube,token,path)
    rs = restored.get("spec",{})
    if (restored["metadata"]["uid"] != payload.get("restoreUid") or not _annotations_match(restored["metadata"],trace)
            or rs.get("dataSource") != ref or rs.get("storageClassName") != source["storageClass"]
            or rs.get("volumeMode","Filesystem") != source["volumeMode"]
            or restored.get("status",{}).get("phase") != "Bound" or not k8s_subdomain(rs.get("volumeName"))):
        _refuse("Restored claim is unbound or has a different origin, class, mode or UID")
    pv = _read(kube,token,"/api/v1/persistentvolumes/"+rs["volumeName"])
    ps = pv.get("spec",{}); binding = ps.get("claimRef") or {}; csi = ps.get("csi") or {}
    if (pv.get("status",{}).get("phase") != "Bound" or pv["metadata"]["uid"] == source["pvUid"]
            or (binding.get("namespace"),binding.get("name"),binding.get("uid")) != (namespace,restored_name,payload["restoreUid"])
            or csi.get("driver") != driver or not csi.get("volumeHandle") or csi["volumeHandle"] == handle
            or ps.get("volumeMode","Filesystem") != source["volumeMode"] or ps.get("storageClassName") != source["storageClass"]
            or _storage_size(ps.get("capacity",{}).get("storage")) < _storage_size(request)
            or _storage_size(restored["status"].get("capacity",{}).get("storage")) < _storage_size(request)):
        _refuse("The restored volume lacks a distinct CSI handle, reciprocal binding or sufficient capacity")
    result.update(readyForReadOnlySeed=True, restoreUid=payload["restoreUid"], restorePvUid=pv["metadata"]["uid"])
    return result
