"""Opt-in, single-claim raw-block handoff. Offline and manually quiesced.

This is not a web-UI feature and it does not call a storage vendor. An operator
names one source PVC and one disposable destination PVC. A credential-free
helper copies the block devices. Only after full-device equality does the
command recreate the source name prebound to the destination PV.
"""
import argparse
from contextvars import copy_context
from . import control_pressure, coordinator_timing as timing
import array
import errno
import fcntl
import hashlib
import http.client
import io
import threading
import json
import os
import re
import struct
import ssl
import stat
import sys
import time
import uuid
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from .bounded_io import poll_delays
from .image_pull import worker_spec
from .mount_gate import MountGateRefusal, arm, review_and_release

OPT_IN = "k8ator.example/block-cutover"
OPT_IN_VALUE = "opt-in"
RUN_LABEL = "k8ator.example/block-cutover-run"
PROTECTED_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "default"}
UNQUALIFIED_KINDS = {"VirtualMachine", "VirtualMachineInstance", "VirtualMachineInstanceReplicaSet", "DataVolume"}
BINDER_ANNOTATION_PREFIXES = (
    "pv.kubernetes.io/",
    "volume.kubernetes.io/",
    "volume.beta.kubernetes.io/",
    "kubectl.kubernetes.io/",
)
CONTROL_PREFIXES = BINDER_ANNOTATION_PREFIXES + ("kubernetes.io/", "k8s.io/")
BACKEND_PREFIXES = ("csi.", "provisioner.")
REBUILD_MARK = "k8ator.example/block-cutover-rebuild"
HELPER_TOKEN = "k8ator.example/helper-token"
UNSUPPORTED_CLAIM_FIELDS = ("selector", "dataSource", "dataSourceRef", "volumeAttributesClassName")
METADATA_POLICY = """
skip: pv.kubernetes.io/, volume.kubernetes.io/, volume.beta.kubernetes.io/, kubectl.kubernetes.io/, kubernetes.io/, and k8s.io/ are control-plane keys. They are not copied and are not conflicts.
backend: observed CSI driver namespaces stay on the destination. With no driver evidence, csi.* and provisioner.* remain reserved.
transfer: every other label or annotation is app, team, or operator metadata. It is copied. A different destination value, or a destination-only transfer key, fails the run.
The rebuilt claim keeps the source accessModes and storage request. It uses the destination StorageClass and PV. selector, dataSource, dataSourceRef, and volumeAttributesClassName are rejected.
"""


class CutoverError(RuntimeError):
    def __init__(self, reasons):
        self.reasons = list(reasons)
        super().__init__("; ".join(self.reasons))


class ApiStatusError(CutoverError):
    def __init__(self, method, path, code, detail):
        self.http_code = code
        try:
            body = json.loads(detail)
        except ValueError:
            body = {}
        self.status_body = body if isinstance(body, dict) else {}
        super().__init__([f"{method} {path} returned HTTP {code}: {detail[:300]}"])


def parse_quantity(value):
    from .quantity import quantity_bytes
    try:
        return quantity_bytes(value)
    except ValueError as error:
        raise CutoverError([str(error)]) from error


def bound_block_bytes(pvc, pv):
    request = parse_quantity(pvc["spec"]["resources"]["requests"]["storage"])
    capacity = parse_quantity(pv["spec"]["capacity"]["storage"])
    reported = (pvc["status"].get("capacity") or {}).get("storage")
    claim_capacity = parse_quantity(reported) if reported is not None else capacity
    if capacity != claim_capacity or not 0 < request <= capacity:
        raise CutoverError(["storage request, PVC status or PV capacity differ beyond the permitted range"])
    return capacity


def _meta(obj):
    return obj.get("metadata", {})


def _owners(obj):
    return _meta(obj).get("ownerReferences") or []


# Copy application labels and annotations independently of the binding. Carrying old binder
# or provisioner state onto a rebuilt claim can send it back to the previous volume.
def classify_metadata_key(key, drivers=()):
    """Return skip, backend, or transfer. A supplied driver list limits backend keys to that driver."""
    if not isinstance(key, str):
        return "transfer"
    if key in {"k8ator.example/reservation-id", "k8ator.example/group-lock"} or key.startswith(CONTROL_PREFIXES):
        return "skip"
    prefixes = []
    for driver in drivers or ():
        if isinstance(driver, str) and driver and "/" not in driver:
            prefixes.append(driver + "/")
            if driver.startswith("csi.") and len(driver) > 4:
                prefixes.append(driver[4:] + "/")
    if prefixes:
        return "backend" if key.startswith(tuple(prefixes)) else "transfer"
    if key.startswith(BACKEND_PREFIXES):
        return "backend"
    return "transfer"


def portable_metadata(pvc, drivers=()):
    """Transfer app, team, and operator metadata. Control and backend keys are omitted."""
    meta = _meta(pvc)
    labels, annotations = {}, {}
    for field, target in (("labels", labels), ("annotations", annotations)):
        for key, value in (meta.get(field) or {}).items():
            if classify_metadata_key(key, drivers) == "transfer":
                target[key] = value
    return labels, annotations


def _pv_fields(pv):
    """Preserve every customer label irrespective of the storage provider."""
    return _meta(pv), {}


def pv_metadata_digest(pv, drivers):
    """Pin portable PV metadata without adding annotation values to the journal."""
    fields, _ = _pv_fields(pv)
    payload = json.dumps(portable_metadata({"metadata":fields}, drivers), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def check_source_metadata(claim, snapshot, source_pv, destination_pv, expected_digest=None):
    """Compare the same claim version that will be used for the conditional delete."""
    if not source_pv or not destination_pv:
        raise CutoverError(["a PV disappeared before checking metadata"])
    drivers = observed_drivers(source_pv, destination_pv)
    if not snapshot or portable_metadata(claim, drivers) != portable_metadata(snapshot, drivers):
        raise CutoverError(["source PVC labels or annotations changed since capture"])
    if _owners(claim) != _owners(snapshot):
        raise CutoverError(["source PVC ownership changed since capture"])
    handoff_pv_metadata(source_pv, destination_pv)
    if expected_digest and pv_metadata_digest(source_pv, drivers) != expected_digest:
        raise CutoverError(["source PV labels or annotations changed since capture"])


def merge_transfer_metadata(source_meta, destination_meta, drivers=()):
    """Keep destination control and backend keys. Fail on transfer conflicts."""
    conflicts = []
    merged = {
        "labels": dict((destination_meta or {}).get("labels") or {}),
        "annotations": dict((destination_meta or {}).get("annotations") or {}),
    }
    source_meta = source_meta or {}
    for field in ("labels", "annotations"):
        source_map = source_meta.get(field) or {}
        for key, value in source_map.items():
            if classify_metadata_key(key, drivers) != "transfer":
                continue
            current = merged[field].get(key)
            if current is not None and current != value:
                conflicts.append(f"{field} {key} differs between source and destination")
            else:
                merged[field][key] = value
        for key in list(merged[field]):
            if classify_metadata_key(key, drivers) == "transfer" and key not in source_map:
                conflicts.append(f"destination-only {field} {key} has no source value")
    return merged["labels"], merged["annotations"], conflicts


def unsupported_claim_fields(source):
    spec = source.get("spec") or {}
    reasons = []
    for field in UNSUPPORTED_CLAIM_FIELDS:
        if spec.get(field):
            reasons.append(f"source PVC spec.{field} is not supported and was not dropped")
    modes = spec.get("accessModes") or []
    if modes != ["ReadWriteOnce"]:
        reasons.append(f"source accessModes {modes} are not the supported ['ReadWriteOnce']")
    request = ((spec.get("resources") or {}).get("requests") or {}).get("storage")
    if not request:
        reasons.append("source PVC has no storage request")
    if spec.get("volumeMode", "Filesystem") != "Block":
        reasons.append("source PVC is not raw Block")
    return reasons


def claim_names(pod):
    found = set()
    for volume in pod.get("spec", {}).get("volumes", []):
        claim = (volume.get("persistentVolumeClaim") or {}).get("claimName")
        if claim:
            found.add(claim)
    return found



def delete_options(uid, resource_version):
    return {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid, "resourceVersion": str(resource_version)}}


def _dns_token(value, length):
    token = "".join(character for character in str(value).lower() if character.isalnum())
    if not token:
        raise CutoverError(["identifier is empty after making it a DNS label"])
    return token[:length]


def _exact_hash(*parts):
    payload = "\n".join(str(part) for part in parts).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()[:32]


def hashed_name(prefix, hint, *parts):
    """Readable prefix plus a SHA-256 of the exact tuple. Truncation is not the identity."""
    digest = _exact_hash(*parts)
    readable = "".join(character for character in str(hint).lower() if character.isalnum())[:8] or "x"
    name = f"{prefix}-{readable}-{digest}"
    if len(name) > 63:
        name = f"{prefix}-{digest}"
    if len(name) > 63 or not name[0].isalnum() or not name[-1].isalnum():
        raise CutoverError([f"object name {name!r} is not a DNS label"])
    return name


def record_config_name(namespace, run_id):
    return hashed_name("k8ator-rec", run_id, "record", namespace, run_id)


def run_object_name(namespace, run_id):
    """Per-run account and cluster role. The hash covers the exact namespace and run id."""
    return hashed_name("k8ator-bcut", run_id, "account", namespace, run_id)


def lock_config_name(pv_uid):
    return hashed_name("k8ator-lock", pv_uid, "lock", pv_uid)


def helper_pod_name(namespace, run_id):
    return hashed_name("k8ator-help", run_id, "helper", namespace, run_id)


def legacy_record_config_name(run_id):
    return "k8ator-bcut-record-" + _dns_token(run_id, 32)


def legacy_lock_config_name(pv_uid):
    return "k8ator-bcut-lock-" + _dns_token(pv_uid, 32)


def _missing(error):
    text = str(error)
    return "HTTP 404" in text or "NotFound" in text or "not found" in text


def _conflict(error):
    text = str(error)
    return "HTTP 409" in text or "Conflict" in text or "AlreadyExists" in text or "already exists" in text


def _pod_specs(obj):
    kind = obj.get("kind")
    spec = obj.get("spec") or {}
    if kind == "CronJob":
        return [(((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}]
    if kind == "HorizontalPodAutoscaler":
        return []
    return [(spec.get("template") or {}).get("spec") or {}]


def ordinal_claim(claim, template, workload):
    """Match the full PVC name produced by a StatefulSet volumeClaimTemplate.

    Include retained and future ordinals outside the current replica count.
    A staging PVC such as data-db-0-new is not another ordinal. Explicit PVC
    references and owner UIDs are checked independently by the callers.
    """
    prefix = f"{template}-{workload}-"
    return bool(template and workload and isinstance(claim, str) and claim.startswith(prefix)
                and re.fullmatch(r"[0-9]+", claim[len(prefix):]))


def eligibility_blockers(claims, workloads):
    reasons = []
    implicated = set()
    claim_set = set(claims)
    for obj in workloads or []:
        kind = obj.get("kind") or "Workload"
        if kind == "HorizontalPodAutoscaler":
            continue
        name = _meta(obj).get("name")
        if kind == "StatefulSet":
            for template in (obj.get("spec") or {}).get("volumeClaimTemplates") or []:
                base = _meta(template).get("name") or ""
                for claim in claim_set:
                    if ordinal_claim(claim, base, name):
                        reasons.append(f"StatefulSet/{name} still generates {claim}")
                        implicated.add((kind, name))
        for pod_spec in _pod_specs(obj):
            used = sorted({
                claim for volume in (pod_spec.get("volumes") or [])
                if (claim := (volume.get("persistentVolumeClaim") or {}).get("claimName")) in claim_set
            })
            if used:
                reasons.append(f"{kind}/{name} still templates {used}")
                implicated.add((kind, name))
    for obj in workloads or []:
        if obj.get("kind") != "HorizontalPodAutoscaler":
            continue
        target = (obj.get("spec") or {}).get("scaleTargetRef") or {}
        if (target.get("kind"), target.get("name")) in implicated:
            reasons.append(f"HorizontalPodAutoscaler/{_meta(obj).get('name')} can scale {target.get('kind')}/{target.get('name')}")
    return reasons


def pre_delete_guard(source_pv, destination_pv, request, pods, workloads, attachments, expected_claims):
    reasons = []
    for label, pv, claim_uid in (("source", source_pv, expected_claims.get("source")), ("destination", destination_pv, expected_claims.get("destination"))):
        if pv is None:
            reasons.append(f"{label} PV disappeared")
            continue
        if _meta(pv).get("uid") != request[f"{label}_pv_uid"]:
            reasons.append(f"{label} PV UID changed")
        driver, handle = _pv_handle(pv)
        if driver != request.get(f"{label}_driver") or handle != request[f"{label}_handle"]:
            reasons.append(f"{label} CSI identity changed")
        if (pv.get("spec") or {}).get("persistentVolumeReclaimPolicy") != "Retain":
            reasons.append(f"{label} PV reclaim policy is not Retain")
        claim = (pv.get("spec") or {}).get("claimRef") or {}
        if not claim.get("uid"):
            reasons.append(f"{label} PV claimRef was cleared")
        elif claim_uid and claim.get("uid") != claim_uid:
            reasons.append(f"{label} PV is reserved for {claim.get('uid')}, not {claim_uid}")
    reasons.extend(eligibility_blockers([request["source"], request["destination"]], workloads))
    for pod in pods or []:
        used = claim_names(pod) & {request["source"], request["destination"]}
        if used:
            reasons.append(f"pod {_meta(pod).get('name')} is using {sorted(used)}")
    attached = {item.get("pv") for item in attachments or []}
    if request.get("source_pv") in attached or request.get("destination_pv") in attached:
        reasons.append("a cutover volume is still attached")
    return reasons


def completion_blockers(source_pv, destination_pv, rebuilt, request, record, pods, workloads, attachments):
    """Recheck the finished handoff. A cleared or foreign reservation does not count as success."""
    reasons = []
    rebuilt_uid = (record or {}).get("rebuilt_uid")
    if rebuilt is None or _meta(rebuilt).get("uid") != rebuilt_uid:
        reasons.append("rebuilt claim is missing or is not the recorded claim")
    else:
        if (rebuilt.get("spec") or {}).get("volumeName") != request.get("destination_pv"):
            reasons.append("rebuilt claim volume is not the destination PV")
        if (rebuilt.get("status") or {}).get("phase") != "Bound":
            reasons.append("rebuilt claim is not Bound")
        if (rebuilt.get("spec") or {}).get("volumeMode", "Filesystem") != "Block":
            reasons.append("rebuilt claim is not raw Block")
    reasons.extend(pre_delete_guard(
        source_pv, destination_pv, request, pods, workloads, attachments,
        {"source": request.get("source_uid"), "destination": rebuilt_uid},
    ))
    claim = ((destination_pv or {}).get("spec") or {}).get("claimRef") or {}
    if claim.get("name") != request.get("source") or claim.get("namespace") != request.get("namespace"):
        reasons.append("destination PV is not reserved for the rebuilt source claim name")
    return reasons


def opted_in(pvc):
    return (_meta(pvc).get("annotations") or {}).get(OPT_IN) == OPT_IN_VALUE


def _pv_handle(pv):
    csi = (pv.get("spec") or {}).get("csi") or {}
    return csi.get("driver"), csi.get("volumeHandle")


def validate_pair(source, destination, source_pv, destination_pv, pods, request):
    """Return a list of refusal reasons. Empty means the pair may proceed."""
    reasons = []
    namespace = request["namespace"]
    if namespace in PROTECTED_NAMESPACES:
        reasons.append(f"namespace {namespace} is not an allowed cutover target")
    for label, pvc in (("source", source), ("destination", destination)):
        if pvc is None:
            reasons.append(f"{label} PVC is missing")
            continue
        if _meta(pvc).get("namespace") != namespace or _meta(pvc).get("name") != request[label]:
            reasons.append(f"{label} PVC identity does not match the request")
        if _meta(pvc).get("uid") != request[f"{label}_uid"]:
            reasons.append(f"{label} PVC UID does not match the pinned UID")
        if not opted_in(pvc):
            reasons.append(f"{label} PVC lacks {OPT_IN}={OPT_IN_VALUE}")
        if _owners(pvc):
            reasons.append(f"{label} PVC has an owner and is not an unowned fixture")
        spec = pvc.get("spec") or {}
        if spec.get("volumeMode", "Filesystem") != "Block":
            reasons.append(f"{label} PVC is not raw Block")
        if "ReadWriteOnce" not in spec.get("accessModes", []):
            reasons.append(f"{label} PVC is not ReadWriteOnce")
        if (pvc.get("status") or {}).get("phase") != "Bound":
            reasons.append(f"{label} PVC is not Bound")
    if reasons:
        return reasons
    if _meta(source)["uid"] == _meta(destination)["uid"] or _meta(source)["name"] == _meta(destination)["name"]:
        reasons.append("source and destination claims must be distinct")
    if source["spec"].get("volumeName") == destination["spec"].get("volumeName"):
        reasons.append("source and destination resolve to the same PV")
    try:
        if bound_block_bytes(source, source_pv) != bound_block_bytes(destination, destination_pv):
            reasons.append("source and destination capacity differ")
        if parse_quantity(source["spec"]["resources"]["requests"]["storage"]) != parse_quantity(destination["spec"]["resources"]["requests"]["storage"]):
            reasons.append("source and destination requests differ")
    except (KeyError, TypeError, ValueError, CutoverError) as error:
        reasons.append(f"capacity is not comparable: {error}")
    for label, pvc, pv in (("source", source, source_pv), ("destination", destination, destination_pv)):
        if pv is None:
            reasons.append(f"{label} PV is missing")
            continue
        if _meta(pv)["name"] != pvc["spec"].get("volumeName") or _meta(pv)["uid"] != request[f"{label}_pv_uid"]:
            reasons.append(f"{label} PV does not match the pinned PV")
        claim = (pv.get("spec") or {}).get("claimRef") or {}
        if claim.get("uid") != _meta(pvc)["uid"] or claim.get("name") != _meta(pvc)["name"] or claim.get("namespace") != namespace:
            reasons.append(f"{label} PV claimRef does not match its PVC")
        if (pv.get("status") or {}).get("phase") != "Bound":
            reasons.append(f"{label} PV is not Bound")
        spec = pv.get("spec") or {}
        static = bool(spec.get("hostPath") or spec.get("local"))
        driver, handle = _pv_handle(pv)
        if not static and (not driver or not handle):
            reasons.append(f"{label} PV has no CSI identity")
        if (pv.get("spec") or {}).get("persistentVolumeReclaimPolicy") != "Retain" and not request.get("allow_set_retain"):
            reasons.append(f"{label} PV reclaim policy is not Retain")
    if source_pv and destination_pv:
        left, right = _pv_handle(source_pv), _pv_handle(destination_pv)
        if left[1] and right[1] and left[1] == right[1]:
            reasons.append("source and destination CSI volume handles are not distinct")
        if (source_pv.get("spec") or {}).get("volumeMode", "Filesystem") != "Block" or (destination_pv.get("spec") or {}).get("volumeMode", "Filesystem") != "Block":
            reasons.append("a PV is not raw Block")
    consumers = []
    for pod in pods:
        if (_meta(pod).get("labels") or {}).get(RUN_LABEL) == request.get("run_id"):
            continue
        used = claim_names(pod) & {request["source"], request["destination"]}
        if not used:
            continue
        kinds = {ref.get("kind") for ref in _owners(pod)}
        if kinds & UNQUALIFIED_KINDS or any(key.startswith("kubevirt.io/") for key in (_meta(pod).get("labels") or {})):
            reasons.append(f"pod {_meta(pod).get('name')} is an unqualified VM or controller using {sorted(used)}")
        consumers.append(_meta(pod).get("name"))
    if consumers:
        reasons.append("source is not quiesced; consumers still reference a claim: " + ", ".join(consumers))
    return reasons


def accept_helper_report(report, expected_bytes):
    try:
        source_size = int(report["source_size"])
        dest_size = int(report["dest_size"])
        source_hash = report["source_sha256"]
        dest_hash = report["dest_sha256"]
        again = report["source_sha256_again"]
    except (KeyError, TypeError, ValueError) as error:
        return [f"helper report is incomplete: {error}"]
    reasons = []
    if source_size != dest_size or source_size != expected_bytes:
        reasons.append(f"geometry mismatch: source {source_size}, destination {dest_size}, expected {expected_bytes}")
    if not source_hash or source_hash != dest_hash or source_hash != again:
        reasons.append("full-device digests do not match")
    if source_hash and len(source_hash) != 64:
        reasons.append("helper digest is not SHA-256")
    return reasons


def rebuilt_claim(source, destination_pv, namespace, run_id=None, *, source_driver=None):
    reasons = unsupported_claim_fields(source)
    if reasons:
        raise CutoverError(reasons)
    labels, annotations = portable_metadata(source, (source_driver, *observed_drivers(destination_pv)))
    if run_id:
        labels[RUN_LABEL] = run_id
        annotations[REBUILD_MARK] = run_id
    request = source["spec"]["resources"]["requests"]["storage"]
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {"name": _meta(source)["name"], "namespace": namespace, "labels": labels, "annotations": annotations},
        "spec": {
            "accessModes": list(source["spec"]["accessModes"]),
            "resources": {"requests": {"storage": request}},
            "storageClassName": (destination_pv.get("spec") or {}).get("storageClassName") or "",
            "volumeMode": "Block",
            "volumeName": _meta(destination_pv)["name"],
        },
    }


def rebuild_mismatches(claim, intent, run_id, *, run_label=RUN_LABEL, rebuild_mark=REBUILD_MARK):
    """A claim we created must still match the intent saved before create."""
    if claim is None:
        return ["rebuilt claim is missing"]
    reasons = []
    if (_meta(claim).get("annotations") or {}).get(rebuild_mark) != run_id:
        reasons.append("rebuilt claim marker is not this run")
    if (_meta(claim).get("labels") or {}).get(run_label) != run_id:
        reasons.append("rebuilt claim label is not this run")
    spec = claim.get("spec") or {}
    want = (intent or {}).get("spec") or {}
    for field in ("accessModes", "storageClassName", "volumeMode", "volumeName"):
        if spec.get(field) != want.get(field):
            reasons.append(f"rebuilt spec.{field} does not match the saved intent")
    got = ((spec.get("resources") or {}).get("requests") or {}).get("storage")
    expected = ((want.get("resources") or {}).get("requests") or {}).get("storage")
    if got != expected:
        reasons.append("rebuilt storage request does not match the saved intent")
    for field in ("labels", "annotations"):
        intended = ((intent or {}).get("metadata") or {}).get(field) or {}
        actual = _meta(claim).get(field) or {}
        for key, value in intended.items():
            if actual.get(key) != value:
                reasons.append(f"rebuilt {field}.{key} does not match the saved intent")
    if _owners(claim):
        reasons.append("rebuilt claim acquired an unexpected owner")
    return reasons


def reserved_claim_ref(pvc):
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "name": _meta(pvc)["name"],
        "namespace": _meta(pvc)["namespace"],
        "uid": _meta(pvc)["uid"],
    }


def handoff_pv_metadata(source_pv, destination_pv):
    drivers = observed_drivers(source_pv, destination_pv)
    source, _ = _pv_fields(source_pv)
    dest, controls = _pv_fields(destination_pv)
    labels, annotations, conflicts = merge_transfer_metadata(source, dest, drivers)
    for key, value in controls.items():
        if key in labels and labels[key] != value:
            conflicts.append(f"source label {key} conflicts with a destination storage control")
        labels[key] = value
    if conflicts:
        raise CutoverError(["PV metadata conflict: " + "; ".join(conflicts)])
    return labels, annotations


def with_claim_ref(destination_pv, pvc, source_pv):
    return handoff_volume(destination_pv, reserved_claim_ref(pvc), source_pv)


def handoff_volume(destination_pv, ref, source_pv):
    """Reserve the destination PV while retaining destination controls and application metadata."""
    if not ref.get("namespace") or not ref.get("name"):
        raise CutoverError(["A destination reservation must identify a claim"])
    labels, annotations = handoff_pv_metadata(source_pv, destination_pv)
    updated = json.loads(json.dumps(destination_pv))
    updated["spec"]["claimRef"] = ref
    if not (updated["spec"].get("mountOptions") or []):
        updated["spec"].pop("mountOptions", None)
    updated["metadata"]["labels"] = labels
    updated["metadata"]["annotations"] = annotations
    return updated


def rebind_guard(source_pv, destination_pv, rebuilt, unrelated_pending, stale_writes=0):
    """Keep Retain reservations during a rebind. Do not adopt an unrelated Pending claim."""
    reasons = []
    if stale_writes:
        reasons.append("stale UID was mutated")
    for label, pv in (("source", source_pv), ("destination", destination_pv)):
        spec = (pv or {}).get("spec") or {}
        if spec.get("persistentVolumeReclaimPolicy") != "Retain":
            reasons.append(f"{label} PV is not Retain")
        ref = spec.get("claimRef") or {}
        if not ref.get("uid") or not ref.get("name"):
            reasons.append(f"{label} claimRef reservation is missing")
    dest_uid = (((destination_pv or {}).get("spec") or {}).get("claimRef") or {}).get("uid")
    for claim in unrelated_pending or []:
        pending_uid = (claim.get("metadata") or {}).get("uid")
        if dest_uid == pending_uid or not dest_uid:
            reasons.append("unrelated Pending PVC could bind because the destination reservation does not name this run")
    if rebuilt and (rebuilt.get("status") or {}).get("phase") == "Bound":
        if (rebuilt.get("spec") or {}).get("volumeName") != (destination_pv or {}).get("metadata", {}).get("name"):
            reasons.append("rebuilt claim is not bound to the destination PV")
        if dest_uid != (rebuilt.get("metadata") or {}).get("uid"):
            reasons.append("destination claimRef is not the rebuilt UID")
    return reasons


# The record describes the last acknowledged transition. Compare it with live observations
# because a request can reach the API server just before the executor exits.
def next_action(observed, request):
    """Choose one safe step from current objects. Never deletes an unexpected claim."""
    record = observed.get("record") or {}
    source = observed.get("source_pvc")
    destination = observed.get("destination_pvc")
    source_pv = observed.get("source_pv")
    destination_pv = observed.get("destination_pv")
    rebuilt = observed.get("rebuilt_pvc")
    if source_pv is None or destination_pv is None:
        return ("refuse", ["a pinned PV no longer exists"])
    if request.get("retain_throughout"):
        reasons = rebind_guard(source_pv, destination_pv, rebuilt, observed.get("unrelated_pending") or [], request.get("stale_uid_writes") or 0)
        if reasons:
            return ("refuse", reasons)
    if _pv_handle(source_pv)[1] != request["source_handle"] or _pv_handle(destination_pv)[1] != request["destination_handle"]:
        return ("refuse", ["CSI volume handle changed; refusing to continue"])
    if request.get("source_driver") and _pv_handle(source_pv)[0] != request["source_driver"]:
        return ("refuse", ["source CSI driver changed; refusing to continue"])
    if request.get("destination_driver") and _pv_handle(destination_pv)[0] != request["destination_driver"]:
        return ("refuse", ["destination CSI driver changed; refusing to continue"])
    foreign = source if source and _meta(source)["uid"] not in {request["source_uid"], record.get("rebuilt_uid")} else None
    if foreign:
        return ("refuse", ["the source name belongs to a different claim; it will not be deleted"])
    if rebuilt and record.get("rebuilt_uid") and _meta(rebuilt)["uid"] != record.get("rebuilt_uid"):
        return ("refuse", ["a rebuilt claim exists but it is not this run's claim"])
    done = (rebuilt and destination is None and (destination_pv.get("spec") or {}).get("claimRef", {}).get("uid") == _meta(rebuilt)["uid"]
            and (rebuilt.get("status") or {}).get("phase") == "Bound" and rebuilt["spec"].get("volumeName") == _meta(destination_pv)["name"])
    if done and (source_pv.get("spec") or {}).get("persistentVolumeReclaimPolicy") == "Retain":
        return ("complete", [])
    if not record.get("verified_sha256"):
        preflight = validate_pair(source, destination, source_pv, destination_pv, observed.get("pods") or [], request)
        if preflight:
            return ("refuse", preflight)
        if (source_pv["spec"].get("persistentVolumeReclaimPolicy") != "Retain" or destination_pv["spec"].get("persistentVolumeReclaimPolicy") != "Retain"):
            if not request.get("allow_set_retain"):
                return ("refuse", ["reclaim policy is not Retain and --allow-set-retain was not given"])
            return ("set_retain", [])
        if not request.get("confirm_overwrite_destination"):
            return ("refuse", ["copying requires --confirm-overwrite-destination"])
        blockers = eligibility_blockers([request["source"], request["destination"]], observed.get("workloads") or [])
        if observed.get("attachments"):
            blockers.append("a cutover volume is still attached")
        if blockers and ("workloads" in observed or "attachments" in observed):
            return ("refuse", blockers)
        return ("copy", [])
    if source and _meta(source)["uid"] == request["source_uid"]:
        return ("delete_source", [])
    if rebuilt is None:
        if destination is None:
            return ("refuse", ["the temporary destination claim disappeared before the rebuilt claim existed"])
        return ("create_rebuilt", [])
    if destination is not None:
        claim = (destination_pv.get("spec") or {}).get("claimRef") or {}
        if claim.get("uid") not in {request["destination_uid"], _meta(rebuilt)["uid"]}:
            return ("refuse", ["destination PV reservation is neither the temp claim nor the rebuilt claim"])
        return ("delete_temp", [])
    claim = (destination_pv.get("spec") or {}).get("claimRef") or {}
    if claim.get("uid") == _meta(rebuilt)["uid"]:
        return ("wait_bound", [])
    if claim.get("uid") != request["destination_uid"]:
        return ("refuse", ["destination PV claimRef changed to an unexpected claim"])
    return ("reserve_rebuilt", [])


def geometry_allows_write(source_size, dest_size, expected):
    try:
        source_size = int(source_size)
        dest_size = int(dest_size)
        expected = int(expected)
    except (TypeError, ValueError):
        return False
    return source_size > 0 and source_size == dest_size == expected


def device_size(path):
    import array
    import fcntl
    buf = array.array("Q", [0])
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.ioctl(fd, 0x80081272, buf, True)
        return int(buf[0])
    finally:
        os.close(fd)


class BlockCopyError(ValueError):
    """The raw copy stopped before a checked write, or the readback failed."""

    before_write = False


DEVICE_IDENTITY_LIMIT = (
    "The worker compares st_rdev on the two read-only descriptors before any writable open. "
    "Equal st_rdev is the same kernel device and the write is refused. "
    "Unequal st_rdev does not prove the devices are not aliases. "
    "When read-only sysfs exposes partition ancestry or device-mapper slaves, known overlapping extents are refused before the writable open. "
    "A partition and its whole disk, or two partitions of one disk, are compared by start and size. "
    "Device-mapper slaves do not publish extents, so that topology is refused until distinct backing is established. "
    "If sysfs ancestry is not exposed, the copy is not held for this check. That is not a claim of distinct backing. "
    "API checks for local path, CSI handle, and iSCSI portal, IQN, and LUN still apply and are not replaced by st_rdev."
)
PROGRESS_EVENT_CAP = 64
SYSFS_ROOT = "/sys"
_raw_open = os.open
_raw_read = os.read
_raw_close = os.close
_raw_listdir = os.listdir


def _close(fd):
    if fd is None:
        return
    try:
        os.close(fd)
    except OSError:
        pass


def _require_block(fd):
    info = os.fstat(fd)
    if not stat.S_ISBLK(info.st_mode):
        raise BlockCopyError("opened path is not a block device; destination was not opened for write")
    return info.st_rdev


def _size_fd(fd):
    buf = array.array("Q", [0])
    fcntl.ioctl(fd, 0x80081272, buf, True)
    return int(buf[0])


def _digest_fd(fd, total, on_byte=None):
    os.lseek(fd, 0, os.SEEK_SET)
    from .bounded_io import ordered_sha256
    with ordered_sha256(total) as (result, update):
        left = total
        while left:
            block = os.read(fd, min(1024 * 1024, left))
            if not block:
                raise BlockCopyError("short read")
            update(block)
            left -= len(block)
            if on_byte is not None:
                on_byte(total - left)
    return result.hexdigest()


def _progressor(callback, claim, total):
    last = None
    sent = 0
    span = max(1, total // PROGRESS_EVENT_CAP)

    def emit(done):
        nonlocal last, sent
        done = int(done)
        if done < 0 or done > total:
            raise BlockCopyError("raw progress is outside the device size")
        if last is not None and done != total and done - last < span:
            return
        if sent >= PROGRESS_EVENT_CAP and done != total:
            return
        sent += 1
        last = done
        if callback is not None:
            callback(claim, done, total)

    return emit


# The read-only probe and the writable open are separate operations. Check the descriptor
# that will actually receive writes before issuing the first one.
def _checked_writable(path, expected):
    fd = os.open(path, os.O_RDWR)
    try:
        info = os.fstat(fd)
    except Exception:
        _close(fd)
        raise
    if not stat.S_ISBLK(info.st_mode) or info.st_rdev != expected:
        _close(fd)
        raise BlockCopyError("writable descriptor is not the checked block device; no bytes were written")
    return fd


def _start_writeback(fd, offset, size):
    """Linux writeback hint. This never substitutes for the final checked fsync."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        import ctypes
        fn = ctypes.CDLL(None).sync_file_range
    except (AttributeError, ImportError, OSError):
        return False
    fn.argtypes = (ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong, ctypes.c_uint)
    return fn(fd, offset, size, 2) == 0  # SYNC_FILE_RANGE_WRITE


# Only errors from a device data syscall may authorize a new writer. Errors
# from progress output, identity checks or a digest mismatch are never retried.
RAW_IO_ERRORS = {no: errno.errorcode[no] for no in (
    errno.EIO, errno.ENODEV, errno.ENXIO, errno.EREMOTEIO, errno.ESTALE, errno.ENOTCONN)}


def _device_io(track, call, *args):
    try:
        return call(*args)
    except OSError as exc:
        if track is None or "writtenBytes" not in track or exc.errno not in RAW_IO_ERRORS:
            raise
        error = BlockCopyError("Device I/O failed during a stopped raw copy")
        error.restart = dict(track)
        error.device_error = RAW_IO_ERRORS[exc.errno]
        raise error from exc


def _read_copy_chunk(fd, length, track, failure):
    data = _device_io(track, os.read, fd, length)
    if len(data) == length:
        return data
    # A device can return a readable prefix and defer EIO until the next
    # read. Probe only the first missing sector on this same descriptor.
    # Neither the prefix nor the probe can be used for a write or receipt.
    if track and track.get("writtenBytes", 0) > 0:
        sector = track["sector"]
        if 0 < len(data) < length and len(data) % sector == length % sector == 0:
            _device_io(track, os.read, fd, sector)
    raise BlockCopyError(failure)


# A matching range can save writes during a retry. Skipping it does not exempt that range
# from the final full-device comparison.
def _copy_differences(source_fd, dest_fd, source_size, dest_size, on_byte, *, track=None, rewrite=False):
    """Compare contiguous chunks and write aligned changes with one descriptor owner."""
    from .bounded_io import changed_ranges, ordered_sha256
    with ordered_sha256(source_size) as (digest, update):
        offset = written = flushed = 0
        window = 16 << 20
        writeback = dest_size >= 2 * window
        zero = bytes(1024 * 1024)
        while offset < dest_size:
            boundary = source_size if offset < source_size else dest_size
            length = min(len(zero), boundary - offset)
            if offset < source_size:
                data = _read_copy_chunk(source_fd, length, track, "short source read")
                update(data)
            else:
                data = zero[:length]
            if rewrite:
                # No byte of a partially written target is trusted, even if it compares equal.
                ranges = [(0, length)]
            else:
                existing = _read_copy_chunk(dest_fd, length, track, "short destination comparison read")
                ranges = changed_ranges(existing, data, 4096)
            for start, stop in ranges:
                os.lseek(dest_fd, offset + start, os.SEEK_SET)
                if track is not None:
                    track["writtenBytes"] = written
                if _device_io(track, os.write, dest_fd, data[start:stop]) != stop - start:
                    raise BlockCopyError("short destination write")
                written += stop - start
                if track is not None:
                    track["writtenBytes"] = written
                if stop != length:
                    os.lseek(dest_fd, offset + length, os.SEEK_SET)
            offset += length
            if writeback and written - flushed >= window:
                # Start flushing completed ranges while reading the next extent.
                writeback = _start_writeback(dest_fd, offset - window, window)
                flushed = written
            on_byte(offset)
    return digest.hexdigest(), written


def _read_target(path, source_size, target_size, rdev, on_byte):
    fd = os.open(path, os.O_RDONLY)
    try:
        if _require_block(fd) != rdev or _size_fd(fd) != target_size:
            raise BlockCopyError("destination identity or capacity changed before readback")
        prefix = _digest_fd(fd, source_size, on_byte)
        offset = source_size
        zero = bytes(1024 * 1024)
        while offset < target_size:
            length = min(len(zero), target_size - offset)
            if os.read(fd, length) != zero[:length]:
                raise BlockCopyError("destination tail is short or contains nonzero data")
            offset += length
            on_byte(offset)
        return prefix
    finally:
        _close(fd)


def _logical_sector(fd):
    sector = array.array("I", [0])
    fcntl.ioctl(fd, 0x1268, sector, True)
    return sector[0]


def _digest_checked(path, total, expected_rdev, on_byte=None):
    fd = os.open(path, os.O_RDONLY)
    try:
        if _require_block(fd) != expected_rdev or _size_fd(fd) != total:
            raise BlockCopyError("readback descriptor is not the checked block device")
        return _digest_fd(fd, total, on_byte)
    finally:
        _close(fd)


def _sysfs_text(path):
    try:
        fd = _raw_open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        chunks = []
        total = 0
        while total <= 128:
            block = _raw_read(fd, 128)
            if not block:
                break
            chunks.append(block)
            total += len(block)
        if total > 128:
            return None
        return b"".join(chunks).decode("ascii", "replace").strip()
    finally:
        _raw_close(fd)


def _sysfs_names(path):
    try:
        return sorted(name for name in _raw_listdir(path) if name not in {".", ".."})
    except OSError:
        return None


def _sysfs_number(text):
    if text is None or not text.isdecimal():
        return None
    return int(text)


def _scsi_wwid(path):
    raw = _sysfs_text(os.path.join(path, "wwid")) or _sysfs_text(os.path.join(path, "device", "wwid"))
    if raw and re.fullmatch(r"naa\.(?:[0-9a-f]{16}|[0-9a-f]{32})", raw.lower()):
        return raw.lower()
    return None


def _multipath_disk(real, slaves, size):
    uuid = _sysfs_text(os.path.join(real, "dm", "uuid")) or ""
    match = re.fullmatch(r"mpath-3([0-9a-f]{16}|[0-9a-f]{32})", uuid.lower())
    if match and size:
        wwid = "naa." + match[1]
        for name in slaves:
            leaf = os.path.join(real, "slaves", name)
            if (_scsi_wwid(leaf) != wwid or _sysfs_number(_sysfs_text(os.path.join(leaf, "size"))) != size
                    or _sysfs_text(os.path.join(leaf, "partition")) is not None
                    or _sysfs_names(os.path.join(leaf, "slaves")) != []):
                break
        else:
            return {"ambiguous": False, "kind": "multipath", "disk": wwid, "start": 0, "end": size}
    return {"ambiguous": True, "kind": "dm",
            "reason": "device-mapper slaves do not establish one whole SCSI LUN with matching WWIDs and capacity"}


def describe_block(rdev, sysfs_root):
    """Read one block node's ancestry. Missing means sysfs did not expose it."""
    node = os.path.join(sysfs_root, "dev", "block", f"{os.major(rdev)}:{os.minor(rdev)}")
    if not os.path.exists(node):
        return None
    try:
        real = os.path.realpath(node)
    except OSError:
        return {"ambiguous": True, "reason": "sysfs node could not be resolved"}
    slaves = _sysfs_names(os.path.join(real, "slaves"))
    size = _sysfs_number(_sysfs_text(os.path.join(real, "size")))
    if slaves:
        return _multipath_disk(real, slaves, size)
    if os.path.isdir(os.path.join(real, "dm")):
        return {"ambiguous": True, "reason": "device-mapper dependencies are missing"}
    partition = _sysfs_text(os.path.join(real, "partition"))
    start = _sysfs_number(_sysfs_text(os.path.join(real, "start")))
    dev = _sysfs_text(os.path.join(real, "dev")) or f"{os.major(rdev)}:{os.minor(rdev)}"
    parent_dev = _sysfs_text(os.path.join(os.path.dirname(real), "dev"))
    if partition is not None or (start not in {None, 0} and parent_dev):
        if start is None or size is None or size <= 0 or not parent_dev:
            return {
                "ambiguous": True, "kind": "partition",
                "reason": "partition ancestry is visible but start, size, or the parent disk is unreadable",
            }
        return {"ambiguous": False, "kind": "partition", "disk": _scsi_wwid(os.path.dirname(real)) or parent_dev, "start": start, "end": start + size}
    if size is None or size <= 0:
        return {"ambiguous": True, "kind": "disk", "reason": "block node is visible but its size is unreadable"}
    kind = "loop" if os.path.isdir(os.path.join(real, "loop")) else "disk"
    return {"ambiguous": False, "kind": kind, "disk": _scsi_wwid(real) or dev, "start": 0, "end": size}


def _ranges_overlap(left, right):
    return left["start"] < right["end"] and right["start"] < left["end"]


def _loop_file(fd):
    # Linux loop_info64 starts with backing st_dev, inode, rdev and byte offset.
    try:
        data = fcntl.ioctl(fd, 0x4C05, bytes(232))  # LOOP_GET_STATUS64
    except OSError as error:
        raise BlockCopyError("cannot identify the loop backing file") from error
    device, inode, _, offset = struct.unpack_from("=4Q", data)
    if not device or not inode or offset % 512:
        raise BlockCopyError("loop backing file identity or offset is incomplete")
    return device, inode, offset // 512


def _resolve_loop_backing(left, right, src_fd, dst_fd, sysfs_root):
    if left["kind"] == right["kind"] == "loop":
        for item, fd in ((left, src_fd), (right, dst_fd)):
            dev, ino, start = _loop_file(fd)
            item.update(disk=f"file/{dev}/{ino}", start=start, end=start + item["end"])
    elif left["kind"] == "loop" or right["kind"] == "loop":
        item, fd = (left, src_fd) if left["kind"] == "loop" else (right, dst_fd)
        dev, _, _ = _loop_file(fd)
        backing = describe_block(dev, sysfs_root)
        if not backing or backing.get("ambiguous") or backing["kind"] == "loop":
            raise BlockCopyError("loop filesystem backing cannot be identified")
        # The file can occupy any extent in the containing filesystem.
        item.update(disk=backing["disk"], start=backing["start"], end=backing["end"])


# Different device numbers can refer to partitions of the same disk. Compare backing
# extents where visible and preserve uncertainty when the container lacks that information.
def require_distinct_backing(source_rdev, dest_rdev, sysfs_root, src_fd, dst_fd):
    """Refuse known overlap or unresolved partition/dm topology. Unequal st_rdev is not proof."""
    left = describe_block(source_rdev, sysfs_root)
    right = describe_block(dest_rdev, sysfs_root)
    note = "Unequal st_rdev does not prove the devices are not aliases."
    if left is None and right is None:
        return {"status": "sysfs-not-exposed", "stRdevProvesNonAliasing": False, "note": note + " Sysfs ancestry was not exposed."}
    for side, item in (("source", left), ("destination", right)):
        if item and item.get("ambiguous"):
            raise BlockCopyError(
                f"ambiguous block topology on the {side}; distinct backing is not established; destination was not opened for write: {item['reason']}"
            )
    if left is None or right is None:
        exposed = left or right
        if exposed and exposed.get("kind") in {"partition", "multipath", "loop"}:
            missing = "destination" if left else "source"
            raise BlockCopyError(
                f"ambiguous block topology; the {missing} device has no sysfs node, so distinct backing is not established; destination was not opened for write"
            )
        return {"status": "sysfs-incomplete", "stRdevProvesNonAliasing": False, "note": note + " One device has no sysfs node."}
    _resolve_loop_backing(left, right, src_fd, dst_fd, sysfs_root)
    if left["disk"] == right["disk"] and _ranges_overlap(left, right):
        raise BlockCopyError(f"overlapping backing extents on disk {left['disk']}; destination was not opened for write")
    status = "distinct-extents" if left["disk"] == right["disk"] else "distinct-disks"
    detail = "Extents on the same disk do not overlap." if status == "distinct-extents" else "The checked backing identities differ."
    return {"status": status, "stRdevProvesNonAliasing": False, "note": note + " " + detail,
            "source": left, "destination": right}


def valid_restart(proof, source_size, target_size):
    """A full stopped source fingerprint is required, even after a partial write."""
    return (isinstance(proof, dict) and set(proof) == {"prefixBytes", "sha256", "writtenBytes", "sector"}
            and type(source_size) is int and type(target_size) is int and 0 < source_size <= target_size
            and type(proof["sector"]) is int and proof["sector"] in (512, 1024, 2048, 4096)
            and type(proof["prefixBytes"]) is int and proof["prefixBytes"] == source_size
            and type(proof["writtenBytes"]) is int and 0 <= proof["writtenBytes"] <= target_size
            and not any(n % proof["sector"] for n in (source_size, target_size, proof["prefixBytes"], proof["writtenBytes"]))
            and isinstance(proof["sha256"], str) and bool(re.fullmatch("[0-9a-f]{64}", proof["sha256"])))


def _check_restart(source_fd, proof, source_size, dest_size, sector, activity):
    if not valid_restart(proof, source_size, dest_size) or sector != proof["sector"]:
        raise BlockCopyError("invalid raw copy restart evidence")
    total = proof["prefixBytes"]
    update = (lambda count: activity(count, total=total, phase="verify")) if activity else None
    if _digest_fd(source_fd, total, update) != proof["sha256"]:
        raise BlockCopyError("source changed since the interrupted write")
    os.lseek(source_fd, 0, os.SEEK_SET)


def transfer_raw_block(source, dest, expected, progress=None, claim=None, sysfs_root=None, *,
                       zero_tail_to=None, capture_samples=False, activity=None, monitor=False, restart=None, checkpoint=False):
    """Copy one raw device onto another. Both identities come from read-only descriptors.

    A matching st_rdev, a non-block node, or a size mismatch raises BlockCopyError
    before os.O_RDWR. The writable descriptor is checked again before the first write.
    """
    write_started = False
    track = None
    source_fd = dest_fd = writable = None
    try:
        source_fd = os.open(source, os.O_RDONLY)
        dest_fd = os.open(dest, os.O_RDONLY)
        source_rdev = _require_block(source_fd)
        dest_rdev = _require_block(dest_fd)
        if source_rdev == dest_rdev:
            raise BlockCopyError("source and destination are the same block device; destination was not opened for write")
        source_size = _size_fd(source_fd)
        dest_size = _size_fd(dest_fd)
        if zero_tail_to is not None:
            valid = source_size == expected and 0 < source_size < dest_size == zero_tail_to
        else:
            valid = geometry_allows_write(source_size, dest_size, expected)
        if not valid:
            raise BlockCopyError(
                f"geometry mismatch: source {source_size}, destination {dest_size}, expected {expected}; destination was not opened for write"
            )
        sector = _logical_sector(source_fd)
        dest_sector = _logical_sector(dest_fd)
        if sector not in (512, 1024, 2048, 4096) or sector != dest_sector:
            raise BlockCopyError(
                f"incompatible logical sectors (source {sector} bytes, destination {dest_sector} bytes). "
                "Choose devices with the same supported logical sector size. Destination was not opened for write."
            )
        if source_size % sector or dest_size % sector:
            raise BlockCopyError(
                f"unaligned capacity for {sector}-byte sectors. Destination was not opened for write."
            )
        root = SYSFS_ROOT if sysfs_root is None else sysfs_root
        backing = require_distinct_backing(source_rdev, dest_rdev, root, source_fd, dest_fd)
        if _require_block(source_fd) != source_rdev or _require_block(dest_fd) != dest_rdev:
            raise BlockCopyError("block device identity changed before the writable open; destination was not opened for write")
        if restart is not None:
            if not monitor or backing["status"] not in ("distinct-disks", "distinct-extents"):
                raise BlockCopyError("cannot establish backing identity for a raw copy restart")
            _check_restart(source_fd, restart, source_size, dest_size, sector, activity)
        elif checkpoint and monitor and backing["status"] in ("distinct-disks", "distinct-extents"):
            # A retry must detect changes even beyond the last sector copied.
            notify = (lambda n: activity(n, total=source_size, phase="verify")) if activity else None
            track = dict(prefixBytes=source_size, sector=sector, sha256=_digest_fd(source_fd, source_size, notify))
            os.lseek(source_fd, 0, os.SEEK_SET)
        _close(dest_fd)
        dest_fd = None
        writable = _checked_writable(dest, dest_rdev)
        if _require_block(source_fd) != source_rdev:
            raise BlockCopyError("source block device changed; no bytes were written")
        if _size_fd(writable) != dest_size or _size_fd(source_fd) != source_size:
            raise BlockCopyError("block capacity changed before the first write")
        if _logical_sector(writable) != sector or _logical_sector(source_fd) != sector:
            raise BlockCopyError("logical sector changed before the first write")
        if require_distinct_backing(source_rdev, dest_rdev, root, source_fd, writable) != backing:
            raise BlockCopyError("backing identity changed before the first write")
        emit = _progressor(progress, claim, dest_size * 2)
        emit(0)
        write_started = True
        # Legacy progress is capped by fraction. The group watchdog needs
        # time-limited updates even on huge volumes and during source recheck.
        def copying(count):
            emit(count)
            if activity:
                activity(count, total=dest_size, phase="block")

        def verifying(count):
            if count <= dest_size:
                emit(dest_size + count)
            if activity:
                activity(count, total=dest_size + source_size, phase="verify")

        source_hash, written = _copy_differences(source_fd, writable, source_size, dest_size, copying,
                                                 track=track, rewrite=restart is not None)
        if activity:
            activity(dest_size, total=dest_size, phase="fsync", force=True)
        _device_io(track, os.fsync, writable)
        _close(writable)
        writable = None
        dest_hash = _read_target(dest, source_size, dest_size, dest_rdev, verifying)
        again = _digest_checked(source, source_size, source_rdev,
                                (lambda count: verifying(dest_size + count)) if activity else None)
        expected_hash = (restart or track or {}).get("sha256")
        if (dest_hash != source_hash or again != source_hash or
                (expected_hash is not None and source_hash != expected_hash)):
            raise BlockCopyError("full-device digests do not match")
        samples = {}
        if capture_samples:
            from .block_ready import reference
            samples = reference(source_fd, source_size, dest_size, sector)
        return {
            **samples,
            "source_size": source_size, "dest_size": dest_size,
            "source_sha256": source_hash, "dest_sha256": dest_hash, "source_sha256_again": again,
            "backing": backing, "writtenBytes": written, "zeroTailBytes": dest_size - source_size,
        }
    except (OSError, BlockCopyError) as exc:
        if isinstance(exc, BlockCopyError):
            exc.before_write = not write_started
            raise
        # Never classify a transfer or a flush failure as pre-write.
        if write_started or exc.errno not in (errno.ENXIO, errno.ENODEV, errno.EIO, errno.EREMOTEIO):
            raise
        from .block_ready import missing_device
        missing = {side: dev for side, path in (("source", source), ("destination", dest))
                   if (dev := missing_device(path))}
        if not missing:
            raise
        error = BlockCopyError(str(exc))
        error.before_write = True
        error.missing = missing
        raise error from exc
    finally:
        _close(source_fd)
        _close(dest_fd)
        _close(writable)


def progress_line(claim, done, total, namespace=None):
    print(json.dumps({"progress": {
        "claim": claim, "namespace": namespace, "mode": "Block",
        "phase": "Verified" if done == total else "Copying",
        "done": done, "total": total, "fidelity": "whole-device bytes",
    }}), flush=True)


def helper_main(source, dest, expected):
    """Size and identify both devices before any write. A mismatch never opens the destination O_RDWR."""
    try:
        report = transfer_raw_block(source, dest, expected, progress=progress_line, claim=None)
    except BlockCopyError as error:
        raise SystemExit(str(error)) from error
    print(json.dumps(report), flush=True)


def _sane_progress(row):
    done, total = row.get("done"), row.get("total")
    return isinstance(done, int) and not isinstance(done, bool) and isinstance(total, int) and not isinstance(total, bool) and total > 0 and 0 <= done <= total


def parse_helper_log(text):
    """The last JSON line stays the receipt. Earlier lines may carry bounded per-claim progress."""
    lines = [line.strip() for line in str(text or "").splitlines() if line.strip()]
    if not lines:
        raise json.JSONDecodeError("helper receipt missing", str(text or ""), 0)
    report = json.loads(lines[-1])
    if not isinstance(report, dict):
        raise json.JSONDecodeError("helper receipt missing", lines[-1], 0)
    progress = None
    for line in lines[:-1]:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        row = item.get("progress") if isinstance(item, dict) else None
        if isinstance(row, dict) and _sane_progress(row):
            progress = row
    return report, progress


def ui_progress(row, namespace, claim):
    if not isinstance(row, dict) or not _sane_progress(row):
        return None
    return {
        "namespace": row.get("namespace") or namespace,
        "name": row.get("claim") or claim,
        "mode": row.get("mode") or "Block",
        "phase": row.get("phase") or ("Verified" if row["done"] == row["total"] else "Copying"),
        "done": row["done"], "total": row["total"],
        "fidelity": row.get("fidelity") or "whole-device bytes",
    }


def helper_trust_reasons(pod):
    """Fail closed on anything beyond the single unprivileged copy container."""
    spec = pod.get("spec") or {}
    reasons = []
    containers = spec.get("containers") or []
    if spec.get("initContainers"):
        reasons.append("helper has initContainers")
    if spec.get("ephemeralContainers"):
        reasons.append("helper has ephemeralContainers")
    if len(containers) != 1:
        reasons.append(f"helper has {len(containers)} containers; admission may have injected a sidecar")
    for field in ("hostNetwork", "hostPID", "hostIPC", "hostUsers", "shareProcessNamespace"):
        if spec.get(field):
            reasons.append(f"helper sets {field}")
    for volume in spec.get("volumes") or []:
        if set(volume) - {"name", "persistentVolumeClaim"}:
            reasons.append(f"helper volume {volume.get('name')} is not only a claim")
    for container in containers:
        name = container.get("name")
        if container.get("args"):
            reasons.append(f"helper container {name} has args")
        if container.get("volumeMounts"):
            reasons.append(f"helper container {name} has volumeMounts")
        security = container.get("securityContext") or {}
        if security.get("privileged"):
            reasons.append(f"helper container {name} is privileged")
        if security.get("allowPrivilegeEscalation") is True:
            reasons.append(f"helper container {name} allows privilege escalation")
        added = (security.get("capabilities") or {}).get("add")
        if added:
            reasons.append(f"helper container {name} adds capabilities")
    security = spec.get("securityContext") or {}
    if security.get("privileged"):
        reasons.append("helper pod securityContext is privileged")
    if "fsGroup" in security or security.get("fsGroupChangePolicy"):
        reasons.append("helper fsGroup is not allowed")
    return reasons


def helper_view(pod):
    """Immutable helper intent. A pod with extra containers does not match."""
    spec = pod.get("spec") or {}
    containers = spec.get("containers") or []
    container = containers[0] if len(containers) == 1 else {}
    security = spec.get("securityContext") or {}
    container_security = container.get("securityContext") or {}
    volumes = []
    for volume in spec.get("volumes") or []:
        claim = volume.get("persistentVolumeClaim") or {}
        volumes.append({"name": volume.get("name"), "claimName": claim.get("claimName"), "readOnly": bool(claim.get("readOnly"))})
    return {
        "containers": len(containers),
        "image": container.get("image"),
        "command": container.get("command"),
        "args": container.get("args"),
        "volumeDevices": container.get("volumeDevices"),
        "volumeMounts": container.get("volumeMounts"),
        "volumes": volumes,
        "automountServiceAccountToken": spec.get("automountServiceAccountToken"),
        "runAsUser": security.get("runAsUser"),
        "runAsNonRoot": security.get("runAsNonRoot"),
        "supplementalGroups": security.get("supplementalGroups"),
        "hostNetwork": spec.get("hostNetwork"),
        "hostPID": spec.get("hostPID"),
        "hostIPC": spec.get("hostIPC"),
        "drop": (container_security.get("capabilities") or {}).get("drop"),
        "privileged": container_security.get("privileged"),
        "allowPrivilegeEscalation": container_security.get("allowPrivilegeEscalation"),
        "readOnlyRootFilesystem": container_security.get("readOnlyRootFilesystem"),
    }


def helper_pod(namespace, run_id, source, destination, image, group, token=None, expected_bytes=None):
    pod = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": helper_pod_name(namespace, run_id),
            "namespace": namespace,
            "labels": {RUN_LABEL: run_id, "app.kubernetes.io/name": "k8ator-block-cutover-helper"},
            "annotations": {HELPER_TOKEN: token} if token else {},
        },
        "spec": worker_spec({
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
            "containers": [{
                "name": "copy",
                "image": image,
                "imagePullPolicy": "IfNotPresent",
                "command": ["python", "-m", "k8ator.block_cutover", "helper", "--source", "/dev/source", "--dest", "/dev/dest", "--bytes", str(expected_bytes)],
                "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
                "volumeDevices": [
                    {"name": "source", "devicePath": "/dev/source"},
                    {"name": "destination", "devicePath": "/dev/dest"},
                ],
            }],
            "volumes": [
                {"name": "source", "persistentVolumeClaim": {"claimName": source, "readOnly": True}},
                {"name": "destination", "persistentVolumeClaim": {"claimName": destination}},
            ],
        }),
    }
    from .worker_policy import configure_device
    configure_device(namespace, pod["spec"])
    if group is not None:
        pod["spec"]["securityContext"]["supplementalGroups"] = [int(group)]
    return arm(pod)


def render_job(request):
    """In-cluster operator. Destructive flags are copied from the request, never implied."""
    account = run_object_name(request["namespace"], request["run_id"])
    args = ["execute", "--namespace", request["namespace"], "--source", request["source"], "--destination", request["destination"],
            "--source-uid", request["source_uid"], "--destination-uid", request["destination_uid"],
            "--source-pv", request["source_pv"], "--destination-pv", request["destination_pv"],
            "--source-pv-uid", request["source_pv_uid"], "--destination-pv-uid", request["destination_pv_uid"],
            "--source-handle", request["source_handle"], "--destination-handle", request["destination_handle"],
            "--run-id", request["run_id"], "--image", request["image"]]
    if request.get("confirm_overwrite_destination"):
        args.append("--confirm-overwrite-destination")
    if request.get("allow_set_retain"):
        args.append("--allow-set-retain")
    if request.get("supplemental_group") is not None:
        args.extend(["--supplemental-group", str(request["supplemental_group"])])
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": account, "namespace": request["namespace"], "labels": {RUN_LABEL: request["run_id"]}},
        "spec": {
            "backoffLimit": 0,
            "ttlSecondsAfterFinished": 86400,
            "template": {
                "metadata": {"labels": {RUN_LABEL: request["run_id"]}},
                "spec": worker_spec({
                    "restartPolicy": "Never",
                    "serviceAccountName": account,
                    "automountServiceAccountToken": True,
                    "containers": [{
                        "name": "cutover",
                        "image": request["image"],
                        "imagePullPolicy": "IfNotPresent",
                        "command": ["python", "-m", "k8ator.block_cutover"],
                        "args": args,
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}, "capabilities": {"drop": ["ALL"]}},
                    }],
                }, coordinator=True)
            },
        },
    }


def render_bundle(request):
    """One account and one role set per run. Create remains namespace-wide; delete these objects after the Job."""
    namespace = request["namespace"]
    source_pv = request["source_pv"]
    destination_pv = request["destination_pv"]
    role = run_object_name(namespace, request["run_id"])
    account = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": role, "namespace": namespace}}
    namespaced = {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
        "metadata": {"name": role, "namespace": namespace},
        "rules": [
            {"apiGroups": [""], "resources": ["persistentvolumeclaims"], "resourceNames": [request["source"], request["destination"]], "verbs": ["get", "list", "watch", "update", "patch", "delete"]},
            {"apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["create"]},
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch", "create"]},
            {"apiGroups": [""], "resources": ["pods"], "resourceNames": [helper_pod_name(request["namespace"], request["run_id"])], "verbs": ["get", "delete"]},
            {"apiGroups": [""], "resources": ["pods/log"], "resourceNames": [helper_pod_name(request["namespace"], request["run_id"])], "verbs": ["get"]},
            {"apiGroups": ["apps"], "resources": ["deployments", "replicasets", "statefulsets", "daemonsets"], "verbs": ["get", "list"]},
            {"apiGroups": ["batch"], "resources": ["jobs", "cronjobs"], "verbs": ["get", "list"]},
            {"apiGroups": ["autoscaling"], "resources": ["horizontalpodautoscalers"], "verbs": ["get", "list"]},
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [record_config_name(request["namespace"], request["run_id"]), lock_config_name(request["source_pv_uid"]), lock_config_name(request["destination_pv_uid"])], "verbs": ["get", "update", "patch"]},
            *([{"apiGroups": [""], "resources": ["configmaps"], "resourceNames": legacy_names, "verbs": ["get"]}] if (legacy_names := sorted({name for name in (legacy_record_config_name(request["run_id"]), legacy_lock_config_name(request["source_pv_uid"]), legacy_lock_config_name(request["destination_pv_uid"])) if name not in {record_config_name(request["namespace"], request["run_id"]), lock_config_name(request["source_pv_uid"]), lock_config_name(request["destination_pv_uid"])}})) else []),
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [lock_config_name(request["source_pv_uid"]), lock_config_name(request["destination_pv_uid"])], "verbs": ["delete"]},
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["create"]},
        ],
    }
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
        "metadata": {"name": role, "namespace": namespace},
        "subjects": [{"kind": "ServiceAccount", "name": role, "namespace": namespace}],
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": role},
    }
    cluster = {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
        "metadata": {"name": role},
        "rules": [
            {"apiGroups": [""], "resources": ["persistentvolumes"], "resourceNames": [source_pv, destination_pv], "verbs": ["get", "update", "patch"]},
            {"apiGroups": ["storage.k8s.io"], "resources": ["volumeattachments"], "verbs": ["get", "list"]},
        ],
    }
    cluster_binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
        "metadata": {"name": role},
        "subjects": [{"kind": "ServiceAccount", "name": role, "namespace": namespace}],
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
    }
    return [account, namespaced, binding, cluster, cluster_binding, render_job(request)]


def dump_documents(documents):
    return "".join("---\n" + json.dumps(document, indent=2) + "\n" for document in documents)


def _inventory_pages(api, path, *, limit=None, first=None):
    """Follow a single snapshot. Never start over mid-check on a 410 or changed version."""
    query = {"limit": limit} if limit else {}
    response = first
    version = None
    seen = set()
    while True:
        if response is None:
            response = api.get(path + ("?" + urlencode(query) if query else ""))
        if not isinstance(response, dict) or not isinstance(response.get("items"), list):
            raise CutoverError(["Incomplete Kubernetes inventory"])
        meta = response.get("metadata", {})
        if not isinstance(meta, dict) or not all(isinstance(obj, dict) for obj in response["items"]):
            raise CutoverError(["Invalid Kubernetes inventory"])
        cursor = meta.get("continue", "")
        if not isinstance(cursor, str) or cursor in seen:
            raise CutoverError(["Invalid or repeated inventory continuation token"])
        if not cursor and meta.get("remainingItemCount") not in (None, 0):
            raise CutoverError(["Incomplete Kubernetes inventory without a continuation token"])
        current = meta.get("resourceVersion")
        if limit or cursor or seen:
            if not isinstance(current, str) or not current or (version and version != current):
                raise CutoverError(["Incomplete inventory or inconsistent resource versions"])
            version = current
        yield response["items"]
        if not cursor:
            return
        seen.add(cursor)
        query["continue"] = cursor
        response = None


def inventory_items(api, path, *, first=None):
    """Complete a LIST before using presence or absence to authorize an action."""
    return [item for page in _inventory_pages(api, path, first=first) for item in page]


class Api:
    def __init__(self, host, opener):
        self.host = host.rstrip("/")
        self.opener = opener
        # Only the in-cluster transport owns a different TLS session per reader.
        self._readers = None

    def read_batch(self, paths, *, wide=False):
        """Read a small fixed group of independent objects. Never parallelize mutations."""
        def read(path):
            try:
                return self.get(path)
            except ApiStatusError as error:
                if error.http_code == 404:
                    return None
                raise

        return self._read_batch(read, paths, width=8 if wide else 4)

    def validation_batch(self, inventories):
        """Finish every independent LIST, including all pages, before exposing any result."""
        def inventory(spec):
            # Unlike a named GET, even a 404 here invalidates the whole check.
            return self.validation_list(*spec)

        return dict(zip(inventories, self._read_batch(inventory, inventories.values())))

    def guard_batch(self, inventories, controllers):
        """One guard only. Join all LISTs before returning any object to the writer."""
        def read(task):
            kind, spec = task
            if kind == "volume":
                # Never treat a missing inventory as an empty set.
                return self.validation_list(*spec)
            try:
                return self.get(spec)
            except ApiStatusError as error:
                if error.http_code == 404:
                    return None  # Same discovery semantics as read_batch.
                raise

        requests = [("volume", spec) for spec in inventories.values()]
        requests.extend(("controller", path) for path in controllers)
        # Start the paged lists first. The fixed eight-reader pool can take
        # the last controller as soon as any reader finishes. No nested pool.
        rows = self._read_batch(read, requests, width=len(requests))
        split = len(inventories)
        return (dict(zip(inventories, rows[:split], strict=True)),
                dict(zip(controllers, rows[split:], strict=True)))

    def _read_batch(self, read, requests, *, width=4):
        from concurrent.futures import ThreadPoolExecutor, wait

        if not isinstance(self.opener, ClusterRequests):
            return [read(item) for item in requests]
        if self._readers is None:
            self._readers = ThreadPoolExecutor(max_workers=8, thread_name_prefix="k8ator-read")
        # Only a measured named-volume scan uses the second four seats.
        # Finish the current group on every failure. A failed read cannot
        # leave background work racing the next journal operation.
        items, results = list(requests), []
        read = control_pressure.bounded_reader(read)
        for start in range(0, len(items), width):
            futures = []
            try:
                for item in items[start:start + width]:
                    futures.append(self._readers.submit(copy_context().run, read, item))
            finally:
                wait(futures)
            results.extend(task.result() for task in futures)
        return results

    def close(self):
        if self._readers is not None:
            self._readers.shutdown(wait=True)
            self._readers = None

    @control_pressure.tracked
    @timing.measure("api")
    def request(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/merge-patch+json" if method == "PATCH" else "application/json"
        request = Request(self.host + path, data=data, headers=headers, method=method)
        try:
            with self.opener(request) as response:
                raw = response.read()
                if path.partition("?")[0].endswith("/log"):
                    return {"log": raw.decode()}
                return json.loads(raw) if raw else {}
        except HTTPError as error:
            with error:
                detail = error.read(65536).decode(errors="replace")
            raise ApiStatusError(method, path, error.code, detail) from error

    @timing.measure("inventory")
    def validation_list(self, path, names):
        """Use a consistent paginated LIST. A failed page invalidates the entire check."""
        selected = {}
        names = set(names)
        limit = 1000 if len(names) > 250 and path == "/api/v1/persistentvolumes" else 500
        for page in _inventory_pages(self, path, limit=limit):
            for obj in page:
                key = obj["metadata"]["name"]
                if key in names:
                    if key in selected:
                        raise CutoverError(["duplicate volume identity during inventory"])
                    selected[key] = obj
        return selected

    def get(self, path):
        return self.request("GET", path)

    def create(self, path, body):
        return self.request("POST", path, body)

    def replace(self, path, body):
        return self.request("PUT", path, body)

    def patch(self, path, body):
        return self.request("PATCH", path, body)

    def delete(self, path, body):
        if not body or "preconditions" not in body:
            raise CutoverError(["refusing a delete without uid and resourceVersion preconditions"])
        return self.request("DELETE", path, body)


def in_cluster_execution():
    token = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
    return token.is_file() and not os.environ.get("KUBECONFIG")


class ClusterRequests:
    """Keep the executor's repeated identity reads on one TLS connection per thread."""
    def __init__(self, context, token_path):
        self.context = context
        self.token_path = token_path
        self.local = threading.local()

    def __call__(self, request):
        if request.type != "https" or request.host != "kubernetes.default.svc":
            raise ValueError("In-cluster requests require the Kubernetes service")
        # Projected service-account tokens rotate during long transfers.
        token = self.token_path.read_text().strip()
        if not token:
            raise ValueError("Missing Kubernetes service account token")
        request.add_header("Authorization", "Bearer " + token)
        method = request.get_method()
        if method == "PUT" and (request.selector.startswith("/api/v1/persistentvolumes/")
                                or "/configmaps/" in request.selector):
            return self._replace_once(request)
        if method in {"POST", "DELETE", "PATCH"} and request.data:
            # Exact core resource endpoints only. Subresources, including
            # logs, exec, status and proxies, never use the write connection.
            parts = request.selector.split("/")
            if (len(parts) == (6 if method == "POST" else 7)
                    and parts[:4] == ["", "api", "v1", "namespaces"]
                    and parts[5] in {"persistentvolumeclaims", "pods"}
                    and all(parts[4:]) and "?" not in request.selector):
                return self._write_once(request)
        if request.get_method() != "GET":
            return urlopen(request, context=self.context, timeout=30)
        for attempt in range(2):
            conn = getattr(self.local, "connection", None)
            if conn is None:
                conn = http.client.HTTPSConnection(request.host, context=self.context, timeout=30)
                self.local.connection = conn
            try:
                conn.request("GET", request.selector, headers=dict(request.header_items()))
                response = conn.getresponse()
            except TimeoutError:
                # A dead kubelet can time out its log proxy. Retire this
                # connection so the next control-plane read starts clean.
                conn.close()
                self.local.connection = None
                raise
            except (http.client.HTTPException, ConnectionError):
                conn.close()
                self.local.connection = None
                if attempt:
                    raise
                continue
            if not 200 <= response.status < 300:
                # Missing names are expected during release and prebinding.
                # Preserve TLS only for a completely consumed, framed 404.
                # A short/truncated body, an error during read or an oversized
                # response retires the connection before the next operation.
                drained = False
                try:
                    detail = response.read(65536)
                    drained = (response.status == 404 and len(detail) < 65536
                               and isinstance(response, http.client.HTTPResponse)
                               and response.isclosed() and not response.will_close
                               and (response.chunked or response.length == 0))
                finally:
                    response.close()
                    if not drained:
                        conn.close()
                        self.local.connection = None
                raise HTTPError(request.full_url, response.status, response.reason, response.headers, io.BytesIO(detail))
            return response


    @timing.measure("conditionalPut")
    def _replace_once(self, request):
        return self._write_once(request)

    @timing.measure("writeRequest")
    def _write_once(self, request):
        """Reuse TLS for repeated core resource operations. Never replay a write.

        Keep this connection separate from retryable reads. Only return it to
        this thread after consuming a complete, framed success. On any other
        outcome the caller must reconcile against the durable API state.
        """
        conn = getattr(self.local, "writer", None)
        self.local.writer = None
        if conn is not None and time.monotonic() - self.local.finished >= 2:
            conn.close()
            conn = None
        if conn is None:
            conn = http.client.HTTPSConnection(request.host, context=self.context, timeout=30)
        try:
            conn.request(request.get_method(), request.selector, body=request.data,
                         headers=dict(request.header_items()))
            with conn.getresponse() as response:
                if not 200 <= response.status < 300:
                    raise HTTPError(request.full_url, response.status, response.reason,
                                    response.headers, io.BytesIO(response.read(65536)))
                framed = response.chunked or response.length is not None
                # An unbounded read detects truncation of a Content-Length body.
                body = response.read()
                if framed and response.isclosed() and not response.will_close:
                    self.local.finished = time.monotonic()
                    self.local.writer = conn
                return io.BytesIO(body)
        finally:
            if self.local.writer is None:
                conn.close()


def kubernetes_client():
    token_path = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
    if token_path.exists() and not os.environ.get("KUBECONFIG"):
        ca = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
        context = ssl.create_default_context(cafile=ca)
        return Api("https://kubernetes.default.svc", ClusterRequests(context, token_path))
    context = os.environ.get("K8ATOR_CONTEXT")
    if not context:
        raise CutoverError(["Set K8ATOR_CONTEXT to the intended kubeconfig context for host access"])
    return KubectlApi(context)


class KubectlApi:
    def __init__(self, context):
        self.context = context

    def _run(self, args, body=None, *, log=False):
        import subprocess
        result = subprocess.run(["kubectl", "--context", self.context, *args], input=None if body is None else json.dumps(body), text=True, capture_output=True)
        if result.returncode != 0:
            raise CutoverError([result.stderr.strip() or result.stdout.strip() or "kubectl failed"])
        if log:
            return {"log": result.stdout}
        if not result.stdout.strip():
            return {}
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            return {"log": result.stdout}

    def get(self, path):
        return self._run(["get", "--raw", path], log=path.partition("?")[0].endswith("/log"))

    def create(self, path, body):
        return self._run(["create", "--raw", path, "-f", "-"], body)

    def replace(self, path, body):
        return self._run(["replace", "--raw", path, "-f", "-"], body)

    def patch(self, path, body):
        return self._run(["patch", "--raw", path, "--type", "merge", "-f", "-"], body)

    def delete(self, path, body):
        raise CutoverError(["host kubectl deletes are disabled; the in-cluster Job sends DeleteOptions uid and resourceVersion"])


def q(value):
    return quote(value, safe="")


class Engine:
    def __init__(self, api, request, sleep=time.sleep, detach_wait=90):
        self.api = api
        self.request = request
        self.sleep = sleep
        self.detach_wait = detach_wait
        self.namespace = request["namespace"]

    def pvc(self, name):
        try:
            return self.api.get(f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims/{q(name)}")
        except CutoverError as error:
            if _missing(error):
                return None
            raise

    def pv(self, name):
        try:
            return self.api.get(f"/api/v1/persistentvolumes/{q(name)}")
        except CutoverError as error:
            if _missing(error):
                return None
            raise

    def pods(self):
        return inventory_items(self.api, f"/api/v1/namespaces/{q(self.namespace)}/pods")

    def _config(self, name):
        try:
            return self.api.get(f"/api/v1/namespaces/{q(self.namespace)}/configmaps/{q(name)}")
        except CutoverError as error:
            if _missing(error):
                return None
            raise

    def _pod(self, name):
        try:
            return self.api.get(f"/api/v1/namespaces/{q(self.namespace)}/pods/{q(name)}")
        except CutoverError as error:
            if _missing(error):
                return None
            raise

    def workloads(self):
        found = []
        queries = (
            ("apps", "v1", "deployments", "Deployment"),
            ("apps", "v1", "replicasets", "ReplicaSet"),
            ("apps", "v1", "statefulsets", "StatefulSet"),
            ("apps", "v1", "daemonsets", "DaemonSet"),
            ("batch", "v1", "jobs", "Job"),
            ("batch", "v1", "cronjobs", "CronJob"),
            ("autoscaling", "v2", "horizontalpodautoscalers", "HorizontalPodAutoscaler"),
        )
        for group, version, plural, kind in queries:
            try:
                page = self.api.get(f"/apis/{group}/{version}/namespaces/{q(self.namespace)}/{plural}")
            except CutoverError as error:
                if _missing(error):
                    continue
                raise
            for item in page.get("items") or []:
                item["kind"] = kind
                found.append(item)
        return found

    def attachments(self):
        attachments = inventory_items(self.api, "/apis/storage.k8s.io/v1/volumeattachments")
        names = {self.request["source_pv"], self.request["destination_pv"]}
        found = []
        for item in attachments:
            pv_name = ((item.get("spec") or {}).get("source") or {}).get("persistentVolumeName")
            if pv_name in names:
                found.append({"pv": pv_name, "name": _meta(item).get("name")})
        return found

    def _classify_source(self, source, record):
        if source is None:
            return None, None
        uid = _meta(source)["uid"]
        record = record or {}
        if uid == self.request["source_uid"]:
            return source, None
        if record.get("rebuilt_uid") and uid == record["rebuilt_uid"]:
            if record.get("rebuilt_intent"):
                reasons = rebuild_mismatches(source, record["rebuilt_intent"], self.request["run_id"])
                if reasons:
                    raise CutoverError(reasons)
            return None, source
        if (_meta(source).get("annotations") or {}).get(REBUILD_MARK) == self.request["run_id"] and record.get("rebuilt_intent"):
            reasons = rebuild_mismatches(source, record["rebuilt_intent"], self.request["run_id"])
            if reasons:
                raise CutoverError(reasons)
            return None, source
        return source, None

    def observe(self):
        record = self.record()
        source = self.pvc(self.request["source"])
        destination = self.pvc(self.request["destination"])
        original, rebuilt = self._classify_source(source, record)
        return {
            "source_pvc": original,
            "destination_pvc": destination,
            "rebuilt_pvc": rebuilt,
            "source_pv": self.pv(self.request["source_pv"]),
            "destination_pv": self.pv(self.request["destination_pv"]),
            "pods": self.pods(),
            "workloads": self.workloads(),
            "attachments": self.attachments(),
            "record": record,
        }

    def record(self):
        obj = self._config(record_config_name(self.namespace, self.request["run_id"]))
        if obj is None:
            return None
        data = json.loads(obj["data"]["record"])
        object_uid = obj["metadata"]["uid"]
        if data.get("record_uid") and data["record_uid"] != object_uid:
            raise CutoverError(["cutover record was replaced"])
        if data.get("run_id") not in (None, self.request["run_id"]):
            raise CutoverError(["cutover record belongs to another run"])
        for field in ("source_uid", "destination_uid", "source_pv_uid", "destination_pv_uid", "source_handle", "destination_handle"):
            if data.get(field) and data[field] != self.request[field]:
                raise CutoverError([f"cutover record {field} does not match this run"])
        for field in ("source_driver", "destination_driver"):
            if data.get(field):
                self.request[field] = data[field]
        return data

    def save_record(self, record, refresh_locks=True):
        name = record_config_name(self.namespace, self.request["run_id"])
        record["run_id"] = self.request["run_id"]
        record["source_uid"] = self.request["source_uid"]
        record["destination_uid"] = self.request["destination_uid"]
        record["source_pv_uid"] = self.request["source_pv_uid"]
        record["destination_pv_uid"] = self.request["destination_pv_uid"]
        record["source_handle"] = self.request["source_handle"]
        record["destination_handle"] = self.request["destination_handle"]
        if refresh_locks and not record.get("lock_uids"):
            record["lock_uids"] = self._lock_uids()
        body = {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": name, "namespace": self.namespace, "labels": {RUN_LABEL: self.request["run_id"]}},
            "data": {"record": json.dumps(record)},
        }
        current = self._config(name)
        if current is None:
            record["record_generation"] = 1
            body["data"]["record"] = json.dumps(record)
            created = self.api.create(f"/api/v1/namespaces/{q(self.namespace)}/configmaps", body)
            record["record_uid"] = created["metadata"]["uid"]
            body["data"]["record"] = json.dumps(record)
            body["metadata"]["resourceVersion"] = created["metadata"]["resourceVersion"]
            self.api.replace(f"/api/v1/namespaces/{q(self.namespace)}/configmaps/{q(name)}", body)
            return
        if record.get("record_uid") and current["metadata"]["uid"] != record["record_uid"]:
            raise CutoverError(["cutover record was replaced"])
        existing = json.loads(current["data"]["record"])
        if existing.get("record_uid") and existing["record_uid"] != current["metadata"]["uid"]:
            raise CutoverError(["cutover record was replaced"])
        if existing.get("run_id") not in (None, self.request["run_id"]):
            raise CutoverError(["another cutover record exists for these volumes"])
        existing_gen = int(existing.get("record_generation") or 0)
        incoming_gen = record.get("record_generation")
        if incoming_gen is None and existing_gen > 0:
            raise CutoverError(["cutover record is newer than this execution; the stale run will not write"])
        if incoming_gen is not None and existing_gen != int(incoming_gen):
            raise CutoverError(["cutover record is newer than this execution; the stale run will not write"])
        record["record_generation"] = existing_gen + 1
        record["record_uid"] = current["metadata"]["uid"]
        body["data"]["record"] = json.dumps(record)
        body["metadata"]["resourceVersion"] = current["metadata"]["resourceVersion"]
        self.api.replace(f"/api/v1/namespaces/{q(self.namespace)}/configmaps/{q(name)}", body)

    def _lock_body(self, pv_uid, peer, role):
        name = lock_config_name(pv_uid)
        return {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": name, "namespace": self.namespace, "labels": {RUN_LABEL: self.request["run_id"]}},
            "data": {
                "run_id": self.request["run_id"], "pv_uid": pv_uid, "peer_pv_uid": peer, "role": role,
                "source_uid": self.request["source_uid"], "destination_uid": self.request["destination_uid"],
                "source_pv_uid": self.request["source_pv_uid"], "destination_pv_uid": self.request["destination_pv_uid"],
            },
        }

    def _lock_matches(self, obj, pv_uid, peer, role):
        data = obj.get("data") or {}
        expected = self._lock_body(pv_uid, peer, role)["data"]
        return all(data.get(key) == value for key, value in expected.items())

    def _acquire_lock(self, pv_uid, peer, role):
        body = self._lock_body(pv_uid, peer, role)
        try:
            created = self.api.create(f"/api/v1/namespaces/{q(self.namespace)}/configmaps", body)
            return created, True
        except CutoverError as error:
            if not _conflict(error):
                raise
        current = self._config(lock_config_name(pv_uid))
        if current is None or not self._lock_matches(current, pv_uid, peer, role):
            owner = ((current or {}).get("data") or {}).get("run_id")
            raise CutoverError([f"PV {pv_uid} is already locked by run {owner}"])
        return current, False

    def _lock_uids(self):
        found = {}
        for pv_uid in (self.request["source_pv_uid"], self.request["destination_pv_uid"]):
            current = self._config(lock_config_name(pv_uid))
            if current is None:
                raise CutoverError([f"lock for PV {pv_uid} disappeared"])
            data = current.get("data") or {}
            if data.get("run_id") != self.request["run_id"] or data.get("pv_uid") != pv_uid:
                raise CutoverError([f"lock for PV {pv_uid} is owned by {data.get('run_id')}"])
            found[pv_uid] = current["metadata"]["uid"]
        return found

    def _verify_pinned_locks(self):
        record = self.record()
        pinned = (record or {}).get("lock_uids") or {}
        if not pinned:
            return
        current = self._lock_uids()
        for pv_uid, uid in pinned.items():
            if current.get(pv_uid) != uid:
                raise CutoverError([f"lock for PV {pv_uid} was replaced"])

    # Both endpoints need protection. Another migration may have selected this run's
    # destination as its source even if the original source is uncontested.
    def _ensure_locks(self):
        if self.request["source_pv_uid"] == self.request["destination_pv_uid"]:
            raise CutoverError(["source and destination PV UIDs are not distinct"])
        pairs = (
            (self.request["source_pv_uid"], self.request["destination_pv_uid"], "source"),
            (self.request["destination_pv_uid"], self.request["source_pv_uid"], "destination"),
        )
        created = []
        try:
            for pv_uid, peer, role in pairs:
                obj, made = self._acquire_lock(pv_uid, peer, role)
                if made:
                    created.append(obj)
            self._verify_pinned_locks()
        except Exception:
            for obj in created:
                try:
                    name = _meta(obj)["name"]
                    self._delete_exact(
                        f"/api/v1/namespaces/{q(self.namespace)}/configmaps/{q(name)}",
                        obj, _meta(obj)["uid"], lambda name=name: self._config(name),
                    )
                except CutoverError:
                    pass
            raise

    def _release_locks(self):
        record = self.record()
        pinned = (record or {}).get("lock_uids") or {}
        held = []
        for pv_uid in (self.request["source_pv_uid"], self.request["destination_pv_uid"]):
            name = lock_config_name(pv_uid)
            current = self._config(name)
            if current is None:
                continue
            data = current.get("data") or {}
            if data.get("run_id") != self.request["run_id"] or data.get("pv_uid") != pv_uid:
                raise CutoverError([f"refusing to release a lock owned by {data.get('run_id')}"])
            if pinned.get(pv_uid) and pinned[pv_uid] != current["metadata"]["uid"]:
                raise CutoverError([f"lock for PV {pv_uid} was replaced; not releasing it"])
            held.append(current)
        if record is not None and record.get("lock_uids"):
            updated = dict(record)
            updated.pop("lock_uids", None)
            self.save_record(updated, refresh_locks=False)
        for current in held:
            name = _meta(current)["name"]
            self._delete_exact(
                f"/api/v1/namespaces/{q(self.namespace)}/configmaps/{q(name)}",
                current, current["metadata"]["uid"], lambda name=name: self._config(name),
            )

    def _remember_drivers(self, observed):
        record = dict(observed.get("record") or {})
        for label, pv in (("source", observed.get("source_pv")), ("destination", observed.get("destination_pv"))):
            if pv is None:
                raise CutoverError([f"{label} PV disappeared"])
            driver, handle = _pv_handle(pv)
            if record.get(f"{label}_driver") and record[f"{label}_driver"] != driver:
                raise CutoverError([f"{label} CSI driver changed"])
            if record.get(f"{label}_handle") and record[f"{label}_handle"] != handle:
                raise CutoverError([f"{label} CSI handle changed"])
            record[f"{label}_driver"] = driver
            record[f"{label}_handle"] = handle
            self.request[f"{label}_driver"] = driver
        if not record.get("phase"):
            record["phase"] = "pinned"
        self.save_record(record)
        return record

    def _expected_helper(self, record):
        return helper_pod(
            self.namespace, self.request["run_id"], self.request["source"], self.request["destination"],
            self.request["image"], self.request.get("supplemental_group"), record.get("helper_token"),
            record.get("copy_bytes"),
        )

    def _is_pinned_helper(self, pod, record):
        if not record or not record.get("helper_token"):
            return False
        if _owners(pod):
            return False
        if (_meta(pod).get("annotations") or {}).get(HELPER_TOKEN) != record["helper_token"]:
            return False
        if record.get("helper_uid") and _meta(pod).get("uid") != record["helper_uid"]:
            return False
        if helper_trust_reasons(pod):
            return False
        return helper_view(pod) == helper_view(self._expected_helper(record))

    def _retire_pinned_helper(self):
        record = self.record() or {}
        if not record.get("verified_sha256"):
            return
        name = helper_pod_name(self.namespace, self.request["run_id"])
        existing = self._pod(name)
        if existing is None:
            return
        if not self._is_pinned_helper(existing, record):
            detail = "; ".join(helper_trust_reasons(existing)) or "token, spec, or ownership does not match"
            raise CutoverError([f"helper pod was not trusted ({detail}); it was not deleted"])
        pod_path = f"/api/v1/namespaces/{q(self.namespace)}/pods/{q(name)}"
        self._delete_exact(pod_path, existing, _meta(existing)["uid"], lambda: self._pod(name))
        deadline = time.monotonic() + 90
        delays = poll_delays()
        while time.monotonic() < deadline:
            current = self._pod(name)
            if current is None:
                return
            if _meta(current).get("uid") != record.get("helper_uid", _meta(existing)["uid"]):
                raise CutoverError(["helper name was recreated during cleanup; the new pod was not deleted"])
            self.sleep(next(delays))
        raise CutoverError(["helper pod did not finish terminating; attachments were not forced"])

    def _recheck(self, expected_claims, cleanup_helper=False):
        if cleanup_helper:
            self._retire_pinned_helper()
        record = self.record() or {}
        deadline = time.monotonic() + self.detach_wait
        delays = poll_delays()
        while True:
            pods = [pod for pod in self.pods() if not self._is_pinned_helper(pod, record)]
            reasons = pre_delete_guard(
                self.pv(self.request["source_pv"]), self.pv(self.request["destination_pv"]), self.request,
                pods, self.workloads(), self.attachments(), expected_claims,
            )
            if not reasons:
                self._verify_pinned_locks()
                return
            if len(reasons) == 1 and "still attached" in reasons[0] and time.monotonic() < deadline:
                self.sleep(next(delays))
                continue
            raise CutoverError(reasons)

    def _guard_complete(self):
        observed = self.observe()
        action, reasons = next_action(observed, self.request)
        if action != "complete":
            raise CutoverError(reasons or [f"cutover is {action}, not complete"])
        expected = (observed.get("record") or {}).get("pv_metadata_digest")
        drivers = observed_drivers(observed["source_pv"], observed["destination_pv"])
        if expected and pv_metadata_digest(observed["destination_pv"], drivers) != expected:
            raise CutoverError(["destination PV labels or annotations differ from the saved source"])
        reasons = completion_blockers(
            observed.get("source_pv"), observed.get("destination_pv"), observed.get("rebuilt_pvc"),
            self.request, observed.get("record"), observed.get("pods") or [], self.workloads(), self.attachments(),
        )
        if reasons:
            raise CutoverError(reasons)
        self._verify_pinned_locks()
        return observed

    def _refuse_prehash_run(self):
        """Do not resume or overlap a run whose locks used truncated names."""
        reasons = []
        old_record = legacy_record_config_name(self.request["run_id"])
        if old_record != record_config_name(self.namespace, self.request["run_id"]) and self._config(old_record):
            reasons.append(
                f"pre-hash record {old_record} exists for this run; this revision will not resume it. "
                "Finish that run with the previous revision or delete its record and locks, then choose a new run id."
            )
        for pv_uid in (self.request["source_pv_uid"], self.request["destination_pv_uid"]):
            old_lock = legacy_lock_config_name(pv_uid)
            if old_lock != lock_config_name(pv_uid) and self._config(old_lock):
                reasons.append(
                    f"pre-hash lock {old_lock} still exists for PV {pv_uid}; remove it manually before a hashed run uses this volume."
                )
        if reasons:
            raise CutoverError(reasons)

    def execute(self, preview=False):
        if not preview:
            self._refuse_prehash_run()
            self._ensure_locks()
        observed = self.observe()
        if not preview and observed.get("rebuilt_pvc") and not (observed.get("record") or {}).get("rebuilt_uid"):
            record = dict(observed["record"])
            record["rebuilt_uid"] = _meta(observed["rebuilt_pvc"])["uid"]
            record["phase"] = "rebuilt-created"
            self.save_record(record)
            observed = self.observe()
        action, reasons = next_action(observed, self.request)
        if preview:
            return {"action": action, "reasons": reasons, "source_pv": _meta(observed["source_pv"] or {})["name"] if observed.get("source_pv") else None, "destination_pv": _meta(observed["destination_pv"] or {})["name"] if observed.get("destination_pv") else None}
        if action == "refuse":
            if not (observed.get("record") or {}).get("verified_sha256"):
                try:
                    self._release_locks()
                except CutoverError as release_error:
                    raise CutoverError(list(reasons) + release_error.reasons) from release_error
            raise CutoverError(reasons)
        self._remember_drivers(observed)
        observed = self.observe()
        if action == "complete":
            fresh = self._guard_complete()
            record = dict(fresh.get("record") or {})
            if record.get("phase") != "complete":
                record["phase"] = "complete"
                self.save_record(record)
            self._release_locks()
            body = {"action": "complete", "verified_sha256": record.get("verified_sha256"), "bytes": record.get("bytes")}
            claim = ui_progress(record.get("progress"), self.namespace, self.request["source"])
            if claim:
                body["progress"] = {"operation": "raw-block copy", "status": "Complete" if claim["phase"] == "Verified" else "Running", "claims": [claim]}
            return body
        if action == "set_retain":
            self._set_retain(observed["source_pv"])
            self._set_retain(observed["destination_pv"])
            return self.execute()
        if action == "copy":
            self._copy(observed)
            return self.execute()
        if action == "delete_source":
            self._recheck({"source": self.request["source_uid"], "destination": self.request["destination_uid"]}, cleanup_helper=True)
            self._delete_pvc(self.request["source"], self.request["source_uid"], source_record=observed["record"])
            return self.execute()
        if action == "create_rebuilt":
            self._recheck({"source": self.request["source_uid"], "destination": self.request["destination_uid"]}, cleanup_helper=True)
            intent = rebuilt_claim(
                observed["record"]["source_snapshot"], observed["destination_pv"], self.namespace,
                self.request["run_id"], source_driver=observed["record"].get("source_driver"),
            )
            record = dict(observed["record"])
            record["rebuilt_intent"] = intent
            record["phase"] = "creating-rebuilt"
            self.save_record(record)
            try:
                created = self.api.create(f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims", intent)
            except CutoverError as error:
                if not _conflict(error):
                    raise
                current = self.pvc(self.request["source"])
                reasons = rebuild_mismatches(current, intent, self.request["run_id"])
                if reasons:
                    raise CutoverError(["rebuilt claim name is already held; the existing object was not replaced"]) from error
                created = current
            record = dict(self.record() or record)
            record["rebuilt_uid"] = created["metadata"]["uid"]
            record["rebuilt_intent"] = intent
            record["phase"] = "rebuilt-created"
            self.save_record(record)
            return self.execute()
        if action == "delete_temp":
            self._recheck({"source": self.request["source_uid"], "destination": self.request["destination_uid"]}, cleanup_helper=True)
            self._delete_pvc(self.request["destination"], self.request["destination_uid"])
            return self.execute()
        if action == "reserve_rebuilt":
            self._recheck({"source": self.request["source_uid"], "destination": self.request["destination_uid"]})
            self._reserve(observed["destination_pv"], observed["rebuilt_pvc"])
            return self.execute()
        if action == "wait_bound":
            deadline = time.monotonic() + 40
            delays = poll_delays()
            while time.monotonic() < deadline:
                observed = self.observe()
                action, reasons = next_action(observed, self.request)
                if action == "complete":
                    return self.execute()
                if action != "wait_bound":
                    raise CutoverError(reasons or [f"bind wait moved to {action}"])
                self.sleep(next(delays))
            raise CutoverError(["rebuilt claim did not bind; reservation was not cleared"])
        raise CutoverError([f"unhandled action {action}"])

    def _set_retain(self, pv):
        if not self.request.get("allow_set_retain"):
            raise CutoverError(["reclaim policy is not Retain"])
        current = self.pv(_meta(pv)["name"])
        if current is None or current["metadata"]["uid"] != pv["metadata"]["uid"] or _pv_handle(current) != _pv_handle(pv):
            raise CutoverError(["PV identity changed before Retain update"])
        current["spec"]["persistentVolumeReclaimPolicy"] = "Retain"
        try:
            self.api.replace(f"/api/v1/persistentvolumes/{q(_meta(pv)['name'])}", current)
        except CutoverError as error:
            if _conflict(error):
                raise CutoverError(["Retain update conflicted; not retrying"]) from error
            raise
        confirmed = self.pv(_meta(pv)["name"])
        if confirmed is None or confirmed["spec"].get("persistentVolumeReclaimPolicy") != "Retain" or _pv_handle(confirmed) != _pv_handle(pv):
            raise CutoverError(["Retain confirmation failed"])

    def _copy(self, observed):
        self._recheck({"source": self.request["source_uid"], "destination": self.request["destination_uid"]})
        record = dict(self.record() or observed.get("record") or {})
        record["source_snapshot"] = record.get("source_snapshot") or observed["source_pvc"]
        drivers = observed_drivers(observed["source_pv"], observed["destination_pv"])
        handoff_pv_metadata(observed["source_pv"], observed["destination_pv"])
        record.setdefault("pv_metadata_digest", pv_metadata_digest(observed["source_pv"], drivers))
        record["source_driver"] = _pv_handle(observed["source_pv"])[0]
        record["destination_driver"] = _pv_handle(observed["destination_pv"])[0]
        capacity = bound_block_bytes(observed["source_pvc"], observed["source_pv"])
        if capacity != bound_block_bytes(observed["destination_pvc"], observed["destination_pv"]):
            raise CutoverError(["source and destination capacity differ"])
        if record.get("verified_sha256") and record.get("copy_bytes") != capacity:
            raise CutoverError(["recorded copy length differs from bound device capacity"])
        record["copy_bytes"] = capacity
        record["helper_token"] = record.get("helper_token") or uuid.uuid4().hex
        record["phase"] = record.get("phase") if record.get("verified_sha256") else "copying"
        self.save_record(record)
        pod = self._expected_helper(record)
        name = pod["metadata"]["name"]
        pod_path = f"/api/v1/namespaces/{q(self.namespace)}/pods/{q(name)}"
        existing = self._pod(name)
        if existing is not None:
            if not self._is_pinned_helper(existing, record):
                detail = "; ".join(helper_trust_reasons(existing)) or "token, spec, or ownership does not match"
                raise CutoverError([f"preexisting helper pod was not trusted ({detail}); it was not deleted"])
            if not record.get("helper_uid"):
                record["helper_uid"] = _meta(existing)["uid"]
                self.save_record(record)
            if existing.get("status", {}).get("phase") == "Failed":
                self._delete_exact(pod_path, existing, record["helper_uid"], lambda: self._pod(name))
                existing = None
        if existing is None:
            created = self.api.create(f"/api/v1/namespaces/{q(self.namespace)}/pods", pod)
            record["helper_uid"] = created["metadata"]["uid"]
            self.save_record(record)
            try:
                review_and_release(self.api, self.namespace, pod, record.get("helper_uid"))
            except MountGateRefusal as error:
                raise CutoverError(error.reasons) from error
        deadline = time.monotonic() + 240
        phase = ""
        current = None
        delays = poll_delays()
        while time.monotonic() < deadline:
            current = self._pod(name)
            if current is None or _meta(current).get("uid") != record.get("helper_uid"):
                raise CutoverError(["helper pod disappeared or was replaced before a result was accepted"])
            phase = current.get("status", {}).get("phase", "")
            if phase in {"Succeeded", "Failed"}:
                break
            self.sleep(next(delays))
        if phase != "Succeeded":
            raise CutoverError([f"helper finished {phase or 'without success'}; no claims were deleted"])
        log = self.api.get(pod_path + "/log")
        confirmed = self._pod(name)
        if confirmed is None or _meta(confirmed).get("uid") != record.get("helper_uid"):
            raise CutoverError(["helper pod was replaced while reading its result"])
        text = log if isinstance(log, str) else log.get("log") or json.dumps(log)
        report, progress = parse_helper_log(text)
        reasons = accept_helper_report(report, record["copy_bytes"])
        if reasons:
            raise CutoverError(reasons)
        if progress:
            progress.setdefault("claim", self.request["source"])
            progress.setdefault("namespace", self.namespace)
            record["progress"] = progress
        record["verified_sha256"] = report["source_sha256"]
        record["bytes"] = report["source_size"]
        record["phase"] = "copied"
        self.save_record(record)
        self._delete_exact(pod_path, confirmed, record["helper_uid"], lambda: self._pod(name))
        deadline = time.monotonic() + 90
        delays = poll_delays()
        while time.monotonic() < deadline:
            current = self._pod(name)
            if current is None:
                return
            if _meta(current).get("uid") != record["helper_uid"]:
                raise CutoverError(["helper name was recreated during cleanup; the new pod was not deleted"])
            self.sleep(next(delays))
        raise CutoverError(["helper pod did not finish terminating; attachments were not forced"])

    # A missing original and a new object at the original name are different recovery
    # states. Never retry a delete by name alone.
    def _delete_exact(self, path, obj, expected_uid, reread):
        uid = _meta(obj).get("uid")
        resource_version = _meta(obj).get("resourceVersion")
        if not uid or not resource_version:
            raise CutoverError(["refusing to delete without uid and resourceVersion"])
        if expected_uid and uid != expected_uid:
            raise CutoverError(["refusing to delete an object whose UID changed"])
        body = delete_options(uid, resource_version)
        try:
            self.api.delete(path, body)
        except CutoverError as error:
            if not _conflict(error):
                raise
            current = reread()
            if current is None:
                raise CutoverError(["delete conflicted and the object disappeared; not retrying"]) from error
            if _meta(current).get("uid") != uid:
                raise CutoverError([f"delete conflicted because the object was replaced by {_meta(current).get('uid')}; not retrying"]) from error
            raise CutoverError(["delete conflicted because resourceVersion changed; not retrying"]) from error

    def _delete_pvc(self, name, uid, *, source_record=None):
        current = self.pvc(name)
        if current is None:
            return
        if _meta(current)["uid"] != uid:
            raise CutoverError([f"refusing to delete {name}; its UID changed"])
        from .inventory import CLONING_FINALIZER, pending_clones, replacement_risk
        if CLONING_FINALIZER in (_meta(current).get("finalizers") or ()):
            claims = self.api.get(f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims")["items"]
            if name in pending_clones(claims):
                raise CutoverError([f"{name} still has a pending PVC clone"])
        risk = replacement_risk(_meta(current))
        if risk:
            raise CutoverError([risk])
        if source_record is not None:
            check_source_metadata(
                current, source_record.get("source_snapshot"), self.pv(self.request["source_pv"]),
                self.pv(self.request["destination_pv"]), source_record.get("pv_metadata_digest"),
            )
        path = f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims/{q(name)}"
        self._delete_exact(path, current, uid, lambda: self.pvc(name))
        deadline = time.monotonic() + 120
        delays = poll_delays()
        while time.monotonic() < deadline:
            found = self.pvc(name)
            if found is None:
                return
            if _meta(found)["uid"] != uid:
                raise CutoverError([f"{name} was replaced by {_meta(found)['uid']}; the incumbent was not deleted"])
            self.sleep(next(delays))
        raise CutoverError([f"{name} was not removed; finalizers were not cleared"])

    def _reserve(self, pv, rebuilt):
        current = self.pv(_meta(pv)["name"])
        if current is None or current["metadata"]["uid"] != pv["metadata"]["uid"] or _pv_handle(current) != _pv_handle(pv):
            raise CutoverError(["destination PV changed before reservation"])
        claim = (current.get("spec") or {}).get("claimRef") or {}
        if not claim.get("uid"):
            raise CutoverError(["destination PV claimRef was cleared"])
        if claim.get("uid") not in {self.request["destination_uid"], _meta(rebuilt)["uid"]}:
            raise CutoverError(["destination reservation is not the expected claim"])
        updated = with_claim_ref(current, rebuilt, self.pv(self.request["source_pv"]))
        try:
            self.api.replace(f"/api/v1/persistentvolumes/{q(_meta(pv)['name'])}", updated)
        except CutoverError as error:
            if _conflict(error):
                raise CutoverError(["destination reservation update conflicted; not retrying"]) from error
            raise


def command_request(args):
    return {
        "namespace": args.namespace, "source": args.source, "destination": args.destination,
        "source_uid": args.source_uid, "destination_uid": args.destination_uid,
        "source_pv_uid": args.source_pv_uid, "destination_pv_uid": args.destination_pv_uid,
        "source_pv": args.source_pv, "destination_pv": args.destination_pv,
        "source_handle": args.source_handle, "destination_handle": args.destination_handle,
        "run_id": args.run_id or uuid.uuid4().hex, "confirm_overwrite_destination": args.confirm_overwrite_destination,
        "allow_set_retain": args.allow_set_retain, "image": args.image, "supplemental_group": args.supplemental_group,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m k8ator.block_cutover")
    commands = parser.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--namespace", required=True)
    common.add_argument("--source", required=True)
    common.add_argument("--destination", required=True)
    common.add_argument("--source-uid", required=True)
    common.add_argument("--destination-uid", required=True)
    common.add_argument("--source-pv", required=True)
    common.add_argument("--destination-pv", required=True)
    common.add_argument("--source-pv-uid", required=True)
    common.add_argument("--destination-pv-uid", required=True)
    common.add_argument("--source-handle", required=True)
    common.add_argument("--destination-handle", required=True)
    common.add_argument("--run-id")
    common.add_argument("--image", default="k8ator:block-cutover")
    common.add_argument("--supplemental-group", type=int)
    common.add_argument("--allow-set-retain", action="store_true")
    preview = commands.add_parser("preview", parents=[common])
    execute = commands.add_parser("execute", parents=[common])
    execute.add_argument("--confirm-overwrite-destination", action="store_true")
    preview.set_defaults(confirm_overwrite_destination=False)
    render = commands.add_parser("render", parents=[common])
    render.add_argument("--confirm-overwrite-destination", action="store_true")
    render.set_defaults(confirm_overwrite_destination=False)
    helper = commands.add_parser("helper")
    helper.add_argument("--source", required=True)
    helper.add_argument("--dest", required=True)
    helper.add_argument("--bytes", required=True, type=int)
    args = parser.parse_args(argv)
    if args.command == "helper":
        helper_main(args.source, args.dest, args.bytes)
        return 0
    request = command_request(args)
    if args.command == "render":
        print(dump_documents(render_bundle(request)), end="")
        return 0
    if args.command == "execute" and not in_cluster_execution():
        raise CutoverError(["execute runs only inside the rendered Job; host kubectl is limited to preview and applying rendered manifests"])
    result = Engine(kubernetes_client(), request).execute(preview=args.command == "preview")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CutoverError as error:
        print(json.dumps({"refused": error.reasons}, indent=2), file=sys.stderr)
        sys.exit(2)

# Filesystem gate helpers. They do not replace the raw-block copy above.
def observed_drivers(*objects):
    """CSI driver strings present on these objects. The strings are data, not a vendor list."""
    found = []
    for obj in objects:
        driver = (((obj or {}).get("spec") or {}).get("csi") or {}).get("driver")
        if isinstance(driver, str) and driver and "/" not in driver and driver not in found:
            found.append(driver)
    return tuple(found)


def claim_class_from_pv(pv):
    """Class string for a prebound claim. Absent or empty stays empty so a default class is not injected.

    This does not read a StorageClass object. An explicit non-empty name is copied even if that object is gone.
    """
    spec = (pv or {}).get("spec") or {}
    if "storageClassName" not in spec or spec.get("storageClassName") is None:
        return ""
    return str(spec.get("storageClassName"))


def csi_identity(pv):
    """None when spec.csi is absent. Incomplete when the block is present but not usable."""
    spec = (pv or {}).get("spec") or {}
    if "csi" not in spec:
        return None
    csi = spec.get("csi") or {}
    driver, handle = csi.get("driver"), csi.get("volumeHandle")
    if not isinstance(driver, str) or not driver or not isinstance(handle, str) or not handle:
        return ("incomplete", driver, handle)
    return ("csi", driver, handle)


def volume_attached(items, names):
    """True only when a VolumeAttachment for one of these PVs reports attached.

    An empty list is not an attachment. attachRequired=false creates no object.
    A listed object with no status is still treated as attached.
    """
    wanted = {name for name in names or [] if name}
    for item in items or []:
        source = ((item.get("spec") or {}).get("source") or {}).get("persistentVolumeName")
        if source in wanted and ((item.get("status") or {}).get("attached", True)):
            return True
    return False


STARTUP_SECONDS = 240


STALL_SECONDS = 240


_PROGRESS = {"last": None, "at": None, "pending": None}


PROGRESS_INTERVAL = 1.0


LOG_TAIL_LINES = 8


LOG_POLL_BYTES = 4096


LOG_RESULT_BYTES = 65536


def helper_log_path(path, *, tail_lines=LOG_TAIL_LINES, limit_bytes=LOG_POLL_BYTES):
    """Ask the apiserver for a bounded tail. Callers do not GET the whole log."""
    if "?" in str(path):
        raise ValueError("log path already has a query")
    return f"{path}?tailLines={int(tail_lines)}&limitBytes={int(limit_bytes)}"


def emit_copy_progress(copied, total=None, phase="copy", now=None, state=None, force=False):
    """Keep one current sample. Phase changes and file counts do not each print a line."""
    state = _PROGRESS if state is None else state
    sample = {"progress": phase, "phase": phase, "copied": int(copied)}
    if total is not None:
        sample["total"] = int(total)
    stamp = time.monotonic() if now is None else now
    state["pending"] = sample
    due = state.get("at") is None or stamp - state["at"] >= PROGRESS_INTERVAL
    if not force and not due:
        return False
    print(json.dumps(sample), flush=True)
    state["last"] = sample
    state["at"] = stamp
    state["pending"] = None
    return True


def flush_copy_progress(state=None, now=None):
    """Print the newest queued sample once. A directory of tiny files stays one line."""
    state = _PROGRESS if state is None else state
    pending = state.get("pending")
    if not pending or pending == state.get("last"):
        return False
    return emit_copy_progress(pending["copied"], pending.get("total"), pending.get("phase") or "copy", now=now, state=state, force=True)


def helper_wait_state(pod, log_text, max_lines=LOG_TAIL_LINES):
    """done, progress, running, or startup. Only the bounded tail is parsed."""
    phase = ((pod or {}).get("status") or {}).get("phase") or ""
    if phase in {"Succeeded", "Failed"}:
        return "done", phase
    marker = None
    lines = str(log_text or "").splitlines()
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
    for line in lines:
        try:
            body = json.loads(line)
        except json.JSONDecodeError:
            continue
        copied = body.get("copied") if isinstance(body, dict) else None
        if isinstance(body, dict) and isinstance(copied, int) and not isinstance(copied, bool):
            marker = (body.get("phase") or body.get("progress") or "copy", copied)
    if marker is not None:
        return "progress", marker
    statuses = ((pod or {}).get("status") or {}).get("containerStatuses") or []
    state = (statuses[0].get("state") if statuses else {}) or {}
    running = state.get("running") or {}
    if running:
        return "running", running.get("startedAt") or ""
    return "startup", phase


def consider_helper(kind, marker, now, startup_at, evidence_at, previous):
    """Wait decision. Startup and stall are 240s. Elapsed copy time is not a failure."""
    if kind == "done":
        return "done", evidence_at, previous
    if kind == "startup":
        if now - startup_at >= STARTUP_SECONDS:
            return "startup-timeout", evidence_at, previous
        return "wait", evidence_at, previous
    if marker != previous:
        return "wait", now, marker
    if now - evidence_at >= STALL_SECONDS:
        return "stall-timeout", evidence_at, previous
    return "wait", evidence_at, previous


def helper_delete_uid(stored_uid, fetched):
    """Delete only the helper UID that was created or adopted. A later same-name pod is refused."""
    uid = _meta(fetched or {}).get("uid")
    if not stored_uid or fetched is None or uid != stored_uid:
        raise CutoverError(["helper UID changed; refusing to delete a different pod"])
    return uid
