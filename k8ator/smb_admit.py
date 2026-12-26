"""Admit a mounted PVC stage. Native SMB is optional and not inferred from CSI.

The request names two claims. Admission proves they are bound and mounts those
claims. It does not require a CSI driver, volumeAttributes, or a parsed
volumeHandle, and it does not mount a provisioner or controller Secret.
An optional data credential is used only when a same-namespace Secret is
explicitly bound to both proven volumes. Without that binding, native SMB
metadata is reported inaccessible. The stage is never promotable.
"""
from __future__ import annotations

import hashlib
import re
import time
from urllib.parse import quote

from .image_pull import worker_spec
from .cutover_api import CutoverAdmissionError, _namespace_uid, _reject_shape, _token

REQUEST_KEYS = {"namespace", "runId", "sourceClaim", "destinationClaim"}
FORBIDDEN = {
    "image", "imagePullPolicy", "imagePullSecrets", "command", "args", "podSpec", "spec", "volumeMounts",
    "volumes", "host", "hostname", "server", "path", "share", "subDir", "subdir",
    "password", "secret", "secretName", "secretNamespace", "username", "domain", "env",
    "source", "target", "volumeHandle", "driver", "clusterUid", "lease",
}
LABEL = re.compile(r"^[a-z0-9](?:[-a-z0-9]{0,38}[a-z0-9])?$")
FIXED_COMMAND = ["python3", "-m", "k8ator.smb_warm_worker"]
FIXED_ARGS = ["stage"]
DATA_SECRET = "k8ator-smb-data"
BINDING_NAMESPACE = "k8ator.example/namespace"
BINDING_SOURCE = "k8ator.example/source-volume"
BINDING_DEST = "k8ator.example/destination-volume"


def _names(payload):
    if type(payload) is not dict:
        raise CutoverAdmissionError("Plan body must be a JSON object", code="invalid-request")
    extra = set(payload) - REQUEST_KEYS
    forbidden = extra & FORBIDDEN
    if forbidden:
        raise CutoverAdmissionError("Client-provided " + ", ".join(sorted(forbidden)) + " is not accepted", code="client-field")
    if extra:
        raise CutoverAdmissionError("Unexpected plan field: " + ", ".join(sorted(map(str, extra))), code="invalid-request")
    _reject_shape(payload)
    for field in ("namespace", "runId", "sourceClaim", "destinationClaim"):
        if not isinstance(payload.get(field), str) or not LABEL.fullmatch(payload[field]):
            raise CutoverAdmissionError(f"{field} must be a lowercase DNS label", code="invalid-request")
    if payload["sourceClaim"] == payload["destinationClaim"]:
        raise CutoverAdmissionError("Source and destination claims must differ", code="same-volume")
    return payload["namespace"], payload["runId"]


def _object(body):
    if not isinstance(body, dict) or body.get("code") in {404, 403, 401}:
        return None
    if body.get("kind") not in {"PersistentVolumeClaim", "PersistentVolume", "Secret"}:
        return None
    return body


def _volume_view(pv: dict) -> dict:
    """Record the binding proof. Do not interpret driver-specific parameters."""
    spec = pv.get("spec") or {}
    csi = spec.get("csi") if isinstance(spec.get("csi"), dict) else None
    if csi is not None:
        handle = csi.get("volumeHandle") or ""
        ref = csi.get("nodeStageSecretRef") if isinstance(csi.get("nodeStageSecretRef"), dict) else {}
        return {
            "driver": csi.get("driver") or "unspecified",
            "handle": "absent" if handle == "" else "opaque",
            "attributes": bool(csi.get("volumeAttributes")),
            "provisionerSecret": ref.get("name") or "",
            "provisionerSecretNamespace": ref.get("namespace") or "",
        }
    kind = next((key for key in ("nfs", "hostPath", "local", "iscsi", "fc") if key in spec), "other")
    return {
        "driver": kind,
        "handle": "absent",
        "attributes": False,
        "provisionerSecret": "",
        "provisionerSecretNamespace": "",
    }


def _claim(kube, token, namespace, name):
    found = kube("GET", f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims/{quote(name)}", None, token)
    claim = _object(found)
    if claim is None or claim.get("kind") != "PersistentVolumeClaim":
        raise CutoverAdmissionError(f"Claim {name} is not visible to the caller", status=403, code="forbidden")
    volume = (claim.get("spec") or {}).get("volumeName") or ""
    if not volume:
        raise CutoverAdmissionError(f"Claim {name} is not bound", code="missing-evidence")
    pv = _object(kube("GET", "/api/v1/persistentvolumes/" + quote(volume), None, token))
    if pv is None or pv.get("kind") != "PersistentVolume":
        raise CutoverAdmissionError(f"Bound volume for {name} is not visible", status=403, code="forbidden")
    view = _volume_view(pv)
    pv_uid = (pv.get("metadata") or {}).get("uid") or ""
    pvc_uid = (claim.get("metadata") or {}).get("uid") or ""
    if not pv_uid or not pvc_uid:
        raise CutoverAdmissionError(f"Bound volume for {name} has no uid", code="missing-evidence")
    return {
        "claim": name,
        "pvcUid": pvc_uid,
        "pv": volume,
        "pvUid": pv_uid,
        "driver": view["driver"],
        "handle": view["handle"],
        "attributes": view["attributes"],
        "provisionerSecret": view["provisionerSecret"],
        "provisionerSecretNamespace": view["provisionerSecretNamespace"],
    }


# Controller and node publish Secrets belong to CSI. A data worker may use only the
# explicitly designated application-side credential.
def _scoped_credential(kube, token, namespace, source_pv, dest_pv, provisioner_names):
    """Read one same-namespace binding. Never follow a controller Secret ref."""
    found = kube("GET", f"/api/v1/namespaces/{quote(namespace)}/secrets/{DATA_SECRET}", None, token)
    secret = _object(found)
    if secret is None or secret.get("kind") != "Secret":
        return {"state": "absent", "mounted": False}
    meta = secret.get("metadata") or {}
    if meta.get("namespace") not in (None, namespace) or meta.get("name") != DATA_SECRET:
        return {"state": "rejected", "reason": "cross-namespace", "mounted": False}
    if meta.get("name") in provisioner_names:
        return {"state": "rejected", "reason": "provisioner-credential", "mounted": False}
    ann = meta.get("annotations") or {}
    if ann.get(BINDING_NAMESPACE) != namespace or ann.get(BINDING_SOURCE) != source_pv or ann.get(BINDING_DEST) != dest_pv:
        return {"state": "rejected", "reason": "volume-binding", "mounted": False}
    return {"state": "bound", "name": DATA_SECRET, "namespace": namespace, "mounted": True}


def _ledger_name(source_pv_uid, dest_pv_uid):
    digest = hashlib.sha256(f"{source_pv_uid}:{dest_pv_uid}".encode()).hexdigest()[:12]
    return "smb-ledger-" + digest


def _ensure_ledger(kube, token, namespace, source_pv_uid, dest_pv_uid, index_bytes=None, state_class=""):
    """One resume volume for this pair. The browser does not name it."""
    from .quantity import quantity_bytes
    reservation = max(64 * 1024**2, 4 * index_bytes) if index_bytes is not None else None
    name = _ledger_name(source_pv_uid, dest_pv_uid)
    found = kube("GET", f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims/{quote(name)}", None, token)
    claim = found if isinstance(found, dict) and found.get("kind") == "PersistentVolumeClaim" else None
    if claim is None:
        body = {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": name, "namespace": namespace, "labels": {"app.kubernetes.io/name": "k8ator-smb-ledger"}},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "resources": {"requests": {"storage": str(reservation) if reservation else "64Mi"}},
            },
        }
        if state_class:
            body["spec"]["storageClassName"] = state_class
        created = kube("POST", f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims", body, token)
        if not isinstance(created, dict) or created.get("kind") != "PersistentVolumeClaim":
            raise CutoverAdmissionError("The resume ledger was not created", status=502, code="api")
        claim = created
    for _ in range(40):
        volume = (claim.get("spec") or {}).get("volumeName") or ""
        phase = (claim.get("status") or {}).get("phase")
        if volume and phase == "Bound":
            if reservation:
                capacity = (claim.get("status", {}).get("capacity") or {}).get("storage")
                if not capacity or quantity_bytes(capacity) < reservation:
                    raise CutoverAdmissionError("The bound resume ledger is too small for the configured SMB indexes", code="missing-evidence")
            return name
        time.sleep(3)
        found = kube("GET", f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims/{quote(name)}", None, token)
        if isinstance(found, dict) and found.get("kind") == "PersistentVolumeClaim":
            claim = found
    raise CutoverAdmissionError("The resume ledger is not bound", code="missing-evidence")


def _acquire_lease(kube, token, namespace, run_id):
    name = "k8ator-smb-" + run_id
    holder = "smb-warm-" + run_id
    path = f"/apis/coordination.k8s.io/v1/namespaces/{quote(namespace)}/leases"
    body = {
        "apiVersion": "coordination.k8s.io/v1",
        "kind": "Lease",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"holderIdentity": holder, "leaseDurationSeconds": 180},
    }
    created = kube("POST", path, body, token)
    if isinstance(created, dict) and created.get("code") == 409:
        current = kube("GET", path + "/" + quote(name), None, token)
        if not isinstance(current, dict) or current.get("kind") != "Lease":
            raise CutoverAdmissionError("The stage lease is not visible", status=403, code="missing-evidence")
        holder_now = (current.get("spec") or {}).get("holderIdentity") or ""
        if holder_now not in {"", holder}:
            raise CutoverAdmissionError("The stage lease is held", status=409, code="lease-held")
        current.setdefault("spec", {})["holderIdentity"] = holder
        current["spec"]["leaseDurationSeconds"] = 180
        created = kube("PUT", path + "/" + quote(name), current, token)
    if not isinstance(created, dict) or created.get("kind") != "Lease":
        raise CutoverAdmissionError("The stage lease was not acquired", status=502, code="api")
    uid = (created.get("metadata") or {}).get("uid") or ""
    if not uid:
        raise CutoverAdmissionError("The stage lease has no uid", code="missing-evidence")
    return name, uid


def render_job(namespace, run_id, source, target, image, node, credential, proof, ledger, index_bytes=None):
    """Mount the claims and the resume ledger. A provisioner Secret is never mounted."""
    name = "smb-warm-" + run_id
    env = [
        {"name": key, "value": value}
        for key, value in (
            ("K8ATOR_NAMESPACE", namespace),
            ("K8ATOR_RUN_ID", run_id),
            ("K8ATOR_SOURCE_CLAIM", source["claim"]),
            ("K8ATOR_SOURCE_PV", source["pv"]),
            ("K8ATOR_SOURCE_PVC_UID", source["pvcUid"]),
            ("K8ATOR_SOURCE_PV_UID", source["pvUid"]),
            ("K8ATOR_DEST_CLAIM", target["claim"]),
            ("K8ATOR_DEST_PV", target["pv"]),
            ("K8ATOR_DEST_PVC_UID", target["pvcUid"]),
            ("K8ATOR_DEST_PV_UID", target["pvUid"]),
            ("K8ATOR_CLUSTER_UID", proof["clusterUid"]),
            ("K8ATOR_NAMESPACE_UID", proof["namespaceUid"]),
            ("K8ATOR_LEASE_UID", proof["leaseUid"]),
            ("K8ATOR_BASELINE", "mounted-pvc"),
        )
    ]
    if index_bytes is not None:
        env.append({"name": "K8ATOR_SCAN_SCRATCH_BYTES", "value": str(index_bytes)})
    mounts = [
        {"name": "source", "mountPath": "/volumes/source", "readOnly": True},
        {"name": "target", "mountPath": "/volumes/target"},
        {"name": "ledger", "mountPath": "/var/k8ator-state"},
    ]
    volumes = [
        {"name": "source", "persistentVolumeClaim": {"claimName": source["claim"], "readOnly": True}},
        {"name": "target", "persistentVolumeClaim": {"claimName": target["claim"]}},
        {"name": "ledger", "persistentVolumeClaim": {"claimName": ledger}},
    ]
    if credential.get("mounted"):
        env.append({"name": "K8ATOR_DATA_SECRET", "value": DATA_SECRET})
        mounts.append({"name": "accounts", "mountPath": "/secrets", "readOnly": True})
        volumes.append({"name": "accounts", "secret": {"secretName": DATA_SECRET}})
    prepare = "from k8ator.smb_warm_worker import prepare_state; prepare_state(initializer=True)"
    pod = worker_spec({
        "restartPolicy": "Never",
        "automountServiceAccountToken": False,
        "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
        "initContainers": [{
            "name": "state",
            "image": image,
            "imagePullPolicy": "IfNotPresent",
            "command": ["python3", "-c", prepare],
            "volumeMounts": [{"name": "ledger", "mountPath": "/var/k8ator-state"}],
            "securityContext": {
                "runAsUser": 0,
                "allowPrivilegeEscalation": False,
                "capabilities": {"drop": ["ALL"], "add": ["CHOWN"]},
            },
        }],
        "containers": [{
            "name": "worker",
            "image": image,
            "imagePullPolicy": "IfNotPresent",
            "command": list(FIXED_COMMAND),
            "args": list(FIXED_ARGS),
            "env": env,
            "volumeMounts": mounts,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "allowPrivilegeEscalation": False,
                "capabilities": {"drop": ["ALL"]},
            },
        }],
        "volumes": volumes,
    })
    if node:
        pod["nodeName"] = node
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"backoffLimit": 0, "ttlSecondsAfterFinished": 900, "template": {"spec": pod}},
    }


def admit_warm(token, payload, *, image, kube, node="", index_bytes=None, state_class=""):
    """Validate the caller and create only the fixed mounted-claim Job."""
    _token(token)
    if not isinstance(image, str) or not image:
        raise CutoverAdmissionError("Server SMB image is not configured", status=403, code="disabled")
    if index_bytes is not None:
        if not re.fullmatch("[1-9][0-9]{0,17}", str(index_bytes)) or int(index_bytes) < 1024**2:
            raise CutoverAdmissionError("Configure the SMB index allowance as at least 1 MiB in bytes", code="invalid-budget")
        index_bytes = int(index_bytes)
    namespace, run_id = _names(payload)
    source = _claim(kube, token, namespace, payload["sourceClaim"])
    target = _claim(kube, token, namespace, payload["destinationClaim"])
    if source["pv"] == target["pv"] or (source["pvcUid"] and source["pvcUid"] == target["pvcUid"]):
        raise CutoverAdmissionError("Source and destination are the same volume", code="same-volume")
    provisioner = {name for name in (source["provisionerSecret"], target["provisionerSecret"]) if name}
    if any(ns not in {"", namespace} for ns in (source["provisionerSecretNamespace"], target["provisionerSecretNamespace"])):
        provisioner_cross = True
    else:
        provisioner_cross = False
    credential = _scoped_credential(kube, token, namespace, source["pv"], target["pv"], provisioner)
    proof = {
        "clusterUid": _namespace_uid(kube, token, "kube-system"),
        "namespaceUid": _namespace_uid(kube, token, namespace),
    }
    ledger = _ensure_ledger(kube, token, namespace, source["pvUid"], target["pvUid"], index_bytes, state_class)
    lease_name, lease_uid = _acquire_lease(kube, token, namespace, run_id)
    proof["leaseUid"] = lease_uid
    job = render_job(namespace, run_id, source, target, image, node, credential, proof, ledger, index_bytes)
    created = kube("POST", f"/apis/batch/v1/namespaces/{quote(namespace)}/jobs", job, token)
    if isinstance(created, dict) and created.get("code") in {401, 403}:
        raise CutoverAdmissionError("Caller cannot create the worker Job", status=403, code="forbidden")
    if isinstance(created, dict) and created.get("code") not in (None, 201, 200, 409):
        raise CutoverAdmissionError("The worker Job was not created", status=502, code="api")
    container = job["spec"]["template"]["spec"]["containers"][0]
    native = "inaccessible"
    return {
        "created": not (isinstance(created, dict) and created.get("code") == 409),
        "job": {
            "namespace": namespace,
            "name": job["metadata"]["name"],
            "command": container["command"],
            "args": container["args"],
            "image": image,
        },
        "claims": {"source": source["claim"], "destination": target["claim"]},
        "volumes": {"source": source["pv"], "destination": target["pv"]},
        "baseline": "mounted-pvc",
        "drivers": {"source": source["driver"], "destination": target["driver"]},
        "handles": {"source": source["handle"], "destination": target["handle"]},
        "nativeMetadata": native,
        "credential": {key: value for key, value in credential.items() if key != "name" or credential.get("mounted")},
        "provisionerCredential": "ignored" if provisioner or provisioner_cross else "absent",
        "lease": {"name": lease_name, "uid": lease_uid},
        "ledger": ledger,
        "fidelity": {
            "complete": False, "required": "full", "promotable": False, "cutover": False,
            "daclEqualsFull": False,
        },
        "requestAccepted": sorted(REQUEST_KEYS),
    }
