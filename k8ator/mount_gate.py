"""Hold a customer-volume pod unschedulable until its admitted spec is safe.

Admission, including an OpenShift SCC, can add fsGroup after the request.
Dry-run is not treated as proof. The scheduling gate stays until a re-read of
the same UID shows no fsGroup and an unchanged read-only source. Release is a
merge patch guarded by that resourceVersion.

This is not a mount barrier on a cluster that strips scheduling gates or binds
nodeName before the review returns. Deleting the pod afterwards does not prove
the volume stayed unmounted. That cluster is incompatible unless a stronger
admission control rejects the pod before the kubelet can mount it.
"""

from urllib.parse import quote

GATE = "k8ator.example/volume-review"


class GateClient:
    """Use the submitting caller for every API request on the same pod."""

    def __init__(self, kube, token):
        self.kube = kube
        self.token = token

    def get(self, path):
        return self.kube("GET", path, None, self.token)

    def patch(self, path, body):
        return self.kube("PATCH", path, body, self.token)

    def delete(self, path, body):
        return self.kube("DELETE", path, body, self.token)


class MountGateRefusal(RuntimeError):
    def __init__(self, reasons):
        super().__init__("; ".join(reasons))
        self.reasons = list(reasons)


# Hold scheduling while admission finishes. Checking only the locally rendered Pod would
# miss security context or mount changes made on the API server.
def arm(pod):
    """Refuse a requested fsGroup and keep the pod unschedulable for review."""
    spec = pod.setdefault("spec", {})
    for _name, context in _contexts(pod):
        if "fsGroup" in context or context.get("fsGroupChangePolicy"):
            raise MountGateRefusal(["a customer volume pod must not request fsGroup"])
    gates = [item for item in (spec.get("schedulingGates") or []) if item.get("name") != GATE]
    gates.append({"name": GATE})
    spec["schedulingGates"] = gates
    return pod


def _contexts(pod):
    spec = (pod or {}).get("spec") or {}
    found = [("pod", spec.get("securityContext") or {})]
    for kind in ("containers", "initContainers", "ephemeralContainers"):
        for container in spec.get(kind) or []:
            found.append((container.get("name") or kind, container.get("securityContext") or {}))
    return found


def _mounts(spec):
    found = {}
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for container in spec.get(key) or []:
            for mount in container.get("volumeMounts") or []:
                found[mount.get("name")] = mount
    return found


def _devices(spec):
    found = {}
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for container in spec.get(key) or []:
            for device in container.get("volumeDevices") or []:
                found[device.get("name")] = device
    return found


def admission_mount_reasons(requested, admitted):
    """Why the admitted pod must not be scheduled onto customer storage."""
    reasons = []
    for name, context in _contexts(admitted):
        if "fsGroup" in context:
            reasons.append(f"{name} fsGroup was admitted")
        if context.get("fsGroupChangePolicy"):
            reasons.append(f"{name} fsGroupChangePolicy was admitted")
    requested_spec = (requested or {}).get("spec") or {}
    admitted_spec = (admitted or {}).get("spec") or {}
    if requested_spec.get("automountServiceAccountToken") is False:
        if admitted_spec.get("automountServiceAccountToken") is not False:
            reasons.append("API token mounting changed")
        if (requested_spec.get("serviceAccountName") or "default") != (admitted_spec.get("serviceAccountName") or "default"):
            reasons.append("worker service account changed")
    if (admitted_spec.get("securityContext") or {}).get("seLinuxChangePolicy") == "Recursive":
        reasons.append("recursive SELinux relabeling is unsafe on source storage")
    node_bound = admitted_spec.get("nodeName") and admitted_spec.get("nodeName") != requested_spec.get("nodeName")
    if (admitted_spec.get("securityContext") or {}).get("supplementalGroups") != (requested_spec.get("securityContext") or {}).get("supplementalGroups"):
        reasons.append("supplementalGroups changed")
    def required_node_affinity(spec):
        return ((spec.get("affinity") or {}).get("nodeAffinity") or {}).get(
            "requiredDuringSchedulingIgnoredDuringExecution")
    required = required_node_affinity(requested_spec)
    if required and required != required_node_affinity(admitted_spec):
        reasons.append("Required worker placement changed before volume review")
    if node_bound:
        reasons.append("nodeName was bound before review; deleting the pod does not prove the volume stayed unmounted")
    gates = [item.get("name") for item in admitted_spec.get("schedulingGates") or []]
    if GATE not in gates:
        reasons.append("scheduling gate is gone; this cluster discarded the barrier and deletion does not prove the volume stayed unmounted")
    requested_volumes = {volume.get("name"): volume for volume in requested_spec.get("volumes") or []}
    admitted_volumes = {volume.get("name"): volume for volume in admitted_spec.get("volumes") or []}
    for name, volume in requested_volumes.items():
        claim = volume.get("persistentVolumeClaim") or {}
        if claim.get("readOnly") is not True:
            continue
        admitted_claim = (admitted_volumes.get(name) or {}).get("persistentVolumeClaim") or {}
        if admitted_claim.get("readOnly") is not True or admitted_claim.get("claimName") != claim.get("claimName"):
            reasons.append(f"volume {name} is no longer a read-only claim")
        if set(admitted_volumes.get(name) or {}) - {"name", "persistentVolumeClaim"}:
            reasons.append(f"volume {name} gained another source")
    requested_mounts = _mounts(requested_spec)
    admitted_mounts = _mounts(admitted_spec)
    for name, mount in requested_mounts.items():
        if mount.get("readOnly") is not True:
            continue
        admitted = admitted_mounts.get(name) or {}
        if admitted.get("readOnly") is not True or admitted.get("mountPath") != mount.get("mountPath") or admitted.get("subPath"):
            reasons.append(f"mount {name} is no longer the read-only source path")
    requested_devices = _devices(requested_spec)
    admitted_devices = _devices(admitted_spec)
    if requested_devices and not requested_mounts and admitted_mounts:
        reasons.append("block pod gained a filesystem mount")
    if not requested_devices and admitted_devices:
        reasons.append("filesystem pod gained a raw device")
    for name, device in requested_devices.items():
        other = admitted_devices.get(name) or {}
        if other.get("devicePath") != device.get("devicePath"):
            reasons.append(f"device {name} path changed")
    if requested_volumes != admitted_volumes:
        reasons.append("admitted pod volumes differ from the reviewed volumes")
    for kind in ("containers", "initContainers", "ephemeralContainers"):
        expected = requested_spec.get(kind) or []
        actual = admitted_spec.get(kind) or []
        if [c.get("name") for c in expected] != [c.get("name") for c in actual]:
            reasons.append("admitted containers differ")
            continue
        for wanted, found in zip(expected, actual):
            for field in ("image", "command", "args", "volumeMounts", "volumeDevices", "securityContext", "env", "envFrom"):
                if wanted.get(field) != found.get(field):
                    reasons.append(f"{kind} {wanted['name']} changed {field}")
    return reasons


def review_and_release(api, namespace, requested, expected_uid=None):
    """Re-read one UID. Delete that UID when admission made the spec unsafe.

    Deletion is cleanup, not proof. A missing gate or a bound nodeName means the
    cluster already discarded the barrier, and the volume may have been mounted.
    """
    name = (requested.get("metadata") or {}).get("name")
    if not name:
        raise MountGateRefusal(["customer volume pod has no name to review"])
    path = f"/api/v1/namespaces/{quote(namespace)}/pods/{quote(name)}"

    def current():
        found = api.get(path)
        meta = (found or {}).get("metadata") or {}
        if not meta.get("uid") or not meta.get("resourceVersion"):
            raise MountGateRefusal(["admitted pod has no uid or resourceVersion"])
        return found

    admitted = current()
    uid = admitted["metadata"]["uid"]
    if expected_uid and uid != expected_uid:
        raise MountGateRefusal(["admitted pod UID identifies a different pod; it was not deleted"])

    def refuse(found, reasons):
        meta = found.get("metadata") or {}
        if meta.get("uid") == uid and meta.get("resourceVersion"):
            api.delete(path, {"preconditions": {"uid": uid, "resourceVersion": meta["resourceVersion"]}})
        raise MountGateRefusal(reasons)

    reasons = admission_mount_reasons(requested, admitted)
    if reasons:
        refuse(admitted, reasons)
    fresh = current()
    if fresh["metadata"]["uid"] != uid:
        raise MountGateRefusal(["pod UID changed before the gate was released; the replacement was not deleted"])
    reasons = admission_mount_reasons(requested, fresh)
    if reasons:
        refuse(fresh, reasons)
    remaining = [item for item in (fresh.get("spec") or {}).get("schedulingGates") or [] if item.get("name") != GATE]
    try:
        released = api.patch(path, {
            "metadata": {"resourceVersion": fresh["metadata"]["resourceVersion"]},
            "spec": {"schedulingGates": remaining or None},
        })
        if isinstance(released, dict) and released.get("code"):
            raise RuntimeError(str(released.get("message") or released.get("code"))[:300])
    except Exception as error:
        latest = current()
        if latest["metadata"]["uid"] == uid:
            api.delete(path, {"preconditions": {"uid": uid, "resourceVersion": latest["metadata"]["resourceVersion"]}})
        raise MountGateRefusal([f"gate release did not succeed ({type(error).__name__}); the pod was not left scheduled"]) from error
    if (released.get("metadata") or {}).get("uid") not in {None, uid}:
        raise MountGateRefusal(["gate release changed the pod UID"])
    released_spec = released.get("spec") or {}
    unsafe = any("fsGroup" in context or context.get("fsGroupChangePolicy") for _name, context in _contexts(released))
    if unsafe or (released_spec.get("nodeName") and released_spec.get("nodeName") != ((requested.get("spec") or {}).get("nodeName"))):
        latest = current()
        if latest["metadata"]["uid"] == uid:
            api.delete(path, {"preconditions": {"uid": uid, "resourceVersion": latest["metadata"]["resourceVersion"]}})
        raise MountGateRefusal(["released pod gained fsGroup or nodeName"])
    return released
