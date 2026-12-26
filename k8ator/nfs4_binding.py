"""Pin a native NFS stage and its fresh readback to reciprocal Kubernetes bindings."""
import hashlib
import ipaddress
import json
import posixpath

from .cutover_api import CutoverAdmissionError, _live_claim, _names, _token, k8s_subdomain
from .nfs4_qualify import QualificationError
from .quantity import quantity_bytes

CONTRACT = "k8ator.nfs4-binding.v1"
FIELDS = {"namespace", "runId", "sourceClaim", "destinationClaim", "sourceUid", "destinationUid"}


def _refuse(message):
    raise CutoverAdmissionError(message, status=409, code="nfs-binding")


def receipt_digest(receipt):
    data = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hashlib.sha256(data.encode("ascii")).hexdigest()


def _endpoint(key):
    if not key or len(key) != 3 or key[0] != "nfs":
        _refuse("Native binding requires a statically identified NFS export")
    _, server, path = key
    if not path.startswith("/") or path.startswith("//") or posixpath.normpath(path) != path or any(c.isspace() for c in server):
        _refuse("The PV has an ambiguous NFS endpoint")
    if ":" in server:
        try:
            server = "[" + str(ipaddress.IPv6Address(server)) + "]"
        except ValueError:
            _refuse("Invalid NFS IPv6 server address")
    return server + ":" + path


def _bound_side(claim):
    if not claim["uid"] or not claim["pvUid"] or claim["volumeMode"] != "Filesystem" or claim["pvMode"] != "Filesystem":
        _refuse("Both claim and PV identities must identify a filesystem")
    if claim["pvClass"] != claim["storageClass"]:
        _refuse("The bound PVC and PV storage classes disagree")
    access = sorted(set(claim["accessModes"]))
    if not access or not set(access) <= set(claim["pvAccessModes"]):
        _refuse("The PV does not advertise the requested access modes")
    try:
        request, capacity, bound = (quantity_bytes(claim[key]) for key in ("request", "pvCapacity", "pvcCapacity"))
    except ValueError as error:
        raise CutoverAdmissionError("Missing or invalid capacity in the native NFS binding", status=409, code="nfs-binding") from error
    if request <= 0 or capacity < request or bound != capacity:
        _refuse("The bound storage capacity must agree with the PV and cover the request")
    return {"claim": claim["name"], "claimUid": claim["uid"], "pv": claim["pv"], "pvUid": claim["pvUid"],
            "export": _endpoint(claim["staticKey"]), "storageClass": claim["pvClass"], "accessModes": access,
            "pvReadOnly": claim["staticReadOnly"], "requestBytes": request, "capacityBytes": capacity}


def replica_export(pv):
    """Whole static exports only. CSI subdirectories and endpoint overrides are ambiguous."""
    from .static_volume import identity
    import ipaddress
    spec = pv["spec"]
    csi = spec.get("csi")
    if not csi:
        return _endpoint(identity(pv)[0])
    attrs = csi.get("volumeAttributes") or {}
    if (not csi.get("driver") or csi.get("readOnly") or not csi.get("volumeHandle")
            or csi.get("fsType", "") not in ("", "nfs", "nfs4")
            or set(csi) - {"driver", "volumeHandle", "volumeAttributes", "fsType", "readOnly"}
            or set(attrs) != {"server", "share"} or spec.get("storageClassName")
            or (pv["metadata"].get("annotations") or {}).get("pv.kubernetes.io/provisioned-by")):
        _refuse("Expected a static, classless whole NFS CSI export")
    try:
        address = str(ipaddress.ip_address(attrs["server"]))
    except ValueError:
        _refuse("Expected a literal NFS CSI address")
    return _endpoint(("nfs", address, attrs["share"]))


def capture(kube, token, payload, *, replica=False):
    """Resolve both claims under the caller's identity and pin their distinct exports."""
    _token(token)
    namespace, run = _names(payload, FIELDS)
    names = [payload.get(key + "Claim") for key in ("source", "destination")]
    if not all(k8s_subdomain(name) for name in names) or names[0] == names[1]:
        _refuse("Choose two distinct named PVCs")
    ns = kube("GET", "/api/v1/namespaces/" + namespace, None, token)
    meta = ns.get("metadata", {}) if isinstance(ns, dict) else {}
    if meta.get("name") != namespace or not meta.get("uid") or meta.get("deletionTimestamp"):
        status = ns.get("code") if isinstance(ns, dict) else None
        raise CutoverAdmissionError("Cannot read a stable namespace identity", status=status if status in (401,403,404) else 409, code="nfs-binding")
    pair = {}
    for key, name in zip(("source", "destination"), names):
        if replica:
            live, pv = _live_claim(kube, token, namespace, name, with_pv=True)
            if live.get("driver"):
                export = replica_export(pv)
                attrs = pv["spec"]["csi"]["volumeAttributes"]
                live["staticKey"] = ("nfs", attrs["server"], attrs["share"])
                item = _bound_side(live)
                item.update(export=export, csiHandle=live["handle"])
            else:
                item = _bound_side(live)
        else:
            item = _bound_side(_live_claim(kube, token, namespace, name))
        if key + "Uid" in payload and payload[key + "Uid"] != item["claimUid"]:
            _refuse("The selected " + key + " PVC UID has changed")
        pair[key] = item
    src, dst = pair["source"], pair["destination"]
    if any(src[k] == dst[k] for k in ("claimUid", "pvUid", "export")):
        _refuse("The pair must identify distinct PVCs, PVs and exports")
    if dst["pvReadOnly"] or dst["capacityBytes"] < src["capacityBytes"] or not set(src["accessModes"]) <= set(dst["accessModes"]):
        _refuse("The destination must be writable and preserve source capacity and access modes")
    return {"contract": CONTRACT, "runId": run, "namespace": namespace, "namespaceUid": meta["uid"], **pair}


def check_current(binding, read):
    """Rebuild the complete receipt so a stable claim name cannot hide a changed export."""
    if not isinstance(binding, dict) or binding.get("contract") != CONTRACT:
        raise QualificationError(["expected a native Kubernetes NFS binding receipt"])
    try:
        payload = {"runId": binding["runId"], "namespace": binding["namespace"]}
        for key in ("source", "destination"):
            payload[key + "Claim"] = binding[key]["claim"]
            payload[key + "Uid"] = binding[key]["claimUid"]
    except (KeyError, TypeError) as error:
        raise QualificationError(["incomplete native Kubernetes NFS binding receipt"]) from error
    if read(payload) != binding:
        raise QualificationError(["the live PVC, PV, namespace, capacity, class or export differs from the captured binding"])


def stage_bound(source, target, expected_source, expected_target, binding, read, **options):
    from .nfs4_tree import stage_tree
    check_current(binding, read)
    if (expected_source, expected_target) != (binding["source"]["export"], binding["destination"]["export"]):
        raise QualificationError(["the requested source and target exports do not match the captured bindings"])
    # A copy can outlive its claim. Check the binding on both sides of the operation
    # before associating any proof with these Kubernetes objects.
    staged = stage_tree(source, target, expected_source, expected_target, **options)
    check_current(binding, read)
    return {**staged, "kubernetesBinding": binding}


def verify_bound(source, target, receipt, read):
    from .nfs4_tree import verify_stage
    binding = receipt.get("kubernetesBinding")
    check_current(binding, read)
    if (receipt.get("source"), receipt.get("target")) != (binding["source"]["export"], binding["destination"]["export"]):
        raise QualificationError(["the stage receipt names different exports from its captured bindings"])
    result = verify_stage(source, target, receipt)
    check_current(binding, read)
    return {**result, "kubernetesBinding": binding, "stageReceiptSha256": receipt_digest(receipt)}
