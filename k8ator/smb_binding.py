"""Pin a pair of static SMB CSI claims and their immutable application login Secrets."""

import ipaddress
import re
from urllib.parse import quote

from .cutover_api import k8s_subdomain
from .smb_streams import require

CONTRACT = "k8ator.smb-csi-binding.v2"


def endpoint(pv):
    """Derive a whole-share endpoint with one login and no mount-time redirection."""
    spec = pv["spec"]
    csi = spec.get("csi", {})
    require(
        k8s_subdomain(csi.get("driver", ""))
        and csi.get("volumeHandle")
        and not csi.get("readOnly")
        and csi.get("fsType", "cifs").lower() in ("", "cifs")
        and not (
            set(csi)
            - {"driver", "volumeHandle", "volumeAttributes", "fsType", "readOnly", "nodeStageSecretRef"}
        ),
        "Expected a static SMB CSI filesystem using a single node-stage login",
    )
    attr = csi.get("volumeAttributes", {})
    match = re.fullmatch(r"//([^/]+)/([a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,79})", attr.get("source", ""))
    require(match and set(attr) == {"source"}, "Expected a whole share on one literal SMB data address")
    ip = str(ipaddress.ip_address(match[1]))
    options = sorted(spec.get("mountOptions", []))
    require(
        "seal" in options
        and "vers=3.1.1" in options
        and len({v.split("=")[0] for v in options}) == len(options)
        and all(
            re.fullmatch(
                r"(?:vers=3\.1\.1|seal|cache=(?:none|strict)|actimeo=\d+|(?:uid|gid)=\d+|(?:file_mode|dir_mode)=0[0-7]{3}|nosuid|nodev|noexec)",
                v,
            )
            for v in options
        ),
        "SMB handoff requires explicit encrypted SMB 3.1.1 mount options without server or credential overrides",
    )
    ref = csi["nodeStageSecretRef"]
    require(
        all(k8s_subdomain(ref.get(k, "")) for k in ("name", "namespace")),
        "Missing SMB login Secret reference",
    )
    return {
        "driver": csi["driver"],
        "host": ip,
        "share": match[2],
        "handle": csi["volumeHandle"],
        "login": ref,
        "mountOptions": options,
    }


def capture(read, ns, run, claims):
    """Pin reciprocal claim bindings, compatible mounts and immutable login identities."""
    from .quantity import quantity_bytes

    require(
        k8s_subdomain(ns)
        and k8s_subdomain(run)
        and len(run) <= 40
        and ns not in ("default", "kube-system", "kube-public", "kube-node-lease"),
        "Expected a named tenant namespace and run",
    )
    namespace = read("/api/v1/namespaces/" + ns)["metadata"]
    require(not namespace.get("deletionTimestamp"), "Namespace is terminating")
    binding = {"contract": CONTRACT, "namespace": ns, "namespaceUid": namespace["uid"], "runId": run}
    for side in ("source", "destination"):
        name, uid = claims[side]
        require(k8s_subdomain(name) and uid, "Expected a pinned claim name and UID")
        c = read(f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}")
        spec, meta = c["spec"], c["metadata"]
        require(
            meta["uid"] == uid and not meta.get("deletionTimestamp") and c["status"]["phase"] == "Bound",
            "Claim identity or phase changed",
        )
        require(
            meta.get("annotations", {}).get("k8ator.example/group-cutover") == "opt-in",
            "Both SMB claims must opt in to group cutover",
        )
        pv = read("/api/v1/persistentvolumes/" + quote(spec["volumeName"], safe=""))
        ps, pm = pv["spec"], pv["metadata"]
        ref = ps["claimRef"]
        require(
            (ref["uid"], ref["name"], ref["namespace"]) == (uid, name, ns)
            and not pm.get("deletionTimestamp")
            and ps.get("persistentVolumeReclaimPolicy") == "Retain"
            and pv["status"]["phase"] == "Bound",
            "Expected a retained Bound PV with its original claimRef",
        )
        require(
            spec.get("volumeMode", "Filesystem") == ps.get("volumeMode", "Filesystem") == "Filesystem"
            and spec.get("storageClassName", "") == ps.get("storageClassName", "")
            and spec["accessModes"] == ps["accessModes"]
            and spec["accessModes"] in (["ReadWriteMany"], ["ReadWriteOnce"]),
            "Incompatible SMB claim mode or class",
        )
        ep = endpoint(pv)
        login = ep["login"]
        require(login["namespace"] == ns, "Application login must be scoped to the tenant namespace")
        # Secret immutability does not prevent deletion and recreation under the same
        # name. Retain the UID for later checks without storing Secret data in the
        # binding.
        secret = read(f"/api/v1/namespaces/{ns}/secrets/" + login["name"])
        require(
            secret.get("immutable") is True and not secret["metadata"].get("deletionTimestamp"),
            "SMB handoff requires an immutable application login Secret",
        )
        capacity = quantity_bytes(ps["capacity"]["storage"])
        requested = quantity_bytes(spec["resources"]["requests"]["storage"])
        require(
            0 < requested <= capacity and quantity_bytes(c["status"]["capacity"]["storage"]) == capacity,
            "SMB claim capacity mismatch",
        )
        binding[side] = {
            "claim": name,
            "claimUid": uid,
            "pv": pm["name"],
            "pvUid": pm["uid"],
            "storageClass": ps.get("storageClassName", ""),
            "accessModes": spec["accessModes"],
            "capacityBytes": capacity,
            "requestBytes": requested,
            "endpoint": ep,
            "loginUid": secret["metadata"]["uid"],
        }
    a, b = binding["source"], binding["destination"]
    require(
        all(a[k] != b[k] for k in ("claim", "claimUid", "pv", "pvUid"))
        and a["endpoint"]["handle"] != b["endpoint"]["handle"]
        and a["endpoint"]["host"] != b["endpoint"]["host"]
        and all(a[k] == b[k] for k in ("requestBytes", "capacityBytes", "accessModes"))
        and a["endpoint"]["mountOptions"] == b["endpoint"]["mountOptions"],
        "Expected distinct SMB volumes with compatible application mount semantics",
    )
    return binding


def capture_caller(kube, token, body):
    from .cutover_api import _names, _token

    _token(token)
    ns, run = _names(
        body, {"namespace", "runId", "sourceClaim", "sourceUid", "destinationClaim", "destinationUid"}
    )
    claims = {s: (body.get(s + "Claim"), body.get(s + "Uid")) for s in ("source", "destination")}

    def read(path):
        from .cutover_api import CutoverAdmissionError

        obj = kube("GET", path, None, token)
        if obj.get("code"):
            raise CutoverAdmissionError(
                "Caller cannot read the selected SMB binding", status=int(obj["code"]), code="smb-binding"
            )
        return obj

    return capture(read, ns, run, claims)
