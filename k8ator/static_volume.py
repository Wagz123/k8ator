"""Manually provisioned volume evidence.

Source fields are copied out for the journal. Nothing here rewrites a path,
export, volume handle, or claimRef.
"""

import json
import re
from pathlib import Path

# Everything except standard PV metadata is a candidate volume source.
# Unknown sources must never be silently accepted alongside a supported one.
PV_FIELDS = {"capacity", "accessModes", "claimRef", "persistentVolumeReclaimPolicy",
             "storageClassName", "mountOptions", "volumeMode", "nodeAffinity", "volumeAttributesClassName"}
SHARED_FSTYPE = {"nfs", "nfs4", "cifs", "smb", "smb3"}
PROVISIONED_BY = "pv.kubernetes.io/provisioned-by"
BETA_STORAGE_CLASS = "volume.beta.kubernetes.io/storage-class"
_IPV4 = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}$")


def _meta(obj):
    return (obj or {}).get("metadata") or {}


def _spec(pv):
    return (pv or {}).get("spec") or {}


def present_sources(pv):
    spec = _spec(pv)
    return sorted(key for key in spec if key not in PV_FIELDS and spec[key] is not None)


def classify(pv):
    """Return one volume-source classification, or reasons. This does not write."""
    present = present_sources(pv)
    if not present:
        return {"ok": False, "reasons": ["volume source is missing"]}
    if len(present) != 1:
        return {"ok": False, "reasons": ["volume source is mixed: " + ",".join(present)]}
    kind = present[0]
    provisioned = (_meta(pv).get("annotations") or {}).get(PROVISIONED_BY) or ""
    if kind == "csi":
        classification = "dynamic-csi" if provisioned else "manual-csi"
    elif provisioned:
        return {"ok": False, "reasons": [f"non-CSI source {kind} also has {PROVISIONED_BY} {provisioned}"]}
    else:
        classification = "non-csi"
    return {
        "ok": True,
        "kind": kind,
        "classification": classification,
        "body": _spec(pv).get(kind) or {},
        "provisionedBy": provisioned,
    }


def evidence(pv):
    """Identity fields only. A missing source is not reported as an empty volume."""
    info = classify(pv)
    if not info["ok"]:
        return info
    body = info["body"] if isinstance(info["body"], dict) else {}
    kind = info["kind"]
    if kind == "local":
        recorded = {"path": body.get("path"), "fsType": body.get("fsType")}
    elif kind == "nfs":
        recorded = {"server": body.get("server"), "path": body.get("path"), "readOnly": bool(body.get("readOnly"))}
    elif kind == "csi":
        recorded = {"driver": body.get("driver"), "volumeHandle": body.get("volumeHandle"), "fsType": body.get("fsType")}
    elif kind == "iscsi":
        recorded = {
            "targetPortal": body.get("targetPortal"), "iqn": body.get("iqn"),
            "lun": body.get("lun"), "fsType": body.get("fsType"), "readOnly": bool(body.get("readOnly")),
        }
    elif kind == "hostPath":
        recorded = {"path": body.get("path"), "type": body.get("type")}
    else:
        recorded = {"kind": kind}
    return {
        "ok": True,
        "kind": kind,
        "classification": info["classification"],
        "evidence": recorded,
        "volumeMode": _spec(pv).get("volumeMode") or "Filesystem",
    }


def source_fingerprint(pv):
    """Stable encoding of the volume source. Used to detect an accidental path edit."""
    spec = _spec(pv)
    present = present_sources(pv)
    return json.dumps({key: spec.get(key) for key in present}, sort_keys=True, default=str)


# An explicitly empty class opts out of default provisioning. Preserve the distinction
# between that choice and an omitted field when rebuilding a manual claim.
def explicit_storage_class(value):
    """The claim key must be present. None and empty both become an explicit empty class."""
    if value in {None, ""}:
        return ""
    return value


def claim_storage_class(member, pv=None):
    """Class written to spec.storageClassName. Classless is explicit empty and the beta key is not copied."""
    if member.get("classless") or member.get("targetStorageClass") == "":
        return ""
    if pv is not None:
        return explicit_storage_class(effective_storage_class(pv)["effective"])
    return explicit_storage_class(member.get("targetStorageClass"))


def required_hostname(pv):
    """Accept a single host. A zone or an arbitrary driver label is not a node."""
    spec = _spec(pv)
    allowed = {"kubernetes.io/hostname"}
    affinity = spec.get("nodeAffinity")
    if not affinity:
        return None, "volume has no required nodeAffinity"
    terms = ((affinity.get("required") or {}).get("nodeSelectorTerms")) or []
    if not terms:
        return None, "nodeAffinity has no required terms"
    names = []
    for term in terms:
        expressions = term.get("matchExpressions") or []
        if term.get("matchFields"):
            return None, "nodeAffinity contains additional field constraints"
        matched = False
        for expression in expressions:
            if expression.get("key") not in allowed or expression.get("operator") != "In":
                return None, "nodeAffinity is not a hostname In expression"
            values = expression.get("values") or []
            if not values or any(not isinstance(item, str) or not item for item in values):
                return None, "nodeAffinity hostname is empty"
            names.extend(values)
            matched = True
        if not matched:
            return None, "nodeAffinity term has no hostname"
    unique = set(names)
    if len(unique) != 1:
        return None, "nodeAffinity names more than one node"
    return names[0], None


def _normal_path(path):
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    return path.rstrip("/") or "/"


def _literal_address(server):
    return isinstance(server, str) and bool(_IPV4.fullmatch(server) or ":" in server)


def identity(pv):
    """A comparable backing-store key, or an unresolved reason. Never guesses an alias."""
    info = evidence(pv)
    if not info["ok"]:
        return None, info["reasons"][0]
    kind = info["kind"]
    body = info["evidence"]
    if kind == "local":
        node, why = required_hostname(pv)
        path = _normal_path(body.get("path"))
        if why or not path:
            return None, why or "local path is missing"
        return ("local", node, path), None
    if kind == "nfs":
        server, path = body.get("server"), _normal_path(body.get("path"))
        if not server or not path:
            return None, "nfs server or path is missing"
        if not _literal_address(server):
            return None, f"nfs server {server} is an unresolved name"
        return ("nfs", server, path), None
    if kind == "csi":
        driver, handle = body.get("driver"), body.get("volumeHandle")
        if not driver or not handle:
            return None, "csi driver or volumeHandle is missing"
        return ("csi", driver, handle), None
    if kind == "iscsi":
        portal, iqn, lun = body.get("targetPortal"), body.get("iqn"), body.get("lun")
        if not portal or not iqn or lun is None:
            return None, "iscsi identity is incomplete"
        return ("iscsi", str(portal), str(iqn), lun), None
    if kind == "hostPath":
        return None, "hostPath does not name a node; the path is an unresolved alias"
    return None, f"{kind} identity cannot be compared from the API object"


def same_underlying_reason(source_pv, destination_pv):
    source_meta, dest_meta = _meta(source_pv), _meta(destination_pv)
    if source_meta.get("name") and source_meta.get("name") == dest_meta.get("name"):
        return "source and destination are the same PersistentVolume"
    if source_meta.get("uid") and source_meta.get("uid") == dest_meta.get("uid"):
        return "source and destination are the same PersistentVolume"
    left, left_reason = identity(source_pv)
    right, right_reason = identity(destination_pv)
    if left and right and left[0] == right[0]:
        if left == right:
            return "source and destination name the same underlying volume"
        return None
    if left and right:
        return None
    reason = "; ".join(item for item in (left_reason, right_reason) if item)
    return "underlying identity is unresolved: " + reason


def _csi_zones(pv):
    """One positive zone selector on CSI storage. Kubernetes still schedules both PVCs."""
    if not _spec(pv).get("csi"):
        return None
    affinity = _spec(pv).get("nodeAffinity")
    if not isinstance(affinity, dict) or set(affinity) != {"required"}:
        return None
    required = affinity["required"]
    if not isinstance(required, dict) or set(required) != {"nodeSelectorTerms"}:
        return None
    terms = required["nodeSelectorTerms"]
    if not isinstance(terms, list) or len(terms) != 1 or not isinstance(terms[0], dict) or set(terms[0]) != {"matchExpressions"}:
        return None
    expressions = terms[0]["matchExpressions"]
    if not isinstance(expressions, list) or len(expressions) != 1:
        return None
    expr = expressions[0]
    if not isinstance(expr, dict) or set(expr) != {"key", "operator", "values"}:
        return None
    values = expr["values"]
    if (expr["key"] != "topology.kubernetes.io/zone" or expr["operator"] != "In"
            or not isinstance(values, list) or not values or not all(
                isinstance(v, str) and re.fullmatch(r"[a-zA-Z0-9](?:[-a-zA-Z0-9_.]{0,61}[a-zA-Z0-9])?", v)
                for v in values)):
        return None
    return frozenset(values)


def topology_reasons(source_pv, destination_pv, *, split_local_block=False, split_local_files=False):
    reasons = []
    source, destination = classify(source_pv), classify(destination_pv)
    if not source["ok"] or not destination["ok"]:
        return reasons
    zones = _csi_zones(source_pv), _csi_zones(destination_pv)
    if any(zones):
        if source["kind"] != "csi" or destination["kind"] != "csi" or any(
            _spec(pv).get("nodeAffinity") is not None and not selected
            for pv, selected in zip((source_pv, destination_pv), zones)
        ):
            return ["cannot prove overlap of zone and other nodeAffinity constraints"]
        if all(zones) and zones[0].isdisjoint(zones[1]):
            return ["source and destination nodeAffinity zones do not overlap"]
        # A zone is never a hostname or a reason to enable parallel writes.
        return []
    source_node = dest_node = None
    if source["kind"] == "local":
        source_node, why = required_hostname(source_pv)
        if why:
            reasons.append("source " + why)
    elif _spec(source_pv).get("nodeAffinity"):
        source_node, why = required_hostname(source_pv)
        if why:
            reasons.append("source " + why)
    if destination["kind"] == "local":
        dest_node, why = required_hostname(destination_pv)
        if why:
            reasons.append("destination " + why)
    elif _spec(destination_pv).get("nodeAffinity"):
        dest_node, why = required_hostname(destination_pv)
        if why:
            reasons.append("destination " + why)
    mode = _spec(source_pv).get("volumeMode", "Filesystem")
    if source_node and dest_node and source_node != dest_node and not (
        source["kind"] == destination["kind"] == "local"
        and mode == _spec(destination_pv).get("volumeMode", "Filesystem")
        and ((split_local_block and mode == "Block")
             or (split_local_files and mode == "Filesystem"))
    ):
        reasons.append("source and destination nodeAffinity do not overlap")
    return reasons


def smb_volume(pv):
    from .smb_binding import endpoint
    try:
        endpoint(pv)
    except (KeyError, TypeError, AttributeError, ValueError):
        return False
    return True


def read_only_reasons(pv, *, frozen_nfs=False, frozen_smb=False, unix_shared=False, shared_type=None):
    reasons = []
    spec = _spec(pv)
    modes = spec.get("accessModes") or []
    driver = (spec.get("csi") or {}).get("driver")
    # The caller validates both CSI declarations in validate_pair. An
    # undeclared shared type is usable only after an exact kernel mount check.
    from .unix_nfs import SHARED_DECLARATIONS, kernel_type
    allowed = {shared_type} if kernel_type(shared_type) else {"nfs", "nfs4"} | SHARED_DECLARATIONS
    shared = ((unix_shared and driver and (spec.get("csi") or {}).get("fsType") in allowed)
              or (frozen_nfs and isinstance(spec.get("nfs"), dict))
              or (frozen_smb and smb_volume(pv)))
    exclusive = (modes == ["ReadWriteOncePod"] and spec.get("volumeMode", "Filesystem") == "Filesystem"
                 and (spec.get("csi") or {}).get("fsType") in ("ext4", "xfs"))
    if modes != ["ReadWriteOnce"] and not exclusive and not (shared and modes == ["ReadWriteMany"]):
        reasons.append(f"PV accessModes {modes} are not ReadWriteOnce")
    for key in present_sources(pv):
        body = spec.get(key) or {}
        if isinstance(body, dict) and body.get("readOnly") is True:
            reasons.append(f"{key} source is read-only")
    for option in spec.get("mountOptions") or []:
        if str(option).split("=", 1)[0] in {"ro", "read-only"}:
            reasons.append("PV mountOptions force read-only")
            break
    return reasons


def mount_option_list(pv):
    """The PV's own mountOptions. Missing and empty are the same list."""
    return [str(item) for item in (_spec(pv).get("mountOptions") or [])]


def _mount_names(options):
    return [str(item).split("=", 1)[0] for item in options or []]


_SECURITY_MOUNT = {"ro": "ro", "read-only": "ro", "noexec": "noexec", "nosuid": "nosuid", "nodev": "nodev"}
_SECURITY_RELAX = {"rw": "ro", "exec": "noexec", "suid": "nosuid", "dev": "nodev"}
_UNSAFE_MOUNT_PAIRS = (("ro", "rw"), ("read-only", "rw"), ("noexec", "exec"), ("nosuid", "suid"), ("nodev", "dev"))


def unsafe_mount_combinations(options):
    """Contradictory flags on one volume. The target's own semantics are not valid."""
    present = set(_mount_names(options))
    return [
        f"unsafe mount option combination {left}+{right}"
        for left, right in _UNSAFE_MOUNT_PAIRS
        if left in present and right in present
    ]


def effective_security_mounts(options):
    """Restrictive flags that are present and not cancelled by their opposite."""
    present = set(_mount_names(options))
    effective = set()
    for flag, meaning in _SECURITY_MOUNT.items():
        if flag not in present:
            continue
        if any(name in present and relaxed == meaning for name, relaxed in _SECURITY_RELAX.items()):
            continue
        effective.add(meaning)
    return sorted(effective)


def mount_option_report(source_options, destination_options, source_original=None, destination_original=None):
    """Compare each side to its own original spec. Do not require the lists to be equal.

    discard and other opaque driver options may differ. A security-relevant
    effective change is flagged. An unsafe combination, or a list that no longer
    matches that PV's own original spec, is a refusal. Nothing is copied across.
    """
    source_options = list(source_options or [])
    destination_options = list(destination_options or [])
    if source_original is None:
        source_original = source_options
    if destination_original is None:
        destination_original = destination_options
    source_original = list(source_original)
    destination_original = list(destination_original)
    refusals = []
    if source_options != source_original:
        refusals.append("source mountOptions differ from the source PV's own original spec")
    if destination_options != destination_original:
        refusals.append("destination mountOptions differ from the destination PV's own original spec")
    refusals.extend("source " + item for item in unsafe_mount_combinations(source_options))
    refusals.extend("destination " + item for item in unsafe_mount_combinations(destination_options))
    flags = []
    source_effective = effective_security_mounts(source_original)
    destination_effective = effective_security_mounts(destination_original)
    if source_effective != destination_effective:
        flags.append(
            "security-relevant effective mount change: source "
            + ",".join(source_effective or ["none"])
            + ", destination "
            + ",".join(destination_effective or ["none"])
            + "; neither side was rewritten"
        )
    differences = []
    if source_original != destination_original:
        differences.append(
            "source mountOptions "
            + json.dumps(source_original)
            + " differ from destination "
            + json.dumps(destination_original)
            + "; opaque driver options are not required to match and were not copied"
        )
    return {
        "refusals": refusals,
        "securityFlags": flags,
        "differences": differences,
        "sourceMountOptions": source_original,
        "destinationMountOptions": destination_original,
    }


def fidelity_reasons(pv, fidelity):
    info = classify(pv)
    if not info["ok"]:
        return list(info["reasons"])
    if fidelity == "smb-clone":
        return [] if smb_volume(pv) else ["Expected a static SMB CSI volume"]
    if fidelity == "nfs4-frozen":
        return [] if info["kind"] == "nfs" else ["Expected a static NFS volume"]
    if fidelity in {"nfs4", "smb"}:
        return [f"{fidelity} preservation is unqualified"]
    body = info["body"] if isinstance(info["body"], dict) else {}
    fstype = str(body.get("fsType") or "")
    attrs = body.get("volumeAttributes") or {}
    if info["kind"] == "nfs" or fstype in SHARED_FSTYPE or ("server" in attrs and "share" in attrs) or str(attrs.get("source", "")).startswith(("//", "\\\\")):
        return ["nfs or smb metadata fidelity is unqualified"]
    return []


def external_writer_status(pv):
    """What the API can prove. hostPath and NFS writers are not visible here."""
    info = classify(pv)
    if not info["ok"]:
        return "unresolved"
    fstype = str((info["body"] or {}).get("fsType") or "") if isinstance(info["body"], dict) else ""
    if info["kind"] in {"nfs", "hostPath", "iscsi"} or fstype in SHARED_FSTYPE:
        return "unproven-external"
    if info["kind"] == "local":
        return "unproven-host"
    return "api-only"


def reservation_problems(pv, expected_uid, expected_resource_version):
    """Preconditions for the first compare-and-swap against an Available PV."""
    decision, reasons = reserve_decision(pv, expected_uid, expected_resource_version, None, None)
    if decision != "reserve":
        return reasons or ["PV is not an unbound Available reservation target"]
    return []


def claim_ref_target(pv):
    ref = _spec(pv).get("claimRef") or {}
    return {"namespace": ref.get("namespace"), "name": ref.get("name"), "uid": ref.get("uid")}


def own_claim_ref(pv, namespace, name):
    ref = claim_ref_target(pv)
    return bool(ref["name"]) and ref["namespace"] == namespace and ref["name"] == name


def reservation_record_proves(record, holder, run_id, pv_uid, namespace, name, lock_token):
    """Namespace and name are not ownership. The journal must name this run and PV UID."""
    if not isinstance(record, dict):
        return False
    if record.get("runId") != run_id or record.get("pvUid") != pv_uid:
        return False
    if record.get("namespace") != namespace or record.get("name") != name:
        return False
    if holder not in {None, "", lock_token}:
        return False
    return True


def reserve_decision(pv, expected_uid, expected_resource_version, namespace, name, proven=False):
    """Choose reserve, resume, or refuse. A foreign claimRef is never a reason to clear it."""
    reasons = []
    meta = _meta(pv)
    if meta.get("uid") != expected_uid:
        reasons.append("PV UID does not match the operator selection")
    if meta.get("deletionTimestamp"):
        reasons.append("PV is terminating")
    if _spec(pv).get("persistentVolumeReclaimPolicy") not in {None, "Retain"}:
        reasons.append("selected PV reclaim policy is not Retain")
    if reasons:
        return "refuse", reasons
    ref = claim_ref_target(pv)
    phase = (pv.get("status") or {}).get("phase")
    if ref["name"] or ref["uid"]:
        if namespace and name and own_claim_ref(pv, namespace, name) and proven:
            return "resume", []
        if namespace and name and own_claim_ref(pv, namespace, name):
            return "refuse", ["PV claimRef matches the staging name but this run did not record the reservation; it was not resumed"]
        reasons = ["PV claimRef is already set; the foreign reservation was not cleared"]
        if phase == "Bound":
            reasons.insert(0, "PV is already bound")
        elif phase == "Released":
            reasons.insert(0, f"PV is Released for {ref['uid'] or 'a former claim'}; refusing the foreign target")
        return "refuse", reasons
    if str(meta.get("resourceVersion")) != str(expected_resource_version):
        reasons.append("PV resourceVersion does not match the operator selection")
    phase = (pv.get("status") or {}).get("phase")
    if phase == "Bound":
        reasons.append("PV is already bound")
    elif phase == "Released":
        reasons.append(f"PV is Released for {ref['uid'] or 'a former claim'}; refusing the foreign target")
    elif phase != "Available":
        reasons.append(f"PV phase {phase or 'unset'} is not Available")
    if reasons:
        return "refuse", reasons
    return "reserve", []


def claim_ref_body(pv, namespace, name):
    """Replace body that keeps the PV UID and resourceVersion and sets only our claim name.

    An existing foreign claimRef is left untouched; the caller must not send this body then.
    """
    if not own_claim_ref(pv, namespace, name) and (claim_ref_target(pv)["name"] or claim_ref_target(pv)["uid"]):
        raise ValueError("refusing to rewrite a foreign claimRef")
    updated = json.loads(json.dumps(pv))
    ref = {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "namespace": namespace,
        "name": name,
    }
    current_uid = claim_ref_target(pv)["uid"]
    if current_uid and own_claim_ref(pv, namespace, name):
        ref["uid"] = current_uid
    updated["spec"]["claimRef"] = ref
    return updated


def claim_ref_uid_body(pv, claim):
    """Fill claimRef.uid for our own reservation after the claim exists. Never replaces another UID."""
    meta = _meta(claim)
    if not own_claim_ref(pv, meta.get("namespace"), meta.get("name")):
        raise ValueError("refusing to rewrite a foreign claimRef")
    current = claim_ref_target(pv)["uid"]
    if current and current != meta.get("uid"):
        raise ValueError("refusing to replace a claimRef UID")
    updated = json.loads(json.dumps(pv))
    updated["spec"]["claimRef"]["uid"] = meta.get("uid")
    return updated


def reservation_confirmed(pv, claim):
    """True only when this claim's UID is the PV claimRef. An empty ref is not confirmation."""
    ref = _spec(pv).get("claimRef") or {}
    meta = _meta(claim)
    if not ref.get("uid") or not meta.get("uid"):
        return False
    return ref.get("uid") == meta.get("uid") and ref.get("name") == meta.get("name") and ref.get("namespace") == meta.get("namespace")


def pair_problems(source_pv, destination_pv, source_claim, destination_claim, fidelity, *, split_local_block=False, split_local_files=False, unix_nfs=None, shared_type=None):
    """Refusals for one pair. volumeName prebinding is not affinity proof."""
    reasons = []
    from .unix_nfs import TWO_EXPORTS, network_side, validate_pair, mount_role
    if unix_nfs is not None:
        reasons.extend(validate_pair(source_pv, destination_pv, unix_nfs, fidelity, shared_type=shared_type))
        if any(_spec(claim or {}).get("accessModes") != _spec(pv).get("accessModes")
               for claim, pv in ((source_claim, source_pv), (destination_claim, destination_pv))):
            reasons.append("NFS claim and PV access modes must match")
    objects = (source_claim, source_pv, destination_claim, destination_pv)
    if any("ReadWriteOncePod" in (_spec(obj or {}).get("accessModes") or []) for obj in objects):
        if (fidelity != "posix" or any(_spec(obj or {}).get("accessModes") != ["ReadWriteOncePod"]
                                      or _spec(obj or {}).get("volumeMode", "Filesystem") != "Filesystem" for obj in objects)
                or any((_spec(pv).get("csi") or {}).get("fsType") not in ("ext4", "xfs")
                       for pv in (source_pv, destination_pv))):
            reasons.append("RWOP requires matching single-pod PVCs and PVs on CSI ext4 or XFS filesystems")
    for label, pv, claim in (
        ("source", source_pv, source_claim),
        ("destination", destination_pv, destination_claim),
    ):
        info = evidence(pv)
        if not info["ok"]:
            reasons.extend(f"{label} {item}" for item in info["reasons"])
            continue
        if not network_side(unix_nfs, label):
            reasons.extend(f"{label} {item}" for item in fidelity_reasons(pv, fidelity))
        if label == "destination" or fidelity in ("nfs4-frozen","smb-clone"):
            reasons.extend(f"{label} {item}" for item in read_only_reasons(pv, frozen_nfs=fidelity == "nfs4-frozen", frozen_smb=fidelity == "smb-clone", unix_shared=unix_nfs in TWO_EXPORTS,
                             shared_type=shared_type if unix_nfs in TWO_EXPORTS and mount_role(unix_nfs, label) == "shared" else None))
        claim_mode = ((claim or {}).get("spec") or {}).get("volumeMode") or "Filesystem"
        if info["volumeMode"] != claim_mode:
            reasons.append(f"{label} volumeMode {info['volumeMode']} does not match the claim")
        if fidelity == "posix" and info["volumeMode"] == "Block" and info["classification"] != "dynamic-csi":
            reasons.append(f"{label} raw block is not a qualified static handoff")
        effective = effective_storage_class(pv)["effective"]
        claim_class = effective_storage_class(claim)["effective"] if claim else ""
        if claim_class == "" and effective not in {None, ""}:
            reasons.append(f"{label} classless claim cannot bind to effective class {effective}")
    conflict = same_underlying_reason(source_pv, destination_pv)
    if conflict:
        reasons.append(conflict)
    reasons.extend(alias_reasons(source_pv, destination_pv))
    reasons.extend(topology_reasons(source_pv, destination_pv, split_local_block=split_local_block, split_local_files=split_local_files))
    return reasons


def source_access_qualification(pv, *, frozen_nfs=False, frozen_smb=False, unix_shared=False):
    """A read-only source may be copied. That does not restore its original write behavior."""
    reasons = read_only_reasons(pv, frozen_nfs=frozen_nfs, frozen_smb=frozen_smb, unix_shared=unix_shared)
    read_only = bool(reasons)
    return {
        "readOnly": read_only,
        "copyAllowed": True,
        "writeBehaviorRestorable": not read_only,
        "evidence": reasons,
    }


def _path_relation(left, right):
    if not left or not right:
        return "unresolved"
    if left == right:
        return "same"
    if left.startswith(right + "/") or right.startswith(left + "/"):
        return "nested"
    return "different"


def alias_reasons(source_pv, destination_pv):
    """Path strings are hints. Nested roots and ambiguous target identities are refused."""
    reasons = []
    left, _left_reason = identity(source_pv)
    right, _right_reason = identity(destination_pv)
    if left and right and left[0] == right[0] == "local" and left[1] == right[1]:
        relation = _path_relation(left[2], right[2])
        if relation == "nested":
            reasons.append("local paths overlap; a normalized path string is only a hint")
    if left and right and left[0] == right[0] == "iscsi" and left[2:] == right[2:] and left[1] != right[1]:
        reasons.append("iSCSI target and LUN match through different portals; the alias is ambiguous")
    if left and right and left[0] == right[0] == "nfs" and left[1] == right[1] and _path_relation(left[2], right[2]) == "nested":
        reasons.append("non-CSI NFS exports on the same server are nested; the alias is ambiguous")
    return reasons


def mount_identity_required(source_pv, destination_pv):
    """Cross-kind and unresolved API identities stay ambiguous until the mounts are compared."""
    source_kind, dest_kind = classify(source_pv), classify(destination_pv)
    if not source_kind.get("ok") or not dest_kind.get("ok"):
        return True
    return source_kind["kind"] != dest_kind["kind"]


def _decode_mountinfo_path(value):
    """Decode the octal escapes mountinfo uses. A space is not a field break."""
    text = str(value or "")
    decoded = []
    index = 0
    while index < len(text):
        if text[index] == "\\" and index + 3 < len(text) and text[index + 1:index + 4].isdigit():
            decoded.append(chr(int(text[index + 1:index + 4], 8)))
            index += 4
            continue
        decoded.append(text[index])
        index += 1
    return "".join(decoded)


def _mountinfo_records(mountinfo_text):
    """major:minor, the root inside that filesystem, and the visible mountpoint."""
    records = []
    for line in str(mountinfo_text or "").splitlines():
        left, separator, _right = line.partition(" - ")
        fields = left.split()
        if not separator or len(fields) < 5:
            continue
        root = _decode_mountinfo_path(fields[3]).rstrip("/") or "/"
        where = _decode_mountinfo_path(fields[4]).rstrip("/") or "/"
        records.append({"device": fields[2], "root": root, "mountpoint": where})
    return records


def _covering_mount(records, path):
    path = path.rstrip("/") or "/"
    match = None
    for record in records:
        where = record["mountpoint"]
        # A mountpoint of "/" must cover every path. where + "/" would be "//" and match nothing.
        if where == "/" or path == where or path.startswith(where + "/"):
            if match is None or len(where) > len(match["mountpoint"]):
                match = record
    return match


def mount_identity_problems(source, destination, mountinfo_text=""):
    """Refuse the same directory, a nested mount, or two views of one filesystem tree.

    A shared enclosing mount is not two volumes. Sibling mountpoints are distinct only
    when each selected path is that mount's root and the decoded filesystem roots are
    not the same path or nested. Device id alone is not identity.
    """
    source_path, dest_path = Path(source), Path(destination)
    try:
        source_stat, dest_stat = source_path.stat(), dest_path.stat()
    except OSError as error:
        return [f"mounted identity is unreadable: {error.strerror}"]
    if (source_stat.st_dev, source_stat.st_ino) == (dest_stat.st_dev, dest_stat.st_ino):
        return ["source and destination are the same mounted directory"]
    source_text, dest_text = str(source_path).rstrip("/") or "/", str(dest_path).rstrip("/") or "/"
    if source_text != dest_text and (source_text.startswith(dest_text + "/") or dest_text.startswith(source_text + "/")):
        return ["mounted paths are nested"]
    records = _mountinfo_records(mountinfo_text)
    if not records:
        return []
    source_mount, dest_mount = _covering_mount(records, source_text), _covering_mount(records, dest_text)
    if source_mount is None or dest_mount is None:
        return ["selected path has no mountinfo record"]
    if source_mount["mountpoint"] != source_text or dest_mount["mountpoint"] != dest_text:
        return ["selected path is covered only by an enclosing mount"]
    if source_mount["device"] == dest_mount["device"]:
        relation = _path_relation(source_mount["root"], dest_mount["root"])
        if relation == "same":
            return ["source and destination mount the same filesystem root"]
        if relation == "nested":
            return ["mountpoints are disjoint but their filesystem roots are nested"]
    return []


def effective_storage_class(obj):
    """Match GetPersistentVolumeClaimClass / GetPersistentVolumeClass: beta annotation wins."""
    annotations = _meta(obj).get("annotations") or {}
    spec = (obj or {}).get("spec") or {}
    spec_present = "storageClassName" in spec
    spec_value = spec.get("storageClassName") if spec_present else None
    if BETA_STORAGE_CLASS in annotations:
        beta = annotations[BETA_STORAGE_CLASS]
        return {
            "effective": beta,
            "spec": spec_value,
            "beta": beta,
            "betaPresent": True,
            "conflict": spec_present and spec_value != beta,
        }
    return {
        "effective": spec_value if spec_present else "",
        "spec": spec_value,
        "beta": None,
        "betaPresent": False,
        "conflict": False,
    }


def inventory_class(claim, pv):
    """Source effective class, with the beta annotation winning over spec.storageClassName."""
    return {"claim": effective_storage_class(claim), "persistentVolume": effective_storage_class(pv)}


def class_conflict_record(source, selected):
    """Inventory the effective source class. Never treat a beta annotation as the target class."""
    info = effective_storage_class(source)
    record = {
        "effective": info["effective"],
        "spec": info["spec"],
        "betaPresent": info["betaPresent"],
        "specConflict": info["conflict"],
        "selectedTarget": selected,
        "betaCopied": False,
    }
    messages = []
    if info["conflict"]:
        messages.append("beta storage class disagrees with spec.storageClassName; inventory keeps the beta value")
    if info["betaPresent"] and info["beta"] != selected:
        messages.append("beta storage class was not copied because it overrides the selected target")
    if messages:
        record["visibleConflict"] = "; ".join(messages)
    return record


def without_beta_storage_class(annotations):
    copied = dict(annotations or {})
    copied.pop(BETA_STORAGE_CLASS, None)
    return copied


def release_policy_problems(source_pv, destination_pv):
    """Both policies are read before a binding is released.

    The local static deleter cleans a Released volume only when its policy is Delete
    and does nothing when the policy is Retain.
    """
    reasons = []
    for label, pv in (("source", source_pv), ("destination", destination_pv)):
        if not pv:
            reasons.append(f"{label} PV is missing; refusing to release a binding")
            continue
        policy = _spec(pv).get("persistentVolumeReclaimPolicy")
        if policy != "Retain":
            reasons.append(
                f"{label} reclaim policy is {policy or 'unset'}; "
                "Release is refused unless both volumes are Retain"
            )
    return reasons
