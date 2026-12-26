"""NFSv4 metadata qualification for static spec.nfs and CSI-backed NFS.

The mount and the attribute probes decide what was proven. A driver name, a
vendor API, an access mode, or an empty Pod list does not. Unsupported,
read-denied, and unknown stay distinct from a successful empty result.
Cutover eligibility stays false in this slice.

This module does not copy rsync, rclone, or nfs4-acl-tools. The bench notes
name those references and the RFC behavior this code follows.
"""
import errno
import re
import struct
from pathlib import Path

CONTRACT = "k8ator.nfsv4-qualify.v1"
ELIGIBILITY = "k8ator.cutover-eligibility.v1"

UNSUPPORTED = "unsupported"
READ_DENIED = "read-denied"
EMPTY = "empty"
PRESENT = "present"
UNKNOWN = "unknown"
NONREPRESENTABLE = "nonrepresentable"
PROVEN = {EMPTY, PRESENT}


def _unsupported_errnos():
    found = {errno.EOPNOTSUPP}
    if hasattr(errno, "ENOTSUP"):
        found.add(errno.ENOTSUP)
    if hasattr(errno, "ENOSYS"):
        found.add(errno.ENOSYS)
    return found


UNSUPPORTED_ERRNOS = _unsupported_errnos()
DENIED_ERRNOS = {errno.EACCES, errno.EPERM}
SPECIAL_WHO = {"OWNER@", "GROUP@", "EVERYONE@"}
_ACE_TYPES = {"A": "ALLOW", "D": "DENY", "U": "AUDIT", "L": "ALARM"}
_NAME_FROM_TYPE = {value: value for value in _ACE_TYPES.values()}
_KNOWN_FLAGS = {
    "f": "FILE_INHERIT",
    "d": "DIRECTORY_INHERIT",
    "n": "NO_PROPAGATE",
    "i": "INHERIT_ONLY",
    "S": "SUCCESSFUL_ACCESS",
    "F": "FAILED_ACCESS",
    "g": "IDENTIFIER_GROUP",
    "I": "INHERITED",
}
_FLAG_ORDER = "fdniSFgI"
_FLAG_FROM_NAME = {
    "fileInherit": "f",
    "directoryInherit": "d",
    "noPropagate": "n",
    "inheritOnly": "i",
    "successfulAccess": "S",
    "failedAccess": "F",
    "identifierGroup": "g",
    "group": "g",
    "inherited": "I",
}
_MISSING = object()


class QualificationError(ValueError):
    def __init__(self, reasons):
        self.reasons = list(reasons)
        super().__init__("; ".join(self.reasons))


def canonical_native_acl(payload):
    """Keep every ordered nfsace4 field and clear only XDR string alignment bytes."""
    if len(payload) < 4:
        raise QualificationError(["native ACL has no entry count"])
    data = bytearray(payload)
    count, = struct.unpack_from(">I", data)
    pos = 4
    for _ in range(count):
        if pos + 16 > len(data):
            raise QualificationError(["native ACL contains a truncated entry"])
        kind, flags, _, size = struct.unpack_from(">IIII", data, pos)
        if kind > 3 or flags & ~0xff:
            raise QualificationError(["native ACL has an unqualified entry type or flag"])
        start = pos + 16
        end = start + size
        pos = end + (-size % 4)
        if not size or pos > len(data):
            raise QualificationError(["native ACL has an empty or truncated principal"])
        data[end:pos] = bytes(pos - end)
    if pos != len(data):
        raise QualificationError(["native ACL has trailing bytes after the last entry"])
    return bytes(data)


def classify_errno(error):
    """Map an OSError. Anything else is unknown and must fail closed."""
    if not isinstance(error, OSError) or error.errno is None:
        return UNKNOWN
    if error.errno in UNSUPPORTED_ERRNOS:
        return UNSUPPORTED
    if error.errno in DENIED_ERRNOS:
        return READ_DENIED
    return UNKNOWN


def _empty_read(payload):
    return payload == [] or payload == b"" or payload == "" or payload == ()


def observe(field, *, implemented, payload=_MISSING, error=None):
    """One facility probe.

    implemented False is the rclone GetMetadata case: the object does not
    implement the facility, so the result is unsupported. That is not an empty
    ACL, xattr list, or label. A successful payload of no entries is empty.
    The default missing payload is not that successful read.
    """
    if not implemented:
        if error is not None or payload is not _MISSING:
            raise QualificationError([f"{field} reported data without an implementation"])
        return {"field": field, "state": UNSUPPORTED, "reason": "facility is not implemented"}
    if error is not None:
        if payload is not _MISSING:
            raise QualificationError([f"{field} returned an error and a payload"])
        state = classify_errno(error)
        return {"field": field, "state": state, "errno": getattr(error, "errno", None), "reason": error.strerror or state}
    if payload is _MISSING or payload is None:
        return {
            "field": field,
            "state": UNKNOWN,
            "reason": "missing payload; a native read did not return an empty result",
        }
    if _empty_read(payload):
        return {"field": field, "state": EMPTY, "payload": payload}
    return {"field": field, "state": PRESENT, "payload": payload}


def require_proven(observation):
    """Required fidelity may use a present or positively empty result only."""
    state = observation.get("state")
    if state not in PROVEN:
        raise QualificationError([
            f"{observation.get('field')} is {state}; refusing to treat unsupported, read-denied, or unknown as empty"
        ])
    return observation


def _flag_text(flags):
    """Keep every flag bit. Known letters stay in protocol order; unknown text is appended."""
    if flags is None:
        return ""
    if isinstance(flags, str):
        known = "".join(char for char in _FLAG_ORDER if char in flags)
        unknown = "".join(char for char in flags if char not in _KNOWN_FLAGS)
        return known + unknown
    if not isinstance(flags, dict):
        raise QualificationError(["ACE flags are not a string or a record"])
    letters = []
    unknown = []
    for name, value in flags.items():
        if not value:
            continue
        letter = _FLAG_FROM_NAME.get(name)
        if letter is None:
            unknown.append(str(name))
        elif letter not in letters:
            letters.append(letter)
    text = "".join(char for char in _FLAG_ORDER if char in letters)
    if unknown:
        text += "[" + ",".join(unknown) + "]"
    return text


def _decorate(index, ace, flags):
    if not isinstance(ace, dict):
        raise QualificationError([f"ACE {index} is not a record"])
    type_name = ace.get("type")
    if type_name in _ACE_TYPES:
        type_name = _ACE_TYPES[type_name]
    unknown = [char for char in flags if char not in _KNOWN_FLAGS]
    record = {
        "index": index,
        "type": type_name,
        "flags": flags,
        "unknownFlags": unknown,
        "semantics": "unknown" if unknown else "known",
        "mask": ace.get("mask"),
        "who": ace.get("who"),
        "domain": ace.get("domain"),
        "numericId": ace.get("numericId"),
        "inheritOnly": "i" in flags,
        "fileInherit": "f" in flags,
        "directoryInherit": "d" in flags,
        "noPropagate": "n" in flags,
        "identifierGroup": "g" in flags,
        "successfulAccess": "S" in flags,
        "failedAccess": "F" in flags,
        "inherited": "I" in flags,
    }
    if record["type"] not in {"ALLOW", "DENY", "AUDIT", "ALARM"}:
        raise QualificationError([f"ACE {index} type is unknown"])
    if record["who"] not in SPECIAL_WHO and (record["numericId"] is None or not record["domain"]):
        raise QualificationError([f"ACE {index} principal is not a special who or a numeric id and domain"])
    return record


def normalize_ace(index, ace):
    return _decorate(index, ace, _flag_text(ace.get("flags")))


def raw_key(ace):
    """Ordered type, flags, access mask, and who. Nothing in those fields is dropped."""
    record = ace if "unknownFlags" in ace else normalize_ace(ace.get("index", 0), ace)
    return (record["type"], record["flags"], record["mask"], record["who"])


def parse_nfs4_acl_text(text, *, domain="defaultv4iddomain.com"):
    """Read nfs4_getfacl text. The who string and flag letters are kept intact."""
    aces = []
    for raw in str(text).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 4:
            raise QualificationError([f"unreadable NFSv4 ACL line: {line}"])
        kind, flagtext, who, mask = parts[0], parts[1], ":".join(parts[2:-1]), parts[-1]
        if kind not in _ACE_TYPES:
            raise QualificationError([f"unknown ACE type {kind}"])
        numeric = None
        ace_domain = None
        if who not in SPECIAL_WHO:
            ident, _sep, ace_domain = who.partition("@")
            if not ident.isdigit():
                raise QualificationError([f"principal {who} is not a numeric id or special who"])
            numeric = int(ident)
            ace_domain = ace_domain or domain
        aces.append(normalize_ace(len(aces), {
            "type": _ACE_TYPES[kind],
            "flags": flagtext,
            "who": who,
            "domain": ace_domain,
            "numericId": numeric,
            "mask": mask,
        }))
    return aces


def _ace_record(index, ace):
    return normalize_ace(index, ace)


def _rewrite_flags(flags, *, file_inherit=False, directory_inherit=False, inherit_only=False, no_propagate=False):
    """Change only the four inheritance letters. Group, audit, inherited, and unknown bits stay."""
    retained = "".join(char for char in flags if char not in "fdni")
    wanted = ""
    if file_inherit:
        wanted += "f"
    if directory_inherit:
        wanted += "d"
    if no_propagate:
        wanted += "n"
    if inherit_only:
        wanted += "i"
    return _flag_text(wanted + retained)


def _with_flags(record, flags):
    return _decorate(record["index"], record, flags)


def project_inheritance(aces):
    """RFC 7530 section 6.4.3.1, applied to one directory ACL.

    Inherit-only with neither FILE_INHERIT nor DIRECTORY_INHERIT does not
    grant access here and is not copied to a child. FILE_INHERIT alone is
    copied onto a new directory only as inherit-only, so it does not grant
    that directory access. NO_PROPAGATE stops at the child.
    """
    if not isinstance(aces, list):
        raise QualificationError(["NFSv4 ACE list is not a list"])
    access, files, directories = [], [], []
    for index, ace in enumerate(aces):
        record = _ace_record(index, ace)
        file_inherit = record["fileInherit"]
        dir_inherit = record["directoryInherit"]
        if not record["inheritOnly"]:
            access.append(record)
        if not file_inherit and not dir_inherit:
            continue
        if record["noPropagate"]:
            cleared = _with_flags(record, _rewrite_flags(record["flags"]))
            if file_inherit:
                files.append(cleared)
            if dir_inherit:
                directories.append(dict(cleared))
            continue
        if file_inherit:
            files.append(_with_flags(record, _rewrite_flags(record["flags"])))
        if dir_inherit:
            directories.append(_with_flags(record, _rewrite_flags(
                record["flags"], file_inherit=file_inherit, directory_inherit=True
            )))
        elif file_inherit:
            directories.append(_with_flags(record, _rewrite_flags(
                record["flags"], file_inherit=True, inherit_only=True
            )))
    return {"access": access, "fileChildren": files, "directoryChildren": directories}


def split_aces(aces):
    """Access ACEs are those that grant on this object. Child ACEs require a real inherit flag."""
    projected = project_inheritance(aces)
    return projected


def _same_ace(left, right):
    return (
        raw_key(left) == raw_key(right)
        and left["numericId"] == right["numericId"]
        and left["domain"] == right["domain"]
    )


def _same_ordered_aces(left, right):
    return len(left) == len(right) and all(_same_ace(a, b) for a, b in zip(left, right))


def refuse_unknown(records, what):
    retained = [record for record in records if record.get("unknownFlags")]
    if not retained:
        return records
    shown = ", ".join(f"{record['index']}:{''.join(record['unknownFlags'])}" for record in retained)
    raise QualificationError([
        f"{what} has unknown ACE flag semantics ({shown}); the bits were retained and not treated as understood"
    ])


def aces_equivalent(expected, observed):
    """Allow the RFC 7530 split of one effective inheritable ACE into an effective ACE plus an inherit-only copy."""
    expected = [normalize_ace(index, ace) for index, ace in enumerate(expected)]
    observed = [normalize_ace(index, ace) for index, ace in enumerate(observed)]
    index = 0
    # ACL order affects access. Consume the observed entries from left to right so only
    # adjacent halves can match a split ACE and no extra rule is ignored.
    for ace in expected:
        if index >= len(observed) or not _same_ace(ace, observed[index]):
            inheritable = ace["fileInherit"] or ace["directoryInherit"]
            if not ace["inheritOnly"] and not ace["noPropagate"] and inheritable and index + 1 < len(observed):
                effective = _with_flags(ace, _rewrite_flags(ace["flags"]))
                carried = _with_flags(ace, _rewrite_flags(
                    ace["flags"], file_inherit=ace["fileInherit"], directory_inherit=ace["directoryInherit"], inherit_only=True
                ))
                if _same_ace(effective, observed[index]) and _same_ace(carried, observed[index + 1]):
                    index += 2
                    continue
            return False
        index += 1
    return index == len(observed)


def mode_only_acl(aces):
    """OWNER@, GROUP@, and EVERYONE@ ALLOW entries are what a mode-bit map looks like."""
    if len(aces) != 3:
        return False
    records = [normalize_ace(index, ace) for index, ace in enumerate(aces)]
    return [ace["who"] for ace in records] == ["OWNER@", "GROUP@", "EVERYONE@"] and all(
        ace["type"] == "ALLOW" and not ace["inheritOnly"] and not ace["fileInherit"] and not ace["directoryInherit"]
        for ace in records
    )


def _records(aces):
    if not isinstance(aces, list):
        raise QualificationError(["NFSv4 readback is not an ACE list"])
    return [normalize_ace(index, ace) for index, ace in enumerate(aces)]


def require_native_readback(submitted, observed):
    """Fail closed when the server drops, reorders, or replaces the submitted ACL with mode bits."""
    submitted_records = _records(submitted)
    observed_records = _records(observed)
    refuse_unknown(submitted_records, "submitted ACL")
    refuse_unknown(observed_records, "readback")
    named_or_deny = any(ace["type"] == "DENY" or ace["who"] not in SPECIAL_WHO for ace in submitted_records)
    if named_or_deny and mode_only_acl(observed):
        raise QualificationError(["POSIX mode mapping is not a native NFSv4 ACL"])
    if not _same_ordered_aces(submitted_records, observed_records):
        raise QualificationError(["readback dropped, reordered, or rewrote an ACE; refusing the lossy ACL"])
    return observed_records


def require_child_readback(expected_records, observed_aces):
    """Inherited ACEs must be read back in order.

    Extra ALLOW entries for OWNER@, GROUP@, or EVERYONE@ are the mode
    supplement a server may add at create. They are not the inherited
    result. A named ACE or a DENY that was not expected is lossy, and a
    mode-only list is a false positive.
    """
    expected_records = _records(expected_records)
    observed = _records(observed_aces)
    refuse_unknown(expected_records, "expected child ACL")
    refuse_unknown(observed, "child readback")
    if expected_records and mode_only_acl(observed_aces):
        raise QualificationError(["child ACL is only a POSIX mode map"])
    cursor = 0
    supplement = []
    for expected in expected_records:
        found = False
        while cursor < len(observed):
            current = observed[cursor]
            cursor += 1
            if _same_ace(expected, current):
                found = True
                break
            if current["type"] == "ALLOW" and current["who"] in SPECIAL_WHO:
                supplement.append(current)
                continue
            raise QualificationError([
                f"unexpected {current['type']} {current['numericId'] or current['who']} before the inherited ACE"
            ])
        if not found:
            raise QualificationError([
                f"inherited {expected['type']} {expected['numericId'] or expected['who']} was not read back"
            ])
    while cursor < len(observed):
        current = observed[cursor]
        cursor += 1
        if current["type"] == "ALLOW" and current["who"] in SPECIAL_WHO:
            supplement.append(current)
            continue
        raise QualificationError([f"unexpected trailing {current['type']} {current['numericId'] or current['who']}"])
    return {"match": True, "modeSupplement": supplement}


def compare_aces(left, right):
    require_proven(left)
    require_proven(right)
    if left["state"] == EMPTY and right["state"] == EMPTY:
        if not isinstance(left.get("payload"), list) or left["payload"] or right.get("payload") != []:
            raise QualificationError(["empty ACL observations require positively read empty ACE lists"])
        return {"match": True, "access": [], "fileChildren": [], "directoryChildren": []}
    if left["state"] != PRESENT or right["state"] != PRESENT:
        raise QualificationError(["ACE comparison needs two present lists or two positive empty lists"])
    left_records, right_records = _records(left["payload"]), _records(right["payload"])
    refuse_unknown(left_records, "left ACL")
    refuse_unknown(right_records, "right ACL")
    if not _same_ordered_aces(left_records, right_records):
        raise QualificationError(["raw ordered type/flags/access-mask/who differ, or their numeric principals or domains differ"])
    one = split_aces(left["payload"])
    return {"match": True, "raw": [raw_key(ace) for ace in left_records], **one}


def qualify_owner(requested_uid, observed_uid, *, error=None, implemented=True):
    """Root squash and other maps are nonrepresentable, not a successful uid 0."""
    if not implemented or error is not None:
        return observe("owner", implemented=implemented, error=error)
    if requested_uid == 0 and observed_uid != 0:
        return {
            "field": "owner",
            "state": NONREPRESENTABLE,
            "requested": requested_uid,
            "observed": observed_uid,
            "reason": "uid 0 was not stored; root squash or an anonymous map is not the original owner",
        }
    if observed_uid is None:
        return {"field": "owner", "state": UNKNOWN, "reason": "owner probe returned no uid"}
    return {"field": "owner", "state": PRESENT, "payload": observed_uid}


def qualify_sec_label(label, *, implemented=True, error=None):
    """RFC 7862 keeps the label format and the policy identifier separate."""
    if not implemented or error is not None:
        return observe("sec_label", implemented=implemented, error=error)
    if label is None:
        return observe("sec_label", implemented=True)
    if label == {} or label == b"":
        return observe("sec_label", implemented=True, payload=[])
    if not isinstance(label, dict) or "format" not in label or "policy" not in label:
        return {"field": "sec_label", "state": UNKNOWN, "reason": "sec_label is missing format or policy"}
    if label.get("format") in {None, ""} or not isinstance(label.get("data"), (bytes, bytearray, list)):
        return {"field": "sec_label", "state": UNKNOWN, "reason": "sec_label format or data is not interpretable"}
    return {
        "field": "sec_label",
        "state": PRESENT,
        "payload": {"format": label["format"], "policy": label["policy"], "data": bytes(label["data"])},
        "enforced": False,
        "reason": "format and policy were read; server enforcement is not claimed",
    }


def _observe_list(field, *, implemented, names, error):
    if names is None:
        return observe(field, implemented=implemented, error=error)
    return observe(field, implemented=implemented, payload=list(names), error=error)


def qualify_xattr_facility(*, implemented, names=None, error=None):
    """RFC 8276 xattrs are not NFSv4 named attributes."""
    return _observe_list("xattr", implemented=implemented, names=names, error=error)


def qualify_named_attributes(*, implemented, names=None, error=None):
    return _observe_list("named_attributes", implemented=implemented, names=names, error=error)


def nfs_volume_source(pv):
    """Static spec.nfs and CSI NFS share this path. The driver string selects nothing."""
    spec = (pv or {}).get("spec") or {}
    nfs = spec.get("nfs") or {}
    if nfs.get("server") and nfs.get("path"):
        return {"kind": "static-nfs", "server": nfs["server"], "path": nfs["path"], "driver": None}
    driver = (spec.get("csi") or {}).get("driver")
    if driver:
        return {
            "kind": "csi-nfs",
            "driver": driver,
            "reason": "driver name is recorded and is not proof that NFSv4 ACLs, xattrs, or sec_label exist",
        }
    return {"kind": "unknown", "reason": "volume is neither static spec.nfs nor CSI"}


def writer_fence(access_modes, pod_names):
    """Record Kubernetes observations without assuming visibility into other NFS clients."""
    return {
        "quiesced": False,
        "accessModes": list(access_modes or []),
        "pods": list(pod_names or []),
        "reason": "An accessMode and an empty Pod list do not prove that every NFS client has stopped writing.",
    }


def _mount_path(text):
    return text.replace(r"\040", " ").replace(r"\011", "\t").replace(r"\012", "\n").replace(r"\134", "\\").rstrip("/") or "/"


def parse_mountinfo(text):
    mounts = []
    for line in str(text).splitlines():
        left, sep, right = line.partition(" - ")
        parts = left.split()
        right_parts = right.split()
        if not sep or len(parts) < 5 or len(right_parts) < 2:
            continue
        mounts.append({
            "mountpoint": _mount_path(parts[4]),
            "filesystemRoot": _mount_path(parts[3]),
            "fstype": right_parts[0],
            "source": right_parts[1],
            "options": right_parts[2] if len(right_parts) > 2 else "",
        })
    return mounts


def negotiated_version(options):
    for token in str(options).split(","):
        if token.startswith("vers=") or token.startswith("nfsvers="):
            return token.split("=", 1)[1]
    return ""


def qualify_mount(path, *, designated=None, server=None, export=None, mountinfo=None):
    """The path must be the designated mountpoint, and the negotiated version must be NFSv4.

    An enclosing mount is not evidence. fstype nfs without vers=4.x can be NFSv3.
    """
    path = _mount_path(str(path))
    designated = _mount_path(str(designated if designated is not None else path))
    if path != designated:
        raise QualificationError([f"{path} is not the designated mount {designated}"])
    if mountinfo is None:
        info = Path("/proc/self/mountinfo")
        if not info.is_file():
            raise QualificationError(["mount table is not available"])
        mountinfo = info.read_text(encoding="utf-8")
    found = [mount for mount in parse_mountinfo(mountinfo) if mount["mountpoint"] == designated]
    if not found:
        raise QualificationError([f"{designated} is not an exact mount; an enclosing mount is not NFSv4 evidence"])
    mount = found[-1]
    if mount["filesystemRoot"] != "/":
        raise QualificationError(["a mounted subdirectory cannot certify the entire designated export"])
    version = negotiated_version(mount["options"])
    if mount["fstype"] not in {"nfs", "nfs4"} or not re.fullmatch(r"4(?:\.[0-9]+)?", version):
        raise QualificationError([
            f"mount {designated} type {mount['fstype']} version {version or 'unspecified'} is not NFSv4"
        ])
    if server is not None or export is not None:
        expected = f"{server}:{export}"
        if mount["source"] != expected:
            raise QualificationError([f"mount source {mount['source']} is not the designated export {expected}"])
    return {
        "fstype": mount["fstype"],
        "version": version,
        "source": mount["source"],
        "path": designated,
        "options": mount["options"],
    }


def qualification_report(source, probes, *, access_modes=None, pod_names=None):
    """Assemble a report. Unknown required probes fail closed. Cutover stays off."""
    fields = {}
    limits = [
        "NFSv4 xattrs (RFC 8276) and named attributes are separate optional facilities.",
        "sec_label format and policy are separate (RFC 7862). Reading them does not prove enforcement.",
        "A successful empty ACL is not the same result as ENOTSUP, EOPNOTSUPP, or a missing metadata interface.",
    ]
    reasons = []
    for probe in probes:
        fields[probe["field"]] = probe
        if probe["state"] not in PROVEN:
            reasons.append(f"{probe['field']} is {probe['state']}")
            limits.append(f"{probe['field']} was not proven ({probe['state']}).")
    if reasons:
        # The report itself is still returned by qualify_or_refuse. Callers that
        # require the fields use require_report.
        pass
    return {
        "contract": CONTRACT,
        "source": source,
        "fields": fields,
        "limits": limits,
        "writers": writer_fence(access_modes, pod_names),
        "cutoverEligible": False,
        "eligibilityContract": ELIGIBILITY,
        "reason": "NFSv4 qualification does not authorize cutover",
    }


def require_report(report, required):
    missing = []
    for field in required:
        probe = (report.get("fields") or {}).get(field)
        if probe is None:
            missing.append(f"{field} was not probed")
            continue
        try:
            require_proven(probe)
        except QualificationError as error:
            missing.extend(error.reasons)
    if missing:
        raise QualificationError(missing)
    if report.get("cutoverEligible") is not False:
        raise QualificationError(["this slice must not mark cutover eligible"])
    return report
