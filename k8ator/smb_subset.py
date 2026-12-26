"""Narrow SMB warm subset. This does not open cutover.

The verified subset is the default data stream, named streams (including a
zero-length stream), and the DOS bits read-only, hidden, and archive.
Anything else is an explicit blocked status and is not staged.

An extra ``:keep:$DATA`` is acceptable only when the copy is not promotable.
A promotable result is blocked: cutover is not justified by this subset.
"""
from __future__ import annotations

DOS_READONLY = 0x00000001
DOS_HIDDEN = 0x00000002
DOS_ARCHIVE = 0x00000020
DOS_NORMAL = 0x00000080
DOS_REPARSE = 0x00000400
VERIFIED_DOS = DOS_READONLY | DOS_HIDDEN | DOS_ARCHIVE
KEEP_STREAM = ":keep:$DATA"
SUBSET = ("::$DATA", ":name:$DATA", "dos:0x23")


def local_sam(domain) -> bool:
    """A single-label local or workgroup name. A realm is not local SAM."""
    if not isinstance(domain, str) or domain == "":
        return False
    if any(mark in domain for mark in (".", "@", "\\", "/")):
        return False
    return True


def dos_outside(attributes) -> int:
    """Bits other than the verified mask and FILE_ATTRIBUTE_NORMAL."""
    if isinstance(attributes, bool) or not isinstance(attributes, int) or attributes < 0:
        raise ValueError("DOS attributes must be a non-negative integer")
    return attributes & ~VERIFIED_DOS & ~DOS_NORMAL


def assess(plan: dict, observed: dict, identity: dict) -> dict:
    """Decide whether the verified subset may be staged. Never sets cutover."""
    blocked = []
    if plan.get("profile") != "smb-warm" or plan.get("mode") == "generic-copy":
        blocked.append({"field": "profile", "outcome": "blocked", "reason": "outside-verified-subset"})
    if not local_sam(identity.get("domain")):
        blocked.append({"field": "identity", "outcome": "blocked", "reason": "local-sam-required"})
    if plan.get("apply_dacl") or any(plan.get(key) for key in ("owner", "group", "dacl")):
        blocked.append({"field": "dacl", "outcome": "blocked", "reason": "owner-dacl-not-verified"})
    if plan.get("apply_sacl") or plan.get("sacl"):
        blocked.append({"field": "sacl", "outcome": "blocked", "reason": "sacl-not-verified"})
    if plan.get("inheritance"):
        blocked.append({"field": "inheritance", "outcome": "blocked", "reason": "inheritance-not-verified"})
    if observed.get("reparse") or (isinstance(observed.get("attributes"), int) and observed.get("attributes") & DOS_REPARSE):
        blocked.append({"field": "reparse", "outcome": "blocked", "reason": "reparse-not-followed"})
    attributes = observed.get("attributes")
    if attributes is not None:
        outside = dos_outside(attributes)
        if outside:
            blocked.append({"field": "dos", "outcome": "blocked", "reason": "dos-bit-outside-subset", "bits": outside})
    if observed.get("sharing_violation") or plan.get("writers"):
        blocked.append({"field": "writers", "outcome": "blocked", "reason": "shared-write"})
    if observed.get("shared_write_enforced") is False:
        blocked.append({"field": "writers", "outcome": "blocked", "reason": "shared-write-unproven"})
    return {
        "stage": not blocked,
        "blocked": blocked,
        "subset": list(SUBSET),
        "cutover": False,
        "promotable": False,
    }


def boundary(before: dict, after: dict) -> dict:
    """The source stream set and DOS mask must still match the copied boundary."""
    same = before.get("streams") == after.get("streams") and before.get("dos") == after.get("dos")
    return {
        "consistent": same,
        "outcome": "consistent" if same else "blocked",
        "reason": None if same else "source-changed",
        "before": before,
        "after": after,
        "cutover": False,
    }


def exact_stream_set(source_names, dest_names, *, promotable: bool) -> dict:
    """Name the final stream set. ``:keep:$DATA`` is not a promotion."""
    source = list(source_names)
    dest = list(dest_names)
    missing = [name for name in source if name not in dest]
    extra = [name for name in dest if name not in source]
    # The keep-stream exception exercises preservation during staging only. A request to
    # promote this limited profile must fail even when every stream name matches.
    if promotable:
        outcome, reason = "blocked", "cutover-not-justified"
    elif missing:
        outcome, reason = "blocked", "missing-stream"
    elif set(extra) - {KEEP_STREAM}:
        outcome, reason = "blocked", "extra-stream"
    elif extra:
        outcome, reason = "accepted-nonpromotable", "keep-stream-only"
    else:
        outcome, reason = "exact", "exact-set"
    return {
        "outcome": outcome,
        "reason": reason,
        "source": source,
        "destination": dest,
        "missing": missing,
        "extra": extra,
        "acceptable": outcome in {"exact", "accepted-nonpromotable"},
        "promotable": bool(promotable),
        "cutover": False,
    }


def pvc_progress(pvc_uid: str, role: str, copied: int, total, phase: str) -> dict:
    """One progress record for one PVC. The caller prints it as its own line."""
    if not isinstance(pvc_uid, str) or pvc_uid == "":
        raise ValueError("progress requires a PVC uid")
    if role not in {"source", "target"}:
        raise ValueError("progress role must be source or target")
    body = {
        "progress": "pvc",
        "pvc": pvc_uid,
        "role": role,
        "phase": phase,
        "copied": int(copied),
        "total": None if total is None else int(total),
    }
    return body
