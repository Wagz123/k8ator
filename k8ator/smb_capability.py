"""Exact SMB capability gates. This does not open cutover and does not require AD.

Each row is a gate, not a claim that the lab has demonstrated that behavior.
Parser-tested means unit tests classify bytes. Live-subset means an earlier
disposable fixture observed that one case. Untested means this tree has no
proof. Refused means the normal worker or fidelity gate stops before a copy.
"""
from __future__ import annotations

from .fidelity import GATED_PROFILES, gated_profile
from .smb_warm_worker import FIXTURE_RUNNER, GENERAL_SCHEDULING, main as worker_main

CAPABILITIES = (
    {
        "name": "owner-group-dacl-sacl-query",
        "status": "parser-tested",
        "cutover": False,
        "detail": "classify_security and smb_descriptor.review score owner, group, DACL, and SACL. A missing or denied SACL is not empty, and a NULL DACL is not an empty DACL.",
    },
    {
        "name": "sacl-and-flush-subset",
        "status": "live-subset",
        "cutover": False,
        "detail": "Disposable fixture runs have seen NT_STATUS_PRIVILEGE_NOT_HELD for SACL and STATUS_SUCCESS for SMB2 FLUSH on a bounded stream. That is not inheritance fidelity and not a general worker.",
    },
    {
        "name": "acl-inheritance",
        "status": "untested",
        "cutover": False,
        "detail": "The INHERITED ACE bit and auto-inherit control flags are parsed. Samba 4.23.6 did not keep them on a child, so a copied ACE list is not inheritance proof.",
    },
    {
        "name": "alternate-data-streams",
        "status": "live-subset",
        "cutover": False,
        "detail": "A bounded fixture copied ::$DATA, a nonempty named stream, and a zero-length named stream. A second read-only SMB session checked the names, sizes, and SHA-256. A destination that refused a stream left completion false. This is not a general worker.",
    },
    {
        "name": "dos-attributes",
        "status": "live-subset",
        "cutover": False,
        "detail": "The same bounded run preserved FILE_ATTRIBUTE_READONLY, HIDDEN, and ARCHIVE (mask 0x23) and a second session read that mask back. Other FILE_ATTRIBUTE_* bits remain untested. Setting the read-only bit on the destination made it refuse a stream.",
    },
    {
        "name": "reparse-and-links",
        "status": "refused",
        "cutover": False,
        "detail": "The warm subset blocks FILE_ATTRIBUTE_REPARSE_POINT and does not follow it. This Samba server accepted the set and read back FILE_ATTRIBUTE_NORMAL, so no reparse point was stored. Directory copy still refuses a symlink. A real reparse point is not a qualified copy.",
    },
    {
        "name": "external-writers-locks-durable-handles",
        "status": "untested",
        "cutover": False,
        "detail": "Share modes on an open are not a byte-range lock, a lease, or a durable handle. External writers are not fenced.",
    },
    {
        "name": "active-directory",
        "status": "untested",
        "cutover": False,
        "detail": "Kerberos or AD is untested when requested. The client does not drop to a weaker protocol. NTLM fixture auth is not AD.",
    },
    {
        "name": "normal-web-worker",
        "status": "live-subset",
        "cutover": False,
        "detail": "An admitted Job runs python3 -m k8ator.smb_warm_worker stage and mounts the two claims. It does not delete or truncate until cluster, namespace, PVC, and PV uids and an exclusive lease prove an empty or run-owned target. A claim selection is not that proof. It does not parse a CSI handle or mount a provisioner Secret. Native SMB metadata stays inaccessible. A DACL match is not full fidelity. The result is not promotable.",
    },
)


def capability_report() -> dict:
    """Return the gate table. smb stays gated. Nothing here sets cutover true."""
    # This table describes the generic fidelity profile. The dedicated Kubernetes SMB
    # coordinator enforces its own admission and verification requirements.
    if "smb" not in GATED_PROFILES:
        raise RuntimeError("smb left GATED_PROFILES; refusing to publish a capability report")
    rows = []
    for item in CAPABILITIES:
        row = dict(item)
        if row.get("cutover") is not False or row["status"] not in {"parser-tested", "live-subset", "untested", "refused"}:
            raise RuntimeError("capability row is not a closed gate")
        rows.append(row)
    return {
        "profile": "smb",
        "blanket": False,
        "ad_required": False,
        "cutover": False,
        "gated": True,
        "general_scheduling": GENERAL_SCHEDULING,
        "fixture_runner": FIXTURE_RUNNER,
        "capabilities": rows,
    }


def refuse_web_worker() -> dict:
    """Invoke the normal worker entry. It must exit before scheduling a copy."""
    try:
        worker_main([])
    except SystemExit as exc:
        message = exc.code if isinstance(exc.code, str) else str(exc)
        return {"refused": True, "message": message, "scheduled": False}
    return {"refused": False, "message": "", "scheduled": True}


def refuse_fidelity() -> dict:
    """The posix copy path must reject smb before reading a tree."""
    try:
        gated_profile("smb")
    except ValueError as exc:
        return {"refused": True, "message": str(exc)}
    return {"refused": False, "message": ""}
