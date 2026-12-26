"""Gated review of one SMB security descriptor.

The review never opens cutover. Unreadable, unsupported, denied, and
unassessed portions stay blockers. A NULL DACL is not an empty DACL.
This module does not import Impacket or smbprotocol and does not choose
a project license.
"""
from __future__ import annotations

from .fidelity import GATED_PROFILES
from .smb_native import DACL, GROUP, OWNER, SACL, classify_security

REQUIRED = ("owner", "group", "dacl", "sacl")
BLOCKING = {"denied", "unreadable", "unsupported", "not_assessed", "incomplete", "error"}


def review(requested: int, ntstatus, descriptor: bytes | None) -> dict:
    """Classify a query and list why smb cutover stays closed."""
    classified = classify_security(requested, ntstatus, descriptor)
    blockers = []
    if "smb" in GATED_PROFILES:
        blockers.append("smb remains in GATED_PROFILES")
    families = classified.get("families") or {}
    # A successful query can cover just a subset of these families. Evaluate the request
    # mask and the returned descriptor together before treating a field as observed.
    for name in REQUIRED:
        family = families.get(name) or {"assessment": "not_assessed"}
        assessment = family.get("assessment")
        if assessment in BLOCKING:
            blockers.append(f"{name} is {assessment}")
        elif name == "dacl" and assessment == "null":
            blockers.append("dacl is null, which grants access and is not an empty DACL")
        elif name == "sacl" and assessment == "empty":
            blockers.append("sacl query returned an empty ACL; an empty SACL is not a pass")
    if classified.get("cutover") != "gated":
        blockers.append("classifier cutover flag is not gated")
    return {
        "profile": "smb",
        "cutover": False,
        "gated": True,
        "blockers": blockers,
        "control": classified.get("control"),
        "control_flags": classified.get("control_flags") or [],
        "rm_control": classified.get("rm_control"),
        "families": {
            name: (families.get(name) or {}).get("assessment", "not_assessed")
            for name in ("owner", "group", "dacl", "sacl", "label", "attribute", "scope")
        },
    }


def required_mask() -> int:
    """Owner, group, DACL, and SACL are requested separately from the default mask."""
    return OWNER | GROUP | DACL | SACL
