"""Optional native SMB metadata. Never uses a provisioner credential.

The mounted byte copy does not become owner, group, DACL, or SACL fidelity.
A scoped data credential may be inspected by a caller-supplied read-only query.
This module does not open a share by itself, and a DACL result is not full fidelity.
"""
from __future__ import annotations


SCOPED_SECRET = "k8ator-smb-data"
PROVISIONER_SECRET = "smb-provision-cred"


def assess_native(*, secret_name: str, fstype_source: str, fstype_target: str, query=None) -> dict:
    """Decide whether native metadata was verified. query is not called without a scoped secret."""
    body = {
        "state": "inaccessible",
        "reason": "no-scoped-credential",
        "ownerVerified": False,
        "groupVerified": False,
        "daclVerified": False,
        "saclVerified": False,
        "streamsVerified": False,
        "daclEqualsFull": False,
    }
    if secret_name == PROVISIONER_SECRET:
        body["reason"] = "provisioner-credential"
        return body
    if secret_name != SCOPED_SECRET:
        return body
    if fstype_source != "cifs" or fstype_target != "cifs":
        body["reason"] = "no-mount-endpoint"
        return body
    if query is None:
        body["reason"] = "no-independent-readback"
        return body
    try:
        report = query()
    except Exception:
        body["reason"] = "adapter-failed"
        return body
    if not isinstance(report, dict):
        body["reason"] = "adapter-failed"
        return body
    # Accept only explicit boolean evidence for each family. An adapter's status text or
    # aggregate success flag cannot fill in a missing readback.
    for key in ("ownerVerified", "groupVerified", "daclVerified", "saclVerified", "streamsVerified"):
        body[key] = report.get(key) is True
    body["daclEqualsFull"] = False
    if body["saclVerified"] and body["daclVerified"] and body["ownerVerified"] and body["groupVerified"] and body["streamsVerified"]:
        body["state"] = "verified"
        body["reason"] = "fresh-readback"
        return body
    body["state"] = "incomplete"
    body["reason"] = "sacl-not-verified" if body["daclVerified"] and not body["saclVerified"] else "partial-readback"
    return body
