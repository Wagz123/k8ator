"""Namespace-scoped SMB warm seed and resync.

This is not a cutover. smb stays in GATED_PROFILES. The optional live client is
Samba's smbclient and smbcacls, which are GPL-3 and are not imported or copied.
Tests pass a fake port. Credential values are never accepted or logged.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .fidelity import gated_profile

NT_STATUS_OK = "NT_STATUS_OK"
NT_STATUS_ACCESS_DENIED = "NT_STATUS_ACCESS_DENIED"
NT_STATUS_PRIVILEGE_NOT_HELD = "NT_STATUS_PRIVILEGE_NOT_HELD"
NT_STATUS_NO_SUCH_FILE = "NT_STATUS_NO_SUCH_FILE"
# smbclient del/rm list a directory mask first and returned NT_STATUS_NO_SUCH_FILE
# while the stream remained. CSI QA later deleted one named stream with
# Impacket SMBConnection.deleteFile on the literal file:stream:$DATA path.
# The sibling named stream and ::$DATA stayed after re-enumeration.
SMBCLIENT_DELETE_METHODS = ("del", "rm")
DELETE_FILE_METHOD = "deleteFile"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}")


@dataclass(frozen=True)
class CredentialRef:
    namespace: str
    name: str
    username_key: str
    password_key: str
    domain_key: str

    def __post_init__(self):
        for label, value in (
            ("namespace", self.namespace), ("name", self.name),
            ("username_key", self.username_key), ("password_key", self.password_key),
            ("domain_key", self.domain_key),
        ):
            if not isinstance(value, str) or not NAME.fullmatch(value):
                raise ValueError(f"credential {label} must be a name, not a secret value")

    def public(self):
        return {
            "namespace": self.namespace, "name": self.name,
            "usernameKey": self.username_key, "passwordKey": self.password_key,
            "domainKey": self.domain_key,
        }


def names_equal(left: str, right: str, *, case_sensitive: bool) -> bool:
    if case_sensitive:
        return left == right
    return left.casefold() == right.casefold()


def distinct_identities(source: dict, target: dict) -> bool:
    if source.get("handle") and source.get("handle") == target.get("handle"):
        return False
    if source.get("pvc_uid") and source.get("pvc_uid") == target.get("pvc_uid"):
        return False
    if source.get("share") == target.get("share") and source.get("subdir") == target.get("subdir"):
        return False
    return bool(source.get("handle") and target.get("handle") and source.get("pvc_uid") and target.get("pvc_uid"))


def contained(path: str, root: str) -> bool:
    path, root = path.replace("\\", "/").rstrip("/"), root.replace("\\", "/").rstrip("/")
    return path == root or path.startswith(root + "/")


def _path_problem(path: str):
    """Reject unnormalized paths instead of resolving them."""
    if not isinstance(path, str) or path == "":
        return "empty"
    if "\\" in path or ":" in path:
        return "separator"
    if path.startswith("/") or path.endswith("/"):
        return "unnormalized"
    parts = path.split("/")
    if any(part in (".", "..") for part in parts):
        return "dot-parent"
    if any(part == "" for part in parts):
        return "separator"
    return None


def _require_path(path: str, label: str) -> None:
    problem = _path_problem(path)
    if problem:
        raise ValueError(f"{label} has an unsafe {problem} path")


def _fold(path: str, case_sensitive: bool) -> list:
    parts = path.split("/")
    return parts if case_sensitive else [part.casefold() for part in parts]


def _same_or_nested(left: list, right: list) -> bool:
    if left == right:
        return True
    if len(left) < len(right) and left == right[:len(left)]:
        return True
    return len(right) < len(left) and right == left[:len(right)]


def _contained_segments(path: str, root: str) -> bool:
    file_parts, root_parts = path.split("/"), root.split("/")
    return len(file_parts) >= len(root_parts) and file_parts[:len(root_parts)] == root_parts


def _valid_digest(value):
    """A real SHA-256 hex digest. Missing values are not equal to each other."""
    if not isinstance(value, str) or len(value) != 64:
        return None
    if any(char not in "0123456789abcdef" for char in value):
        return None
    return value


def _duplicates(streams: list, case_sensitive: bool) -> list:
    seen = []
    dupes = []
    for item in streams:
        name = item.get("name")
        if any(names_equal(name, previous, case_sensitive=case_sensitive) for previous in seen):
            dupes.append(name)
        else:
            seen.append(name)
    return dupes


def _writer_block(plan: dict):
    writers = plan.get("writers", None)
    if "writers" not in plan or not isinstance(writers, list):
        return "writer state is missing or ambiguous"
    if any(not isinstance(item, str) or item == "" for item in writers):
        return "writer state is missing or ambiguous"
    if writers:
        return "live writers are active"
    return None


def stream_literal(file_path: str, stream_name: str) -> str:
    """Path passed to deleteFile. The raw name is already :stream:$DATA."""
    if stream_name == "::$DATA":
        raise ValueError("refusing to delete the unnamed base stream")
    if not stream_name.startswith(":") or not stream_name.endswith(":$DATA"):
        raise ValueError("stream name must be the raw :name:$DATA form")
    body = stream_name[1:-len(":$DATA")]
    if not body or "/" in body or "\\" in body or ":" in body:
        raise ValueError("stream name is not a single raw name")
    return file_path + stream_name


def interpret_stream_delete(method: str, ntstatus: str, still_present: bool, *, survivors_intact: bool = True) -> dict:
    """deleteFile is the verified removal. smbclient del/rm is not."""
    if method in SMBCLIENT_DELETE_METHODS and ntstatus == NT_STATUS_NO_SUCH_FILE and still_present:
        return {"removed": False, "outcome": "unsupported", "ntstatus": ntstatus, "method": method}
    success = ntstatus in (NT_STATUS_OK, "STATUS_SUCCESS")
    if method == DELETE_FILE_METHOD and success and not still_present and survivors_intact:
        return {"removed": True, "outcome": "removed", "ntstatus": ntstatus, "method": method}
    if method == DELETE_FILE_METHOD and success and not survivors_intact:
        return {"removed": False, "outcome": "failed", "ntstatus": ntstatus, "method": method, "reason": "base or sibling stream did not survive"}
    return {"removed": False, "outcome": "failed", "ntstatus": ntstatus, "method": method}


def prune_gate(source_status: str, source: dict, target: dict, staging_root: str, writers: list, job_entries: set, requested: list) -> dict:
    """Authorize a cleanup batch only if every requested stream belongs to the job."""
    reasons = []
    if source_status != NT_STATUS_OK:
        reasons.append("source enumeration did not succeed")
    if not distinct_identities(source, target):
        reasons.append("source and destination are not distinct")
    target_path = target.get("path") or ""
    if not contained(target_path, staging_root):
        reasons.append("target is not inside the job staging root")
    if writers:
        reasons.append("live writers are active")
    owned = []
    refused = []
    for name in requested:
        if name in job_entries:
            owned.append(name)
        else:
            refused.append(name)
    if refused:
        reasons.append("cleanup is limited to entries this job created")
    return {"delete": owned if not reasons else [], "refused": refused, "reasons": reasons}


def _match(name: str, streams: list, case_sensitive: bool):
    hits = [item for item in streams if names_equal(item["name"], name, case_sensitive=case_sensitive)]
    return hits


def _receipt(partial: bool, outcomes: list, sacl: dict, security: dict) -> dict:
    return {
        "cutoverEligible": False,
        "promotable": False,
        "partial": partial,
        "outcomes": outcomes,
        "sacl": sacl,
        "security": security,
        "linux_stat_used": False,
    }


def _sync_streams(plan, client, cred, source_streams, target_streams, outcomes):
    source, target, case_sensitive = plan["source"], plan["target"], plan["case_sensitive"]
    written = []
    transfer_incomplete = False
    for stream in source_streams:
        name, size = stream["name"], stream["size"]
        existing = _match(name, target_streams, case_sensitive)
        if len(existing) > 1:
            outcomes.append({"field": "stream", "name": name, "outcome": "ambiguous", "reason": "duplicate stream name"})
            transfer_incomplete = True
            continue
        if len(existing) == 1 and plan.get("metadata_only"):
            src_digest = _valid_digest(stream.get("sha256"))
            dst_digest = _valid_digest(existing[0].get("sha256"))
            if src_digest and dst_digest and src_digest == dst_digest and existing[0].get("size") == size:
                outcomes.append({"field": "stream", "name": name, "outcome": "unchanged", "size": size})
                continue
        status, payload = client.read_stream(plan["endpoint"], cred.public(), source["path"], name)
        if status != NT_STATUS_OK or payload is None or len(payload) != size:
            outcomes.append({"field": "stream", "name": name, "outcome": "incomplete", "ntstatus": status})
            transfer_incomplete = True
            continue
        if len(existing) == 1 and plan.get("metadata_only"):
            read_status, current = client.read_stream(plan["endpoint"], cred.public(), target["path"], name)
            if read_status != NT_STATUS_OK or current is None:
                outcomes.append({"field": "stream", "name": name, "outcome": "incomplete", "ntstatus": read_status})
                transfer_incomplete = True
                continue
            if current == payload:
                outcomes.append({"field": "stream", "name": name, "outcome": "unchanged", "size": size})
                continue
        put = client.write_stream(plan["endpoint"], cred.public(), target["path"], name, payload)
        if put != NT_STATUS_OK:
            outcomes.append({"field": "stream", "name": name, "outcome": "failed", "ntstatus": put})
            transfer_incomplete = True
            continue
        verify_status, verified = client.read_stream(plan["endpoint"], cred.public(), target["path"], name)
        if verify_status != NT_STATUS_OK or verified != payload:
            outcomes.append({"field": "stream", "name": name, "outcome": "failed", "reason": "target readback did not match"})
            transfer_incomplete = True
            continue
        outcomes.append({"field": "stream", "name": name, "outcome": "copied", "size": len(verified), "sha256": hashlib.sha256(verified).hexdigest()})
        written.append(name)
    return written, transfer_incomplete


def _reconcile_stale_streams(plan, client, cred, source_streams, transfer_incomplete, outcomes):
    source, target, case_sensitive = plan["source"], plan["target"], plan["case_sensitive"]
    partial = False
    refreshed_status, refreshed = client.list_streams(plan["endpoint"], cred.public(), target["path"])
    stale = []
    if refreshed_status != NT_STATUS_OK or refreshed is None:
        partial = True
        outcomes.append({"field": "stale-streams", "outcome": "incomplete", "ntstatus": refreshed_status})
    elif _duplicates(refreshed, case_sensitive):
        partial = True
        outcomes.append({"field": "stale-streams", "outcome": "ambiguous", "reason": "duplicate stream name"})
        for item_name in dict.fromkeys(plan.get("job_entries") or []):
            stale.append({"name": item_name, "removed": False, "outcome": "refused", "ntstatus": None, "method": None, "reason": "duplicate stream name"})
    else:
        stale_names = [item["name"] for item in refreshed if not _match(item["name"], source_streams, case_sensitive)]
        missing_expected = [stream["name"] for stream in source_streams if not _match(stream["name"], refreshed, case_sensitive)]
        writer_block = _writer_block(plan) if stale_names else None
        if not stale_names and not missing_expected and not transfer_incomplete:
            pass
        elif transfer_incomplete or missing_expected or writer_block:
            partial = True
            if transfer_incomplete:
                reason = "incomplete transfer"
            elif missing_expected:
                reason = "incomplete enumeration"
            else:
                reason = writer_block
            for item_name in stale_names:
                stale.append({"name": item_name, "removed": False, "outcome": "refused", "ntstatus": None, "method": None, "reason": reason})
        else:
            survivor_names = [item["name"] for item in refreshed]
            gate = prune_gate(
                refreshed_status, source, target, plan["staging_prefix"],
                plan["writers"], set(plan.get("job_entries") or []), stale_names,
            )
            stop_reason = None
            for item_name in stale_names:
                if stop_reason:
                    stale.append({"name": item_name, "removed": False, "outcome": "refused", "ntstatus": None, "method": None, "reason": stop_reason})
                    partial = True
                    continue
                if item_name not in gate["delete"]:
                    stale.append({"name": item_name, "removed": False, "outcome": "refused", "ntstatus": None, "method": None, "reasons": gate["reasons"]})
                    partial = True
                    continue
                method = plan.get("stream_delete_method") or DELETE_FILE_METHOD
                literal = stream_literal(target["path"], item_name) if method == DELETE_FILE_METHOD else None
                deleted = client.delete_stream(plan["endpoint"], cred.public(), target["path"], item_name, method)
                # Re-enumerate after each deletion. A success status cannot show that only
                # the requested stream disappeared or that the next removal is safe.
                again_status, again = client.list_streams(plan["endpoint"], cred.public(), target["path"])
                ambiguous = isinstance(again, list) and bool(_duplicates(again, case_sensitive))
                if again_status != NT_STATUS_OK or again is None or ambiguous:
                    effect = {
                        "removed": False,
                        "outcome": "ambiguous" if ambiguous else "failed",
                        "ntstatus": again_status,
                        "method": method,
                        "reason": "duplicate stream name" if ambiguous else "incomplete enumeration",
                    }
                    if literal:
                        effect["literal"] = literal
                    stale.append({"name": item_name, **effect})
                    partial = True
                    stop_reason = "prior delete did not verify"
                    continue
                still = bool(_match(item_name, again, case_sensitive))
                survivors = all(
                    _match(kept, again, case_sensitive)
                    for kept in survivor_names
                    if not names_equal(kept, item_name, case_sensitive=case_sensitive)
                )
                effect = interpret_stream_delete(method, deleted, still, survivors_intact=survivors)
                if literal:
                    effect["literal"] = literal
                stale.append({"name": item_name, **effect})
                if effect["removed"]:
                    survivor_names = [kept for kept in survivor_names if not names_equal(kept, item_name, case_sensitive=case_sensitive)]
                else:
                    partial = True
                    stop_reason = "prior delete did not verify"
    return stale, partial


def warm_copy(plan: dict, client) -> dict:
    """Seed or resync SMB streams. Never promotes a cutover receipt."""
    if plan.get("mode") == "generic-copy":
        gated_profile("smb")
    if plan.get("profile") != "smb-warm":
        raise ValueError("SMB warm copy requires profile smb-warm; generic smb preservation stays gated")
    cred = CredentialRef(**plan["credential"])
    if cred.namespace != plan["endpoint"]["namespace"]:
        raise ValueError("credential namespace must match the fixture endpoint namespace")
    source, target = plan["source"], plan["target"]
    if not distinct_identities(source, target):
        raise ValueError("source and target identities are not distinct")
    if "case_sensitive" not in plan:
        return _receipt(True, [{"field": "names", "outcome": "unsupported", "reason": "backend case policy was not supplied"}], {"passed": False, "ntstatus": None}, {})
    case_sensitive = plan["case_sensitive"]
    if plan.get("stat") is not None:
        raise ValueError("Linux stat is not an SMB security or identity result")
    prefix = plan["staging_prefix"]
    _require_path(prefix, "staging root")
    _require_path(source["path"], "source")
    _require_path(target["path"], "target")
    if not _contained_segments(target["path"], prefix):
        raise ValueError("target path is outside the fresh staging prefix")
    if names_equal(str(source.get("share") or ""), str(target.get("share") or ""), case_sensitive=case_sensitive) and _same_or_nested(
        _fold(source["path"], case_sensitive), _fold(target["path"], case_sensitive),
    ):
        raise ValueError("source and target overlap in the same share")

    list_status, source_streams = client.list_streams(plan["endpoint"], cred.public(), source["path"])
    outcomes = []
    partial = list_status != NT_STATUS_OK or source_streams is None
    if partial:
        outcomes.append({"field": "streams", "outcome": "incomplete", "ntstatus": list_status})
        return _receipt(True, outcomes, {"passed": False, "ntstatus": None}, {})

    target_status, target_streams = client.list_streams(plan["endpoint"], cred.public(), target["path"])
    if target_status != NT_STATUS_OK or target_streams is None:
        outcomes.append({"field": "target-streams", "outcome": "incomplete", "ntstatus": target_status})
        return _receipt(True, outcomes, {"passed": False, "ntstatus": None}, {})

    if _duplicates(source_streams, case_sensitive) or _duplicates(target_streams, case_sensitive):
        outcomes.append({"field": "streams", "outcome": "ambiguous", "reason": "duplicate stream name"})
        return _receipt(True, outcomes, {"passed": False, "ntstatus": None}, {})

    written, transfer_incomplete = _sync_streams(plan, client, cred, source_streams, target_streams, outcomes)
    partial |= transfer_incomplete
    stale, incomplete = _reconcile_stale_streams(plan, client, cred, source_streams, transfer_incomplete, outcomes)
    partial |= incomplete
    security = {}
    if plan.get("apply_dacl"):
        set_status = client.set_owner_group_dacl(
            plan["endpoint"], cred.public(), target["path"], plan["owner"], plan["group"], plan["dacl"],
        )
        read_status, readback = client.query_security(plan["endpoint"], cred.public(), target["path"], "dacl")
        matched = set_status == NT_STATUS_OK and read_status == NT_STATUS_OK and readback == plan["dacl"]
        security = {"outcome": "matched" if matched else "failed", "set": set_status, "read": read_status, "native": True}
        if not matched:
            partial = True
    # The fixture records query status without comparing SACL contents. Leave fidelity
    # incomplete even when the server accepts the query.
    sacl_status, _sacl = client.query_security(plan["endpoint"], cred.public(), target["path"], "sacl")
    sacl = {"passed": False, "ntstatus": sacl_status, "outcome": "failed" if sacl_status != NT_STATUS_OK else "unsupported"}
    if sacl_status != NT_STATUS_OK or not sacl["passed"]:
        partial = True
    outcomes.append({"field": "sacl", "outcome": sacl["outcome"], "ntstatus": sacl_status})
    receipt = _receipt(partial, outcomes, sacl, security)
    receipt["streams_written"] = written
    receipt["stale"] = stale
    receipt["credential"] = cred.public()
    return receipt

def bounded_copy(plan, client):
    """Chunked warm transfer. Never promotable and never a cutover."""
    from .smb_bounded import bounded_copy as _bounded_copy
    return _bounded_copy(plan, client)
