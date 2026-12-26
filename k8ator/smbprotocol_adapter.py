"""Authenticated SMB descriptor query, set, and fresh readback.

Uses smbprotocol==1.17.0. Query and ACL updates open existing objects only.
Promotion stays disabled. Impacket is not imported. The caller supplies the
password; this module does not store it.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass

from .fidelity import GATED_PROFILES
from .smb_descriptor import review

PINNED_SMBPROTOCOL = "1.17.0"
# ACCESS_SYSTEM_SECURITY | WRITE_DAC. The reference SACL writer uses only this mask.
SACL_WRITE_ACCESS = 0x01040000
PROMOTION_ENABLED = False


@dataclass(frozen=True)
class TransportPolicy:
    """Caller policy. Nothing here retries a weaker choice."""

    require_signing: bool = True
    require_encryption: bool = False
    auth_protocol: str = "negotiate"


class AuthPolicyError(Exception):
    def __init__(self, kind: str, detail: str):
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


def promotion_allowed() -> bool:
    return False


def explain_status(ntstatus: str) -> str:
    text = (ntstatus or "").lower()
    if "status_success" in text and "denied" not in text and "privilege" not in text:
        return "success"
    if "privilege_not_held" in text or "access_denied" in text or "0xc0000022" in text or "0xc0000061" in text:
        return "denied"
    if not text:
        return "unknown"
    return "unknown"


def classify_query(query_kind: str, close_error: str | None) -> str:
    """A query is verified only when the query and the close both succeeded."""
    if query_kind != "success":
        return query_kind if query_kind in ("denied", "unknown", "untested") else "unknown"
    if close_error:
        return "unverified"
    return "verified"


def classify_set(set_kind: str, close_error: str | None) -> str:
    """A successful set is only acknowledged, and a close error drops even that."""
    if set_kind != "success":
        return set_kind if set_kind in ("denied", "unknown", "untested") else "unknown"
    if close_error:
        return "unverified"
    return "acknowledged"


def auth_plan(policy: TransportPolicy) -> dict:
    """Describe the requested transport and local prerequisites without opening a session."""
    if policy.auth_protocol not in ("negotiate", "ntlm", "kerberos"):
        raise ValueError("auth_protocol must be negotiate, ntlm, or kerberos")
    if policy.auth_protocol == "kerberos":
        try:
            import gssapi  # noqa: F401
        except ImportError:
            return {
                "proceed": False,
                "kind": "untested",
                "detail": "Kerberos/AD is untested; GSSAPI is not available and no weaker auth is attempted",
            }
        return {
            "proceed": True,
            "kind": "untested",
            "detail": "Kerberos/AD was requested. This lab has no AD, so a live Kerberos session is untested",
            "auth_protocol": "kerberos",
            "require_signing": policy.require_signing,
            "require_encryption": policy.require_encryption,
        }
    return {
        "proceed": True,
        "kind": "requested",
        "auth_protocol": policy.auth_protocol,
        "require_signing": policy.require_signing,
        "require_encryption": policy.require_encryption,
    }


def _require_library():
    from importlib.metadata import version

    found = version("smbprotocol")
    if found != PINNED_SMBPROTOCOL:
        raise RuntimeError("smbprotocol pin is %s, found %s" % (PINNED_SMBPROTOCOL, found))


def _status_text(exc: Exception) -> str:
    header = getattr(exc, "header", None)
    if header is not None:
        try:
            code = int(header["status"].get_value())
        except Exception:
            code = None
        if code is not None:
            return "0x%08x" % (code & 0xFFFFFFFF)
    text = str(exc)
    for name in ("STATUS_SUCCESS", "STATUS_PRIVILEGE_NOT_HELD", "STATUS_ACCESS_DENIED", "STATUS_INVALID_PARAMETER", "STATUS_OBJECT_NAME_NOT_FOUND"):
        if name in text:
            return name
    return type(exc).__name__


def _reestablish(base, server, previous):
    """Set SMB2 SESSION_SETUP.PreviousSessionId only on this new connection."""
    class Reestablish(base):
        def send(self, message, *args, **kwargs):
            from smbprotocol.session import SMB2SessionSetupRequest
            if isinstance(message, SMB2SessionSetupRequest):
                if self.server_guid != server:
                    raise ValueError("SMB server identity changed")
                message["previous_session_id"] = previous
            return super().send(message, *args, **kwargs)
    return Reestablish


class DescriptorClient:
    """One authenticated session. Metadata methods do not create or truncate."""

    def __init__(self, host: str, port: int, username: str, password: str, policy: TransportPolicy | None = None, *, previous=None):
        _require_library()
        from smbprotocol.connection import Connection
        from smbprotocol.session import Session

        self.policy = policy or TransportPolicy()
        plan = auth_plan(self.policy)
        self.auth = plan
        # Importable GSSAPI is only a prerequisite. An explicit Kerberos request remains
        # gated here even if the dependency is present.
        if not plan["proceed"] or plan.get("kind") == "untested" and self.policy.auth_protocol == "kerberos":
            raise AuthPolicyError(plan["kind"], plan["detail"])
        self.username = username
        guid = uuid.uuid4()
        # A replacement must identify the previous client as well as the previous session.
        # Ordinary connections always start with a fresh client GUID.
        if previous is not None:
            server, guid, session_id = previous
            Connection = _reestablish(Connection, server, session_id)
        self._connection = Connection(guid, host, port=port, require_signing=plan["require_signing"])
        self._connection.connect(timeout=20)
        self._session = Session(
            self._connection,
            username=username,
            password=password,
            require_encryption=plan["require_encryption"],
            auth_protocol=plan["auth_protocol"],
        )
        try:
            self._session.connect()
        except Exception:
            self._connection.disconnect()
            raise
        self._trees = {}

    def session_identity(self):
        return [self._connection.server_guid.hex, self._connection.client_guid.hex, self._session.session_id]

    def close(self):
        errors = []
        for tree in list(self._trees.values()):
            try:
                tree.disconnect()
            except Exception as exc:
                errors.append(_status_text(exc))
        self._trees.clear()
        for closer in (self._session, self._connection):
            try:
                closer.disconnect()
            except Exception as exc:
                errors.append(_status_text(exc))
        return errors

    def _tree(self, share: str):
        if share not in self._trees:
            from smbprotocol.tree import TreeConnect

            tree = TreeConnect(self._session, share)
            tree.connect()
            self._trees[share] = tree
        return self._trees[share]

    def _open(self, share: str, path: str, access: int, *, directory: bool, disposition: int, share_access=None, reparse=False):
        from smbprotocol.file_info import FileAttributes
        from smbprotocol.open import CreateOptions, ImpersonationLevel, Open, ShareAccess

        options = CreateOptions.FILE_DIRECTORY_FILE if directory else CreateOptions.FILE_NON_DIRECTORY_FILE
        if reparse:
            options |= CreateOptions.FILE_OPEN_REPARSE_POINT
        handle = Open(self._tree(share), path.replace("/", "\\"))
        handle.create(
            ImpersonationLevel.Impersonation,
            access,
            FileAttributes.FILE_ATTRIBUTE_NORMAL,
            (ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE | ShareAccess.FILE_SHARE_DELETE) if share_access is None else share_access,
            disposition,
            options,
        )
        return handle

    def query(self, share: str, path: str, information: int, access: int, *, directory: bool = False) -> dict:
        """Read security from an existing file or directory. Does not create or truncate."""
        from smbprotocol.open import CreateDisposition, SMB2QueryInfoRequest, SMB2QueryInfoResponse

        try:
            handle = self._open(share, path, access, directory=directory, disposition=CreateDisposition.FILE_OPEN)
        except Exception as exc:
            text = _status_text(exc)
            return _query_result(explain_status(text), text, None, information, None)
        close_error = None
        try:
            request = SMB2QueryInfoRequest()
            request["info_type"] = 3
            request["file_info_class"] = 0
            request["output_buffer_length"] = 65535
            request["additional_information"] = information
            request["file_id"] = handle.file_id
            sent = handle.connection.send(request, handle.tree_connect.session.session_id, handle.tree_connect.tree_connect_id)
            response = handle.connection.receive(sent)
            parsed = SMB2QueryInfoResponse()
            parsed.unpack(response["data"].get_value())
            raw = bytes(parsed["buffer"].get_value())
            kind, status = "success", "STATUS_SUCCESS"
        except Exception as exc:
            raw = None
            status = _status_text(exc)
            kind = explain_status(status)
        try:
            handle.close()
        except Exception as exc:
            close_error = _status_text(exc)
        return _query_result(kind, status, raw, information, close_error)

    def set_security(self, share: str, path: str, information: int, access: int, descriptor, *, directory: bool = False, reread: bool = False) -> dict:
        """Update security on an existing object. The set response is not fresh-query proof."""
        from smbprotocol.open import CreateDisposition, SMB2SetInfoRequest

        try:
            handle = self._open(share, path, access, directory=directory, disposition=CreateDisposition.FILE_OPEN)
        except Exception as exc:
            text = _status_text(exc)
            return _set_result(explain_status(text), text, None, information, None)
        close_error = None
        sent_bytes = None
        same_open = None
        try:
            sent_bytes = bytes(descriptor if isinstance(descriptor, (bytes, bytearray)) else descriptor.pack())
            request = SMB2SetInfoRequest()
            request["info_type"] = 3
            request["file_info_class"] = 0
            request["additional_information"] = information
            request["file_id"] = handle.file_id
            request["buffer"] = sent_bytes
            sent = handle.connection.send(request, handle.tree_connect.session.session_id, handle.tree_connect.tree_connect_id)
            handle.connection.receive(sent)
            kind, status = "success", "STATUS_SUCCESS"
            if reread:
                same_open = self._query_handle(handle, information)
        except Exception as exc:
            status = _status_text(exc)
            kind = explain_status(status)
        try:
            handle.close()
        except Exception as exc:
            close_error = _status_text(exc)
        result = _set_result(kind, status, sent_bytes, information, close_error)
        if same_open is not None:
            same_open["kind"] = "same_open_not_fresh"
            same_open["verified"] = False
            result["same_open"] = {key: value for key, value in same_open.items() if key != "raw"}
            result["same_open_raw"] = same_open.get("raw")
        return result

    def _query_handle(self, handle, information: int) -> dict:
        from smbprotocol.open import SMB2QueryInfoRequest, SMB2QueryInfoResponse

        request = SMB2QueryInfoRequest()
        request["info_type"] = 3
        request["file_info_class"] = 0
        request["output_buffer_length"] = 65535
        request["additional_information"] = information
        request["file_id"] = handle.file_id
        sent = handle.connection.send(request, handle.tree_connect.session.session_id, handle.tree_connect.tree_connect_id)
        response = handle.connection.receive(sent)
        parsed = SMB2QueryInfoResponse()
        parsed.unpack(response["data"].get_value())
        raw = bytes(parsed["buffer"].get_value())
        return _query_result("success", "STATUS_SUCCESS", raw, information, None)

    def create_object(self, share: str, path: str, access: int, *, directory: bool) -> dict:
        """Explicit create. Metadata query and set never call this."""
        from smbprotocol.open import CreateDisposition

        try:
            handle = self._open(share, path, access, directory=directory, disposition=CreateDisposition.FILE_CREATE)
        except Exception as exc:
            text = _status_text(exc)
            return _query_result(explain_status(text), text, None, 0, None)
        close_error = None
        try:
            handle.close()
        except Exception as exc:
            close_error = _status_text(exc)
        result = _query_result("success", "STATUS_SUCCESS", None, 0, close_error)
        result["created"] = result["kind"] == "verified"
        return result


def _query_result(kind: str, ntstatus: str, raw: bytes | None, information: int, close_error: str | None) -> dict:
    final = classify_query(kind, close_error)
    assessed = None
    # Consumers may compare the raw buffer directly. Discard it on a failed close so they
    # cannot accidentally use a rejected query as evidence.
    if final == "verified" and raw:
        assessed = review(information, "STATUS_SUCCESS", raw)
    elif final != "verified":
        raw = None
    return {
        "library": "smbprotocol",
        "version": PINNED_SMBPROTOCOL,
        "promotion": promotion_allowed(),
        "gated": "smb" in GATED_PROFILES,
        "kind": final,
        "ntstatus": ntstatus,
        "close_error": close_error,
        "information": information,
        "sha256": __import__("hashlib").sha256(raw).hexdigest() if raw else None,
        "length": len(raw) if raw else 0,
        "raw": raw,
        "review": assessed,
    }


def _set_result(kind: str, ntstatus: str, sent: bytes | None, information: int, close_error: str | None) -> dict:
    final = classify_set(kind, close_error)
    return {
        "library": "smbprotocol",
        "version": PINNED_SMBPROTOCOL,
        "promotion": promotion_allowed(),
        "gated": "smb" in GATED_PROFILES,
        "kind": final,
        "verified": False,
        "ntstatus": ntstatus,
        "close_error": close_error,
        "information": information,
        "sent_sha256": __import__("hashlib").sha256(sent).hexdigest() if sent and final == "acknowledged" else None,
        "raw": None,
        "review": None,
    }
