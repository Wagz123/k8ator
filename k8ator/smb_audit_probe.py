"""Test inheritance of SMB audit rules on an exclusive, empty staging share."""
import secrets
from contextlib import contextmanager

from .smb_file_security import parse_base, read_base
from .smb_native import ACE_AUDIT, SACL, SE_SACL_PRESENT, encode_ace, encode_acl, encode_descriptor
from .smb_streams import require, session
from .smbprotocol_adapter import SACL_WRITE_ACCESS


def _remove_on_close(fd):
    """Mark only the handle returned by our exclusive create. Never unlink by path."""
    from smbprotocol.file_info import FileDispositionInformation
    from smbprotocol.open import SMB2SetInfoRequest

    info = FileDispositionInformation()
    info["delete_pending"] = True
    request = SMB2SetInfoRequest()
    request["info_type"] = info.INFO_TYPE
    request["file_info_class"] = info.INFO_CLASS
    request["file_id"] = fd.file_id
    request["buffer"] = info.pack()
    tree = fd.tree_connect
    fd.connection.receive(fd.connection.send(request, tree.session.session_id, tree.tree_connect_id))


@contextmanager
def _fresh(endpoint, path, directory):
    from smbprotocol.open import CreateDisposition, ShareAccess

    client, share = endpoint
    fd = client._open(share, path, 0x10000 | 0x80, directory=directory, reparse=True,
                      disposition=CreateDisposition.FILE_CREATE,
                      share_access=ShareAccess.FILE_SHARE_READ | ShareAccess.FILE_SHARE_WRITE)
    try:
        yield
    finally:
        try:
            _remove_on_close(fd)
        finally:
            fd.close()


def _check_rule(endpoint, path, directory, expected_flags):
    raw, _ = read_base(endpoint, path, directory=directory)
    parsed = parse_base(raw)
    rules = (parsed["sacl"] or {}).get("aces", ())
    # Some servers report INHERITED_ACE and others omit that marker.
    require(parsed["sacl_present"] and any(
        ace["type"] == ACE_AUDIT and ace["mask"] == 2 and ace["sid"] == "S-1-1-0"
        and ace["flags"] & ~0x10 == expected_flags for ace in rules),
            "Destination did not preserve the test audit rule on new SMB objects. "
            "Check audit inheritance before migrating.")


def check_audit_inheritance(destination):
    """A representative success/failure audit ACE grants no access to any user."""
    from .smb_tree import children, opened

    parent = "k8ator-audit-" + secrets.token_hex(16)
    audit = encode_ace(ACE_AUDIT, 0xC3, 2, "S-1-1-0")
    descriptor = encode_descriptor(SE_SACL_PRESENT, None, None, None, encode_acl([audit]))
    with session(destination) as endpoint:
        client, share = endpoint
        with opened(endpoint, "", True) as root:
            require(next(children(root), None) is None, "Audit check requires an empty staging share")
        with _fresh(endpoint, parent, True):
            reply = client.set_security(share, parent, SACL, SACL_WRITE_ACCESS, descriptor, directory=True)
            require(reply["kind"] == "acknowledged", "Could not set the temporary SMB audit rule")
            _check_rule(endpoint, parent, True, 0xC3)
            # Read the newly created children as well as the parent. A directory must
            # carry both inheritance bits forward, while a file keeps the audit flags
            # only.
            for name, directory in (("file", False), ("folder", True)):
                path = parent + "\\" + name
                with _fresh(endpoint, path, directory):
                    _check_rule(endpoint, path, directory, 0xC3 if directory else 0xC0)
        with opened(endpoint, "", True) as root:
            require(next(children(root), None) is None, "Audit check did not leave an empty staging share")
