"""Read-only classification of SMB security descriptors and named streams.

The parser consumes bytes already returned by an SMB query. It does not open a
share, change a descriptor, or approve cutover. A portion that was not
requested is not assessed. A NULL DACL and a present empty DACL are different
results: NULL grants access and empty denies it.
"""
from __future__ import annotations

import hashlib
import uuid

OWNER = 0x00000001
GROUP = 0x00000002
DACL = 0x00000004
SACL = 0x00000008
LABEL = 0x00000010
ATTRIBUTE = 0x00000020
SCOPE = 0x00000040

SE_DACL_PRESENT = 0x0004
SE_SACL_PRESENT = 0x0010
SE_DACL_PROTECTED = 0x1000
SE_SACL_PROTECTED = 0x2000
SE_SELF_RELATIVE = 0x8000
SE_RM_CONTROL_VALID = 0x4000

ACE_ALLOWED = 0x00
ACE_DENIED = 0x01
ACE_AUDIT = 0x02
ACE_LABEL = 0x11
ACE_ATTRIBUTE = 0x12
ACE_SCOPE = 0x13
INHERITED = 0x10

PORTIONS = (
    ("owner", OWNER, None),
    ("group", GROUP, None),
    ("dacl", DACL, None),
    ("sacl", SACL, ACE_AUDIT),
    ("label", LABEL, ACE_LABEL),
    ("attribute", ATTRIBUTE, ACE_ATTRIBUTE),
    ("scope", SCOPE, ACE_SCOPE),
)

_CONTROL_NAMES = (
    (0x0001, "OWNER_DEFAULTED"),
    (0x0002, "GROUP_DEFAULTED"),
    (0x0004, "DACL_PRESENT"),
    (0x0008, "DACL_DEFAULTED"),
    (0x0010, "SACL_PRESENT"),
    (0x0020, "SACL_DEFAULTED"),
    (0x0100, "DACL_AUTO_INHERIT_REQ"),
    (0x0200, "SACL_AUTO_INHERIT_REQ"),
    (0x0400, "DACL_AUTO_INHERITED"),
    (0x0800, "SACL_AUTO_INHERITED"),
    (0x1000, "DACL_PROTECTED"),
    (0x2000, "SACL_PROTECTED"),
    (0x4000, "RM_CONTROL_VALID"),
    (0x8000, "SELF_RELATIVE"),
)


def encode_sid(sid: str) -> bytes:
    parts = sid.split("-")
    if parts[0] != "S" or len(parts) < 3:
        raise ValueError("SID must look like S-1-...")
    raw = bytes([int(parts[1]), len(parts) - 3]) + int(parts[2]).to_bytes(6, "big")
    for sub in parts[3:]:
        raw += int(sub).to_bytes(4, "little")
    return raw


def encode_ace(ace_type: int, flags: int, mask: int, sid: str) -> bytes:
    sid_bytes = encode_sid(sid)
    size = 8 + len(sid_bytes)
    return bytes([ace_type, flags]) + size.to_bytes(2, "little") + mask.to_bytes(4, "little") + sid_bytes


def encode_acl(aces: list[bytes]) -> bytes:
    body = b"".join(aces)
    size = 8 + len(body)
    return bytes([2, 0]) + size.to_bytes(2, "little") + len(aces).to_bytes(2, "little") + b"\x00\x00" + body


def encode_descriptor(control: int, owner: str | None, group: str | None,
                      dacl: bytes | None, sacl: bytes | None, *, null_dacl: bool = False,
                      null_sacl: bool = False) -> bytes:
    """Build a self-relative descriptor. null_* keeps the present bit with offset 0."""
    cursor = 20
    chunks: list[bytes] = []

    def place(blob: bytes | None, force_null: bool) -> int:
        nonlocal cursor
        if force_null:
            return 0
        if blob is None:
            return 0
        chunks.append(blob)
        offset = cursor
        cursor += len(blob)
        return offset

    owner_off = place(encode_sid(owner) if owner else None, False)
    group_off = place(encode_sid(group) if group else None, False)
    sacl_off = place(sacl, null_sacl)
    dacl_off = place(dacl, null_dacl)
    header = bytes([1, 0]) + (control | SE_SELF_RELATIVE).to_bytes(2, "little")
    header += owner_off.to_bytes(4, "little") + group_off.to_bytes(4, "little")
    header += sacl_off.to_bytes(4, "little") + dacl_off.to_bytes(4, "little")
    return header + b"".join(chunks)


def _success(ntstatus) -> bool:
    if ntstatus in (0, "STATUS_SUCCESS"):
        return True
    text = str(ntstatus)
    return text.endswith("STATUS_SUCCESS") and "DENIED" not in text and "PRIVILEGE" not in text


def _denied(ntstatus) -> bool:
    text = str(ntstatus)
    return "ACCESS_DENIED" in text or "PRIVILEGE_NOT_HELD" in text or ntstatus in (0xC0000022, 0xC0000061)


def control_flags(control: int) -> list[str]:
    return [name for bit, name in _CONTROL_NAMES if control & bit]


def _incomplete(reason: str, **extra) -> dict:
    result = {"status": "incomplete", "reason": reason}
    result.update(extra)
    return result


def _parse_sid(buf: bytes, offset: int) -> dict:
    """Return a SID only when every subauthority byte is present."""
    if offset < 0 or offset + 8 > len(buf):
        return _incomplete("SID header is truncated")
    revision = buf[offset]
    count = buf[offset + 1]
    if revision != 1:
        return _incomplete("SID revision is not 1")
    need = 8 + count * 4
    if offset + need > len(buf):
        return _incomplete("SID subauthorities are truncated")
    authority = int.from_bytes(buf[offset + 2:offset + 8], "big")
    pos = offset + 8
    subs = []
    for _ in range(count):
        subs.append(str(int.from_bytes(buf[pos:pos + 4], "little")))
        pos += 4
    sid = "S-1-%d" % authority if not subs else "S-1-%d-%s" % (authority, "-".join(subs))
    return {"status": "complete", "sid": sid, "end": pos}


def _guid_text(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw))


_STANDARD_ACES = {ACE_ALLOWED, ACE_DENIED, ACE_AUDIT, 0x03, ACE_LABEL, ACE_SCOPE}
_OBJECT_ACES = {0x05, 0x06, 0x07, 0x08}
_CALLBACK_ACES = {0x09, 0x0A, 0x0D, 0x0E}
_OBJECT_CALLBACK_ACES = {0x0B, 0x0C, 0x0F, 0x10}


def _sid_inside(raw: bytes, pos: int):
    if pos + 8 > len(raw) or raw[pos] != 1:
        return None
    count = raw[pos + 1]
    need = 8 + count * 4
    if pos + need > len(raw):
        return None
    parsed = _parse_sid(raw, pos)
    if parsed.get("status") != "complete":
        return None
    return parsed["sid"], parsed["end"]


def _interpret_ace(raw: bytes) -> dict:
    """Preserve the exact ACE bytes even when only part of the body can be interpreted."""
    digest = hashlib.sha256(raw).hexdigest()
    base = {"raw_hex": raw.hex(), "digest": digest, "inherited": False}
    if len(raw) < 4:
        return {**base, "interpretation": "incomplete", "reason": "ACE header is truncated"}
    ace_type = raw[0]
    flags = raw[1]
    ace_size = int.from_bytes(raw[2:4], "little")
    base.update({"type": ace_type, "flags": flags, "inherited": bool(flags & INHERITED), "size": ace_size})
    if ace_size != len(raw) or ace_size < 8:
        return {**base, "interpretation": "incomplete", "reason": "ACE size does not cover a mask and body"}
    mask = int.from_bytes(raw[4:8], "little")
    base["mask"] = mask
    pos = 8
    object_guid = None
    inherited_guid = None
    # Object ACEs have up to two optional GUIDs ahead of the SID. Consume only the fields
    # indicated by the flags and check each against this ACE's length.
    if ace_type in _OBJECT_ACES or ace_type in _OBJECT_CALLBACK_ACES:
        if pos + 4 > len(raw):
            return {**base, "interpretation": "incomplete", "reason": "object ACE flags are truncated"}
        object_flags = int.from_bytes(raw[pos:pos + 4], "little")
        pos += 4
        if object_flags & ~0x3:
            return {**base, "interpretation": "incomplete", "reason": "object ACE flags are not type or inherited-type"}
        if object_flags & 0x1:
            if pos + 16 > len(raw):
                return {**base, "interpretation": "incomplete", "reason": "object GUID is truncated"}
            object_guid = _guid_text(raw[pos:pos + 16])
            pos += 16
        if object_flags & 0x2:
            if pos + 16 > len(raw):
                return {**base, "interpretation": "incomplete", "reason": "inherited object GUID is truncated"}
            inherited_guid = _guid_text(raw[pos:pos + 16])
            pos += 16
        base["object_flags"] = object_flags
    sid_end = _sid_inside(raw, pos)
    if sid_end is None:
        return {**base, "interpretation": "incomplete", "reason": "ACE SID is truncated"}
    sid, pos = sid_end
    trailing = raw[pos:]
    accounted = ace_type in _STANDARD_ACES or ace_type in _OBJECT_ACES or ace_type in _CALLBACK_ACES or ace_type in _OBJECT_CALLBACK_ACES or ace_type == ACE_ATTRIBUTE
    if not accounted:
        return {**base, "sid": sid, "interpretation": "incomplete", "reason": "ACE type is not interpreted"}
    if ace_type in _STANDARD_ACES or ace_type in _OBJECT_ACES:
        # Some access ACEs include a zero DWORD in AceSize after the SID.
        # Keep it in raw_hex and both digests. Never discard opaque payloads.
        zero_pad = ace_type in (ACE_ALLOWED, ACE_DENIED) and trailing == bytes(4)
        if trailing and not zero_pad:
            return {**base, "sid": sid, "interpretation": "incomplete", "reason": "ACE has bytes after the SID"}
    view = {
        **base,
        "sid": sid,
        "object_guid": object_guid,
        "inherited_object_guid": inherited_guid,
        "value_hex": None,
        "application_data_hex": None,
        "interpretation": "accounted",
        "reason": None,
    }
    if ace_type == ACE_ATTRIBUTE:
        view["value_hex"] = trailing.hex()
    elif ace_type in _CALLBACK_ACES or ace_type in _OBJECT_CALLBACK_ACES:
        view["application_data_hex"] = trailing.hex()
    return view


def _parse_acl(buf: bytes, offset: int) -> dict:
    if offset < 0 or offset + 8 > len(buf):
        return _incomplete("ACL header is truncated", aces=[], ace_count=None)
    revision = buf[offset]
    sbz1 = buf[offset + 1]
    size = int.from_bytes(buf[offset + 2:offset + 4], "little")
    count = int.from_bytes(buf[offset + 4:offset + 6], "little")
    sbz2 = int.from_bytes(buf[offset + 6:offset + 8], "little")
    if revision not in (2, 4) or sbz1 != 0 or sbz2 != 0:
        return _incomplete("ACL revision or reserved bytes are invalid", aces=[], ace_count=count)
    if size < 8 or offset + size > len(buf):
        return _incomplete("ACL size is outside the buffer", aces=[], ace_count=count)
    end = offset + size
    pos = offset + 8
    aces = []
    for _ in range(count):
        if pos + 4 > end:
            return _incomplete("ACE header is truncated", aces=aces, ace_count=count)
        ace_size = int.from_bytes(buf[pos + 2:pos + 4], "little")
        if ace_size < 4 or pos + ace_size > end:
            return _incomplete("ACE size is outside the ACL", aces=aces, ace_count=count)
        view = _interpret_ace(buf[pos:pos + ace_size])
        aces.append(view)
        if view.get("interpretation") != "accounted":
            return _incomplete(view.get("reason") or "ACE is incomplete", aces=aces, ace_count=count)
        pos += ace_size
    # Win32 AclSize may include unused allocator memory after AceCount ACEs.
    # ACE headers and sizes already had to land inside that limit.
    if pos > end:
        return _incomplete("ACE bytes extend past AclSize", aces=aces, ace_count=count)
    slack = end - pos
    blob = buf[offset:end]
    ordered = b"".join(bytes.fromhex(ace["raw_hex"]) for ace in aces)
    return {
        "status": "complete",
        "reason": None,
        "revision": revision,
        "ace_count": count,
        "aces": aces,
        "slack": slack,
        "digest": hashlib.sha256(blob).hexdigest(),
        "ordered_digest": hashlib.sha256(ordered).hexdigest(),
    }


def parse_descriptor(buf: bytes) -> dict:
    try:
        return _parse_descriptor(buf)
    except (ValueError, IndexError, UnicodeError) as exc:
        return _incomplete("security descriptor could not be parsed: %s" % exc.__class__.__name__)


def _parse_descriptor(buf: bytes) -> dict:
    if not isinstance(buf, (bytes, bytearray)):
        return _incomplete("security descriptor is not bytes")
    buf = bytes(buf)
    if len(buf) < 20:
        return _incomplete("security descriptor is shorter than its header")
    if buf[0] != 1:
        return _incomplete("security descriptor revision is not 1")
    control = int.from_bytes(buf[2:4], "little")
    rm_control = buf[1]
    # MS-DTYP 2.4.6: Sbz1 is zero unless SE_RM_CONTROL_VALID, in which case it is the RM control byte.
    if not (control & SE_RM_CONTROL_VALID) and rm_control != 0:
        return _incomplete("Sbz1 is not zero")
    if not (control & SE_SELF_RELATIVE):
        return _incomplete("security descriptor is not self-relative")
    offsets = {
        "owner": int.from_bytes(buf[4:8], "little"),
        "group": int.from_bytes(buf[8:12], "little"),
        "sacl": int.from_bytes(buf[12:16], "little"),
        "dacl": int.from_bytes(buf[16:20], "little"),
    }
    for name, offset in offsets.items():
        if offset != 0 and (offset < 20 or offset >= len(buf)):
            return _incomplete("%s offset is outside the descriptor" % name)
    def take_sid(offset):
        if not offset:
            return None, None
        parsed = _parse_sid(buf, offset)
        if parsed.get("status") != "complete":
            return None, parsed.get("reason") or "SID is incomplete"
        return parsed["sid"], None
    owner, owner_error = take_sid(offsets["owner"])
    if owner_error:
        return _incomplete(owner_error)
    group, group_error = take_sid(offsets["group"])
    if group_error:
        return _incomplete(group_error)
    # Keep the presence bits independent of the offsets. A zero offset with the presence
    # bit set denotes a NULL ACL, whereas an empty ACL has its own header.
    sacl = None
    if offsets["sacl"]:
        sacl = _parse_acl(buf, offsets["sacl"])
        if sacl.get("status") != "complete":
            return _incomplete(sacl.get("reason") or "SACL is incomplete")
    dacl = None
    if offsets["dacl"]:
        dacl = _parse_acl(buf, offsets["dacl"])
        if dacl.get("status") != "complete":
            return _incomplete(dacl.get("reason") or "DACL is incomplete")
    return {
        "status": "complete",
        "reason": None,
        "control": control,
        "control_hex": "0x%04x" % control,
        "rm_control": rm_control,
        "flags": control_flags(control),
        "offsets": offsets,
        "owner": owner,
        "group": group,
        "dacl_present": bool(control & SE_DACL_PRESENT),
        "sacl_present": bool(control & SE_SACL_PRESENT),
        "dacl": dacl,
        "sacl": sacl,
    }


def _acl_kind(present: bool, offset: int, acl: dict | None) -> str:
    if not present:
        return "absent"
    if offset == 0:
        return "null"
    if acl is None or acl.get("status") != "complete":
        return "unreadable"
    if acl["ace_count"] == 0:
        return "empty"
    return "present"


def classify_security(requested: int, ntstatus, descriptor: bytes | None) -> dict:
    """Classify each MS-DTYP 2.4.7 portion against the request mask and status.

    Unrequested portions stay not_assessed. A failed query is unreadable, never
    an empty or NULL ACL. LABEL, ATTRIBUTE and SCOPE are independent of a
    plain SACL query. A query that does not see one of those ACEs does not
    prove the portion can be preserved from source to target. smb cutover
    stays gated.
    """
    families = {}
    parsed = None
    parse_error = None
    if _success(ntstatus) and descriptor:
        parsed = parse_descriptor(descriptor)
        if parsed.get("status") != "complete":
            parse_error = parsed.get("reason") or "incomplete descriptor"
            parsed = None
    for name, bit, ace_type in PORTIONS:
        if not (requested & bit):
            families[name] = {"assessment": "not_assessed"}
            continue
        if not _success(ntstatus):
            families[name] = {
                "assessment": "denied" if _denied(ntstatus) else "unreadable",
                "ntstatus": str(ntstatus),
            }
            continue
        if parse_error or parsed is None:
            families[name] = {"assessment": "unreadable", "detail": parse_error or "no descriptor"}
            continue
        if name == "owner":
            families[name] = {"assessment": "present" if parsed["owner"] else "absent", "sid": parsed["owner"]}
        elif name == "group":
            families[name] = {"assessment": "present" if parsed["group"] else "absent", "sid": parsed["group"]}
        elif name == "dacl":
            kind = _acl_kind(parsed["dacl_present"], parsed["offsets"]["dacl"], parsed["dacl"])
            families[name] = {
                "assessment": kind,
                "aces": None if parsed["dacl"] is None else parsed["dacl"]["aces"],
                "digest": None if parsed["dacl"] is None else parsed["dacl"].get("digest"),
            }
        elif name == "sacl":
            kind = _acl_kind(parsed["sacl_present"], parsed["offsets"]["sacl"], parsed["sacl"])
            families[name] = {
                "assessment": kind,
                "aces": None if parsed["sacl"] is None else parsed["sacl"]["aces"],
                "digest": None if parsed["sacl"] is None else parsed["sacl"].get("digest"),
            }
        else:
            sacl = parsed["sacl"]
            matches = [] if not sacl else [ace for ace in sacl["aces"] if ace["type"] == ace_type]
            families[name] = {
                "assessment": "present" if matches else "absent",
                "aces": matches,
                "observation": "query",
                "preservation": "not_proven",
            }
    return {
        "requested": requested,
        "control": None if parsed is None else parsed["control_hex"],
        "rm_control": None if parsed is None else parsed["rm_control"],
        "control_flags": [] if parsed is None else parsed["flags"],
        "families": families,
        "cutover": "gated",
        "migration_preservation": "not_proven",
    }


def parse_stream_information(buf: bytes) -> dict:
    """Parse FILE_STREAM_INFORMATION without a fixed entry cap.

    A complete result ends on a zero next-offset and contains only strict
    UTF-16 names of the stated length. Anything else is incomplete and does
    not merge bytes from the next entry into a name.
    """
    try:
        return _parse_streams(buf)
    except (ValueError, IndexError, UnicodeError) as exc:
        return _incomplete("stream buffer could not be parsed: %s" % exc.__class__.__name__, streams=[])


def _parse_streams(buf: bytes) -> dict:
    if not isinstance(buf, (bytes, bytearray)):
        return _incomplete("stream buffer is not bytes", streams=[])
    buf = bytes(buf)
    if not buf:
        return _incomplete("stream response is empty", streams=[])
    streams = []
    offset = 0
    while True:
        if offset + 24 > len(buf):
            return _incomplete("stream entry header is truncated", streams=streams)
        next_off = int.from_bytes(buf[offset:offset + 4], "little")
        name_len = int.from_bytes(buf[offset + 4:offset + 8], "little")
        size = int.from_bytes(buf[offset + 8:offset + 16], "little", signed=True)
        if name_len % 2 != 0:
            return _incomplete("stream name length is not a UTF-16 boundary", streams=streams)
        # NextEntryOffset is relative to the start of this record. Its alignment padding
        # is outside the UTF-16 name and must not become part of the stream key.
        if next_off != 0 and (next_off < 24 + name_len or next_off % 8 != 0):
            return _incomplete("stream next offset is invalid", streams=streams)
        name_end = offset + 24 + name_len
        if name_end > len(buf) or (next_off != 0 and name_end > offset + next_off):
            return _incomplete("stream name is truncated or crosses the next entry", streams=streams)
        try:
            name = buf[offset + 24:name_end].decode("utf-16-le", "strict")
        except UnicodeDecodeError:
            return _incomplete("stream name is not valid UTF-16", streams=streams)
        streams.append({"name": name, "size": size, "name_length": name_len})
        if next_off == 0:
            if any(buf[name_end:]):
                return _incomplete("bytes follow the final stream entry", streams=streams)
            return {"status": "complete", "reason": None, "streams": streams}
        new_offset = offset + next_off
        if new_offset <= offset or new_offset > len(buf):
            return _incomplete("stream next offset leaves the buffer", streams=streams)
        offset = new_offset
