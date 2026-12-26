"""In-memory SMB descriptor cases. These are not live SMB proof."""
import hashlib
import struct
import unittest
import uuid

from k8ator.fidelity import GATED_PROFILES
from k8ator.smb_native import (
    ACE_ALLOWED, ACE_ATTRIBUTE, ACE_AUDIT, ACE_DENIED, ATTRIBUTE, DACL, GROUP, LABEL, OWNER, SACL, SCOPE,
    SE_DACL_PRESENT, SE_DACL_PROTECTED, SE_RM_CONTROL_VALID, SE_SACL_PRESENT, SE_SELF_RELATIVE,
    classify_security, encode_ace, encode_acl, encode_descriptor, encode_sid, parse_descriptor,
    parse_stream_information,
)

OWNER_SID = "S-1-5-21-1470556801-2109876543-3141592653-1101"
GROUP_SID = "S-1-5-21-1470556801-2109876543-3141592653-513"
DENY_SID = "S-1-5-21-1470556801-2109876543-3141592653-1102"
ALLOW_SID = "S-1-5-21-1470556801-2109876543-3141592653-1103"


def stream_entry(name: str, size: int, last: bool) -> bytes:
    encoded = name.encode("utf-16-le")
    body = struct.pack("<IIq", 0, len(encoded), size) + b"\x00" * 8 + encoded
    padded = body + b"\x00" * ((8 - (len(body) % 8)) % 8)
    if not last:
        padded = struct.pack("<I", len(padded)) + padded[4:]
    return padded


class NativeSmbParserTests(unittest.TestCase):
    def test_smb_profile_stays_gated(self):
        self.assertIn("smb", GATED_PROFILES)

    def test_null_dacl_is_not_empty_and_was_not_a_live_permissive_acl(self):
        raw = encode_descriptor(
            SE_DACL_PRESENT, OWNER_SID, GROUP_SID, None, None, null_dacl=True,
        )
        result = classify_security(OWNER | GROUP | DACL, "STATUS_SUCCESS", raw)
        self.assertEqual(result["families"]["dacl"]["assessment"], "null")
        empty = encode_descriptor(
            SE_DACL_PRESENT | SE_DACL_PROTECTED, OWNER_SID, GROUP_SID, encode_acl([]), None,
        )
        empty_result = classify_security(DACL, 0, empty)
        self.assertEqual(empty_result["families"]["dacl"]["assessment"], "empty")
        self.assertNotEqual(result["families"]["dacl"]["assessment"], empty_result["families"]["dacl"]["assessment"])

    def test_absent_dacl_differs_from_unreadable(self):
        raw = encode_descriptor(0, OWNER_SID, GROUP_SID, None, None)
        absent = classify_security(DACL, "STATUS_SUCCESS", raw)
        denied = classify_security(DACL, "0xc0000022 STATUS_ACCESS_DENIED", raw)
        self.assertEqual(absent["families"]["dacl"]["assessment"], "absent")
        self.assertEqual(denied["families"]["dacl"]["assessment"], "denied")
        self.assertNotIn("aces", denied["families"]["dacl"])

    def test_unrequested_portions_stay_unassessed(self):
        raw = encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, encode_acl([]), None)
        result = classify_security(OWNER | GROUP | DACL, "STATUS_SUCCESS", raw)
        for name in ("sacl", "label", "attribute", "scope"):
            self.assertEqual(result["families"][name]["assessment"], "not_assessed", name)
        self.assertEqual(result["families"]["owner"]["sid"], OWNER_SID)
        self.assertEqual(result["families"]["group"]["sid"], GROUP_SID)
        self.assertIn("DACL_PRESENT", result["control_flags"])
        self.assertNotIn("DACL_PROTECTED", result["control_flags"])
        self.assertNotIn("SACL_PRESENT", result["control_flags"])

    def test_ordered_dacl_flags_and_protected_control(self):
        dacl = encode_acl([
            encode_ace(ACE_DENIED, 0x03, 0x2, DENY_SID),
            encode_ace(ACE_ALLOWED, 0x0B, 0x2019F, ALLOW_SID),
        ])
        raw = encode_descriptor(SE_DACL_PRESENT | SE_DACL_PROTECTED, OWNER_SID, GROUP_SID, dacl, None)
        result = classify_security(DACL, "STATUS_SUCCESS", raw)
        aces = result["families"]["dacl"]["aces"]
        self.assertEqual([ace["sid"] for ace in aces], [DENY_SID, ALLOW_SID])
        self.assertEqual([ace["flags"] for ace in aces], [0x03, 0x0B])
        self.assertEqual([ace["mask"] for ace in aces], [0x2, 0x2019F])
        self.assertEqual(result["control"], "0x9004")
        self.assertIn("DACL_PROTECTED", result["control_flags"])

    def test_label_attribute_and_scope_are_independent_of_sacl(self):
        sacl = encode_acl([encode_ace(ACE_AUDIT, 0x40, 0x2, DENY_SID)])
        raw = encode_descriptor(SE_SACL_PRESENT, None, None, None, sacl)
        sacl_only = classify_security(SACL, "STATUS_SUCCESS", raw)
        self.assertEqual(sacl_only["families"]["sacl"]["assessment"], "present")
        self.assertEqual(sacl_only["families"]["label"]["assessment"], "not_assessed")
        label = classify_security(LABEL, "STATUS_SUCCESS", raw)
        attribute = classify_security(ATTRIBUTE, "STATUS_SUCCESS", raw)
        scope = classify_security(SCOPE, "STATUS_SUCCESS", raw)
        self.assertEqual(label["families"]["label"]["assessment"], "absent")
        self.assertEqual(attribute["families"]["attribute"]["assessment"], "absent")
        self.assertEqual(scope["families"]["scope"]["assessment"], "absent")
        self.assertEqual(label["families"]["sacl"]["assessment"], "not_assessed")
        denied = classify_security(LABEL | ATTRIBUTE | SCOPE, "0xc0000061 STATUS_PRIVILEGE_NOT_HELD", None)
        for name in ("label", "attribute", "scope"):
            self.assertEqual(denied["families"][name]["assessment"], "denied")

    def test_stream_enumeration_keeps_a_named_empty_stream(self):
        blob = stream_entry(":bin:$DATA", 11, False) + stream_entry(":empty:$DATA", 0, False) + stream_entry("::$DATA", 23, True)
        parsed = parse_stream_information(blob)
        self.assertEqual(parsed["status"], "complete")
        self.assertEqual([(item["name"], item["size"]) for item in parsed["streams"]], [
            (":bin:$DATA", 11),
            (":empty:$DATA", 0),
            ("::$DATA", 23),
        ])


def _walk_streams(buf: bytes):
    """Independent FILE_STREAM_INFORMATION walk used only by these tests."""
    found = []
    offset = 0
    while offset + 24 <= len(buf):
        next_off, name_len, size = struct.unpack_from("<IIq", buf, offset)
        name = buf[offset + 24:offset + 24 + name_len].decode("utf-16-le")
        found.append((name, size, name_len))
        if next_off == 0:
            return found
        offset += next_off
    raise AssertionError("fixture walker did not finish")


def _attribute_ace(tag: bytes, sid: str = "S-1-1-0") -> bytes:
    sid_bytes = encode_sid(sid)
    body = (0).to_bytes(4, "little") + sid_bytes + tag
    size = 4 + len(body)
    return bytes([ACE_ATTRIBUTE, 0]) + size.to_bytes(2, "little") + body


def _callback_ace(condition: bytes, sid: str = ALLOW_SID) -> bytes:
    sid_bytes = encode_sid(sid)
    body = (0x120089).to_bytes(4, "little") + sid_bytes + condition
    size = 4 + len(body)
    return bytes([0x09, 0]) + size.to_bytes(2, "little") + body


def _object_ace(object_guid: str, sid: str = ALLOW_SID) -> bytes:
    sid_bytes = encode_sid(sid)
    flags = 0x1
    body = (0x10).to_bytes(4, "little") + flags.to_bytes(4, "little") + uuid.UUID(object_guid).bytes_le + sid_bytes
    size = 4 + len(body)
    return bytes([0x05, 0]) + size.to_bytes(2, "little") + body


class FidelityDefectTests(unittest.TestCase):
    def test_more_than_128_streams_keeps_the_final_empty_stream(self):
        parts = []
        expected = []
        for index in range(129):
            last = index == 128
            name = ":s%d:$DATA" % index
            size = 0 if last else index + 1
            parts.append(stream_entry(name, size, last))
            expected.append((name, size, len(name.encode("utf-16-le"))))
        blob = b"".join(parts)
        parsed = parse_stream_information(blob)
        self.assertEqual(parsed["status"], "complete")
        got = [(item["name"], item["size"], item["name_length"]) for item in parsed["streams"]]
        self.assertEqual(got, expected)
        self.assertEqual(got, _walk_streams(blob))
        self.assertEqual(got[-1][1], 0)
        self.assertGreater(len(got), 128)
        again = parse_stream_information(blob)
        self.assertEqual(again, parsed)

    def test_invalid_stream_decoding_is_incomplete_and_does_not_merge_names(self):
        odd = struct.pack("<II q", 0, 1, 0) + b"\x00" * 8 + b"\x41"
        parsed = parse_stream_information(odd)
        self.assertEqual(parsed["status"], "incomplete")
        self.assertEqual(parsed["streams"], [])
        self.assertNotIn("A", [item.get("name") for item in parsed["streams"]])
        first = stream_entry(":one:$DATA", 1, False)
        # Claim a name long enough to swallow the following entry, while the
        # next-offset still points at that entry.
        name = ":one:$DATA".encode("utf-16-le")
        swallowed = struct.pack("<IIq", len(first), len(name) + len(first), 1) + b"\x00" * 8 + name + first
        crossed = parse_stream_information(swallowed)
        self.assertEqual(crossed["status"], "incomplete")
        self.assertFalse(any(":one:" in item.get("name", "") and ":two:" in item.get("name", "") for item in crossed["streams"]))
        self.assertIsInstance(parse_stream_information(b""), dict)
        self.assertEqual(parse_stream_information(b"\x00" * 10)["status"], "incomplete")

    def test_resource_and_callback_bytes_change_the_ace_digest(self):
        left = encode_descriptor(SE_SACL_PRESENT, OWNER_SID, GROUP_SID, None, encode_acl([_attribute_ace(b"tag-alpha")]))
        right = encode_descriptor(SE_SACL_PRESENT, OWNER_SID, GROUP_SID, None, encode_acl([_attribute_ace(b"tag-beta")]))
        parsed_left = parse_descriptor(left)
        parsed_right = parse_descriptor(right)
        self.assertEqual(parsed_left["status"], "complete")
        self.assertEqual(parsed_right["status"], "complete")
        ace_left = parsed_left["sacl"]["aces"][0]
        ace_right = parsed_right["sacl"]["aces"][0]
        self.assertEqual(ace_left["value_hex"], b"tag-alpha".hex())
        self.assertNotEqual(ace_left["digest"], ace_right["digest"])
        self.assertNotEqual(parsed_left["sacl"]["ordered_digest"], parsed_right["sacl"]["ordered_digest"])
        self.assertEqual(ace_left["digest"], hashlib.sha256(bytes.fromhex(ace_left["raw_hex"])).hexdigest())
        condition_a = encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, encode_acl([_callback_ace(b"cond-a")]), None)
        condition_b = encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, encode_acl([_callback_ace(b"cond-b")]), None)
        callback_a = parse_descriptor(condition_a)["dacl"]["aces"][0]
        callback_b = parse_descriptor(condition_b)["dacl"]["aces"][0]
        self.assertEqual(callback_a["application_data_hex"], b"cond-a".hex())
        self.assertNotEqual(callback_a["digest"], callback_b["digest"])
        guid_a = "00112233-4455-6677-8899-aabbccddeeff"
        guid_b = "ffeeddcc-bbaa-9988-7766-554433221100"
        object_a = parse_descriptor(encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, encode_acl([_object_ace(guid_a)]), None))
        object_b = parse_descriptor(encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, encode_acl([_object_ace(guid_b)]), None))
        self.assertEqual(object_a["dacl"]["aces"][0]["object_guid"], guid_a)
        self.assertNotEqual(object_a["dacl"]["ordered_digest"], object_b["dacl"]["ordered_digest"])
        self.assertEqual(parse_descriptor(left), parse_descriptor(left))

    def test_short_slices_do_not_fabricate_a_sid_or_raise(self):
        raw = bytes([1, 0]) + SE_SELF_RELATIVE.to_bytes(2, "little") + (20).to_bytes(4, "little") + bytes(12) + b"\x01\x01\x00"
        parsed = parse_descriptor(raw)
        self.assertEqual(parsed["status"], "incomplete")
        self.assertNotIn("S-1-0-0", str(parsed))
        self.assertNotIn("owner", parsed)
        self.assertEqual(parse_stream_information(b"\xff" * 3)["status"], "incomplete")
        truncated_acl = encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, encode_acl([encode_ace(ACE_ALLOWED, 0, 1, ALLOW_SID)])[:-5], None)
        broken = parse_descriptor(truncated_acl)
        self.assertEqual(broken["status"], "incomplete")
        self.assertNotIn("S-1-0-0", str(broken))


    def test_rm_control_byte_is_kept_when_the_flag_is_set(self):
        base = encode_descriptor(SE_DACL_PRESENT | SE_RM_CONTROL_VALID, OWNER_SID, GROUP_SID, encode_acl([]), None)
        left = bytes([base[0], 0x11]) + base[2:]
        right = bytes([base[0], 0x22]) + base[2:]
        parsed_left = parse_descriptor(left)
        parsed_right = parse_descriptor(right)
        self.assertEqual(parsed_left["status"], "complete")
        self.assertEqual(parsed_right["status"], "complete")
        self.assertEqual(parsed_left["rm_control"], 0x11)
        self.assertEqual(parsed_right["rm_control"], 0x22)
        self.assertNotEqual(parsed_left["rm_control"], parsed_right["rm_control"])
        report = classify_security(DACL, "STATUS_SUCCESS", left)
        self.assertEqual(report["rm_control"], 0x11)
        self.assertIn("RM_CONTROL_VALID", report["control_flags"])
        reserved = bytes([base[0], 0x11]) + base[2:]
        reserved = reserved[:2] + (int.from_bytes(reserved[2:4], "little") & ~SE_RM_CONTROL_VALID).to_bytes(2, "little") + reserved[4:]
        self.assertEqual(parse_descriptor(reserved)["status"], "incomplete")

    def test_acl_allocator_slack_is_not_an_ace(self):
        ace = encode_ace(ACE_ALLOWED, 0, 0x120089, ALLOW_SID)
        exact = encode_acl([ace])
        slack = b"\x5a" * 8
        sized = exact[:2] + (len(exact) + len(slack)).to_bytes(2, "little") + exact[4:] + slack
        tight = parse_descriptor(encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, exact, None))
        loose = parse_descriptor(encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, sized, None))
        self.assertEqual(tight["status"], "complete")
        self.assertEqual(loose["status"], "complete")
        self.assertEqual(loose["dacl"]["ace_count"], 1)
        self.assertEqual(loose["dacl"]["slack"], 8)
        self.assertEqual(loose["dacl"]["ordered_digest"], tight["dacl"]["ordered_digest"])
        self.assertEqual(len(loose["dacl"]["aces"]), tight["dacl"]["ace_count"])
        # AceCount claims two ACEs, but the buffer only holds one.
        claimed = bytearray(exact)
        claimed[4:6] = (2).to_bytes(2, "little")
        broken = parse_descriptor(encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, bytes(claimed), None))
        self.assertEqual(broken["status"], "incomplete")


    def test_missing_label_observation_is_not_preservation_proof(self):
        sacl = encode_acl([encode_ace(ACE_AUDIT, 0x40, 0x2, DENY_SID)])
        raw = encode_descriptor(SE_SACL_PRESENT, None, None, None, sacl)
        label = classify_security(LABEL | ATTRIBUTE | SCOPE, "STATUS_SUCCESS", raw)
        for name in ("label", "attribute", "scope"):
            family = label["families"][name]
            self.assertEqual(family["assessment"], "absent")
            self.assertEqual(family["observation"], "query")
            self.assertEqual(family["preservation"], "not_proven")
            self.assertNotIn("preserved", family.values())
        self.assertEqual(label["cutover"], "gated")
        self.assertEqual(label["migration_preservation"], "not_proven")



if __name__ == "__main__":
    unittest.main()
