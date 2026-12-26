"""Compare full security and filtered SMB replies from independent endpoints."""
import unittest
from unittest.mock import Mock, call, patch

from k8ator.smb_file_security import base_proof, parse_base
from k8ator.smb_native import (
    ACE_ALLOWED, ACE_DENIED, ACE_AUDIT, ACE_ATTRIBUTE, SE_DACL_PRESENT, SE_SACL_PRESENT,
    encode_ace, encode_acl, encode_descriptor,
)
from k8ator.smb_tree import count_inheritance_gaps, security


def descriptor(ace, sacl=None):
    return encode_descriptor(SE_DACL_PRESENT | (SE_SACL_PRESENT if sacl else 0),
                             "S-1-5-32-544", "S-1-5-32-544", encode_acl([ace]), sacl)


def access(kind=ACE_ALLOWED, extra=b""):
    ace = encode_ace(kind, 0, 0x1F01FF, "S-1-1-0")
    return ace[:2] + (len(ace) + len(extra)).to_bytes(2, "little") + ace[4:] + extra


none = encode_descriptor(0, None, None, None, None)
empty = encode_descriptor(SE_SACL_PRESENT, None, None, None, encode_acl([]))


def read(full, filtered, portable=True):
    client = Mock()
    client.query.side_effect = [dict(kind="verified", raw=x, ntstatus="STATUS_SUCCESS")
                                for x in (full, none, filtered, filtered)]
    return security((client, "files"), "example", False, [], portable=portable)


class InteropTests(unittest.TestCase):
    def test_zero_word_on_access_ace_is_still_compared(self):
        for kind in (ACE_ALLOWED, ACE_DENIED):
            a = descriptor(access(kind))
            b = descriptor(access(kind, bytes(4)))
            self.assertNotEqual(base_proof(a)["dacl"], base_proof(b)["dacl"])
            self.assertNotEqual(read(a, none), read(b, none))

    def test_extra_bytes_are_not_general_ace_padding(self):
        for kind, extra in [(ACE_ALLOWED, b"\x01\0\0\0"), (ACE_ALLOWED, bytes(8)),
                            (ACE_DENIED, bytes(2)), (ACE_AUDIT, bytes(4))]:
            with self.subTest(kind=kind, extra=extra), self.assertRaises(ValueError):
                read(descriptor(access(kind, extra)), none)

    def test_filtered_empty_replies_compare_with_entire_audit_acl_intact(self):
        audit = encode_acl([encode_ace(ACE_AUDIT, 0xC0, 2, "S-1-1-0")])
        full = descriptor(access(), audit)
        self.assertEqual(read(full, none), read(full, empty))
        self.assertNotEqual(read(full, none, False), read(full, empty, False))
        self.assertNotEqual(read(descriptor(access()), none), read(descriptor(access(), encode_acl([])), empty))
        self.assertNotEqual(read(full, empty), read(descriptor(access()), none))
        populated = encode_descriptor(SE_SACL_PRESENT, None, None, None,
                                      encode_acl([encode_ace(ACE_ATTRIBUTE, 0, 2, "S-1-1-0")]))
        for other in (populated, empty + bytes(4), none + bytes(4)):
            self.assertNotEqual(read(full, empty), read(full, other))

    def test_inheritance_checks_count_files_and_subfolders_separately(self):
        counts = {}
        for flags in (3, 1, 2, 0, 0x10):
            ace = encode_ace(ACE_ALLOWED, flags, 1, "S-1-1-0")
            count_inheritance_gaps(parse_base(descriptor(ace)), counts)
        self.assertEqual(counts, dict(directoriesWithoutFileInheritance=3,
                                      directoriesWithoutFolderInheritance=3))
        count_inheritance_gaps(parse_base(descriptor(encode_ace(ACE_ALLOWED, 1, 1, "S-1-1-0"))), counts)
        self.assertEqual(counts["directoriesWithoutFolderInheritance"], 4)
        self.assertEqual(counts["directoriesWithoutFileInheritance"], 3)

    def test_audit_retry_keeps_field_selection_and_checks_the_result(self):
        from k8ator.smb_file_security import ACCESS_SYSTEM_SECURITY, READ_CONTROL, WRITE_DAC, SACL, apply_base
        before = descriptor(access())
        after = descriptor(access(), encode_acl([encode_ace(2, 0xc0, 2, "S-1-1-0")]))
        denied = dict(kind="denied", ntstatus="0xc0000022", close_error=None)
        for first, unchanged, final, calls, ok in (
            (denied, before, after, 2, True), (denied, before, before, 2, False),
            (denied, after, after, 1, False),
            (dict(denied, close_error="broken"), before, after, 1, False),
            (dict(denied, ntstatus="0xc0000061"), before, after, 1, False),
            (dict(denied, kind="unknown"), before, after, 1, False),
        ):
            with self.subTest(first=first, calls=calls, ok=ok):
                client = Mock()
                client.query.side_effect = [dict(kind="verified", raw=raw) for raw in (before, unchanged, final)]
                client.set_security.side_effect = [first, dict(kind="acknowledged")]
                args = ((client, "share"), "file", after, base_proof(after))
                if ok:
                    apply_base(*args)
                else:
                    with self.assertRaises(ValueError):
                        apply_base(*args)
                access_mask = ACCESS_SYSTEM_SECURITY | READ_CONTROL
                expected = [call("share", "file", SACL, right, after, directory=False)
                            for right in (access_mask, access_mask | WRITE_DAC)]
                self.assertEqual(client.set_security.call_args_list, expected[:calls])

    def test_audit_capability_requires_the_requested_rule_on_children(self):
        from k8ator.smb_audit_probe import _check_rule

        for flags, mask, sid, passed in (
            (0xd0, 2, "S-1-1-0", True), (0xc0, 2, "S-1-1-0", True),
            (0xc0, 1, "S-1-1-0", False), (0x80, 2, "S-1-1-0", False),
            (0xc0, 2, "S-1-5-18", False), (0xc8, 2, "S-1-1-0", False),
        ):
            raw = descriptor(access(), encode_acl([encode_ace(ACE_AUDIT, flags, mask, sid)]))
            with patch("k8ator.smb_audit_probe.read_base", return_value=(raw, {})):
                if passed:
                    _check_rule(None, "file", False, 0xc0)
                else:
                    with self.assertRaisesRegex(ValueError, "inheritance"):
                        _check_rule(None, "file", False, 0xc0)
        counts = {}
        inheritable = descriptor(access(), encode_acl([encode_ace(ACE_AUDIT, 0xc3, 2, "S-1-1-0")]))
        count_inheritance_gaps(parse_base(inheritable), counts)
        self.assertEqual(counts["directoriesWithAuditInheritance"], 1)

    def test_local_sid_and_denied_query_always_stop(self):
        client = Mock()
        client.query.return_value = dict(kind="denied", raw=none, ntstatus="denied")
        with self.assertRaisesRegex(ValueError, "denied"):
            security((client, "files"), "", True, [], portable=True)
        sid = "S-1-5-21-11-22-33"
        local = descriptor(encode_ace(ACE_ALLOWED, 0, 1, sid + "-1000"))
        client.query.return_value = dict(kind="verified", raw=local, ntstatus="STATUS_SUCCESS")
        with self.assertRaisesRegex(ValueError, "local SID"):
            security((client, "files"), "", True, [sid], portable=True)
