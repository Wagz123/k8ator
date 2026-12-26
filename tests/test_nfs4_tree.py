import os
import errno
from pathlib import Path
import struct
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from k8ator.nfs4_qualify import QualificationError, canonical_native_acl
from k8ator.nfs4_tree import _can_read_user_attrs, _independent_mount, _tree_fingerprint, read_tree, stage_tree, verify_stage


def encoded(*entries, pad=0):
    result = bytearray(struct.pack(">I", len(entries)))
    for kind, flags, mask, principal in entries:
        result.extend(struct.pack(">IIII", kind, flags, mask, len(principal)))
        result.extend(principal)
        result.extend(bytes([pad]) * (-len(principal) % 4))
    return bytes(result)


class NativeTreeTests(unittest.TestCase):
    def test_only_alignment_bytes_are_ignored(self):
        first = (1, 0, 2, b"2002")
        second = (0, 0x40, 0x120089, b"GROUP@")
        original = encoded(first, second)
        self.assertEqual(original, canonical_native_acl(encoded(first, second, pad=255)))
        for changed in (encoded(second, first), encoded(first, (0, 0, 0x120089, b"GROUP@")),
                        encoded(first, (0, 0x40, 0x120088, b"GROUP@")),
                        encoded(first, (0, 0x40, 0x120089, b"OWNER@"))):
            self.assertNotEqual(original, canonical_native_acl(changed))

    def test_malformed_and_unqualified_entries_refuse(self):
        acl = encoded((1, 0, 2, b"2002"))
        for blob in (b"", acl[:-1], acl+b"x", encoded((1, 0, 2, b"")), encoded((9, 0, 2, b"2002")),
                     encoded((1, 0x8000, 2, b"2002"))):
            with self.assertRaises(QualificationError):
                canonical_native_acl(blob)

    def test_local_paths_and_equal_export_endpoints_refuse(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(QualificationError):
                read_tree(root)
            with self.assertRaises(QualificationError):
                stage_tree(root,root,"server:/same","server:/same")

    def test_independent_reader_requires_readonly_uncached_distinct_client(self):
        mount = {"options": "noac,clientaddr=192.0.2.12"}
        with patch("os.fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            self.assertEqual(_independent_mount(4, mount, "192.0.2.11"), "192.0.2.12")
            with self.assertRaisesRegex(QualificationError, "different NFS client"):
                _independent_mount(4, mount, "192.0.2.12")
            with self.assertRaisesRegex(QualificationError, "attribute caching"):
                _independent_mount(4, {"options":"clientaddr=192.0.2.12"}, "192.0.2.11")
        with patch("os.fstatvfs", return_value=SimpleNamespace(f_flag=0)):
            with self.assertRaisesRegex(QualificationError, "read-only"):
                _independent_mount(4, mount, "192.0.2.11")

    def test_older_receipts_cannot_certify_a_second_client(self):
        receipt = {"contract": "k8ator.nfs4-tree.v1", "staged": True, "source": "a:/vol", "target": "b:/vol"}
        with self.assertRaisesRegex(QualificationError, "client identity"):
            verify_stage("a", "b", receipt)

    def test_v42_requires_positive_lookup_or_no_data(self):
        with patch("os.getxattr", side_effect=OSError(errno.ENODATA, "missing")) as lookup:
            self.assertFalse(_can_read_user_attrs(4, {"version": "4.1"}))
            lookup.assert_not_called()
            self.assertTrue(_can_read_user_attrs(4, {"version": "4.2"}))
        with patch("os.getxattr", side_effect=OSError(errno.EOPNOTSUPP, "unsupported")):
            with self.assertRaisesRegex(QualificationError, "could not establish"):
                _can_read_user_attrs(4, {"version": "4.2"})

    def test_binary_attribute_drift_changes_only_attribute_digest(self):
        original_get = os.getxattr
        acl = encoded((0, 0, 2, b"OWNER@"))
        def read(fd, key):
            return acl if key == "system.nfs4_acl" else original_get(fd, key)
        with tempfile.TemporaryDirectory() as root:
            p = Path(root) / "file"
            p.write_bytes(b"same bytes")
            os.setxattr(p, "user.Case", bytes.fromhex("00ff"))
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with patch("k8ator.nfs4_tree.os.getxattr", side_effect=read):
                    before = _tree_fingerprint(fd, True)
                    os.setxattr(p, "user.Case", bytes.fromhex("ff00"))
                    after = _tree_fingerprint(fd, True)
            finally:
                os.close(fd)
        self.assertNotEqual(before.pop("applicationXattrDigest"), after.pop("applicationXattrDigest"))
        self.assertEqual(before, after)

    def test_hardlink_and_additional_attributes_refuse(self):
        with tempfile.TemporaryDirectory() as root:
            p = Path(root) / "file"
            p.write_bytes(b"data")
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                acl = encoded((0, 0, 2, b"OWNER@"))
                with patch("k8ator.nfs4_tree.os.getxattr", return_value=acl):
                    a = _tree_fingerprint(fd)
                    self.assertEqual((a["files"], a["bytes"]), (1, 4))
                    os.link(p, Path(root) / "second")
                    with self.assertRaisesRegex(QualificationError,"hard-linked"):
                        _tree_fingerprint(fd)
                    (Path(root)/"second").unlink()
                    os.setxattr(p, "user.demo", b"fixture")
                    with self.assertRaisesRegex(QualificationError,"additional"):
                        _tree_fingerprint(fd)
            finally:
                os.close(fd)
