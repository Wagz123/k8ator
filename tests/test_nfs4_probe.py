import errno
import hashlib
import unittest
from unittest.mock import patch

from k8ator.nfs4_probe import _raw_attribute, _visible_application_attributes, inspect_mount
from k8ator.nfs4_qualify import QualificationError, qualify_mount


class MountedProbeTests(unittest.TestCase):
    def test_local_root_is_not_nfs_evidence(self):
        with self.assertRaises(QualificationError):
            inspect_mount("/")

    def test_negotiated_major_version_is_exact(self):
        for version in ("40", "4garbage", "4.1junk"):
            mount = f"18 1 0:5 / /data ro - nfs myserver:/vol ro,vers={version}"
            with self.assertRaises(QualificationError):
                qualify_mount("/data", mountinfo=mount)

    def test_subpath_mount_cannot_attest_the_export_root(self):
        mount = "18 1 0:5 /selected-dir /data ro - nfs4 myserver:/vol ro,vers=4.1"
        with self.assertRaisesRegex(QualificationError, "subdirectory"):
            qualify_mount("/data", mountinfo=mount, server="myserver", export="/vol")

    def test_denied_unsupported_and_unknown_do_not_become_empty(self):
        for number, state in ((errno.EACCES, "read-denied"), (errno.EOPNOTSUPP, "unsupported"), (errno.EIO, "unknown")):
            with patch("os.getxattr", side_effect=OSError(number, "test")):
                self.assertEqual(_raw_attribute(4, "system.nfs4_acl", "acl")["state"], state)

    def test_binary_output_contains_only_length_and_digest(self):
        with patch("os.getxattr", return_value=b"\x00\xff"):
            field = _raw_attribute(4, "system.nfs4_acl", "acl")
        self.assertEqual(field["state"], "present")
        self.assertEqual(field["sha256"], hashlib.sha256(b"\x00\xff").hexdigest())
        self.assertEqual(field["bytes"], 2)
        self.assertNotIn("payload", field)

    def test_empty_visible_names_are_scoped_to_the_client_view(self):
        with patch("os.listxattr", return_value=["system.nfs4_acl"]):
            field = _visible_application_attributes(4)
        self.assertEqual((field["field"], field["state"]), ("visibleUserAttributeNames", "empty"))
