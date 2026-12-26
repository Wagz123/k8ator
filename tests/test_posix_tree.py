"""POSIX tree copy on a local filesystem. No cluster and no NFS or SMB claim."""
import hashlib
import os
import stat
import struct
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from k8ator.posix_tree import (
    PosixRefusal, assess_inode_flags, assess_project_id, copy_posix_tree,
    decode_flag_word, getflags_request, project_request, promote_cutover,
    require_assessed_flags, scan_tree, _ior,
)


def _report(**kwargs):
    _report.calls.append(kwargs)


def _hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PosixTreeTests(unittest.TestCase):
    def setUp(self):
        _report.calls = []
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.source = self.root / "source"
        self.dest = self.root / "dest"
        self.source.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _sample(self):
        (self.source / "sub").mkdir()
        os.chmod(self.source / "sub", 0o2755)
        os.chmod(self.source, 0o1775)
        file_a = self.source / "sub" / "a.txt"
        file_a.write_bytes(b"alpha")
        os.link(file_a, self.source / "sub" / "a-link.txt")
        os.symlink("a.txt", self.source / "sub" / "pointer")
        os.symlink("sub/a.txt", self.source / "outside-name")
        os.setxattr(file_a, "user.k8ator", b"abc\x00def")
        os.setxattr(self.source / "sub", "user.dir", b"child")
        os.utime(file_a, ns=(10, 123456789))
        os.utime(self.source, ns=(10, 111))

    def test_round_trip_root_link_hardlink_xattr_and_mode(self):
        self._sample()
        copy_posix_tree(self.source, self.dest, _report)
        root = os.lstat(self.dest)
        self.assertTrue(stat.S_ISDIR(root.st_mode))
        self.assertEqual(stat.S_IMODE(root.st_mode), 0o1775)
        self.assertEqual(root.st_mtime_ns, 111)
        sub = os.lstat(self.dest / "sub")
        self.assertEqual(stat.S_IMODE(sub.st_mode), 0o2755)
        a = self.dest / "sub" / "a.txt"
        b = self.dest / "sub" / "a-link.txt"
        self.assertEqual(os.lstat(a).st_ino, os.lstat(b).st_ino)
        self.assertEqual(_hash(a), hashlib.sha256(b"alpha").hexdigest())
        self.assertEqual(os.lstat(a).st_mtime_ns, 123456789)
        self.assertEqual(os.getxattr(a, "user.k8ator"), b"abc\x00def")
        self.assertEqual(os.readlink(self.dest / "sub" / "pointer"), "a.txt")
        self.assertFalse((self.dest / "sub" / "a.txt" / "nope").exists())
        self.assertEqual(os.readlink(self.dest / "outside-name"), "sub/a.txt")
        self.assertTrue(any(item.get("phase") == "Verified" for item in _report.calls))

    def test_metadata_only_change_and_stale_user_xattr_removed(self):
        self._sample()
        copy_posix_tree(self.source, self.dest, _report)
        os.chmod(self.source / "sub" / "a.txt", 0o640)
        os.setxattr(self.source / "sub" / "a.txt", "user.k8ator", b"next")
        os.setxattr(self.dest / "sub" / "a.txt", "user.stale", b"gone")
        before = _hash(self.dest / "sub" / "a.txt")
        copy_posix_tree(self.source, self.dest, _report)
        self.assertEqual(_hash(self.dest / "sub" / "a.txt"), before)
        self.assertEqual(stat.S_IMODE(os.lstat(self.dest / "sub" / "a.txt").st_mode), 0o640)
        self.assertEqual(os.getxattr(self.dest / "sub" / "a.txt", "user.k8ator"), b"next")
        self.assertNotIn("user.stale", os.listxattr(self.dest / "sub" / "a.txt"))

    def test_removal_and_restart(self):
        self._sample()
        copy_posix_tree(self.source, self.dest, _report)
        (self.source / "sub" / "a.txt").unlink()
        (self.source / "sub" / "a-link.txt").unlink()
        (self.source / "fresh.txt").write_bytes(b"new")
        copy_posix_tree(self.source, self.dest, _report)
        self.assertFalse((self.dest / "sub" / "a.txt").exists())
        self.assertEqual((self.dest / "fresh.txt").read_bytes(), b"new")

    def test_alias_and_unrepresentable_metadata_stop(self):
        from unittest.mock import patch
        self._sample()
        with self.assertRaises(PosixRefusal):
            copy_posix_tree(self.source, self.source, _report)
        real = os.listxattr

        def extra(target, *args, **kwargs):
            names = list(real(target, *args, **kwargs))
            names.append("security.capability")
            return names

        with patch("k8ator.posix_tree.os.listxattr", side_effect=extra):
            with self.assertRaises(PosixRefusal) as caught:
                copy_posix_tree(self.source, self.dest, _report)
        self.assertIn("unrepresentable metadata security.capability", str(caught.exception))
        self.assertFalse((self.dest / "sub" / "a.txt").exists())

    def test_posix_acl_mask_and_default_acl_round_trip(self):
        self._sample()
        directory = self.source / "sub"
        subprocess.run(["setfacl", "-m", "u::rwx,g::r-x,o::r-x,m::r-x", str(directory)], check=True)
        subprocess.run(["setfacl", "-d", "-m", "u::rwx,g::r-x,o::---,m::r-x", str(directory)], check=True)
        access = os.getxattr(directory, "system.posix_acl_access")
        default = os.getxattr(directory, "system.posix_acl_default")
        copy_posix_tree(self.source, self.dest, _report)
        copied = self.dest / "sub"
        self.assertEqual(os.getxattr(copied, "system.posix_acl_access"), access)
        self.assertEqual(os.getxattr(copied, "system.posix_acl_default"), default)
        text = subprocess.run(["getfacl", "-c", str(copied)], check=True, capture_output=True, text=True).stdout
        self.assertIn("mask::r-x", text)
        self.assertIn("default:mask::r-x", text)

    def test_metadata_only_acl_and_xattr_change_is_not_skipped(self):
        self._sample()
        copy_posix_tree(self.source, self.dest, _report)
        target = self.source / "sub" / "a.txt"
        stamp = os.lstat(target).st_mtime_ns
        payload = target.read_bytes()
        os.setxattr(target, "user.k8ator", b"only-meta")
        os.removexattr(self.source / "sub", "user.dir")
        os.utime(target, ns=(stamp, stamp))
        os.utime(self.source / "sub", ns=(stamp, stamp))
        copy_posix_tree(self.source, self.dest, _report)
        copied = self.dest / "sub" / "a.txt"
        self.assertEqual(copied.read_bytes(), payload)
        self.assertEqual(os.lstat(copied).st_mtime_ns, stamp)
        self.assertEqual(os.getxattr(copied, "user.k8ator"), b"only-meta")
        self.assertNotIn("user.dir", os.listxattr(self.dest / "sub"))

    def test_case_distinct_xattr_names_keep_opaque_bytes(self):
        self._sample()
        target = self.source / "sub" / "a.txt"
        os.setxattr(target, "user.Foo", b"\x00\xff")
        os.setxattr(target, "user.foo", b"bar")
        copy_posix_tree(self.source, self.dest, _report)
        copied = self.dest / "sub" / "a.txt"
        self.assertEqual(os.getxattr(copied, "user.Foo"), b"\x00\xff")
        self.assertEqual(os.getxattr(copied, "user.foo"), b"bar")

    def test_extent_flag_is_layout_and_missing_ioctl_blocks_cutover(self):
        self._sample()
        fd = os.open(self.source / "sub" / "a.txt", os.O_RDONLY)
        try:
            assessment = assess_inode_flags(fd)
        finally:
            os.close(fd)
        self.assertTrue(assessment["assessed"])
        self.assertNotIn("immutable", assessment["flags"])
        require_assessed_flags(assessment, "a.txt")
        with self.assertRaises(PosixRefusal) as immutable:
            require_assessed_flags({"assessed": True, "flags": ["immutable"], "reason": ""}, "a.txt")
        self.assertIn("unsupported inode flags immutable", str(immutable.exception))
        with self.assertRaises(PosixRefusal) as missing:
            require_assessed_flags({"assessed": False, "flags": [], "reason": "errno 25 Inappropriate ioctl"}, "a.txt")
        self.assertIn("unassessed", str(missing.exception))
        self.assertIn("full-fidelity cutover is blocked", str(missing.exception))

    def test_unqualified_filesystem_is_refused_before_destination_write(self):
        self._sample()
        cases = (
            ("source", "cifs", "ext4"),
            ("source", "nfs", "ext4"),
            ("source", "", "ext4"),
            ("destination", "ext4", "cifs"),
            ("destination", "ext4", "nfs"),
            ("destination", "ext4", "nfs4"),
            ("destination", "ext4", "fuse"),
            ("destination", "ext4", "fuse.sshfs"),
            ("destination", "ext4", ""),
            ("destination", "ext4", "not-a-filesystem"),
        )
        for label, source_kind, dest_kind in cases:
            dest = self.root / ("no-" + label + "-" + (dest_kind or source_kind or "unknown").replace("/", "-"))
            def filesystem_of(fd, source_kind=source_kind, dest_kind=dest_kind):
                path = os.readlink(f"/proc/self/fd/{fd}")
                if path == str(self.source) or path.startswith(str(self.source) + os.sep):
                    return source_kind
                return dest_kind
            with self.assertRaises(PosixRefusal) as caught:
                copy_posix_tree(self.source, dest, _report, filesystem_of=filesystem_of)
            shown = (dest_kind if label == "destination" else source_kind) or "unknown"
            self.assertIn(f"{label} filesystem {shown}", str(caught.exception))
            self.assertIn("before any destination write", str(caught.exception))
            self.assertFalse(dest.exists(), str(caught.exception))

    def test_verified_report_cannot_be_promoted(self):
        self._sample()
        copy_posix_tree(self.source, self.dest, _report)
        report = next(item for item in reversed(_report.calls) if item.get("phase") == "Verified")
        self.assertFalse(report["cutoverEligible"])
        self.assertEqual(report["evidence"]["filesystem"]["source"], "ext4")
        self.assertEqual(report["evidence"]["filesystem"]["destination"], "ext4")
        self.assertFalse(report["evidence"]["trusted-xattr"]["assessed"])
        self.assertFalse(report["evidence"]["security-xattr"]["assessed"])
        self.assertFalse(report["evidence"]["inode-flags"]["assessed"])
        self.assertFalse(report["evidence"]["project-quota"]["copied"])
        with self.assertRaises(PosixRefusal) as caught:
            promote_cutover(report)
        self.assertIn("trusted-xattr is unassessed", str(caught.exception))
        forged = {
            "phase": "Verified",
            "cutoverEligible": True,
            "evidence": {name: dict(row) for name, row in report["evidence"].items()},
        }
        forged["evidence"]["trusted-xattr"]["assessed"] = False
        with self.assertRaises(PosixRefusal) as still:
            promote_cutover(forged)
        self.assertIn("trusted-xattr is unassessed", str(still.exception))
        complete = {
            "phase": "Verified",
            "cutoverEligible": True,
            "evidence": {name: {"assessed": True, "matched": True} for name in report["evidence"]},
        }
        with self.assertRaises(PosixRefusal) as actuator:
            promote_cutover(complete)
        self.assertIn("no cutover actuator", str(actuator.exception))

    def test_regular_files_probe_flags_and_project_id(self):
        (self.source / "a.txt").write_bytes(b"a")
        copy_posix_tree(self.source, self.dest, _report)
        report = next(item for item in reversed(_report.calls) if item.get("phase") == "Verified")
        self.assertTrue(report["evidence"]["inode-flags"]["assessed"])
        self.assertEqual(report["evidence"]["inode-flags"]["flags"], [])
        self.assertTrue(report["evidence"]["project-quota"]["assessed"])
        self.assertEqual(report["evidence"]["project-quota"]["projids"], [0])
        self.assertFalse(report["evidence"]["project-quota"]["copied"])
        self.assertFalse(report["cutoverEligible"])
        fd = os.open(self.dest / "a.txt", os.O_RDONLY)
        try:
            project = assess_project_id(fd)
        finally:
            os.close(fd)
        self.assertTrue(project["assessed"])
        self.assertEqual(project["projid"], 0)

    def test_flag_ioctl_uses_the_running_abi(self):
        size = struct.calcsize("l")
        request = getflags_request()
        self.assertEqual(request, _ior("f", 1, size))
        self.assertEqual(project_request(), _ior("X", 31, 28))
        if size == 8:
            self.assertEqual(request, 0x80086601)
            self.assertNotEqual(request, 0x80046601)
        elif size == 4:
            self.assertEqual(request, 0x80046601)
        self.assertIsNone(decode_flag_word(bytes.fromhex("0000080001000000")))
        self.assertEqual(decode_flag_word(bytes.fromhex("0000080000000000")), 0x80000)

    def test_enumeration_failure_is_not_silent(self):
        from unittest.mock import patch
        self._sample()
        real = os.listxattr

        def boom(target, *args, **kwargs):
            if isinstance(target, int):
                raise OSError(13, "Permission denied")
            return real(target, *args, **kwargs)

        with patch("k8ator.posix_tree.os.listxattr", side_effect=boom):
            with self.assertRaises(PosixRefusal) as caught:
                fd = os.open(self.source, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    scan_tree(fd)
                finally:
                    os.close(fd)
        self.assertIn("xattr enumeration", str(caught.exception))
        self.assertIn("errno 13", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
