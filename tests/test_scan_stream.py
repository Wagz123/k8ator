"""A retained native range stream has exactly the general scanner's contract."""
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from k8ator import scan_walk as walk


class CanonicalStream(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        (self.root / "a").mkdir()
        for name in ("a!", "a/\t", "a/\r", "a/\\", "a/\n", "a/\udcff", "empty"):
            (self.root / name).write_bytes(b"sample" if name != "empty" else b"")
        expected = walk.manifest_tree(self.root, stats=walk.WalkStats())
        self.summary = expected.summary()
        self.records = list(expected.records())
        self.rows = b"".join(line.encode("ascii") + b"\n" for line in expected)
        expected.close()

    def simulate(self, args, *, pass_fds, **kwargs):
        fd, = pass_fds
        self.assertEqual(int(args[args.index("-manifest-fd")+1]), fd)
        os.write(fd, self.rows)
        self.scratch = Path(args[args.index("-scratch")+1])
        return SimpleNamespace(returncode=0, stdout=json.dumps(self.summary))

    def test_stream_compatible_cleanup_and_tamper_detection(self):
        with patch("subprocess.run", side_effect=self.simulate):
            m = walk._native_manifest(self.root, 2, 1<<20)
        try:
            self.assertEqual(m.summary(), self.summary)
            self.assertEqual(list(m.records()), self.records)
            self.assertEqual(list(m.records()), self.records)
            Path(m._run).write_bytes(self.rows[:-1])
            with self.assertRaises(walk.ScanError):
                m.summary()
            with self.assertRaises(walk.ScanError):
                list(m.records())
        finally:
            m.close()
        self.assertFalse(self.scratch.exists())

    def test_invalid_digest_quota_and_short_output_remove_scratch(self):
        for fault in ("quota", "short", "digest"):
            with self.subTest(fault=fault), patch("subprocess.run", side_effect=self.simulate):
                if fault == "short":
                    self.rows = self.rows[:-1]
                if fault == "digest":
                    self.rows += b"\n"
                    self.summary["sha256"] = hashlib.sha256(b"different").hexdigest()
                with self.assertRaises(walk.ScanError):
                    walk._native_manifest(self.root, None, 1 if fault == "quota" else 1<<20)
                self.assertFalse(self.scratch.exists())

    def test_dispatch_preserves_records_and_avoids_startup_on_small_roots(self):
        with patch.object(walk, "NATIVE_SCANNER", __file__), patch("subprocess.run", side_effect=self.simulate) as run:
            small = walk.manifest_tree(self.root)
            self.addCleanup(small.close)
            run.assert_not_called()
            self.assertIsNone(small._run)
            self.assertEqual(list(small.records()), self.records)
            for i in range(8):
                (self.root / str(i)).mkdir()
            expected = walk.manifest_tree(self.root, stats=walk.WalkStats())
            self.addCleanup(expected.close)
            self.summary = expected.summary()
            self.rows = b"".join(line.encode("ascii") + b"\n" for line in expected)
            large = walk.manifest_tree(self.root)
            self.addCleanup(large.close)
            run.assert_called_once()
            self.assertEqual(list(large.records()), list(expected.records()))

    @patch.object(walk, "_worth_native", return_value=True)
    def test_unsupported_mount_falls_back_but_incomplete_read_does_not(self, _hint):
        for code in (4, 1):
            def failed(*args, **kwargs):
                out = self.simulate(*args, **kwargs)
                out.returncode, out.stderr = code, b"file changed"
                return out
            with patch("subprocess.run", side_effect=failed), patch.object(walk, "NATIVE_SCANNER", __file__):
                if code == 1:
                    with self.assertRaisesRegex(walk.ScanError, "file changed"):
                        walk.manifest_tree(self.root)
                else:
                    m = walk.manifest_tree(self.root)
                    self.assertEqual(list(m.records()), self.records)
                    m.close()
                self.assertFalse(self.scratch.exists())
