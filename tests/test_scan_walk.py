import hashlib
import os
import resource
import tempfile
import unittest
from pathlib import Path

from k8ator.group_cutover import destination_manifest
from k8ator.scan_walk import ScanError, WalkStats, manifest_tree


class ScanWalkTests(unittest.TestCase):
    def setUp(self):
        # A concurrent test process may create its own spill files at any time.
        # Assert cleanup within this test's private root, including leaked fixtures.
        from unittest.mock import patch
        scratch = tempfile.TemporaryDirectory(prefix="isolated-scan-")
        self.addCleanup(scratch.cleanup)
        temp = patch.object(tempfile, "tempdir", scratch.name)
        temp.start()
        self.addCleanup(temp.stop)

    def test_application_lost_found_is_hashed_and_workers_agree(self):
        root = Path(tempfile.mkdtemp())
        source = root / "src"
        source.mkdir()
        (source / "lost+found").write_bytes(b"application-not-a-directory\n")
        (source / "payload").write_bytes(b"alpha-v1\n")
        empty = root / "empty-lost"
        empty.mkdir()
        os.mkdir(empty / "lost+found", 0o700)
        stats = WalkStats()
        one = manifest_tree(source, workers=1, stats=stats)
        four = manifest_tree(source, workers=4, spill_at=1, fan_in=2)
        self.assertEqual(list(one), list(four))
        self.assertTrue(any(line.split("\t")[1] == "lost+found" and line.startswith("f\t") for line in one))
        self.assertEqual(stats.directory_passes, 1)
        self.assertGreaterEqual(stats.file_opens, 2)
        self.assertEqual(stats.mode, "serial")
        self.assertEqual(stats.injected_seconds, 0.0)
        shipped = destination_manifest(source, workers=4)
        self.assertEqual(list(shipped), list(one))
        included = list(destination_manifest(empty, workers=1))
        self.assertTrue(any(line.split("\t")[1] == "lost+found" and line.startswith("d\t") for line in included))
        self.assertEqual(one.canonical_digest(), four.canonical_digest())
        one.close()
        four.close()
        shipped.close()

    def test_weird_names_round_trip(self):
        root = Path(tempfile.mkdtemp())
        parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        names = [b"line\nbreak", b"tab\there", b"high\xff"]
        try:
            for name in names:
                fd = os.open(name, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o644, dir_fd=parent)
                os.write(fd, b"x")
                os.close(fd)
        finally:
            os.close(parent)
        manifest = manifest_tree(root, workers=1, spill_at=1, fan_in=2)
        lines = list(manifest)
        self.assertEqual(len(lines), 3)
        blob = "".join(lines)
        self.assertIn("\\n", blob)
        self.assertIn("\\t", blob)
        self.assertIn("\\xff", blob)
        self.assertEqual(lines, list(manifest_tree(root, workers=1)))
        manifest.close()

    def test_many_spills_stay_under_a_low_fd_limit(self):
        root = Path(tempfile.mkdtemp())
        for i in range(12):
            (root / f"f{i:02d}").write_bytes(b"y")
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        used = len(os.listdir("/proc/self/fd"))
        resource.setrlimit(resource.RLIMIT_NOFILE, (used + 8, hard))
        try:
            manifest = manifest_tree(root, workers=1, spill_at=1, fan_in=2)
            self.assertEqual(len(list(manifest)), 12)
            manifest.close()
        finally:
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))

    def test_wide_directory_tree_spills_its_frontier(self):
        root = Path(tempfile.mkdtemp())
        for i in range(20):
            (root / f"d{i:02d}").mkdir()
        stats = WalkStats()
        manifest = manifest_tree(root, workers=1, frontier_limit=3, stats=stats)
        dirs = [line for line in manifest if line.startswith("d\t")]
        self.assertEqual(len(dirs), 20)
        self.assertEqual(stats.directory_passes, 21)
        self.assertEqual(stats.hash_bytes, 0)
        self.assertLessEqual(stats.peak_open, 8)
        manifest.close()

    def test_rename_during_scan_is_refused(self):
        root = Path(tempfile.mkdtemp())
        (root / "keep").write_bytes(b"a")
        (root / "move").write_bytes(b"b")

        def move(_dir_fd, name):
            if name == "move":
                os.rename(root / "move", root / "moved")

        with self.assertRaises(ScanError) as caught:
            manifest_tree(root, workers=1, before_open=move)
        self.assertRegex(str(caught.exception), "vanished|directory entries changed")

    def test_scratch_is_removed_when_a_read_fails(self):
        root = Path(tempfile.mkdtemp())
        blocked = root / "blocked"
        blocked.write_bytes(b"secret")
        os.chmod(blocked, 0)
        self.addCleanup(os.chmod, blocked, 0o644)
        before = {name for name in os.listdir(tempfile.gettempdir()) if name.startswith("k8ator-scan-")}
        with self.assertRaises(ScanError):
            manifest_tree(root, workers=1)
        after = {name for name in os.listdir(tempfile.gettempdir()) if name.startswith("k8ator-scan-")}
        self.assertEqual(before, after)

    def test_digest_matches_the_escaped_lines(self):
        root = Path(tempfile.mkdtemp())
        (root / "payload").write_bytes(b"alpha-v1\n")
        manifest = manifest_tree(root, workers=1)
        lines = list(manifest)
        digest = hashlib.sha256("\n".join(lines).encode("ascii")).hexdigest()
        self.assertEqual(manifest.canonical_digest(), digest)
        manifest.close()

    def test_small_files_stay_serial_and_large_files_use_chunks(self):
        root = Path(tempfile.mkdtemp())
        for i in range(4):
            (root / f"s{i}").write_bytes(b"abcd")
        stats = WalkStats()
        manifest_tree(root, workers=None, stats=stats).close()
        self.assertEqual(stats.mode, "serial")
        big = Path(tempfile.mkdtemp())
        payload = b"z" * (256 * 1024)
        for i in range(4):
            (big / f"b{i}").write_bytes(payload)
        stats = WalkStats()
        manifest_tree(big, workers=None, batch=2, stats=stats).close()
        self.assertEqual(stats.mode, "parallel-chunks")
        self.assertGreaterEqual(stats.chunks, 2)



    def test_directory_records_spill_and_match_the_serial_manifest(self):
        root = Path(tempfile.mkdtemp())
        for i in range(40):
            (root / f"d{i:02d}").mkdir()
        (root / "d01" / "keep").write_bytes(b"same")
        serial = manifest_tree(root, workers=1)
        stats = WalkStats()
        spilled = manifest_tree(root, workers=4, spill_at=8, fan_in=2, stats=stats)
        try:
            self.assertEqual(list(serial), list(spilled))
            self.assertGreaterEqual(stats.spill_runs, 2)
            self.assertEqual(serial.canonical_digest(), spilled.canonical_digest())
        finally:
            serial.close()
            spilled.close()

    def test_small_tree_keeps_no_scratch_and_compares_iterators_incrementally(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "ordinary").write_bytes(b"content")
            before = set(os.listdir(tempfile.gettempdir()))
            result = manifest_tree(path)
            self.assertIsNone(result._run)
            self.assertEqual(set(os.listdir(tempfile.gettempdir())), before)
            self.assertEqual(result, iter(list(result)))
            self.assertNotEqual(result, iter(()))

    def test_mounted_compare_refuses_matching_unsupported_entries(self):
        from k8ator.group_cutover import compare_mounted_trees
        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a", Path(tmp) / "b"
            for root in (a, b):
                root.mkdir()
                (root / "data").write_bytes(b"same")
                (root / "link").symlink_to("data")
            result = compare_mounted_trees(a, b)
            self.assertFalse(result["rebindApproved"])
            self.assertEqual(result["firstIncomplete"], "link")



    def test_sparse_digest_requires_current_extent_proof(self):
        from unittest.mock import patch
        size = 2 * 1024 * 1024
        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp) / 'sparse'
            with p.open('wb') as f:
                f.truncate(size)
            stats = WalkStats()
            manifest = manifest_tree(temp, stats=stats)
            try:
                self.assertEqual(next(manifest.records())[-1], hashlib.sha256(bytes(size)).digest())
            finally:
                manifest.close()
            with p.open('r+b') as f:
                f.seek(size - 1)
                f.write(b'Q')
            with patch("k8ator.scan_walk.entirely_sparse", return_value=False):
                manifest = manifest_tree(temp)
                try:
                    self.assertEqual(next(manifest.records())[-1], hashlib.sha256(p.read_bytes()).digest())
                finally:
                    manifest.close()

    def test_scratch_never_writes_past_the_limit(self):
        from k8ator.scan_walk import Scratch
        with Scratch(6) as scratch:
            path = scratch.new_file()
            with open(path, 'wb') as f:
                scratch.write(f, b'1234')
                with self.assertRaises(ScanError):
                    scratch.write(f, b'5678')
            self.assertEqual(Path(path).read_bytes(), b'1234')


if __name__ == "__main__":
    unittest.main()
