"""Full fidelity includes the volume root and names that cannot be listed."""
import os
import stat
import tempfile
import unittest
from pathlib import Path

from k8ator.group_cutover import compare_entries, compare_mounted_trees, iter_mounted_differences, iter_mounted_entries, list_all_entries, path_metadata_oracle, quiesce_blocked
from k8ator.scan_walk import ScanError


def _entry(path, kind, mode, uid, gid, readable=True, digest=""):
    return {
        "path": path, "kind": kind, "mode": mode, "uid": uid, "gid": gid,
        "size": 0, "sha256": digest, "readable": readable,
    }


class FidelityGateTests(unittest.TestCase):
    def setUp(self):
        # A concurrent test process may create its own spill files at any time.
        # Assert cleanup within this test's private root, including leaked fixtures.
        from unittest.mock import patch
        scratch = tempfile.TemporaryDirectory(prefix="isolated-scan-")
        self.addCleanup(scratch.cleanup)
        temp = patch.object(tempfile, "tempdir", scratch.name)
        temp.start()
        self.addCleanup(temp.stop)

    def test_observed_roots_and_unreadable_lost_found_do_not_approve_rebind(self):
        files = [
            ("", "dir", 0o755, None),
            ("lost+found", "dir", 0o700, False),
            (".hidden", "file", 0o644, True),
            (".k8ator/keep", "file", 0o644, True),
            ("plain.txt", "file", 0o644, True),
            ("sub/.dot", "file", 0o644, True),
        ]
        digests = {
            ".hidden": "e392dad8b08599f74d4819cd291feef81ab4389e0a6fae2b1286f99411b0c7ca",
            ".k8ator/keep": "980905c1cd265085063dd086edfb637ebef8d60433862a38349afaf1f257ddb6",
            "plain.txt": "a116c9ed46d6207734a43317d30fd88f52ac8634c37d904bbf4e41d865f90475",
            "sub/.dot": "233562de1a0288b139c4fa40b7d189f806e906eeb048517aeb67f34ac0e2faf1",
        }
        source, dest = [], []
        for path, kind, mode, readable in files:
            uid, gid = (0, 0) if path in {"", "lost+found"} else (65532, 65532)
            source.append(_entry(path, kind, mode, uid, gid, readable is not False, digests.get(path, "")))
            dest_uid, dest_gid = (65532, 65532) if path == "" else (uid, gid)
            dest.append(_entry(path, kind, mode, dest_uid, dest_gid, readable is not False, digests.get(path, "")))
        report = compare_entries(source, dest)
        self.assertFalse(report["exactFullTree"])
        self.assertFalse(report["rebindApproved"])
        self.assertTrue(report["contentSubset"])
        self.assertIn("lost+found", report["incomplete"])
        self.assertIn("", report["changed"])
        self.assertTrue(quiesce_blocked(report))

    def test_unreadable_child_is_named_and_not_skipped(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        source = root / "source"
        dest = root / "dest"
        source.mkdir()
        dest.mkdir()
        (source / "keep.txt").write_bytes(b"keep")
        (dest / "keep.txt").write_bytes(b"keep")
        blocked = dest / "lost+found"
        blocked.mkdir()
        os.chmod(blocked, 0)
        self.addCleanup(lambda: os.chmod(blocked, 0o700))
        entries = list_all_entries(dest)
        names = [item["path"] for item in entries]
        self.assertIn("", names)
        self.assertIn("lost+found", names)
        report = compare_mounted_trees(source, dest)
        self.assertIn("lost+found", report["incomplete"])
        self.assertFalse(report["exactFullTree"])
        self.assertFalse(report["rebindApproved"])
        self.assertTrue(quiesce_blocked(report))

    def test_matching_readable_trees_can_approve_rebind(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        source = root / "source"
        dest = root / "dest"
        for base in (source, dest):
            base.mkdir()
            (base / ".k8ator").mkdir()
            (base / ".k8ator" / "keep").write_bytes(b"user-keep")
            (base / "empty").mkdir()
        report = compare_mounted_trees(source, dest)
        self.assertEqual(report["incomplete"], [])
        self.assertTrue(report["exactFullTree"])
        self.assertTrue(report["rebindApproved"])
        self.assertFalse(report["contentSubset"])
        self.assertFalse(quiesce_blocked(report))
        self.assertEqual(stat.S_IMODE(source.stat().st_mode), report and list_all_entries(source)[0]["mode"])


    def test_incomplete_report_refuses_before_scale(self):
        from k8ator.group_cutover import GroupEngine
        plan = {
            "namespace": "lab", "runId": "gate1", "fidelity": "posix", "quiesce": "manual",
            "members": [{"sourceClaim": "src", "destinationClaim": "dst", "targetStorageClass": "basic"}],
        }
        plan["confirmOverwriteDestination"] = True
        engine = GroupEngine(object(), plan, "writer")
        engine.journal = {"members": {}}
        engine.read_config = lambda: None
        engine._require_expected = lambda: None
        engine.read_only_preflight = lambda: []
        engine.adopt_writer = lambda: None
        engine.ensure_identified = lambda: None
        engine.acquire_locks = lambda: None
        engine.ensure_retain = lambda: None
        engine.assert_writer = lambda: None
        engine.release_all_locks = lambda: None
        engine.mounted_fidelity = {
            "exactFullTree": False, "rebindApproved": False, "contentSubset": True,
            "incomplete": ["lost+found"], "changed": [""], "reason": "volume roots differ",
        }
        def scaled():
            raise AssertionError("workload scale ran")
        engine.quiesce_and_wait = scaled
        with self.assertRaises(Exception) as caught:
            engine.run()
        self.assertIn("refusing to quiesce", str(caught.exception))
        self.assertIn("volume roots differ", str(caught.exception))

    def test_streamed_compare_matches_materialized_on_early_mismatch(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        source = root / "source"
        dest = root / "dest"
        for base in (source, dest):
            base.mkdir()
            (base / "m.txt").write_bytes(b"same")
            (base / "z.txt").write_bytes(b"tail")
        (source / "a.txt").write_bytes(b"left")
        (dest / "a.txt").write_bytes(b"right")
        streamed = compare_mounted_trees(source, dest)
        materialized = compare_entries(list_all_entries(source), list_all_entries(dest))
        paged = [path for kind, path in iter_mounted_differences(source, dest) if kind == "changed"]
        self.assertEqual(paged, materialized["changed"])
        self.assertEqual(streamed["changed"], ["a.txt"])
        self.assertEqual(streamed["changedCount"], 1)
        self.assertEqual(streamed["firstChanged"], "a.txt")
        self.assertFalse(streamed["exactFullTree"])
        self.assertEqual(streamed["reason"], "mounted trees differ")

    def test_streamed_compare_matches_on_a_wide_directory(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        source = root / "source"
        dest = root / "dest"
        source.mkdir()
        dest.mkdir()
        for i in range(600):
            (source / f"d{i:04d}").mkdir()
            (dest / f"d{i:04d}").mkdir()
        (source / "d0001" / "keep").write_bytes(b"same")
        (dest / "d0001" / "keep").write_bytes(b"same")
        streamed = compare_mounted_trees(source, dest)
        self.assertEqual(list(iter_mounted_differences(source, dest)), [])
        self.assertTrue(streamed["exactFullTree"])
        self.assertEqual(streamed["changedCount"], 0)
        self.assertEqual(streamed["onlySource"], [])
        self.assertEqual(streamed["changed"], [])
        self.assertIsNone(streamed["firstChanged"])

    def test_compare_scratch_is_removed_when_a_root_is_not_a_directory(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        source = root / "source"
        source.mkdir()
        (source / "keep").write_bytes(b"x")
        not_dir = root / "file"
        not_dir.write_bytes(b"nope")
        before = {name for name in os.listdir(tempfile.gettempdir()) if name.startswith("k8ator-scan-")}
        with self.assertRaises(NotADirectoryError):
            compare_mounted_trees(source, not_dir)
        after = {name for name in os.listdir(tempfile.gettempdir()) if name.startswith("k8ator-scan-")}
        self.assertEqual(before, after)



    def test_widespread_mismatch_keeps_counts_and_a_bounded_preview(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        source = root / "source"
        dest = root / "dest"
        source.mkdir()
        dest.mkdir()
        for i in range(300):
            (source / f"f{i:04d}").write_bytes(b"left")
            (dest / f"f{i:04d}").write_bytes(b"right")
        report = compare_mounted_trees(source, dest, preview_limit=8)
        self.assertEqual(report["changedCount"], 300)
        self.assertEqual(report["firstChanged"], "f0000")
        self.assertEqual(report["changed"], [f"f{i:04d}" for i in range(8)])
        self.assertEqual(len(report["changed"]), report["previewLimit"])
        seen = 0
        first = None
        for kind, path in iter_mounted_differences(source, dest):
            if kind != "changed":
                continue
            if first is None:
                first = path
            seen += 1
        self.assertEqual(first, "f0000")
        self.assertEqual(seen, 300)
        blocked = dest / "blocked"
        for i in range(40):
            directory = blocked / f"u{i:02d}"
            directory.mkdir(parents=True)
        for child in blocked.iterdir():
            os.chmod(child, 0)
            self.addCleanup(os.chmod, child, 0o700)
        unread = compare_mounted_trees(source, blocked, preview_limit=4)
        self.assertEqual(unread["incompleteCount"], 40)
        self.assertEqual(unread["firstIncomplete"], "u00")
        self.assertEqual(len(unread["incomplete"]), 4)
        self.assertTrue(unread["reason"].startswith("traversal incomplete: u00"))
        before = {name for name in os.listdir(tempfile.gettempdir()) if name.startswith("k8ator-scan-")}
        with self.assertRaises(ScanError):
            compare_mounted_trees(source, dest, scratch_quota=1)
        after = {name for name in os.listdir(tempfile.gettempdir()) if name.startswith("k8ator-scan-")}
        self.assertEqual(before, after)


    def test_path_oracle_catches_a_swap_that_a_content_multiset_misses(self):
        import hashlib
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        left = root / "left"
        right = root / "right"
        left.mkdir()
        right.mkdir()
        names = [b"one", b"two", b"tab\there", b"line\nbreak", "café.txt".encode()]
        parent = os.open(left, os.O_RDONLY | os.O_DIRECTORY)
        other = os.open(right, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for name in names:
                for directory, swapped in ((parent, False), (other, True)):
                    if name == b"one":
                        body = b"bbbb" if swapped else b"aaaa"
                    elif name == b"two":
                        body = b"aaaa" if swapped else b"bbbb"
                    else:
                        body = b"odd"
                    fd = os.open(name, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o644, dir_fd=directory)
                    os.write(fd, body)
                    os.close(fd)
        finally:
            os.close(parent)
            os.close(other)
        legacy = path_metadata_oracle(list_all_entries(left))
        mounted = path_metadata_oracle(iter_mounted_entries(left))
        self.assertEqual(mounted, legacy)
        self.assertIn("tab\there", mounted)
        self.assertIn("line\nbreak", mounted)
        self.assertIn("café.txt", mounted)
        self.assertEqual(mounted["café.txt"][5], hashlib.sha256(b"odd").hexdigest())
        swapped = path_metadata_oracle(iter_mounted_entries(right))
        left_multi = sorted(item[5] for item in legacy.values() if item[0] == "file")
        right_multi = sorted(item[5] for item in swapped.values() if item[0] == "file")
        self.assertEqual(left_multi, right_multi)
        self.assertNotEqual(legacy, swapped)
        self.assertEqual(swapped["one"][5], hashlib.sha256(b"bbbb").hexdigest())
        self.assertEqual(swapped["two"][5], hashlib.sha256(b"aaaa").hexdigest())
        report = compare_mounted_trees(left, right)
        self.assertEqual(report["changedCount"], 2)
        self.assertEqual(report["firstChanged"], "one")
        self.assertEqual(report["changed"], ["one", "two"])


if __name__ == "__main__":
    unittest.main()
