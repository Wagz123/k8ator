"""Repeated sync and final pass on a job-owned stage. An unowned marker is not cleared."""
import os
import stat
import unittest
from pathlib import Path
import tempfile

from k8ator.transfer import run_pass


def _plan(source):
    return {"name": "stage1", "parallelism": 1, "claims": [{
        "namespace": "lab", "name": "data", "mode": "Filesystem",
        "fidelity": "fixture-content-only", "source": str(source),
    }]}


class OwnedResyncTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "keep.txt").write_bytes(b"keep-v1")
        (self.source / "old.txt").write_bytes(b"old-bytes")
        (self.source / "gone.txt").write_bytes(b"gone-bytes")
        self.stage = self.root / "staging"
        self.stage.mkdir(mode=0o700)
        self.state = self.root / "state"
        self.plan = _plan(self.source)

    def _run(self, operation):
        return run_pass(self.plan, self.stage, self.state, operation, allow_fixtures=True)

    def _data(self):
        return self.stage / "stage1" / "claims" / "lab" / "data" / "data"

    def test_second_sync_and_final_keep_the_owned_tree(self):
        first = self._run("copy")
        self.assertEqual(first["status"], "Complete")
        (self.source / "keep.txt").write_bytes(b"keep-v2")
        (self.source / "old.txt").rename(self.source / "renamed.txt")
        (self.source / "gone.txt").unlink()
        (self.source / "added.txt").write_bytes(b"added-bytes")
        second = self._run("sync")
        self.assertEqual(second["status"], "Complete")
        data = self._data()
        self.assertEqual((data / "keep.txt").read_bytes(), b"keep-v2")
        self.assertEqual((data / "renamed.txt").read_bytes(), b"old-bytes")
        self.assertEqual((data / "added.txt").read_bytes(), b"added-bytes")
        self.assertFalse((data / "old.txt").exists())
        self.assertFalse((data / "gone.txt").exists())
        unchanged = data / "renamed.txt"
        renamed_inode = unchanged.stat().st_ino
        final = self._run("final")
        self.assertEqual(final["status"], "Complete")
        self.assertEqual(final["operation"], "final")
        self.assertEqual((data / "renamed.txt").stat().st_ino, renamed_inode)
        self.assertEqual(sorted(p.name for p in data.iterdir()), ["added.txt", "keep.txt", "renamed.txt"])

    def test_interrupted_third_pass_recovers_without_wiping(self):
        self.assertEqual(self._run("copy")["status"], "Complete")
        (self.source / "keep.txt").write_bytes(b"keep-v2")
        self.assertEqual(self._run("sync")["status"], "Complete")
        data = self._data()
        renamed = data / "old.txt"
        inode = renamed.stat().st_ino
        binding = (self.stage / "stage1" / "binding.json").read_bytes()
        running = next(self.state.glob("*.json"))
        # The last record is Complete. Plant a Running record for the next final pass.
        from k8ator.progress import atomic_json
        planted = self.state / "interrupted.json"
        atomic_json(planted, {
            "id": "interrupted", "name": "stage1", "operation": "final", "status": "Running",
            "started": "2026-12-11T00:00:00+00:00", "attempt": 1, "restarted": False,
            "claims": [{"namespace": "lab", "name": "data", "mode": "Filesystem", "phase": "Copying", "done": 3, "total": 10}],
        })
        (self.source / "gone.txt").unlink()
        (self.source / "fresh.txt").write_bytes(b"fresh-bytes")
        recovered = self._run("final")
        self.assertEqual(recovered["status"], "Complete")
        self.assertTrue(recovered["restarted"])
        self.assertEqual(recovered["attempt"], 2)
        self.assertEqual(renamed.stat().st_ino, inode)
        self.assertFalse((data / "gone.txt").exists())
        self.assertEqual((data / "fresh.txt").read_bytes(), b"fresh-bytes")
        self.assertEqual((self.stage / "stage1" / "binding.json").read_bytes(), binding)
        self.assertTrue(running.exists())

    def test_sync_cannot_bypass_first_use_and_unowned_marker_stays(self):
        refused = self._run("sync")
        self.assertEqual(refused["status"], "Failed")
        self.assertFalse((self.stage / "stage1" / "claims").exists())
        self.assertFalse((self.stage / "stage1" / "binding.json").exists())
        marker_root = self.root / "unowned"
        marker_root.mkdir(mode=0o777)
        marker = marker_root / "marker"
        marker.write_bytes(b"k8ator-int-guard\n")
        os.chmod(marker_root, 0o777)
        failed = run_pass(self.plan, marker_root, self.state, "copy", allow_fixtures=True)
        self.assertEqual(failed["status"], "Failed")
        self.assertEqual(marker.read_bytes(), b"k8ator-int-guard\n")
        self.assertEqual(stat.S_IMODE(marker_root.stat().st_mode), 0o777)
