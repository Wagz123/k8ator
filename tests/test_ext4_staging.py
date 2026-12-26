import os
import stat
import tempfile
import unittest
from pathlib import Path

from k8ator import transfer


def _plan(root, source, name="job"):
    return {
        "name": name,
        "parallelism": 1,
        "claims": [{
            "namespace": "lab",
            "name": "data",
            "mode": "Filesystem",
            "fidelity": "fixture-content-only",
            "source": str(source),
        }],
    }


class Ext4StagingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "source"
        self.source.mkdir(mode=0o755)
        (self.source / "keep.txt").write_bytes(b"keep")
        self.stage = self.root / "staging"
        self.state = self.root / "state"

    def copy(self, **kwargs):
        plan = kwargs.pop("plan", _plan(self.root, self.source))
        stage = kwargs.pop("stage", self.stage)
        return transfer.run_pass(plan, stage, self.state, "copy", allow_fixtures=True)

    def test_job_owned_destination_gets_a_verified_subdirectory(self):
        run = self.copy()
        self.assertEqual(run["status"], "Complete")
        job = self.stage / "job"
        st = job.stat()
        self.assertEqual(st.st_uid, os.geteuid())
        self.assertEqual(st.st_gid, os.getegid())
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.stage.stat().st_mode), 0o700)
        self.assertEqual((job / "claims/lab/data/data/keep.txt").read_bytes(), b"keep")

    def test_world_writable_destination_is_refused_without_chmod(self):
        self.stage.mkdir()
        os.chmod(self.stage, 0o777)
        run = self.copy()
        self.assertEqual(run["status"], "Failed")
        self.assertTrue(run.get("preflight"))
        self.assertIn("not a job-owned staging destination", run["error"])
        self.assertIn("root-squash", run["error"])
        self.assertIn("will not chmod or chown", run["error"])
        self.assertEqual(stat.S_IMODE(self.stage.stat().st_mode), 0o777)
        self.assertFalse((self.stage / "job").exists())

    def test_unreadable_lost_found_is_not_treated_as_empty(self):
        lost = self.source / "lost+found"
        lost.mkdir()
        (lost / "recovered.bin").write_bytes(b"secret-bits")
        os.chmod(lost, 0)
        self.addCleanup(os.chmod, lost, 0o700)
        run = self.copy()
        self.assertEqual(run["status"], "Failed")
        self.assertTrue(run.get("preflight"))
        self.assertIn("source lost+found is not readable", run["error"])
        self.assertIn("treat it as empty", run["error"])
        self.assertNotIn("nonempty", run["error"])
        self.assertFalse((self.stage / "job").exists())
        self.assertEqual(stat.S_IMODE(lost.stat().st_mode), 0)
        os.chmod(lost, 0o700)
        self.assertEqual((lost / "recovered.bin").read_bytes(), b"secret-bits")
        self.assertTrue((self.source / "keep.txt").exists())

    def test_nonempty_lost_found_is_distinct_and_not_skipped(self):
        lost = self.source / "lost+found"
        lost.mkdir(mode=0o700)
        (lost / "recovered.bin").write_bytes(b"kept")
        run = self.copy()
        self.assertEqual(run["status"], "Complete")
        staged = self.stage / "job/claims/lab/data/data/lost+found/recovered.bin"
        self.assertEqual(staged.read_bytes(), b"kept")
        self.assertEqual((lost / "recovered.bin").read_bytes(), b"kept")
        self.assertEqual((self.source / "keep.txt").read_bytes(), b"keep")

    def test_empty_readable_lost_found_is_not_claim_data(self):
        (self.source / "lost+found").mkdir(mode=0o755)
        run = self.copy()
        self.assertEqual(run["status"], "Complete")
        staged = self.stage / "job/claims/lab/data/data"
        self.assertEqual((staged / "keep.txt").read_bytes(), b"keep")
        self.assertTrue((staged / "lost+found").is_dir())

    def test_file_named_lost_found_is_source_data(self):
        (self.source / "lost+found").write_bytes(b"not-a-directory")
        run = self.copy()
        self.assertEqual(run["status"], "Complete")
        staged = self.stage / "job/claims/lab/data/data/lost+found"
        self.assertEqual(staged.read_bytes(), b"not-a-directory")


if __name__ == "__main__":
    unittest.main()
