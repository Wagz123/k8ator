"""Resume proof stays in the journal. A volume file is never that proof."""
import json
import tempfile
import unittest
from pathlib import Path

from k8ator.block_cutover import CutoverError
from k8ator.group_cutover import MANUAL_RESET, GroupEngine, copy_tree


def _mountinfo(source, dest):
    return "\n".join([
        f"10 1 98:1 /export/src {source} rw - ext4 /dev/loop20 rw",
        f"11 1 98:2 /export/dst {dest} rw - ext4 /dev/loop21 rw",
    ])


class AttemptStateTests(unittest.TestCase):
    def test_user_attempt_filename_is_kept_and_does_not_authorize_a_wipe(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: None)
        source, dest = root / "src", root / "dst"
        source.mkdir()
        dest.mkdir()
        (source / ".k8ator-group-attempt").write_bytes(b"user-owned\n")
        (source / "keep.txt").write_bytes(b"keep")
        mountinfo = _mountinfo(source, dest)
        copy_tree(str(source), str(dest), "posix", mountinfo)
        self.assertEqual((dest / ".k8ator-group-attempt").read_bytes(), b"user-owned\n")
        self.assertEqual((dest / "keep.txt").read_bytes(), b"keep")
        (dest / "extra").write_bytes(b"leave-me")
        with self.assertRaises(ValueError) as caught:
            copy_tree(str(source), str(dest), "posix", mountinfo)
        self.assertIn("not an empty", str(caught.exception))
        self.assertEqual((dest / "extra").read_bytes(), b"leave-me")
        self.assertEqual((dest / ".k8ator-group-attempt").read_bytes(), b"user-owned\n")

    def _engine(self, progress):
        class Api:
            def __init__(self):
                self.writes = []

            def create(self, path, body):
                self.writes.append(("create", body.get("kind")))
                raise AssertionError("resume must not create a helper")

        plan = {
            "namespace": "lab", "runId": "resume1", "fidelity": "posix", "quiesce": "manual",
            "members": [{"sourceClaim": "src", "destinationClaim": "dst", "targetStorageClass": "basic"}],
        }
        api = Api()
        engine = GroupEngine(api, plan, "writer")
        engine.journal = {"members": {"src": {"progress": progress}}, "reopenAuthorized": True}
        return api, engine

    def test_controller_retry_keeps_the_persisted_frozen_comparison_failure(self):
        api, engine = self._engine({"writeAttempted": True, "error": "Frozen metadata mismatch"})
        engine.journal.update(phase="copy-blocked", writerPodUid="writer", generation=3)
        stored = json.dumps(engine.journal)
        engine.read_config = lambda: {"data": {"journal": stored}}
        engine._require_expected = lambda: None
        with self.assertRaisesRegex(CutoverError, "Frozen metadata mismatch"):
            engine.run()
        self.assertEqual(engine.journal["phase"], "copy-blocked")
        self.assertEqual(api.writes, [])

    def test_journal_write_attempt_refuses_another_helper(self):
        api, engine = self._engine({"writeAttempted": True})
        with self.assertRaises(CutoverError) as caught:
            engine.copy_member("src")
        self.assertIn(MANUAL_RESET, str(caught.exception))
        self.assertFalse(engine.journal["reopenAuthorized"])
        self.assertEqual(engine.journal["phase"], "copy-blocked")
        self.assertEqual(api.writes, [])

    def test_cleared_flag_refuses_even_without_a_volume_marker(self):
        _api, engine = self._engine({"targetCleared": True, "writeAttempted": False})
        with self.assertRaises(CutoverError) as caught:
            engine.copy_member("src")
        self.assertIn("not an automatic resume", str(caught.exception))
        self.assertFalse(engine.journal["reopenAuthorized"])

    def test_failure_before_a_write_still_reaches_the_copy(self):
        _api, engine = self._engine({"beforeWrite": True, "writeAttempted": False})

        def passed():
            raise RuntimeError("passed-gate")

        engine.before_write = passed
        with self.assertRaises(RuntimeError) as caught:
            engine.copy_member("src")
        self.assertEqual(str(caught.exception), "passed-gate")


if __name__ == "__main__":
    unittest.main()
