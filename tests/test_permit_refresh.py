"""A reminder can cause another projection, but never grant or replace a permit."""
import copy
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from k8ator import block_ready as gate, nvme_transfer
from k8ator.block_cutover import ApiStatusError, BlockCopyError, CutoverError, helper_wait_state


class Projection(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(tmp)
        self.enterContext(patch.dict(gate.GATE_MOUNT, mountPath=tmp))
        self.out = self.enterContext(patch("sys.stdout", new_callable=io.StringIO))
        self.time = 0
        self.enterContext(patch.object(gate.time, "monotonic", lambda: self.time))
        self.enterContext(patch.object(gate.time, "sleep", self.tick))
        self.publish_at = None
        for field, value in (("uid", "self"), ("permit", ""), ("transfer", "")):
            (self.root / field).write_text(value)

    def tick(self, delay):
        self.time += delay
        if self.publish_at is not None and self.time >= self.publish_at:
            (self.root / "transfer").write_text("pins")
            (self.root / "permit").write_text("self")

    def test_fast_projection_is_silent(self):
        self.publish_at = .5
        self.assertEqual(gate.wait_for_permit(report_wait=True), "pins")
        self.assertFalse(self.out.getvalue())

    def test_projection_is_sampled_locally_without_an_idle_second(self):
        self.publish_at = 1.07
        self.assertEqual(gate.wait_for_permit(report_wait=True), "pins")
        self.assertLessEqual(self.time, 1.18)
        self.assertFalse(self.out.getvalue())

    def test_wait_and_receipt_are_not_byte_progress(self):
        self.publish_at = 7
        self.assertEqual(gate.wait_for_permit(report_wait=True), "pins")
        waiting, received = self.out.getvalue().splitlines()
        self.assertEqual(json.loads(waiting), {"waitingForPermit": "self"})
        self.assertGreaterEqual(json.loads(received)["permitWaitMs"], 7000)
        self.assertNotEqual(helper_wait_state({}, self.out.getvalue())[0], "progress")

    def test_wrong_or_empty_permit_never_unblocks(self):
        for value in ("", "replacement"):
            self.time = 0
            self.out.seek(0)
            self.out.truncate()
            (self.root / "permit").write_text(value)
            with self.assertRaises(BlockCopyError):
                gate.wait_for_permit(report_wait=True)
            self.assertGreaterEqual(self.time, 180)
            self.assertEqual(len(self.out.getvalue().splitlines()), 0 if value else 1)


class Reminder(unittest.TestCase):
    def setUp(self):
        self.engine = Mock(assert_writer=Mock(), assert_locks=Mock())
        self.member = dict(helperUid="worker", writePermit="worker", volumeMode="Block",
                           helperToken="expected", step="copying")
        self.annotations = {gate.PERMIT: "worker", "k8ator.example/helper-token": "expected"}
        self.pod = dict(metadata=dict(uid="worker", annotations=self.annotations, resourceVersion="27"),
                        spec=dict(volumes=[gate.GATE_VOLUME], containers=[dict(command=["--detect-missing"],
                                  volumeMounts=[gate.GATE_MOUNT])]), status=dict(phase="Running"))
        self.signal = json.dumps({"waitingForPermit": "worker"})

    def remind(self):
        return gate.refresh_permit(self.engine, self.member, self.pod, "/pod", self.signal)

    def test_only_marker_is_patched_once_under_locks(self):
        before = copy.deepcopy(self.member)
        self.assertTrue(self.remind())
        self.engine.assert_writer.assert_called_once_with()
        self.engine.assert_locks.assert_called_once_with()
        self.engine.api.patch.assert_called_once_with("/pod", {"metadata": {
            "uid": "worker", "resourceVersion": "27", "annotations": {gate.REFRESH: "worker"}}})
        self.assertEqual(before, self.member)
        self.annotations[gate.REFRESH] = "worker"
        self.assertFalse(self.remind())
        self.assertEqual(self.engine.api.patch.call_count, 1)

    def test_filesystem_reminder_keeps_the_same_gate(self):
        self.member["volumeMode"] = "Filesystem"
        self.pod["spec"]["containers"][0]["command"] = ["--await-mount"]
        with patch.dict(self.annotations, {gate.TRANSFER: "unexpected"}):
            self.assertFalse(self.remind())
        with patch.dict(self.member, {"writePermit": "other"}):
            self.assertFalse(self.remind())
        self.assertTrue(self.remind())
        self.engine.api.patch.assert_called_once_with("/pod", {"metadata": {
            "uid": "worker", "resourceVersion": "27", "annotations": {gate.REFRESH: "worker"}}})

    def test_missing_or_changed_identity_never_refreshed(self):
        for target, change in (
                (self.pod["metadata"], {"uid": "other"}), (self.pod["metadata"], {"resourceVersion": ""}),
                (self.pod["metadata"], {"deletionTimestamp": "now"}), (self.pod["status"], {"phase": "Succeeded"}),
                (self.pod["spec"], {"volumes": []}), (self.member, {"volumeMode": "Filesystem"}),
                (self.pod["spec"]["containers"][0], {"command": []}),
                (self.pod["spec"]["containers"][0], {"volumeMounts": []}),
                (self.member, {"step": "copied"}), (self.member, {"writePermit": None}),
                (self.annotations, {gate.PERMIT: "other"}), (self.annotations, {gate.TRANSFER: "untrusted"}),
                (self.annotations, {"k8ator.example/helper-token": "other"})):
            with self.subTest(change=change), patch.dict(target, change):
                self.assertFalse(self.remind())
        self.engine.api.patch.assert_not_called()

    def test_ignore_other_logs_and_old_signal(self):
        for text in ("", "broken", '{"waitingForPermit": "old"}', self.signal + '\n{"copied":1}',
                     self.signal + '\n{"permitWaitMs": 4810}'):
            self.signal = text
            self.assertFalse(self.remind())
        self.engine.api.patch.assert_not_called()

    def test_pinned_transfer_must_match_exactly(self):
        pins = {"source": ["a", "b"], "destination": ["c", "d"]}
        self.member["copyPlacement"] = dict(podUid="worker", nvme=pins)
        self.assertFalse(self.remind())
        self.annotations[gate.TRANSFER] = nvme_transfer.encode(pins)
        self.member["copyPlacement"]["podUid"] = "old"
        self.assertFalse(self.remind())
        self.member["copyPlacement"]["podUid"] = "worker"
        self.assertTrue(self.remind())
        self.engine.api.patch.assert_called_once()

    def test_lost_lock_is_fatal(self):
        self.engine.assert_locks.side_effect = CutoverError(["lost lock"])
        with self.assertRaises(CutoverError):
            self.remind()
        self.engine.api.patch.assert_not_called()

    def test_raced_patch_falls_back_without_second_approval(self):
        self.engine.api.patch.side_effect = ApiStatusError("PATCH", "/pod", 409, "stale")
        self.assertTrue(self.remind())
        self.engine.api.patch.assert_called_once()
        self.engine.api.delete.assert_not_called()
