import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from k8ator import block_ready, worker_loss, progress


class BlockAttemptTests(unittest.TestCase):
    def test_only_exact_attempt_and_clean_exit_record_authorize_recovery(self):
        row = dict(helperToken="issued")
        body = dict(rawIO="EIO", attempt=worker_loss.attempt_id(row), restart=dict(writtenBytes=512))
        end = dict(exitCode=block_ready.RAW_EXIT, message=json.dumps(body))
        state = dict(name="copy", restartCount=0, state=dict(terminated=end))
        pod = dict(status=dict(phase="Failed", containerStatuses=[state]))
        self.assertEqual(block_ready.interruption(pod, row)["restart"], body["restart"])
        for obj, changes in [(end, dict(signal=9)), (state, dict(restartCount=1)), (state, dict(name="other")),
                             (row, dict(helperToken="different")), (end, dict(exitCode=1)),
                             (end, dict(message=json.dumps(dict(body, rawIO="ENOSPC")))),
                             (end, dict(message="incomplete"))]:
            with patch.dict(obj, changes):
                self.assertFalse(block_ready.interruption(pod, row))

    def test_no_resume_after_coordinator_or_stopped_workload_change(self):
        j = dict(phase="copying", writerPodUid="j", rawRecoveryStage="handoff", reopenAuthorized=False)
        engine = SimpleNamespace(plan=dict(warm=False), journal=j, writer_uid="j", _raw_stop={})
        self.assertTrue(block_ready._same_stop(engine))
        for changes in [dict(coordinatorRestarts=1), dict(writerPodUid="new"), dict(phase="swapping"),
                        dict(stagePass="initial"), dict(reopenAuthorized=True)]:
            with patch.dict(j, changes):
                self.assertFalse(block_ready._same_stop(engine))
        with patch("k8ator.mount_wait.stopped_generations", return_value={"app": 9}):
            self.assertFalse(block_ready._same_stop(engine))
        del engine._raw_stop
        self.assertFalse(block_ready._same_stop(engine))

    def test_persistent_failure_do_not_start_another_retry(self):
        row = dict(volumeMode="Block", copyRecovery={"uid": "one"}, helperToken="k")
        failure = dict(restart={"writtenBytes": 512}, beforeWrite=False)
        engine = SimpleNamespace(plan=dict(warm=False))
        with patch.object(block_ready, "gated", return_value=True), patch.object(block_ready, "interruption", return_value=failure):
            with self.assertRaises(StopIteration) as done:
                next(block_ready.retry_copy(engine, row, failure, {}, {}, "/"))
            self.assertFalse(done.exception.value)

    def test_raw_retry_display_is_limited_to_active_claims(self):
        j = dict(phase="copying", members={"disk": dict(step="copying", copyRecovery=dict(restart={"writtenBytes": 512}))})
        self.assertEqual(progress.group_status(j)["recheckingRawCopy"], ["disk"])
        j["phase"] = "copy-blocked"
        self.assertNotIn("recheckingRawCopy", progress.group_status(j))
