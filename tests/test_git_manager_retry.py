"""A failed manager activation must not deadlock behind its own source app."""

from contextlib import nullcontext
from copy import deepcopy
import json
import unittest
from unittest.mock import Mock, patch

from k8ator import group_cutover as gc
from k8ator.progress import group_status


def attachment(name):
    return {"spec": {"source": {"persistentVolumeName": name}}, "status": {"attached": True}}


def candidate():
    worker = object.__new__(gc.GroupEngine)
    pair = dict(sourceClaim="data", sourcePv="old", destinationClaim="next", destinationPv="new")
    row = dict(pair, step="pending", written=False, sourceUid="a", sourcePvUid="b",
               destinationUid="c", destinationPvUid="d")
    pair["expected"] = dict(source=dict(claimUid="a", pvUid="b"), destination=dict(claimUid="c", pvUid="d"))
    worker.plan = dict(members=[pair], quiesce="selected", warm=False, scale=[{"kind": "StatefulSet"}],
                       ownership={"manager": {"kind": "Kustomization"}})
    worker.journal = dict(phase="identified", generation=2, members={"data": row}, writerPodUid="previous",
                          destinationWritten=False, managerSetupStopped=True, scale={}, fidelity="posix")
    worker.writer_uid = "retry"
    worker.find_pod = Mock(return_value={"status": {"phase": "Failed"}})
    worker.api = Mock()
    worker.api.get.return_value = {"items": [attachment("old")]}
    worker.copy_helpers_stopped = Mock(return_value=True)
    worker.read_config = lambda: {"data": {"journal": json.dumps(worker.journal)}}
    worker.read_journal = lambda: deepcopy(worker.journal)
    worker.save_journal = Mock(side_effect=deepcopy)
    worker.now = lambda: 0
    worker.adopt_wait = worker.idle_wait = 0
    return worker


class ManagerRetryTests(unittest.TestCase):
    def test_stopped_state_and_safe_takeover(self):
        worker = candidate()
        report = group_status(worker.journal)
        self.assertEqual(report["status"], "Failed")
        self.assertTrue(report["managerSetupStopped"])
        self.assertFalse(report.get("canCancel"))
        worker.adopt_writer()
        self.assertEqual(worker.journal["writerPodUid"], "retry")
        self.assertNotIn("managerSetupStopped", worker.journal)
        self.assertEqual(group_status(worker.journal)["status"], "Running")
        self.assertTrue(worker.attachments_present())

    def test_plain_app_retry_before_scale_with_source_still_attached(self):
        worker = candidate()
        del worker.plan["ownership"]
        del worker.journal["managerSetupStopped"]
        worker.journal["preflightStopped"] = True
        report = group_status(worker.journal)
        self.assertEqual(report["status"], "Failed")
        self.assertTrue(report["preflightStopped"])
        self.assertFalse(report.get("canCancel"))
        worker.adopt_writer()
        self.assertNotIn("preflightStopped", worker.journal)
        self.assertEqual(group_status(worker.journal)["status"], "Running")
        self.assertEqual(worker.journal["writerPodUid"], "retry")
        self.assertEqual(worker.journal["coordinatorRestarts"], 1)
        self.assertTrue(worker.attachments_present())

    def test_plain_retry_not_allowed_if_target_busy_or_copy_may_have_started(self):
        for case in ("target", "application", "worker", "old", "written", "identity", "helper", "warm"):
            worker = candidate()
            worker.plan["ownership"] = None
            del worker.journal["managerSetupStopped"]
            row = worker.journal["members"]["data"]
            if case == "target":
                worker.api.get.return_value["items"].append(attachment("new"))
            elif case == "application":
                worker.journal["scale"] = {"app": {"replicas": 1}}
            elif case == "worker":
                worker.find_pod.return_value = {"status": {"phase": "Running"}}
            elif case == "old":
                row["intent"] = "copy"
            elif case == "written":
                row["written"] = True
            elif case == "identity":
                row["sourcePvUid"] = "other"
            elif case == "helper":
                worker.copy_helpers_stopped.return_value = False
            else:
                worker.plan["warm"] = True
            with self.subTest(case=case), self.assertRaises(gc.CutoverError):
                worker.adopt_writer()
            worker.save_journal.assert_not_called()

    def test_legacy_failure_without_new_status_flag(self):
        worker = candidate()
        worker.journal.pop("managerSetupStopped")
        self.assertTrue(worker._writer_excluded("previous"))

    def test_target_or_old_writer_or_helper_still_active(self):
        for case in ("target", "worker", "helper", "unknown"):
            worker = candidate()
            if case == "target":
                worker.api.get.return_value["items"].append(attachment("new"))
            elif case == "worker":
                worker.find_pod.return_value = {"status": {"phase": "Running"}}
            elif case == "helper":
                worker.copy_helpers_stopped.return_value = False
            else:
                worker.find_pod.return_value = {}
            with self.subTest(case=case), self.assertRaises(gc.CutoverError):
                worker.adopt_writer()
            worker.save_journal.assert_not_called()

    def test_exception_requires_unmodified_offline_manager_plan(self):
        for changes in (
            dict(ownership={}), dict(scale=[]), dict(quiesce="manual"), dict(warm=True),
        ):
            worker = candidate()
            worker.plan.update(changes)
            with self.subTest(changes=changes):
                self.assertFalse(worker._writer_excluded("previous"))
        for changes in (
            dict(phase="swapping"), dict(ownership={"phase": "Preparing"}),
            dict(scale={"app": {"replicas": 1}}), dict(podShutdown={"x": True}), dict(destinationWritten=True),
        ):
            worker = candidate()
            worker.journal.update(changes)
            with self.subTest(changes=changes):
                self.assertFalse(worker._writer_excluded("previous"))

    def test_changed_identity_or_any_prior_work_excludes_retry(self):
        for key in ("sourceClaim", "destinationClaim", "sourcePvUid", "destinationPvUid", "sourceUid",
                    "destinationUid", "destinationPv", "sourcePv", "intent", "digest", "step", "written",
                    "helperUid", "helperToken", "rebuiltUid"):
            worker = candidate()
            worker.journal["members"]["data"][key] = "changed"
            with self.subTest(key=key):
                self.assertFalse(worker._writer_excluded("previous"))

    def test_transfer_still_requires_all_mounts_released(self):
        worker = candidate()
        worker.adopt_writer()
        worker._validation_view = lambda **kw: nullcontext()
        worker._require_expected = worker.assert_writer = worker.assert_locks = Mock()
        worker.list_objects = Mock(return_value=[])
        with patch.object(gc.ownership, "check_hold"), patch.object(gc, "workload_blockers", side_effect=lambda *args: []):
            with self.assertRaisesRegex(gc.CutoverError, "still attached"):
                worker.before_write()
            worker.api.get.return_value = {"items": []}
            worker.before_write()
