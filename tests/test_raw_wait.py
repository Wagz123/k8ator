import copy
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from k8ator import block_ready, mount_wait, progress, raw_observer, raw_wait, worker_loss
from k8ator.block_cutover import CutoverError


class RawWaitTests(unittest.TestCase):
    def setUp(self):
        self.row = dict(sourceClaim="disk", helperUid="pod", writePermit="pod", helperToken="token",
                        blockNode="node", sourceHoldUid="holder", volumeMode="Block", step="copying",
                        intent="copy", written=False, sourcePv="a", destinationPv="b", sourceDriver="csi",
                        destinationDriver="csi")
        self.row["copyPlacement"] = dict(node="node", nodeUid="node-id", podUid="pod", holder="holder",
                                         rawAttempt=worker_loss.attempt_id(self.row))
        self.j = dict(phase="copying", rawRecoveryStage="handoff", reopenAuthorized=False,
                      writerPodUid="coord", rawBlockRecovery=True, monitoredReader=True, members={"disk": self.row})
        self.c = dict(name="copy", restartCount=0, state={"running": {"startedAt": "now"}}, containerID="one")
        self.p = dict(metadata=dict(namespace="app", name="helper", uid="pod",
                                    annotations={block_ready.PERMIT: "pod", "k8ator.example/helper-token": "token"}),
                      spec=dict(nodeName="node", restartPolicy="Never", automountServiceAccountToken=False,
                                containers=[dict(name="copy", command=["run"], image="copy", volumeDevices=[])],
                                volumes=[]), status=dict(phase="Running", containerStatuses=[self.c]))
        self.h = dict(metadata=dict(uid="holder"), spec=dict(nodeName="node"), status=dict(phase="Running"))
        self.eng = SimpleNamespace(namespace="app", journal=self.j, plan=dict(runId="run", warm=False,
                                   confirmOverwriteDestination=True), writer_uid="coord", _raw_stop={},
                                   save_journal=Mock(side_effect=lambda j: j), api=Mock(), now=Mock(return_value=240),
                                   pod=lambda name: self.p if name == "helper" else self.h)
        self.attached = [dict(metadata=dict(uid=n), spec=dict(nodeName="node", attacher="csi",
                         source=dict(persistentVolumeName=n)), status=dict(attached=True)) for n in ("a", "b")]
        self.enterContext(patch.object(block_ready, "gated", return_value=True))
        self.enterContext(patch.object(worker_loss, "_attachments", return_value=self.attached))
        self.pins = self.enterContext(patch.object(mount_wait, "_pins", return_value=("node", "node-id", None, {})))
        self.log = self.enterContext(patch("k8ator.group_cutover.optional_helper_log",
                                          return_value=json.dumps(dict(phase="block", copied=4096))))
        self.watch = raw_wait.observe(self.eng, self.row, self.p, copy.deepcopy(self.p), "/pod", ("block", 4096))

    def replacement_watch(self):
        self.row["copyPlacement"].update(attachmentUids={"a": "a", "b": "b"}, container="one")
        self.row["rawWait"] = dict(state="waiting", podUid="pod")
        self.eng._raw_observing = True
        self.j.update(coordinatorRestarts=1, rawObserver=self.eng.writer_uid)
        self.enterContext(patch("k8ator.group_cutover.helper_pod", return_value=copy.deepcopy(self.p)))
        self.release = self.enterContext(patch("k8ator.block_release.finish", return_value=()))
        watch = raw_observer.observe(self.eng, "disk")
        next(watch)
        self.eng.now.return_value += raw_wait.RECHECK
        return watch

    def test_replacement_observer_rejects_changed_live_attachment(self):
        watch = self.replacement_watch()
        self.attached[0]["metadata"]["uid"] = "new"
        with self.assertRaises(CutoverError):
            next(watch)
        self.release.assert_not_called()
        self.eng.api.get.assert_not_called()
        self.assertEqual(self.row["rawWait"]["state"], "waiting")

    def test_replacement_observer_rechecks_worker_after_log(self):
        watch = self.replacement_watch()
        self.p["status"]["phase"] = "Succeeded"
        self.c["state"] = dict(terminated=dict(containerID="one", exitCode=0, reason="Completed", finishedAt="now"))

        def replace_while_reading(path):
            self.p["metadata"]["uid"] = "new"
            return '{"written":true}'

        self.eng.api.get.side_effect = replace_while_reading
        with self.assertRaises(CutoverError):
            next(watch)
        self.eng.api.get.assert_called_once()
        self.release.assert_not_called()
        self.assertFalse(self.j["reopenAuthorized"])

    def test_replacement_observer_waits_for_pod_after_container_exit(self):
        watch = self.replacement_watch()
        self.c["state"] = dict(terminated=dict(containerID="one", exitCode=0, reason="Completed", finishedAt="now"))
        self.eng.api.get.return_value = '{"written":true}'
        next(watch)
        self.release.assert_not_called()
        self.p["status"]["phase"] = "Succeeded"
        self.eng.now.return_value += 1
        with self.assertRaises(StopIteration) as finished:
            next(watch)
        self.assertEqual(finished.exception.value, {"written": True})
        self.release.assert_called_once_with(self.eng, self.row, ordered=True)
        self.assertEqual(self.row["rawWait"]["state"], "exited")
        self.assertFalse(self.j["reopenAuthorized"])

    def test_long_wait_preserves_one_writer_and_rechecks_on_progress(self):
        next(self.watch)
        self.assertEqual(progress.group_status(self.j)["waitingForDiskIO"], ["disk"])
        with self.assertRaises(CutoverError):
            mount_wait.refuse_replay(self.j)
        self.eng.now.return_value = 241
        next(self.watch)
        self.log.assert_not_called()
        self.eng.now.return_value = 10800
        next(self.watch)
        self.assertEqual(self.pins.call_count, 2)
        self.assertEqual(self.eng.save_journal.call_count, 1)
        self.log.return_value = json.dumps(dict(phase="block", copied=8192))
        self.eng.now.return_value += 5
        with self.assertRaises(StopIteration):
            next(self.watch)
        self.assertEqual(self.pins.call_count, 3)
        self.assertEqual(self.row["rawWait"]["state"], "resumed")
        self.assertNotIn("waitingForDiskIO", progress.group_status(self.j))
        self.assertEqual(self.row["writePermit"], self.row["helperUid"])
        self.assertFalse(self.j["reopenAuthorized"])
        self.assertFalse(self.eng.api.mock_calls)

    def test_identity_loss_never_counts_as_progress(self):
        for key in ("pod", "container", "holder", "permit", "node", "attachment", "restarted", "coordinator",
                    "other_failure", "binding", "node_change", "controller", "device"):
            with self.subTest(key=key):
                case = RawWaitTests()
                case.setUp()
                self.addCleanup(case.doCleanups)
                next(case.watch)
                case.eng.now.return_value += 31
                if key == "pod":
                    case.p["metadata"]["uid"] = "other"
                elif key == "container":
                    case.c["containerID"] = "new"
                elif key == "holder":
                    case.h["metadata"]["deletionTimestamp"] = "now"
                elif key == "permit":
                    case.p["metadata"]["annotations"].pop(block_ready.PERMIT)
                elif key == "node":
                    case.p["spec"]["nodeName"] = "moved"
                elif key == "attachment":
                    case.attached[0]["metadata"]["uid"] = "changed"
                elif key == "restarted":
                    case.c["restartCount"] = 1
                elif key == "coordinator":
                    case.j["writerPodUid"] = "other"
                elif key == "other_failure":
                    case.eng._copy_failed = True
                elif key == "binding":
                    case.pins.side_effect = CutoverError(["changed binding"])
                elif key == "node_change":
                    case.pins.return_value = ("node", "changed", None, {})
                elif key == "controller":
                    case.eng._raw_stop = {"app": 1}
                else:
                    case.p["spec"]["containers"][0]["volumeDevices"].append({"name": "extra"})
                with self.assertRaises(CutoverError):
                    next(case.watch)
                self.assertFalse(case.eng.api.mock_calls)
                self.assertFalse(case.j["reopenAuthorized"])
                self.assertEqual(case.row["rawWait"]["state"], "waiting")

    def test_failed_exit_returns_to_normal_receipt_checks_without_granting_retry(self):
        next(self.watch)
        self.eng.now.return_value += 5
        self.c["state"] = {"terminated": {"containerID": "one", "exitCode": 1}}
        self.p["status"]["phase"] = "Failed"
        with self.assertRaises(StopIteration):
            next(self.watch)
        self.assertEqual(self.row["rawWait"]["state"], "exited")
        self.assertFalse(block_ready.interruption(self.p, self.row))
        self.assertNotIn("copyRecovery", self.row)

    def test_running_pod_with_completed_container_waits_for_terminal_phase(self):
        next(self.watch)
        self.eng.now.return_value += 5
        self.c["state"] = {"terminated": dict(containerID="one", exitCode=0, reason="Completed", finishedAt="now")}
        next(self.watch)
        self.assertEqual(self.row["rawWait"]["state"], "waiting")
        self.p["status"]["phase"] = "Succeeded"
        self.eng.now.return_value += 1
        with self.assertRaises(StopIteration):
            next(self.watch)
        self.assertEqual(self.row["rawWait"]["state"], "exited")
        self.assertNotIn("copyRecovery", self.row)

    def test_exit_transition_never_accepts_changed_or_ambiguous_status(self):
        issued = copy.deepcopy(self.p)
        for case in ("deadline", "missing", "changed", "unknown", "failed", "restart", "regression", "deleted"):
            with self.subTest(case=case):
                pod = copy.deepcopy(issued)
                c = pod["status"]["containerStatuses"][0]
                exit_info = dict(containerID="one", exitCode=0, reason="Completed", finishedAt="now")
                c["state"] = {"terminated": exit_info}
                self.eng.pod = lambda name: pod
                check = raw_wait.settled_worker(self.eng, "disk", pod, issued, ("pod", "one"))
                next(check)
                if case == "missing": del exit_info["finishedAt"]
                if case == "changed": exit_info["containerID"] = "other"
                if case == "unknown": exit_info["reason"] = "ContainerStatusUnknown"
                if case == "failed": exit_info["exitCode"] = 1
                if case == "restart": c["restartCount"] = 1
                if case == "regression": c["state"] = {"running": {"startedAt": "now"}}
                if case == "deleted": pod["metadata"]["deletionTimestamp"] = "now"
                self.eng.now.return_value += raw_wait.RECHECK if case == "deadline" else 1
                with self.assertRaises(CutoverError):
                    next(check)

    def test_first_identity_check_failure_also_blocks_takeover(self):
        self.pins.side_effect = CutoverError(["namespace access denied"])
        with self.assertRaises(CutoverError):
            next(self.watch)
        self.eng.save_journal.assert_called_once()
        with self.assertRaises(CutoverError):
            mount_wait.refuse_replay(self.j)

    def test_missing_gate_cannot_extend_wait(self):
        self.j["rawBlockRecovery"] = False
        with self.assertRaises(CutoverError):
            next(self.watch)
        self.assertNotIn("rawWait", self.row)
