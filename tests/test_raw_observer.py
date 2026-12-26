import copy
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from k8ator import raw_observer as ro
from k8ator.block_cutover import CutoverError
from k8ator.group_cutover import run_object_name


def coordinator(uid, prior):
    owner = dict(apiVersion="batch/v1", kind="Job", name=run_object_name("lab", "move"), uid="job", controller=True)
    state = dict(terminated=dict(reason="Error", exitCode=42, finishedAt="now", containerID=uid)) if prior else dict(running=dict(startedAt="now"))
    return dict(metadata=dict(namespace="lab", uid=uid, ownerReferences=[owner]),
                spec=dict(serviceAccountName=owner["name"], restartPolicy="Never"),
                status=dict(phase="Failed" if prior else "Running",
                            containerStatuses=[dict(name="cutover", restartCount=0, containerID=uid, state=state)]))


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.pods = {"prev": coordinator("prev", True), "next": coordinator("next", False)}
        self.row = dict(step="copying", volumeMode="Block", written=False, writePermit="worker",
                        helperUid="worker", receiptBinding={"bytes": 1024},
                        copyPlacement=dict(podUid="worker", container="id", attachmentUids={"pv": "a", "dst": "b"}))
        self.j = dict(members=dict(data=self.row), phase="copying", rawRecoveryStage="handoff",
                      generation=21, writerPodUid="prev", rawBlockRecovery=True, monitoredReader=True,
                      rawOrigin=dict(coordinator="prev", journal="journal", plan="plan", stopped={}),
                      reopenAuthorized=False)
        self.cm = dict(metadata=dict(uid="journal"))
        self.e = SimpleNamespace(namespace="lab", journal_namespace="lab", raw_plan_digest="plan",
            writer_uid="next", members_by_source={"data": {}}, plan=dict(warm=False, confirmOverwriteDestination=True, runId="move"),
            _accept_journal=Mock(return_value=self.j), find_pod=self.pods.get, now=lambda: 0, adopt_wait=0,
            save_journal=Mock(side_effect=copy.deepcopy), assert_locks=Mock(), _require_expected=Mock(),
            copy_all=Mock(), swap_all=Mock(), mark_complete=Mock(), before_write=Mock(), result=Mock(return_value="complete"))
        self.enterContext(patch.object(ro.block_ready, "gated", return_value=True))

    def test_replacement_only_takes_journal_once(self):
        self.assertEqual(ro.resume(self.e, self.cm), "complete")
        self.e.save_journal.assert_called_once()
        self.assertEqual(self.e.journal["rawObserver"], "next")
        self.assertEqual(self.e.journal["coordinatorRestarts"], 1)
        self.assertEqual(self.e.journal["members"]["data"]["writePermit"], "worker")
        self.assertFalse(self.e.journal["reopenAuthorized"])
        with self.assertRaises(CutoverError):
            ro.resume(self.e, self.cm)

    def test_no_takeover_without_exclusion_and_exact_origin(self):
        for key in ("missing", "live", "unknown", "job", "uid", "journal", "stopped", "plan", "permit",
                    "pending", "failed", "previous", "reopened", "no-attachments"):
            with self.subTest(change=key):
                e = copy.copy(self.e)
                j = copy.deepcopy(self.j)
                pods = copy.deepcopy(self.pods)
                e._accept_journal = Mock(return_value=j)
                e.find_pod = pods.get
                if key == "missing": del pods["prev"]
                if key == "live": pods["prev"] = coordinator("prev", False)
                if key == "unknown": pods["prev"]["status"]["containerStatuses"][0]["state"]["terminated"]["reason"] = "ContainerStatusUnknown"
                if key == "job": pods["next"]["metadata"]["ownerReferences"][0]["uid"] = "other"
                if key == "uid": pods["prev"]["metadata"]["uid"] = "unexpected"
                if key == "journal": j["rawOrigin"]["journal"] = "other"
                if key == "stopped": j["rawOrigin"]["stopped"] = {"application": 9}
                if key == "plan": e.raw_plan_digest = "changed"
                if key == "permit": j["members"]["data"]["writePermit"] = "other"
                if key == "pending": j["members"]["data"]["step"] = "pending"
                if key == "failed": j["phase"] = "copy-blocked"
                if key == "previous": j["coordinatorRestarts"] = 1
                if key == "reopened": j["reopenAuthorized"] = True
                if key == "no-attachments": j["members"]["data"]["copyPlacement"].pop("attachmentUids")
                with self.assertRaises(CutoverError):
                    ro.resume(e, self.cm)
                e.save_journal.assert_not_called()
                e.copy_all.assert_not_called()

    def test_lost_journal_compare_and_swap_cannot_observe_or_handoff(self):
        self.e.save_journal.side_effect = CutoverError(["conflict"])
        with self.assertRaises(CutoverError):
            ro.resume(self.e, self.cm)
        self.e.copy_all.assert_not_called()
        self.e.swap_all.assert_not_called()
