import copy
import unittest
from unittest.mock import Mock, patch

from k8ator import block_release as release
from k8ator.block_cutover import CutoverError
from k8ator.group_cutover import GroupEngine, same_node_affinity


class OrderedRelease(unittest.TestCase):
    def setUp(self):
        self.e = e = Mock(spec=GroupEngine, namespace="lab", idle_wait=30, plan=dict(image="image", runId="run"))
        self.row = dict(sourceClaim="ledger", destinationPv="pv-b", helperUid="copy-uid", blockNode="worker",
                        sourceClassification="dynamic-csi", destinationClassification="manual-csi",
                        step="pending", volumeMode="Block")
        e.journal = {"members": {"ledger": self.row}}
        e.now = Mock(return_value=0)
        e.api = Mock()
        e.sleep = Mock()
        e.save_journal.side_effect = copy.deepcopy
        self.va = dict(spec={"source": {"persistentVolumeName": "pv-b"}}, status={"attached": False})
        self.pod = release.requested(e, self.row, "worker-pod")
        self.pod["metadata"].update(uid="held", resourceVersion="5")
        self.pod["status"] = {"phase": "Running"}
        self.pod["spec"]["nodeName"] = "worker"
        e.api.create.return_value = self.pod
        e.pod.return_value = self.pod

    def test_before_copy_holds_only_the_read_only_source(self):
        with patch.object(release, "review_and_release") as gate:
            self.assertEqual(list(release.start(self.e, self.row, "worker-pod")), [])
            spec = gate.call_args.args[2]["spec"]
            self.assertEqual(gate.call_args.args[-1], "held")
        self.assertEqual(self.e.journal["members"]["ledger"]["sourceHoldUid"], "held")
        self.assertEqual(spec["affinity"], same_node_affinity("worker"))
        self.assertNotIn("nodeName", spec)
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual([v["persistentVolumeClaim"] for v in spec["volumes"]],
                         [{"claimName": "ledger", "readOnly": True}])
        self.e._require_expected.assert_called_once()

    def test_wait_for_attachment_removal_even_when_status_is_false(self):
        self.row.update(sourceHoldUid="held")
        self.e.api.get.side_effect = [{"items": [self.va]}, {"items": []}]
        releasing = release.finish(self.e, self.row, ordered=True)
        next(releasing)
        self.e.api.delete.assert_not_called()
        self.assertEqual(list(releasing), [])
        self.assertEqual(self.e.api.delete.call_args.args[1]["preconditions"], dict(uid="held", resourceVersion="5"))
        self.assertNotIn("sourceHoldUid", self.e.journal["members"]["ledger"])

    def test_timeout_cleans_up_only_owned_pod(self):
        self.row.update(sourceHoldUid="held")
        self.e.api.get.return_value = {"items": [self.va]}
        self.e.now.side_effect = [0, 31]
        with self.assertRaisesRegex(CutoverError, "did not detach"):
            list(release.finish(self.e, self.row, ordered=True))
        self.e.api.delete.assert_called_once()
        self.pod["metadata"]["uid"] = "replacement"
        with self.assertRaisesRegex(CutoverError, "left untouched"):
            release.remove(self.e, dict(self.row, sourceHoldUid="held"))
        self.e.api.delete.assert_called_once()

    def test_drain_before_stopping_application(self):
        self.e.api.get.side_effect = [{"items": [self.va]}, {"items": []},
                                      {"items": [], "metadata": {"continue": "more"}}]
        release.drain_probes(self.e)
        self.e.sleep.assert_called_once()
        with self.assertRaises(CutoverError):
            release.drain_probes(self.e)

    def test_no_extra_mount_for_unplaced_filesystem_or_local_pair(self):
        for changes in (dict(blockNode=None), dict(volumeMode="Filesystem"), dict(sourceClassification="non-csi")):
            self.assertEqual(list(release.start(self.e, dict(self.row, **changes), "worker-pod")), [])
        self.e.api.create.assert_not_called()
