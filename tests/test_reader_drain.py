"""A point observation can wake the full safety check, never replace it."""
import contextlib
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from k8ator import block_release as release, group_cutover as gc
from k8ator.block_cutover import ApiStatusError, CutoverError


class ReaderDrain(TestCase):
    def setUp(self):
        self.t = 0
        self.record = dict(metadata=dict(name="record",uid="id"),
                           spec=dict(nodeName="worker", attacher="disk.example",
                                     source=dict(persistentVolumeName="new")),
                           status=dict(attached=True))
        self.check = dict(state="checking", readers={"source":"pod"}, claim="source", readerUid="pod")
        self.row = dict(step="rebound", blockNode="worker", destinationDriver="disk.example", destinationPv="new")
        self.e = SimpleNamespace(journal=dict(deviceCheck=self.check, members=dict(source=self.row)),
                                 plan=dict(parallelCopies="auto"), now=lambda:self.t, sleep=self.sleep,
                                 assert_writer=Mock(), pressure=Mock(), api=Mock())
        self.e.pressure.holding.return_value = False
        self.e.api.get.side_effect = self.get

    def sleep(self, delay):
        self.t += delay

    def get(self, path):
        if path.startswith(release.ATTACHMENTS+"/"):
            self.assertEqual(path,release.ATTACHMENTS+"/record")
            if self.t>=1:
                raise ApiStatusError("GET",path,404,"gone")
            return self.record
        return dict(items=[self.record])

    def test_exact_reader_uid_and_attachment_required(self):
        self.assertTrue(release.follow_reader(self.e,20))
        self.assertEqual(self.e.assert_writer.call_count,2)
        for obj, changes in [(self.check,dict(readerUid="other")), (self.check,dict(recovery={"node":"x"})),
                             (self.check,dict(readers={"source":"pod","other":"pod2"})),
                             (self.e.plan,dict(parallelCopies=2)), (self.row,dict(workerFailover={"prior":"id"})),
                             (self.record["spec"],dict(nodeName="elsewhere")),
                             (self.record["status"],dict(detachError={"time":"now"}))]:
            with self.subTest(changes=changes),patch.dict(obj,changes):
                self.assertFalse(release.follow_reader(self.e,20))
        self.e.pressure.holding.return_value = True
        self.assertFalse(release.follow_reader(self.e,20))

    def test_replaced_record_ambiguous_or_read_failure_returns_to_normal_guard(self):
        for value in [OSError(),ApiStatusError("GET","/test",403,"denied"),
                      dict(self.record,metadata=dict(name="record",uid="other"))]:
            self.e.api.get.side_effect=[dict(items=[self.record]),value]
            self.assertFalse(release.follow_reader(self.e,20))
        self.e.api.get.side_effect=[dict(items=[self.record]*2)]
        self.assertFalse(release.follow_reader(self.e,20))

    def test_deadline_and_writer_loss(self):
        self.assertFalse(release.follow_reader(self.e,.3))
        self.assertEqual(self.t,.3)
        self.e.assert_writer.side_effect=CutoverError(["writer changed"])
        with self.assertRaisesRegex(CutoverError,"writer changed"):
            release.follow_reader(self.e,20)

    def test_disappearance_always_rechecks_pins_before_mutation(self):
        e=self.e
        e.idle_wait=20
        e._validation_view=lambda **kwargs:contextlib.nullcontext()
        e.assert_locks=Mock()
        e.claim_names=e.list_objects=e.helper_uids=Mock(return_value=[])
        e._require_expected=Mock(side_effect=[None,CutoverError(["changed PV"])])
        e.attachments_present=Mock(side_effect=[True,False])
        with patch.object(gc.ownership,"check_hold"),patch.object(gc,"workload_blockers",return_value=[]):
            with self.assertRaisesRegex(CutoverError,"changed PV"):
                gc.GroupEngine.before_write(e,reader_drain=True)
        self.assertEqual(self.t,1)
        self.assertEqual(e._require_expected.call_count,2)
        e.api.create.assert_not_called()
