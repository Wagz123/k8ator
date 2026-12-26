import unittest
from types import SimpleNamespace
from unittest.mock import patch
import test_snapshot_seed as fixtures
from k8ator import online_snapshot as snapshots
from k8ator import clone_seed
from k8ator.block_cutover import CutoverError


class SnapshotExecution(unittest.TestCase):
    def setUp(self):
        self.case=fixtures.SnapshotSeedTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.case.create_snapshot()
        self.objects=self.case.objects
        self.plan=dict(self.case.params,cloneDriver="example.csi",snapshotClassUid="scs")
        self.engine=SimpleNamespace(api=SimpleNamespace(get=self.objects.__getitem__),plan=self.plan,namespace="lab",
                                    journal={},assert_writer=lambda:None,now=lambda:1,save_journal=lambda j:j)
        self.member=dict(sourceClaim="live",sourceUid="pvc1",sourcePvUid="pv1")
        self.record=dict(token="token",snapshotUid="snapshot1",snapshotContentUid="content1",
                         snapshot=snapshots.name(self.plan,self.member))
        self.objects[snapshots.seed.BASE+"/volumesnapshotclasses/native"]["deletionPolicy"]="Delete"
        self.case.snapshot["metadata"].update(resourceVersion="12")
        self.case.snapshot["metadata"]["annotations"][clone_seed.TOKEN]="token"

    def test_planned_names_match_runtime_and_are_distinct(self):
        admitted=dict(expected=dict(source=dict(claimUid="pvc1")))
        names=[snapshots.name(self.plan,admitted,n) for n in range(snapshots.SLOTS)]
        self.assertEqual(snapshots.name(self.plan,self.member),names[0])
        self.assertEqual(len(set(names)),snapshots.SLOTS)

    def test_attested_origin(self):
        self.assertEqual(snapshots.origin(self.engine,self.member,self.record)["kind"],"VolumeSnapshot")
        self.case.content["metadata"]["uid"]="replaced"
        with self.assertRaises(CutoverError):
            snapshots.origin(self.engine,self.member,self.record)

    def test_deferred_snapshot_delete_recognition(self):
        def remove(path,body):
            self.assertEqual(body["preconditions"],dict(uid="snapshot1",resourceVersion="12"))
            self.case.snapshot["metadata"]["deletionTimestamp"]="pending"
        self.engine.api.delete=remove
        snapshots.release(self.engine,self.member,self.record)
        cleanup=self.engine.journal["snapshotCleanup"]
        self.assertEqual(cleanup[self.record["snapshot"]]["uid"],"snapshot1")
        self.case.snapshot["metadata"]["uid"]="another"
        with self.assertRaises(CutoverError):
            snapshots.release(self.engine,self.member,self.record)

    def test_unknown_snapshot_collision(self):
        with patch.object(snapshots,"fetch",return_value=self.case.snapshot),self.assertRaises(CutoverError):
            snapshots.prepare(self.engine,self.member,{"token":"new"})
