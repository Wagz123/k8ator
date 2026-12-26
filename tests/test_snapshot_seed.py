import copy
import unittest
from unittest.mock import patch

from k8ator.cutover_api import CutoverAdmissionError
from k8ator.snapshot_seed import BASE, seed_plan


class SnapshotSeedTests(unittest.TestCase):
    def setUp(self):
        self.source = dict(uid="pvc1",pvUid="pv1",driver="example.csi",handle="volume-one",
                           storageClass="fast",pvClass="fast",request="1Gi",volumeMode="Filesystem",accessModes=["ReadWriteMany"])
        self.params = dict(namespace="lab",runId="trial",sourceClaim="live",snapshotClass="native")
        self.objects = {}
        self.objects["/apis/storage.k8s.io/v1/storageclasses/fast"] = {"metadata":{"uid":"sc"},"provisioner":"example.csi"}
        self.objects[BASE+"/volumesnapshotclasses/native"] = {"metadata":{"uid":"scs"},"driver":"example.csi"}
        ctx=patch("k8ator.snapshot_seed._live_claim",return_value=self.source)
        ctx.start()
        self.addCleanup(ctx.stop)

    def run_plan(self,action,**kwargs):
        def api(method,path,body,token):
            self.assertEqual(method, "GET")
            self.assertIsNone(body)
            return self.objects.get(path,{"code":404})
        return seed_plan(api,"local-authorized-bearer-for-unit-tests",dict(self.params,action=action,**kwargs))

    def create_snapshot(self):
        plan=self.run_plan("snapshot")
        self.snapshot=copy.deepcopy(plan["manifest"])
        self.snapshot["metadata"]["uid"]="snapshot1"
        self.snapshot["status"]={"readyToUse":True,"boundVolumeSnapshotContentName":"content","restoreSize":"2Gi"}
        self.objects[BASE+"/namespaces/lab/volumesnapshots/"+plan["snapshot"]]=self.snapshot
        self.content={"metadata":{"uid":"content1"},"spec":{"driver":"example.csi","volumeSnapshotClassName":"native",
                      "source":{"volumeHandle":"volume-one"},"sourceVolumeMode":"Filesystem",
                      "volumeSnapshotRef":{"namespace":"lab","name":plan["snapshot"],"uid":"snapshot1"}},
                      "status":{"snapshotHandle":"native-snapshot","readyToUse":True,"restoreSize":2*1024**3}}
        self.objects[BASE+"/volumesnapshotcontents/content"]=self.content

    def test_ready_snapshot_generates_same_class_restore_sized_to_snapshot(self):
        self.create_snapshot()
        r=self.run_plan("restore",snapshotUid="snapshot1")
        spec=r["manifest"]["spec"]
        self.assertEqual((spec["storageClassName"],spec["volumeMode"],spec["accessModes"]),("fast","Filesystem",["ReadWriteMany"]))
        self.assertEqual(spec["resources"]["requests"]["storage"],"2Gi")
        self.assertFalse(r["writes"])
        self.assertFalse(r["cutoverEligible"])

    def test_replaced_snapshot_and_changed_handle_never_render_restore(self):
        self.create_snapshot()
        with self.assertRaisesRegex(CutoverAdmissionError,"Snapshot UID"):
            self.run_plan("restore",snapshotUid="another")
        self.content["spec"]["source"]["volumeHandle"]="replacement"
        with self.assertRaisesRegex(CutoverAdmissionError,"original CSI volume handle"):
            self.run_plan("restore",snapshotUid="snapshot1")

    def test_unready_or_wrong_size_blocks(self):
        self.create_snapshot()
        self.snapshot["status"]["readyToUse"]=False
        with self.assertRaisesRegex(CutoverAdmissionError,"not ready"):
            self.run_plan("restore",snapshotUid="snapshot1")
        self.snapshot["status"]["readyToUse"]=True
        self.content["status"]["restoreSize"]=4096
        with self.assertRaisesRegex(CutoverAdmissionError,"sizes disagree"):
            self.run_plan("restore",snapshotUid="snapshot1")

    def test_restore_requires_a_new_reciprocally_bound_pv_and_distinct_csi_handle(self):
        self.create_snapshot()
        plan=self.run_plan("restore",snapshotUid="snapshot1")
        name=plan["restoredClaim"]
        claim=plan["manifest"]
        claim["metadata"]["uid"]="restored"
        claim["status"]={"phase":"Bound","capacity":{"storage":"2Gi"}}
        claim["spec"]["volumeName"]="new"
        self.objects["/api/v1/namespaces/lab/persistentvolumeclaims/"+name]=claim
        pv={"metadata":{"uid":"pv2"},"status":{"phase":"Bound"},"spec":{"volumeMode":"Filesystem","storageClassName":"fast",
             "capacity":{"storage":"2Gi"},"claimRef":{"name":name,"namespace":"lab","uid":"restored"},
             "csi":{"driver":"example.csi","volumeHandle":"volume-two"}}}
        self.objects["/api/v1/persistentvolumes/new"]=pv
        def check():return self.run_plan("inspect",snapshotUid="snapshot1",restoreUid="restored")
        self.assertTrue(check()["readyForReadOnlySeed"])
        pv["spec"]["csi"]["volumeHandle"]="volume-one"
        with self.assertRaises(CutoverAdmissionError):check()
        pv["spec"]["csi"]["volumeHandle"]="volume-two"
        pv["spec"]["claimRef"]["uid"]="other"
        with self.assertRaises(CutoverAdmissionError):check()
