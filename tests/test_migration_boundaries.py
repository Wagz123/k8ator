import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from k8ator import cutover_api, smb_workload
from k8ator.block_cutover import CutoverError
from k8ator.group_cutover import GroupEngine
from test_group_cutover import MemoryApi, sts_plan, sts_world, claim, volume


class ReadBeforeWrite(unittest.TestCase):
    def setUp(self):
        self.api = MemoryApi()
        self.plan = sts_plan()
        self.plan["members"] = []
        rows = {}
        for n in "ab":
            self.plan["members"].append(dict(sourceClaim=n, destinationClaim=n+"-next", targetStorageClass="target"))
            row = {}
            for side, name in (("source", n), ("destination", n+"-next")):
                pv = "pv-"+name
                self.api.add("/api/v1/namespaces/lab/persistentvolumeclaims/"+name, claim(name, name, pv))
                self.api.add("/api/v1/persistentvolumes/"+pv, volume(pv, pv, name, name))
                row.update({side+"Claim":name, side+"Uid":name, side+"Pv":pv, side+"PvUid":pv})
            rows[n] = row
        self.e = GroupEngine(self.api, self.plan, "writer")
        self.e.journal = {"members":rows}

    def test_cross_pair_alias_on_serial_plan_without_pins(self):
        self.e._require_expected()
        self.api.store["/api/v1/persistentvolumes/pv-a-next"]["spec"]["csi"]["volumeHandle"] = "handle-pv-b"
        with self.assertRaisesRegex(CutoverError, "same CSI"):
            self.e._require_expected()

    def test_replacement_or_retarget(self):
        row = self.e.journal["members"]["a"]
        pvc = self.api.store["/api/v1/namespaces/lab/persistentvolumeclaims/a-next"]
        pv = self.api.store["/api/v1/persistentvolumes/pv-a-next"]
        self.e.live_binding(row)
        for obj, field in ((pvc["metadata"], "uid"), (pv["spec"]["claimRef"], "name"),
                           (pvc["spec"], "volumeName"), (pv["metadata"], "uid")):
            with patch.dict(obj, {field:"different"}), self.assertRaises(CutoverError):
                self.e.live_binding(row)
        for changes in (dict(uid="different"), dict(deletionTimestamp="now")):
            with patch.dict(pv["metadata"], changes), self.assertRaises(CutoverError):
                self.e.pv_by_uid("pv-a-next")
        self.assertFalse(self.api.writes)

    def test_refuse_before_mutation(self):
        for confirmation in ("false", False):
            with self.assertRaisesRegex(CutoverError, "confirmOverwriteDestination"):
                GroupEngine(self.api, dict(self.plan, confirmOverwriteDestination=confirmation), "writer").run()
        self.assertFalse(self.api.writes)

    def test_retention_flip(self):
        sts_world(self.api)
        engine = GroupEngine(self.api, sts_plan(), "writer")
        engine.assert_writer = Mock()
        obj = self.api.store["/apis/apps/v1/namespaces/lab/statefulsets/db"]
        obj["spec"]["persistentVolumeClaimRetentionPolicy"]["whenScaled"] = "Retain"
        self.assertFalse(engine.read_only_preflight())
        obj["spec"]["persistentVolumeClaimRetentionPolicy"]["whenScaled"] = "Delete"
        with self.assertRaisesRegex(CutoverError, "retention"):
            engine._put_scale(sts_plan()["scale"][0],0,"sts-uid",expected=2)
        self.assertFalse(self.api.writes)

    def test_probe_conflict_refreshes_version_but_never_uid(self):
        def pod(rv, uid="p"):
            return dict(metadata=dict(uid=uid, resourceVersion=str(rv)))
        api = Mock(side_effect=[pod(1), dict(code=409), pod(2), dict(code=202)])
        cutover_api._remove_probe(api,"token","path","p")
        self.assertEqual(api.call_args.args[2]["preconditions"], dict(uid="p", resourceVersion="2"))
        for responses in ([pod(1),dict(code=409),pod(2,"other")], [pod(1),dict(code=403)]):
            api = Mock(side_effect=responses)
            with self.assertRaises(cutover_api.CutoverAdmissionError):
                cutover_api._remove_probe(api,"token","path","p")
            self.assertEqual(sum(call.args[0]=="DELETE" for call in api.call_args_list),1)

    def test_probe_gate_error_still_releases_only_owned_pod(self):
        for probe in (cutover_api.cluster_probe, cutover_api.cluster_block_probe):
            pod = dict(metadata=dict(name="probe", uid="own", resourceVersion="7"))
            api = Mock(side_effect=[pod, pod, {"code":200}])
            with patch.object(cutover_api, "review_and_release", side_effect=OSError("unavailable")), self.assertRaises(OSError):
                probe(api, "caller", "app", "claim", "image", "run", "id")
            self.assertEqual([call.args[0] for call in api.call_args_list], ["POST","GET","DELETE"])
            self.assertEqual(api.call_args.args[2]["preconditions"], {"uid":"own","resourceVersion":"7"})

    def test_smb_stop_rechecks_approved_identity(self):
        app = dict(metadata=dict(name="web",uid="new"), spec=dict(replicas=1,template=dict(spec=dict(
            volumes=[dict(persistentVolumeClaim=dict(claimName="a"))]))))
        with tempfile.TemporaryDirectory() as d, patch.object(smb_workload,"kubectl_read",return_value=app), \
                patch.object(smb_workload,"scale") as change:
            with self.assertRaisesRegex(ValueError, "changed before"):
                smb_workload.reconcile("stop",dict(namespace="lab",source=dict(claim="a")),Path(d),"web",
                                       approved=dict(uid="old",shape="approved"))
            change.assert_not_called()
            self.assertFalse((Path(d)/"workload.json").exists())
