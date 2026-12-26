import copy
import unittest
from unittest.mock import patch
from k8ator.cutover_api import CutoverAdmissionError
from k8ator.group_cutover import OPT_IN, OPT_IN_VALUE
from k8ator.nfs4_binding import capture, receipt_digest, stage_bound, verify_bound
from k8ator.nfs4_qualify import QualificationError


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.token = "a-named-resource-reader-for-tests"
        self.request = dict(namespace="lab", runId="one", sourceClaim="a", destinationClaim="b")
        self.objects = {"/api/v1/namespaces/lab": {"metadata": {"name": "lab", "uid": "ns"}}}
        for name in ("a", "b"):
            ref = dict(name=name, namespace="lab", uid=name+"-uid")
            self.objects["/api/v1/namespaces/lab/persistentvolumeclaims/"+name] = {
                "metadata": {**ref, "annotations": {OPT_IN:OPT_IN_VALUE}},
                "spec": {"volumeName":"pv-"+name,"accessModes":["ReadWriteMany"], "resources":{"requests":{"storage":"64Mi"}}},
                "status": {"phase":"Bound","capacity":{"storage":"128Mi"}}}
            self.objects["/api/v1/persistentvolumes/pv-"+name] = {
                "metadata":{"name":"pv-"+name,"uid":"volume-"+name},
                "spec":{"claimRef":dict(ref),"accessModes":["ReadWriteMany"],"capacity":{"storage":"128Mi"},
                        "nfs":{"server":"box","path":"/"+name}}, "status":{"phase":"Bound"}}
        self.read = lambda request: capture(self.get, self.token, request)

    def get(self, method, path, body, token):
        self.assertEqual((method,body,token),("GET",None,self.token))
        return self.objects.get(path, {"code":403})

    def test_unchanged_names_are_not_identity(self):
        binding=self.read(self.request)
        self.objects["/api/v1/persistentvolumes/pv-a"]["metadata"]["uid"]="new-volume"
        with patch("k8ator.nfs4_tree.stage_tree") as mover, self.assertRaisesRegex(QualificationError, "live PVC"):
            stage_bound("/s","/d","box:/a","box:/b",binding,self.read)
        mover.assert_not_called()

    def test_post_stage_drift_discards_success(self):
        binding=self.read(self.request)
        def changed(*args,**options):
            self.objects["/api/v1/namespaces/lab"]["metadata"]["uid"]="different"
            return {"staged":True}
        with patch("k8ator.nfs4_tree.stage_tree",side_effect=changed), self.assertRaisesRegex(QualificationError,"namespace"):
            stage_bound("/s","/d","box:/a","box:/b",binding,self.read)

    def test_verifier_binds_both_exports_and_exact_receipt(self):
        binding=self.read(self.request)
        stage={"source":"box:/a","target":"box:/b","kubernetesBinding":binding,"files":3}
        with patch("k8ator.nfs4_tree.verify_stage",return_value={"matched":True,"cutoverEligible":False}):
            checked=verify_bound("/s","/d",stage,self.read)
            self.assertEqual(checked["kubernetesBinding"],binding)
            self.assertEqual(checked["stageReceiptSha256"],receipt_digest(stage))
            self.assertNotEqual(checked["stageReceiptSha256"],receipt_digest({**stage,"files":4}))
            with self.assertRaisesRegex(QualificationError,"different exports"):
                verify_bound("/s","/d",{**stage,"source":"box:/other"},self.read)

    def test_invalid_or_unreadable_storage_refuses(self):
        p="/api/v1/persistentvolumes/pv-b"
        original=copy.deepcopy(self.objects[p])
        for change in ({"volumeMode":"Block"}, {"accessModes":["ReadOnlyMany"]},{"capacity":{}},
                       {"nfs":{"server":"box","path":"/a"}},{"nfs":{"server":"box","path":"/b","readOnly":True}}):
            self.objects[p]=copy.deepcopy(original)
            self.objects[p]["spec"].update(change)
            with self.assertRaises(CutoverAdmissionError):
                self.read(self.request)
        del self.objects[p]
        with self.assertRaises(CutoverAdmissionError) as caught:self.read(self.request)
        self.assertEqual(caught.exception.status,403)
