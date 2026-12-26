import copy
import json
import unittest
from unittest.mock import Mock

from k8ator.block_cutover import CutoverError, handoff_pv_metadata
from k8ator.group_cutover import GroupEngine, OPT_IN, RESERVATION_MARK, reservation_bundle


def volume(name, path):
    return {
        "metadata": {"name": name, "uid": "uid-" + name, "resourceVersion": "7"},
        "spec": {"local": {"path": path}, "storageClassName": "", "volumeMode": "Block",
                 "persistentVolumeReclaimPolicy": "Retain", "capacity": {"storage": "8Mi"},
                 "accessModes": ["ReadWriteOnce"], "nodeAffinity": {"required": {"nodeSelectorTerms": [
                     {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": ["node"]}]}
                 ]}}},
        "status": {"phase": "Available"},
    }


class ManualReservation(unittest.TestCase):
    def setUp(self):
        self.source = {
            "metadata": {"uid": "src-uid", "name": "data", "namespace": "shop", "annotations": {OPT_IN: "opt-in"}},
            "spec": {"volumeName": "src", "accessModes": ["ReadWriteOnce"], "volumeMode": "Block",
                     "storageClassName": "", "resources": {"requests": {"storage": "4Mi"}}},
            "status": {"phase": "Bound"},
        }
        self.volumes = {"src": volume("src", "/dev/source"), "dst": volume("dst", "/dev/target")}
        self.volumes["src"]["status"]["phase"] = "Bound"
        self.volumes["src"]["spec"]["claimRef"] = {"name": "data", "namespace": "shop", "uid": "src-uid"}
        self.claims = {"data": self.source}
        self.member = dict(sourceClaim="data", sourcePv="src", destinationClaim="stage", destinationPv="dst",
                           destinationPvUid="uid-dst", destinationPvResourceVersion="7", targetStorageClass="",
                           volumeMode="Block", destinationBinding="available-pv",
                           sourceIdentity={"claimUid": "src-uid", "pvUid": "uid-src"})
        self.plan = dict(namespace="shop", runId="manual", fidelity="block", quiesce="manual",
                         confirmOverwriteDestination=True, members=[self.member])
        self.api = Mock()
        self.api.replace.side_effect = self.replace
        self.api.create.side_effect = self.create
        self.engine = GroupEngine(self.api, self.plan, "worker")
        self.engine.pvc = lambda name: copy.deepcopy(self.claims.get(name))
        self.engine.pv = lambda name: copy.deepcopy(self.volumes.get(name))
        self.engine._wait_bound_claim = lambda name, uid: self.engine.pvc(name)
        self.config = next(o for o in reservation_bundle(self.plan) if o["kind"] == "ConfigMap")
        self.config["metadata"]["uid"] = "immutable-intent"
        self.api.get.return_value = self.config

    def replace(self, path, body):
        name = body["metadata"]["name"]
        self.assertEqual(body["metadata"]["resourceVersion"], self.volumes[name]["metadata"]["resourceVersion"])
        updated = copy.deepcopy(body)
        updated["metadata"]["resourceVersion"] = str(int(body["metadata"]["resourceVersion"]) + 1)
        self.volumes[name] = updated
        return copy.deepcopy(updated)

    def create(self, path, body):
        new = copy.deepcopy(body)
        new["metadata"]["uid"] = "new-stage"
        new["status"] = {"phase": "Bound"}
        self.claims[new["metadata"]["name"]] = new
        return copy.deepcopy(new)

    def test_fresh_journal_accepts_confirmed_manual_iscsi_block(self):
        self.engine.reserve_staging()
        pv = self.volumes["dst"]
        del pv["spec"]["local"]
        pv["spec"]["iscsi"] = {"targetPortal":"192.0.2.8:3260", "iqn":"iqn.2026-12.test:ledger", "lun":3}
        member = {"sourceClaim":"data", "destinationClaim":"stage"}
        with self.assertRaises(CutoverError):
            self.engine._record_pair(member, self.source, self.claims["stage"])
        self.engine.plan["externalWriterExclusion"] = "operator-asserted"
        self.engine._record_pair(member, self.source, self.claims["stage"])
        self.assertEqual(member["volumeMode"], "Block")
        self.assertEqual(member["destinationEvidence"]["lun"], 3)

    def test_lost_reply_after_pv_update_can_resume_from_immutable_intent(self):
        def lost(path, body):
            self.replace(path, body)
            raise ConnectionResetError("simulated lost reply")
        self.api.replace.side_effect = lost
        with self.assertRaises(ConnectionResetError):
            self.engine.reserve_staging()
        self.assertNotIn("stage", self.claims)
        self.api.replace.side_effect = self.replace
        result = self.engine.reserve_staging()
        self.assertEqual(result["claimUid"], "new-stage")
        self.assertEqual(self.volumes["dst"]["spec"]["claimRef"]["uid"], "new-stage")
        self.assertEqual(self.claims["stage"]["spec"]["storageClassName"], "")
        self.assertEqual(self.engine.reserve_staging(), result)
        self.api.create.assert_called_once()

    def test_lost_reply_on_group_path_survives_new_journal_object(self):
        self.engine.journal = {"members": {"data": dict(self.member)}}
        self.engine.save_journal = lambda j: copy.deepcopy(j)
        def lost(path, body):
            self.replace(path, body)
            raise ConnectionResetError("simulated lost reply")
        self.api.replace.side_effect = lost
        with self.assertRaises(ConnectionResetError):
            self.engine._reserve_available(self.member, self.source)
        self.api.replace.side_effect = self.replace
        clone = GroupEngine(self.api, self.plan, "new-worker")
        clone.journal = copy.deepcopy(self.engine.journal)
        clone.pv, clone.pvc, clone._wait_bound_claim = self.engine.pv, self.engine.pvc, self.engine._wait_bound_claim
        bound = clone._reserve_available(self.member, self.source)
        self.assertEqual(bound["metadata"]["uid"], "new-stage")

    def test_matching_name_without_intent_and_foreign_namespace_are_refused(self):
        target = self.volumes["dst"]
        for namespace in ("shop", "other"):
            with self.subTest(namespace=namespace):
                target["spec"]["claimRef"] = {"namespace": namespace, "name": "stage"}
                with self.assertRaises(CutoverError):
                    self.engine.reserve_staging()
        self.api.replace.assert_not_called()
        self.api.create.assert_not_called()

    def test_replacement_source_and_occupied_stage_leave_available_pv_alone(self):
        self.source["metadata"]["uid"] = "other"
        with self.assertRaises(CutoverError):
            self.engine.reserve_staging()
        self.source["metadata"]["uid"] = "src-uid"
        self.claims["stage"] = copy.deepcopy(self.source)
        with self.assertRaises(CutoverError):
            self.engine.reserve_staging()
        self.api.replace.assert_not_called()
        self.api.create.assert_not_called()

    def test_reservation_job_cannot_delete_claims_or_update_source_pv(self):
        objs = {o["kind"]: o for o in reservation_bundle(self.plan)}
        self.assertTrue(objs["ConfigMap"]["immutable"])
        self.assertEqual(json.loads(objs["ConfigMap"]["data"]["plan.json"]), self.engine.plan)
        self.assertEqual([r["resourceNames"] for r in objs["ClusterRole"]["rules"] if "update" in r["verbs"]], [["dst"]])
        self.assertFalse(any("delete" in r["verbs"] for r in objs["Role"]["rules"]))
        self.assertEqual(len(objs["Job"]["spec"]["template"]["spec"]["volumes"]), 1)

    def test_metadata_gate_preserves_control_marker_and_refuses_application_conflict(self):
        src, dst = self.volumes["src"], self.volumes["dst"]
        dst["metadata"]["annotations"] = {RESERVATION_MARK: "target-intent"}
        self.assertEqual(handoff_pv_metadata(src, dst)[1][RESERVATION_MARK], "target-intent")
        dst["metadata"]["labels"] = {"app.kubernetes.io/part-of": "billing"}
        with self.assertRaisesRegex(CutoverError, "metadata conflict"):
            handoff_pv_metadata(src, dst)
        src["metadata"]["labels"] = dict(dst["metadata"]["labels"])
        self.assertEqual(handoff_pv_metadata(src, dst)[0], dst["metadata"]["labels"])
