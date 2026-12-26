"""Focused regressions for rebind reservation and warm access planning.

These tests do not call the Kubernetes API.
"""
import json
import unittest

from k8ator.block_cutover import CutoverError, next_action, rebuilt_claim, with_claim_ref
from k8ator.group_cutover import GroupEngine, warm_access_plan
from k8ator.transfer import volume_conflict


def pvc(name, uid, pv_name, phase="Bound", annotations=None):
    return {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": name, "namespace": "lab", "uid": uid, "resourceVersion": "3",
            "annotations": annotations or {
                "meta.helm.sh/release-name": "ledger",
                "app.kubernetes.io/managed-by": "Helm",
                "pv.kubernetes.io/bind-completed": "yes",
            },
        },
        "spec": {
            "accessModes": ["ReadWriteOnce"], "storageClassName": "example-storage-iscsi",
            "volumeName": pv_name, "resources": {"requests": {"storage": "64Mi"}},
        },
        "status": {"phase": phase},
    }


def pv(name, uid, claim_name, claim_uid, policy="Retain"):
    return {
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": name, "uid": uid, "resourceVersion": "3", "annotations": {}},
        "spec": {
            "capacity": {"storage": "64Mi"}, "persistentVolumeReclaimPolicy": policy,
            "storageClassName": "example-storage-nvme" if "nvme" in name else "example-storage-iscsi",
            "claimRef": {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "namespace": "lab", "name": claim_name, "uid": claim_uid},
            "csi": {"driver": "csi.example.test", "volumeHandle": "handle-" + name},
        },
        "status": {"phase": "Bound"},
    }


def ident(pvc_uid, pv_uid, handle):
    return {"kind": "kubernetes", "pvcUID": pvc_uid, "pvUID": pv_uid, "backend": {"kind": "csi", "driver": "csi.example.test", "volumeHandle": handle}}


class RebindTests(unittest.TestCase):
    def test_helm_annotations_survive_and_binder_keys_are_regenerated(self):
        source = pvc("data", "src-pvc", "pv-iscsi")
        source["spec"]["volumeMode"] = "Block"
        dest = pv("pv-nvme", "pv-dst", "data-nvme", "dst-pvc")
        rebuilt = rebuilt_claim(source, dest, "lab")
        notes = rebuilt["metadata"]["annotations"]
        self.assertEqual(notes["meta.helm.sh/release-name"], "ledger")
        self.assertEqual(notes["app.kubernetes.io/managed-by"], "Helm")
        self.assertNotIn("pv.kubernetes.io/bind-completed", notes)
        self.assertNotIn("uid", rebuilt["metadata"])
        self.assertEqual(rebuilt["spec"]["volumeName"], "pv-nvme")

    def test_unrelated_pending_claim_is_not_adopted_and_reservations_stay(self):
        source_pv = pv("pv-iscsi", "pv-src", "data", "src-pvc")
        dest_pv = pv("pv-nvme", "pv-dst", "data-nvme", "dst-pvc")
        original_source = json.dumps(source_pv)
        rebuilt = pvc("data", "new-pvc", "pv-nvme", phase="Bound")
        reserved = with_claim_ref(dest_pv, rebuilt, source_pv)
        self.assertEqual(json.dumps(source_pv), original_source)
        self.assertEqual(reserved["spec"]["persistentVolumeReclaimPolicy"], "Retain")
        self.assertEqual(reserved["spec"]["claimRef"]["uid"], "new-pvc")
        pending = pvc("other", "pending-uid", "", phase="Pending")
        observed = {
            "source_pv": source_pv, "destination_pv": reserved, "rebuilt_pvc": rebuilt,
            "source_pvc": None, "destination_pvc": None, "unrelated_pending": [pending],
            "record": {"rebuilt_uid": "new-pvc", "verified_sha256": "a" * 64},
        }
        request = {"retain_throughout": True, "stale_uid_writes": 0, "source_uid": "src-pvc", "destination_uid": "dst-pvc",
                   "source_handle": "handle-pv-iscsi", "destination_handle": "handle-pv-nvme"}
        action, reasons = next_action(observed, request)
        self.assertFalse(any("Pending" in reason or "stale UID" in reason for reason in reasons))
        self.assertNotEqual(reserved["spec"]["claimRef"]["uid"], "pending-uid")
        self.assertEqual(reserved["spec"]["claimRef"]["uid"], "new-pvc")
        self.assertEqual(source_pv["spec"]["claimRef"]["uid"], "src-pvc")
        self.assertIn(action, {"complete", "wait_bound", "reserve_rebuilt", "refuse"})

    def test_cleared_reservation_and_stale_write_are_refused(self):
        source_pv = pv("pv-iscsi", "pv-src", "data", "src-pvc")
        dest_pv = pv("pv-nvme", "pv-dst", "data-nvme", "dst-pvc")
        dest_pv["spec"]["claimRef"] = {}
        observed = {"source_pv": source_pv, "destination_pv": dest_pv, "rebuilt_pvc": None, "source_pvc": None,
                    "destination_pvc": None, "unrelated_pending": [pvc("other", "pending-uid", "", phase="Pending")], "record": {}}
        request = {"retain_throughout": True, "stale_uid_writes": 1, "source_uid": "src-pvc", "destination_uid": "dst-pvc",
                   "source_handle": "handle-pv-iscsi", "destination_handle": "handle-pv-nvme"}
        action, reasons = next_action(observed, request)
        self.assertEqual(action, "refuse")
        self.assertTrue(any("stale UID" in reason for reason in reasons))
        self.assertTrue(any("reservation" in reason or "Pending" in reason for reason in reasons))

    def test_stale_group_uid_does_not_write(self):
        class Api:
            def __init__(self):
                self.writes = 0
            def get(self, path):
                if path.endswith("/data"):
                    return pvc("data", "someone-else", "pv-iscsi")
                raise CutoverError(["missing"])
        api = Api()
        plan = {"namespace": "lab", "runId": "run1", "fidelity": "posix", "quiesce": "manual",
                "members": [{"sourceClaim": "data", "destinationClaim": "data-nvme", "targetStorageClass": "example-storage-nvme"}]}
        engine = GroupEngine(api, plan, "writer", sleep=lambda _s: None, now=lambda: 0)
        engine.journal = {"members": {"data": {"sourceClaim": "data", "sourceUid": "src-pvc", "step": ""}}}
        with self.assertRaises(CutoverError) as caught:
            engine.delete_original("data", "source", "source-released")
        self.assertIn("different claim", str(caught.exception))
        self.assertEqual(api.writes, 0)


class WarmPlanTests(unittest.TestCase):
    def test_rwop_and_rwo_choose_snapshot_or_downtime(self):
        rwop = warm_access_plan(
            {"accessModes": ["ReadWriteOncePod"]}, {}, snapshot_supported=False,
            consumers=[{"node": "a"}], source_capacity=10, dest_capacity=10, final_source_capacity=10, final_dest_capacity=10,
        )
        self.assertEqual(rwop["route"], "downtime")
        self.assertIn("RWOP", rwop["reasons"][0])
        same = warm_access_plan(
            {"accessModes": ["ReadWriteOnce"]}, {}, snapshot_supported=False,
            consumers=[{"node": "a"}, {"node": "a"}], source_capacity=10, dest_capacity=10, final_source_capacity=10, final_dest_capacity=10,
        )
        self.assertEqual(same["route"], "same-node")
        self.assertEqual(same["reasons"], [])
        grown = warm_access_plan(
            {"accessModes": ["ReadWriteOnce"]}, {}, snapshot_supported=True,
            consumers=[], source_capacity=10, dest_capacity=10, final_source_capacity=11, final_dest_capacity=10,
        )
        self.assertTrue(any("final pass" in reason for reason in grown["reasons"]))

    def test_distinct_uids_and_handles_before_copy(self):
        source = ident("pvc-a", "pv-a", "handle-a")
        dest = ident("pvc-b", "pv-b", "handle-b")
        self.assertIsNone(volume_conflict([("source", source), ("destination", dest)]))
        alias = ident("pvc-b", "pv-b", "handle-a")
        self.assertIn("same backing volume", volume_conflict([("source", source), ("destination", alias)]))
        self.assertIn("same backing volume", volume_conflict([("source", source), ("destination", ident("pvc-a", "pv-z", "handle-z"))]))


if __name__ == "__main__":
    unittest.main()
