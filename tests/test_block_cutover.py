import json
import unittest

from k8ator.block_cutover import (
    accept_helper_report, helper_pod, next_action, rebuilt_claim, render_bundle, run_object_name, validate_pair,
)


def pvc(name, uid, pv, sc, capacity="64Mi", owners=None, annotations=None, phase="Bound"):
    return {
        "metadata": {
            "name": name, "namespace": "lab", "uid": uid,
            "labels": {"app.kubernetes.io/name": "ledger", "helm.sh/chart": "ledger-0.1.0"},
            "annotations": {"meta.helm.sh/release-name": "ledger", "k8ator.example/block-cutover": "opt-in", **(annotations or {})},
            "ownerReferences": owners or [],
        },
        "spec": {
            "volumeMode": "Block", "accessModes": ["ReadWriteOnce"], "storageClassName": sc,
            "volumeName": pv, "resources": {"requests": {"storage": capacity}},
        },
        "status": {"phase": phase, "capacity": {"storage": capacity}},
    }


def pv(name, uid, claim_uid, claim_name, handle, sc, reclaim="Retain", phase="Bound"):
    return {
        "metadata": {"name": name, "uid": uid, "resourceVersion": "10"},
        "spec": {
            "capacity": {"storage": "64Mi"}, "volumeMode": "Block", "accessModes": ["ReadWriteOnce"],
            "storageClassName": sc, "persistentVolumeReclaimPolicy": reclaim,
            "claimRef": {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "namespace": "lab", "name": claim_name, "uid": claim_uid},
            "csi": {"driver": "csi.example.test", "volumeHandle": handle, "volumeAttributes": {"keep": "yes"}},
        },
        "status": {"phase": phase},
    }


def request(**overrides):
    base = {
        "namespace": "lab", "source": "data", "destination": "data-nvme",
        "source_uid": "src-pvc", "destination_uid": "dst-pvc",
        "source_pv_uid": "src-pv", "destination_pv_uid": "dst-pv",
        "source_handle": "handle-iscsi", "destination_handle": "handle-nvme",
        "run_id": "run1", "confirm_overwrite_destination": True, "allow_set_retain": False,
    }
    base.update(overrides)
    return base


_ABSENT = object()


def world(source=_ABSENT, destination=_ABSENT, rebuilt=None, record=None, pods=None, source_reclaim="Retain", dest_reclaim="Retain", source_phase="Bound", dest_phase="Bound"):
    if source is _ABSENT:
        source = pvc("data", "src-pvc", "pv-iscsi", "example-storage-iscsi")
    if destination is _ABSENT:
        destination = pvc("data-nvme", "dst-pvc", "pv-nvme", "example-storage-nvme")
    return {
        "source_pvc": source,
        "destination_pvc": destination,
        "rebuilt_pvc": rebuilt,
        "source_pv": pv("pv-iscsi", "src-pv", "src-pvc", "data", "handle-iscsi", "example-storage-iscsi", source_reclaim, source_phase),
        "destination_pv": pv("pv-nvme", "dst-pv", "dst-pvc", "data-nvme", "handle-nvme", "example-storage-nvme", dest_reclaim, dest_phase),
        "pods": pods or [],
        "record": record,
    }


class BlockCutoverTests(unittest.TestCase):
    def test_preflight_accepts_distinct_bound_block_volumes(self):
        state = world()
        self.assertEqual(validate_pair(state["source_pvc"], state["destination_pvc"], state["source_pv"], state["destination_pv"], [], request()), [])

    def test_rejects_bad_binding_live_consumer_and_vm(self):
        state = world()
        state["source_pv"]["spec"]["claimRef"]["uid"] = "other"
        reasons = validate_pair(state["source_pvc"], state["destination_pvc"], state["source_pv"], state["destination_pv"], [], request())
        self.assertTrue(any("claimRef" in reason for reason in reasons))
        consumer = {"metadata": {"name": "db", "labels": {}}, "spec": {"volumes": [{"name": "v", "persistentVolumeClaim": {"claimName": "data"}}]}}
        self.assertTrue(any("not quiesced" in reason for reason in validate_pair(state["source_pvc"], state["destination_pvc"], world()["source_pv"], world()["destination_pv"], [consumer], request())))
        vm = {"metadata": {"name": "vm", "labels": {"kubevirt.io/domain": "db"}, "ownerReferences": [{"kind": "VirtualMachine", "name": "db"}]},
              "spec": {"volumes": [{"persistentVolumeClaim": {"claimName": "data"}}]}}
        self.assertTrue(any("unqualified" in reason for reason in validate_pair(world()["source_pvc"], world()["destination_pvc"], world()["source_pv"], world()["destination_pv"], [vm], request())))

    def test_rounded_allocation_copies_full_capacity(self):
        from k8ator.block_cutover import bound_block_bytes
        from k8ator.cutover_api import _capacity_trace, _qualify_block
        state = world()
        for role in ("source", "destination"):
            state[role + "_pvc"]["spec"]["resources"]["requests"]["storage"] = "1.5Mi"
        self.assertEqual(validate_pair(state["source_pvc"], state["destination_pvc"], state["source_pv"], state["destination_pv"], [], request()), [])
        self.assertEqual(bound_block_bytes(state["source_pvc"], state["source_pv"]), 64 << 20)
        observed = dict(name="data", volumeMode="Block", request="1.5Mi", pvcCapacity="64Mi", pvCapacity="64Mi")
        self.assertEqual(_capacity_trace(observed, observed)["capacity"]["source"], 64 << 20)
        self.assertEqual(_qualify_block("source", dict(observed, capacityBytes=64 << 20, requestBytes=1572864), {"bytes": 64 << 20})["bytes"], 64 << 20)
        state["source_pvc"]["status"]["capacity"]["storage"] = "63Mi"
        self.assertTrue(validate_pair(state["source_pvc"], state["destination_pvc"], state["source_pv"], state["destination_pv"], [], request()))

    def test_digest_and_geometry_fail_closed(self):
        self.assertEqual(accept_helper_report({"source_size": 64, "dest_size": 64, "source_sha256": "a" * 64, "dest_sha256": "b" * 64, "source_sha256_again": "a" * 64}, 64), ["full-device digests do not match"])
        self.assertTrue(accept_helper_report({"source_size": 64, "dest_size": 32, "source_sha256": "a" * 64, "dest_sha256": "a" * 64, "source_sha256_again": "a" * 64}, 64))

    def test_portable_metadata_drops_binder_fields(self):
        claim = world()["source_pvc"]
        claim["metadata"]["annotations"]["pv.kubernetes.io/bind-completed"] = "yes"
        claim["metadata"]["annotations"]["volume.kubernetes.io/selected-node"] = "node"
        rebuilt = rebuilt_claim(claim, world()["destination_pv"], "lab")
        self.assertEqual(rebuilt["spec"]["volumeName"], "pv-nvme")
        self.assertEqual(rebuilt["spec"]["storageClassName"], "example-storage-nvme")
        self.assertNotIn("pv.kubernetes.io/bind-completed", rebuilt["metadata"]["annotations"])
        self.assertEqual(rebuilt["metadata"]["annotations"]["meta.helm.sh/release-name"], "ledger")
        self.assertNotIn("uid", rebuilt["metadata"])

    def test_partial_retry_does_not_delete_a_foreign_claim(self):
        record = {"verified_sha256": "abc", "rebuilt_uid": "new-pvc"}
        foreign = pvc("data", "someone-else", "pv-other", "example-storage-iscsi")
        action, reasons = next_action(world(source=foreign, record=record), request())
        self.assertEqual(action, "refuse")
        self.assertTrue(any("different claim" in reason for reason in reasons))

    def test_retry_after_source_deletion_continues_without_recopying(self):
        record = {"verified_sha256": "a" * 64, "source_snapshot": world()["source_pvc"]}
        state = world(source=None, record=record, source_phase="Released")
        state["source_pv"]["spec"]["claimRef"]["uid"] = "src-pvc"
        self.assertEqual(next_action(state, request())[0], "create_rebuilt")
        rebuilt = pvc("data", "new-pvc", "pv-nvme", "example-storage-nvme", phase="Pending")
        record["rebuilt_uid"] = "new-pvc"
        self.assertEqual(next_action(world(source=None, rebuilt=rebuilt, record=record, source_phase="Released"), request())[0], "delete_temp")
        state = world(source=None, destination=None, rebuilt=rebuilt, record=record, source_phase="Released", dest_phase="Released")
        state["destination_pv"]["spec"]["claimRef"] = {"uid": "dst-pvc", "name": "data-nvme", "namespace": "lab"}
        self.assertEqual(next_action(state, request())[0], "reserve_rebuilt")
        state["destination_pv"]["spec"]["claimRef"] = {"uid": "new-pvc", "name": "data", "namespace": "lab"}
        state["destination_pv"]["status"]["phase"] = "Bound"
        rebuilt["status"]["phase"] = "Bound"
        state["rebuilt_pvc"] = rebuilt
        state["destination_pvc"] = None
        self.assertEqual(next_action(state, request())[0], "complete")

    def test_render_uses_a_dedicated_account_and_no_token_on_the_helper(self):
        req = request(image="k8ator:test", supplemental_group=6)
        req["source_pv"] = "pv-iscsi"
        req["destination_pv"] = "pv-nvme"
        bundle = render_bundle(req)
        kinds = [item["kind"] for item in bundle]
        self.assertEqual(kinds, ["ServiceAccount", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "Job"])
        job = bundle[-1]
        container = job["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(job["spec"]["template"]["spec"]["serviceAccountName"], run_object_name("lab", "run1"))
        self.assertNotIn("--allow-set-retain", container["args"])
        self.assertEqual(container["command"], ["python", "-m", "k8ator.block_cutover"])
        self.assertIn("--source-handle", container["args"])
        self.assertNotIn("hostPath", json.dumps(job))
        cluster = next(item for item in bundle if item["kind"] == "ClusterRole")
        self.assertEqual(cluster["rules"][0]["resourceNames"], ["pv-iscsi", "pv-nvme"])
        self.assertNotIn("cluster-admin", json.dumps(bundle))
        helper = helper_pod("lab", "run1", "data", "data-nvme", "k8ator:test", 6)
        self.assertFalse(helper["spec"]["automountServiceAccountToken"])


if __name__ == "__main__":
    unittest.main()
