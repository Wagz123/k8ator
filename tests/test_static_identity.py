"""Classless static volumes, opaque drivers, and attachRequired=false."""
import json
import unittest

from k8ator.block_cutover import (
    CutoverError, claim_class_from_pv, classify_metadata_key, consider_helper, emit_copy_progress,
    helper_delete_uid, helper_log_path, helper_wait_state, pre_delete_guard, rebuilt_claim,
    validate_pair, volume_attached,
)
from k8ator.group_cutover import GroupEngine, rebuilt_claim as group_rebuilt
from k8ator.transfer import backend_identity
from tests.test_group_cutover import Clock, MemoryApi


def pvc(name, uid, pv_name, capacity="64Mi"):
    return {
        "metadata": {
            "name": name, "namespace": "lab", "uid": uid,
            "labels": {"app.kubernetes.io/name": "ledger", "helm.sh/chart": "ledger-0.1.0"},
            "annotations": {
                "meta.helm.sh/release-name": "ledger",
                "k8ator.example/block-cutover": "opt-in",
                "example.driver.test/internal": "drop-me",
                "team.example/owner": "kept",
            },
        },
        "spec": {
            "volumeMode": "Block", "accessModes": ["ReadWriteOnce"],
            "volumeName": pv_name, "resources": {"requests": {"storage": capacity}},
        },
        "status": {"phase": "Bound"},
    }


def static_pv(name, uid, claim_uid, claim_name, path):
    return {
        "metadata": {"name": name, "uid": uid, "resourceVersion": "3",
                     "labels": {"team.example/owner": "kept"},
                     "annotations": {"example.driver.test/backend": "stay"}},
        "spec": {
            "capacity": {"storage": "64Mi"}, "volumeMode": "Block", "accessModes": ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": "Retain",
            "claimRef": {"namespace": "lab", "name": claim_name, "uid": claim_uid},
            "hostPath": {"path": path},
        },
        "status": {"phase": "Bound", "capacity": {"storage": "999Gi"}},
    }


def request():
    return {
        "namespace": "lab", "source": "data", "destination": "data-static",
        "source_uid": "src-pvc", "destination_uid": "dst-pvc",
        "source_pv_uid": "src-pv", "destination_pv_uid": "dst-pv",
        "source_driver": None, "destination_driver": None,
        "source_handle": None, "destination_handle": None,
        "run_id": "run-static",
    }


class StaticIdentityTests(unittest.TestCase):
    def test_classless_static_pair_needs_no_csi_class_or_attachment(self):
        source = pvc("data", "src-pvc", "pv-src")
        destination = pvc("data-static", "dst-pvc", "pv-dst")
        source_pv = static_pv("pv-src", "src-pv", "src-pvc", "data", "/mnt/src")
        dest_pv = static_pv("pv-dst", "dst-pv", "dst-pvc", "data-static", "/mnt/dst")
        reasons = validate_pair(source, destination, source_pv, dest_pv, [], request())
        self.assertEqual(reasons, [])
        self.assertFalse(volume_attached([], ["pv-src", "pv-dst"]))
        guard = pre_delete_guard(source_pv, dest_pv, request(), [], [], [], {"source": "src-pvc", "destination": "dst-pvc"})
        self.assertFalse(any("attached" in reason or "CSI" in reason for reason in guard))
        rebuilt = rebuilt_claim(source, dest_pv, "lab", "run-static")
        self.assertEqual(rebuilt["spec"]["storageClassName"], "")
        self.assertEqual(rebuilt["metadata"]["annotations"]["team.example/owner"], "kept")
        self.assertEqual(rebuilt["metadata"]["labels"]["helm.sh/chart"], "ledger-0.1.0")
        self.assertEqual(rebuilt["metadata"]["annotations"]["example.driver.test/internal"], "drop-me")
        self.assertEqual(claim_class_from_pv(dest_pv), "")
        named = json.loads(json.dumps(dest_pv))
        named["spec"]["storageClassName"] = "left-behind.example"
        self.assertEqual(claim_class_from_pv(named), "left-behind.example")

    def test_capacity_uses_pv_spec_and_ignores_pv_status(self):
        source = pvc("data", "src-pvc", "pv-src", "64Mi")
        destination = pvc("data-static", "dst-pvc", "pv-dst", "64Mi")
        source_pv = static_pv("pv-src", "src-pv", "src-pvc", "data", "/mnt/src")
        dest_pv = static_pv("pv-dst", "dst-pv", "dst-pvc", "data-static", "/mnt/dst")
        source.pop("status")
        source["status"] = {"phase": "Bound"}
        destination.pop("status")
        destination["status"] = {"phase": "Bound"}
        self.assertEqual(validate_pair(source, destination, source_pv, dest_pv, [], request()), [])
        dest_pv["spec"]["capacity"]["storage"] = "32Mi"
        reasons = validate_pair(source, destination, source_pv, dest_pv, [], request())
        self.assertTrue(any("capacity differ" in reason for reason in reasons))

    def test_opaque_driver_handle_is_not_parsed_and_private_keys_follow_the_driver(self):
        self.assertEqual(classify_metadata_key("trident.netapp.io/internal", ("example.driver.test",)), "transfer")
        self.assertEqual(classify_metadata_key("example.driver.test/internal", ("example.driver.test",)), "backend")
        self.assertEqual(classify_metadata_key("csi.example.test/internal", ("csi.example.test",)), "backend")
        identity = backend_identity({"spec": {"hostPath": {"path": "/mnt/data"}, "capacity": {"storage": "1Gi"}}})
        self.assertEqual(identity["kind"], "hostPath")
        self.assertEqual(identity["handle"], {"path": "/mnt/data"})
        csi = backend_identity({"spec": {"csi": {"driver": "example.driver.test", "volumeHandle": "opaque-handle-value"}}})
        self.assertEqual(csi["volumeHandle"], "opaque-handle-value")
        self.assertNotIn("parsed", csi)

    def test_group_rebuild_keeps_classless_claim_and_app_metadata(self):
        snapshot = pvc("data", "src-pvc", "pv-src")
        snapshot["metadata"]["annotations"]["k8ator.example/group-cutover"] = "opt-in"
        snapshot["spec"]["volumeMode"] = "Filesystem"
        dest = static_pv("pv-dst", "dst-pv", "dst-pvc", "data-static", "/mnt/dst")
        dest["spec"]["csi"] = {"driver": "example.driver.test", "volumeHandle": "opaque-1"}
        rebuilt = group_rebuilt(snapshot, dest, "lab", "run-static")
        self.assertEqual(rebuilt["spec"]["storageClassName"], "")
        self.assertEqual(rebuilt["metadata"]["annotations"]["meta.helm.sh/release-name"], "ledger")
        self.assertNotIn("example.driver.test/internal", rebuilt["metadata"]["annotations"])

    def test_missing_attachment_object_is_not_attached(self):
        self.assertFalse(volume_attached(None, ["pv-src"]))
        self.assertFalse(volume_attached([{"spec": {"source": {"persistentVolumeName": "other"}}, "status": {"attached": True}}], ["pv-src"]))
        self.assertTrue(volume_attached([{"spec": {"source": {"persistentVolumeName": "pv-src"}}}], ["pv-src"]))

    def test_long_copy_waits_on_progress_and_startup_is_separate(self):
        evidence, previous = 0, None
        now = 0
        for copied in range(0, 5000, 1000):
            now += 200
            action, evidence, previous = consider_helper("progress", copied, now, 0, evidence, previous)
            self.assertEqual(action, "wait")
        self.assertGreater(now, 240)
        stalled, _, _ = consider_helper("progress", previous, now + 240, 0, evidence, previous)
        self.assertEqual(stalled, "stall-timeout")
        startup, _, _ = consider_helper("startup", "", 240, 0, 0, None)
        self.assertEqual(startup, "startup-timeout")

    def test_low_throughput_healthy_copy_is_not_a_stall(self):
        evidence, previous = 0, None
        now = 0
        for copied in range(1, 6):
            now += 239
            action, evidence, previous = consider_helper("progress", copied, now, 0, evidence, previous)
            self.assertEqual(action, "wait")
        self.assertGreater(now, 240 * 4)

    def test_progress_is_rate_limited_and_the_log_query_is_bounded(self):
        import io
        from contextlib import redirect_stdout
        state = {"last": None, "at": None, "pending": None}
        buf = io.StringIO()
        with redirect_stdout(buf):
            for copied in range(1000):
                emit_copy_progress(copied, phase="copy", now=0, state=state)
            emit_copy_progress(1000, phase="fsync", now=0, state=state)
            emit_copy_progress(1000, phase="fsync", now=1, state=state)
        lines = [line for line in buf.getvalue().splitlines() if line]
        self.assertEqual(len(lines), 2)
        self.assertEqual(json.loads(lines[-1])["phase"], "fsync")
        path = helper_log_path("/api/v1/namespaces/lab/pods/helper/log")
        self.assertIn("tailLines=8", path)
        self.assertIn("limitBytes=4096", path)
        huge = "\n".join(json.dumps({"progress": "copy", "phase": "copy", "copied": n}) for n in range(1000))
        huge += "\n" + json.dumps({"progress": "hash", "phase": "hash", "copied": 7})
        kind, marker = helper_wait_state({"status": {"phase": "Running"}}, huge)
        self.assertEqual(kind, "progress")
        self.assertEqual(marker, ("hash", 7))

    def test_helper_delete_refuses_a_replacement_uid(self):
        with self.assertRaises(CutoverError) as caught:
            helper_delete_uid("created-uid", {"metadata": {"uid": "replacement-uid", "resourceVersion": "9"}})
        self.assertIn("different pod", str(caught.exception))
        self.assertEqual(helper_delete_uid("created-uid", {"metadata": {"uid": "created-uid"}}), "created-uid")


class _SwapApi(MemoryApi):
    def create(self, path, body):
        created = super().create(path, body)
        if body.get("kind") == "Pod":
            dest = path.rstrip("/") + "/" + body["metadata"]["name"]
            self.store[dest]["metadata"]["uid"] = "replacement-uid"
            self.store[dest]["status"]["phase"] = "Succeeded"
        return created


class HelperIdentityTests(unittest.TestCase):
    def test_run_helper_does_not_delete_a_replaced_pod(self):
        api = _SwapApi()
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/data", {
            "metadata": {"name": "data", "namespace": "lab", "uid": "src-uid"}, "spec": {"volumeName": "pv-src"},
        })
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/data-next", {
            "metadata": {"name": "data-next", "namespace": "lab", "uid": "dst-uid"}, "spec": {"volumeName": "pv-dst"},
        })
        api.add("/api/v1/persistentvolumes/pv-src", {"metadata": {"name": "pv-src", "uid": "pv-src-uid"}, "spec": {}})
        api.add("/api/v1/persistentvolumes/pv-dst", {"metadata": {"name": "pv-dst", "uid": "pv-dst-uid"}, "spec": {}})
        for name, suffix in (("data","src"), ("data-next","dst")):
            claim = api.store["/api/v1/namespaces/lab/persistentvolumeclaims/"+name]
            pv = api.store["/api/v1/persistentvolumes/pv-"+suffix]
            claim["status"] = pv["status"] = {"phase": "Bound"}
            pv["spec"]["claimRef"] = dict(namespace="lab", name=name, uid=suffix+"-uid")
        clock = Clock()
        plan = {
            "namespace": "lab", "runId": "run-helper", "fidelity": "posix", "quiesce": "manual",
            "members": [{"sourceClaim": "data", "destinationClaim": "data-next", "targetStorageClass": "example-class"}],
            "image": "example.invalid/k8ator:audit",
        }
        engine = GroupEngine(api, plan, "writer", sleep=clock.sleep, now=clock.now)
        engine.before_write = lambda: None
        engine.generation = 1
        engine.journal = {
            "generation": None,
            "members": {"data": {
                "sourceClaim": "data", "destinationClaim": "data-next", "targetStorageClass": "example-class",
                "sourceUid": "src-uid", "destinationUid": "dst-uid",
                "sourcePvUid": "pv-src-uid", "destinationPvUid": "pv-dst-uid",
                "sourcePv": "pv-src", "destinationPv": "pv-dst", "volumeMode": "Filesystem", "bytes": 4,
            }},
        }
        with self.assertRaises(CutoverError) as caught:
            engine.run_helper(engine.journal["members"]["data"])
        self.assertIn("different pod", str(caught.exception))
        self.assertFalse(any(item[0] == "delete" and item[2] == "Pod" for item in api.writes))
