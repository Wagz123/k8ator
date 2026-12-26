import json
import shutil
from pathlib import Path

import unittest

from k8ator.progress import records
from k8ator.transfer import kubernetes_identity, run_pass


def k8s(name, pvc, pv, mode="Filesystem"):
    return {
        "kind": "kubernetes", "namespace": "k8ator", "name": name,
        "pvcUID": pvc, "pv": "pv-" + name, "pvUID": pv, "volumeMode": mode,
        "backend": {"kind": "csi", "driver": "test.csi", "volumeHandle": pv},
    }


class KubernetesEvidenceTests(unittest.TestCase):
    def objects(self, *, read_only=True, pvc="pvc-1", pv="pv-1", mode="Filesystem", claim_name="data"):
        pod = {"metadata": {"namespace": "k8ator", "uid": "pod-1"}, "spec": {"volumes": [
            {"name": "src", "persistentVolumeClaim": {"claimName": claim_name, "readOnly": read_only}},
            {"name": "stage", "persistentVolumeClaim": {"claimName": "stage", "readOnly": False}},
        ], "containers": [{"name": "worker",
            "volumeMounts": [
                {"name": "src", "mountPath": "/sources/k8ator/data", "readOnly": read_only},
                {"name": "stage", "mountPath": "/stage", "readOnly": False},
            ]}]}}
        pvc_obj = {"metadata": {"namespace": "k8ator", "name": claim_name, "uid": pvc},
                   "spec": {"volumeName": "pv-" + claim_name, "volumeMode": mode}, "status": {"phase": "Bound"}}
        pv_obj = {"metadata": {"name": "pv-" + claim_name, "uid": pv},
                  "spec": {"claimRef": {"uid": pvc, "name": claim_name, "namespace": "k8ator"},
                           "capacity": {"storage": "1Gi"}}}
        return pod, pvc_obj, pv_obj

    def test_identity_uses_uids_not_capacity_or_stat(self):
        pod, pvc, pv = self.objects()
        pv["spec"]["capacity"]["storage"] = "9Gi"
        ident = kubernetes_identity("/sources/k8ator/data", "source", pod, pvc, pv, container_name="worker")
        self.assertEqual(ident["pvcUID"], "pvc-1")
        self.assertEqual(ident["pvUID"], "pv-1")
        self.assertNotIn("capacity", ident)
        self.assertNotIn("dev", ident)
        pod, pvc, pv = self.objects(read_only=False)
        with self.assertRaisesRegex(ValueError, "read-only"):
            kubernetes_identity("/sources/k8ator/data", "source", pod, pvc, pv, container_name="worker")
        pod, pvc, pv = self.objects()
        pv["spec"]["claimRef"]["uid"] = "other"
        with self.assertRaisesRegex(ValueError, "not bound"):
            kubernetes_identity("/sources/k8ator/data", "source", pod, pvc, pv, container_name="worker")

    def test_pvc_object_must_match_the_mounted_claim(self):
        pod, pvc, pv = self.objects()
        pvc["metadata"]["name"] = "not-the-mount"
        with self.assertRaisesRegex(ValueError, "does not match"):
            kubernetes_identity("/sources/k8ator/data", "source", pod, pvc, pv, container_name="worker")


class StableBindingTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.tree = self.root / "source"
        self.tree.mkdir()
        (self.tree / "marker.txt").write_bytes(b"one")
        self.stage = self.root / "staging"
        self.stage.mkdir(mode=0o700)
        self.state = self.root / "state"
        self.plan = {"name": "resync", "parallelism": 1, "claims": [
            {"namespace": "k8ator", "name": "data", "mode": "Filesystem", "fidelity": "fixture-content-only",
             "source": str(self.tree)},
        ]}
        self.source_id = k8s("data", "pvc-1", "pv-1")
        self.stage_id = k8s("stage", "pvc-stage", "pv-stage")
        self.state_id = k8s("state", "pvc-state", "pv-state")

    def identity_of(self, path, role):
        if role == "staging":
            return self.stage_id
        if role == "state":
            return self.state_id
        if Path(path) == self.tree.resolve():
            return self.source_id
        raise AssertionError((role, path))

    def execute(self, operation):
        return run_pass(self.plan, self.stage, self.state, operation, allow_fixtures=True, identity_of=self.identity_of)

    def test_same_bound_identity_survives_different_mount_stats(self):
        self.assertEqual(self.execute("copy")["status"], "Complete")
        shutil.rmtree(self.tree)
        self.tree.mkdir()
        (self.tree / "marker.txt").write_bytes(b"two")
        synced = self.execute("sync")
        self.assertEqual(synced["status"], "Complete")
        staged = self.stage / "resync" / "claims" / "k8ator" / "data" / "data" / "marker.txt"
        self.assertEqual(staged.read_bytes(), b"two")
        saved = json.loads((self.stage / "resync" / "binding.json").read_text())
        self.assertEqual(saved["claims"][0]["identity"]["pvcUID"], "pvc-1")
        self.assertNotIn("dev", saved["claims"][0]["identity"])

    def test_replaced_claim_changed_pv_and_staging_mixup_fail_without_relabel(self):
        self.assertEqual(self.execute("copy")["status"], "Complete")
        original = (self.stage / "resync" / "binding.json").read_bytes()
        self.source_id = k8s("data", "pvc-2", "pv-1")
        replaced = self.execute("sync")
        self.assertEqual(replaced["status"], "Failed")
        self.assertIn("replaced PVC", replaced["error"])
        self.assertEqual((self.stage / "resync" / "binding.json").read_bytes(), original)
        self.source_id = k8s("data", "pvc-1", "pv-2")
        changed_pv = self.execute("sync")
        self.assertEqual(changed_pv["status"], "Failed")
        self.assertIn("replaced PVC", changed_pv["error"])
        self.source_id = k8s("data", "pvc-1", "pv-1")
        self.stage_id = k8s("stage", "pvc-other-stage", "pv-stage")
        mixed = self.execute("sync")
        self.assertEqual(mixed["status"], "Failed")
        self.assertIn("Staging volume", mixed["error"])
        self.assertEqual((self.stage / "resync" / "binding.json").read_bytes(), original)
        self.assertTrue(any(run["status"] == "Complete" and not run.get("preflight") for run in records(self.state)))

    def test_legacy_stat_binding_is_not_relabeled(self):
        self.assertEqual(self.execute("copy")["status"], "Complete")
        binding = self.stage / "resync" / "binding.json"
        legacy = [{"namespace": "k8ator", "name": "data", "identity": [64512, 797688]}]
        binding.write_text(json.dumps(legacy), encoding="utf-8")
        refused = self.execute("sync")
        self.assertEqual(refused["status"], "Failed")
        self.assertIn("Reseed", refused["error"])
        self.assertIn("not relabeled", refused["error"])
        self.assertEqual(json.loads(binding.read_text()), legacy)
        self.assertTrue(any(run["status"] == "Complete" for run in records(self.state)))

    def test_local_replaced_directory_still_fails(self):
        import os
        first = run_pass(self.plan, self.stage, self.state, "copy", allow_fixtures=True)
        self.assertEqual(first["status"], "Complete")
        binding = (self.stage / "resync" / "binding.json").read_bytes()
        saved = json.loads(binding)["claims"][0]["identity"]
        before = os.stat(self.tree)
        shutil.rmtree(self.tree)
        self.tree.mkdir()
        (self.tree / "marker.txt").write_bytes(b"one")
        after = os.stat(self.tree)
        refused = run_pass(self.plan, self.stage, self.state, "sync", allow_fixtures=True)
        self.assertEqual(refused["status"], "Failed")
        self.assertIn("Source identity differs", refused["error"])
        self.assertEqual((self.stage / "resync" / "binding.json").read_bytes(), binding)
        if (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino):
            self.assertIn("generation", saved)
            from k8ator.transfer import filesystem_generation
            self.assertNotEqual(saved["generation"], filesystem_generation(self.tree))

    def test_local_same_directory_accepts_changed_data(self):
        first = run_pass(self.plan, self.stage, self.state, "copy", allow_fixtures=True)
        self.assertEqual(first["status"], "Complete")
        saved = json.loads((self.stage / "resync" / "binding.json").read_text())["claims"][0]["identity"]
        (self.tree / "marker.txt").write_bytes(b"changed-bytes")
        synced = run_pass(self.plan, self.stage, self.state, "sync", allow_fixtures=True)
        self.assertEqual(synced["status"], "Complete")
        self.assertEqual((self.stage / "resync" / "claims" / "k8ator" / "data" / "data" / "marker.txt").read_bytes(), b"changed-bytes")
        again = json.loads((self.stage / "resync" / "binding.json").read_text())["claims"][0]["identity"]
        self.assertEqual(saved.get("generation"), again.get("generation"))
        self.assertEqual(saved.get("birth"), again.get("birth"))
        self.assertNotIn("unprovable", again)

    def test_same_backend_is_refused_before_staging_write(self):
        self.stage_id = dict(self.stage_id)
        self.stage_id["pvcUID"] = "other-pvc"
        self.stage_id["pvUID"] = "other-pv"
        self.stage_id["backend"] = dict(self.source_id["backend"])
        with self.assertRaisesRegex(ValueError, "backing volume"):
            self.execute("copy")
        self.assertFalse((self.stage / "resync").exists())
        self.assertEqual(list(self.state.glob("*.json")), [])

    def test_state_alias_does_not_write_a_run_or_the_source(self):
        self.state.mkdir()
        self.state_id = dict(self.source_id)
        before = sorted(path.name for path in self.tree.iterdir())
        with self.assertRaisesRegex(ValueError, "backing volume"):
            self.execute("copy")
        self.assertEqual(sorted(path.name for path in self.tree.iterdir()), before)
        self.assertEqual(list(self.state.glob("*.json")), [])
        self.assertFalse((self.stage / "resync").exists())


class MountEvidenceTests(unittest.TestCase):
    objects = KubernetesEvidenceTests.objects
    def test_only_the_named_worker_mount_counts(self):
        pod, pvc, pv = self.objects()
        pod["spec"]["initContainers"] = [{"name": "init", "volumeMounts": [
            {"name": "src", "mountPath": "/sources/k8ator/data", "readOnly": True}]}]
        pod["spec"]["ephemeralContainers"] = [{"name": "debug", "volumeMounts": [
            {"name": "src", "mountPath": "/sources/k8ator/data", "readOnly": True}]}]
        ident = kubernetes_identity("/sources/k8ator/data", "source", pod, pvc, pv, container_name="worker")
        self.assertEqual(ident["name"], "data")
        pod["spec"]["containers"][0]["volumeMounts"] = [
            {"name": "stage", "mountPath": "/stage", "readOnly": False}]
        with self.assertRaisesRegex(ValueError, "not exactly one"):
            kubernetes_identity("/sources/k8ator/data", "source", pod, pvc, pv, container_name="worker")

    def test_subpath_and_nested_mounts_fail_closed(self):
        pod, pvc, pv = self.objects()
        pod["spec"]["containers"][0]["volumeMounts"][0]["subPath"] = "mysql"
        with self.assertRaisesRegex(ValueError, "subPath"):
            kubernetes_identity("/sources/k8ator/data", "source", pod, pvc, pv, container_name="worker")
        pod, pvc, pv = self.objects()
        pod["spec"]["containers"][0]["volumeMounts"].append(
            {"name": "stage", "mountPath": "/sources/k8ator/data/nested", "readOnly": False})
        with self.assertRaisesRegex(ValueError, "Nested"):
            kubernetes_identity("/sources/k8ator/data", "source", pod, pvc, pv, container_name="worker")

    def test_missing_container_name_does_not_scan_other_containers(self):
        pod, pvc, pv = self.objects()
        with self.assertRaisesRegex(ValueError, "container name"):
            kubernetes_identity("/sources/k8ator/data", "source", pod, pvc, pv, container_name="")

    def test_observed_mount_and_device_must_match(self):
        from k8ator.transfer import backend_identity, validate_observed_mount
        with self.assertRaisesRegex(ValueError, "writable"):
            validate_observed_mount("/src", True, "mount", mounts={"/src": {"root": "/", "options": ["rw"]}})
        with self.assertRaisesRegex(ValueError, "subpath"):
            validate_observed_mount("/src", True, "mount", mounts={"/src": {"root": "/export/sub", "options": ["ro"]}})
        validate_observed_mount("/src", True, "mount", mounts={"/src": {"root": "/", "options": ["ro"]}})
        with self.assertRaisesRegex(ValueError, "writable device"):
            validate_observed_mount("/dev/data", True, "device", probe={"symlink": False, "block": True, "writable": True})
        with self.assertRaisesRegex(ValueError, "volumeHandle"):
            backend_identity({"spec": {"csi": {"driver": "test.csi"}}})
