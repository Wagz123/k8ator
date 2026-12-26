import json
import unittest

import k8ator.block_cutover as cutover
from k8ator.block_cutover import (
    CutoverError, helper_pod, helper_pod_name, merge_transfer_metadata, next_action, rebuilt_claim,
    record_config_name, render_bundle, run_object_name, with_claim_ref,
)
from tests.test_block_cutover import pvc, pv, request, world
from tests.test_block_cutover_guards import MemoryApi, engine, seed_pair


def _request(**overrides):
    req = request(image="k8ator:test", run_id="run1")
    req["source_pv"] = "pv-iscsi"
    req["destination_pv"] = "pv-nvme"
    req.update(overrides)
    return req


class Review2Tests(unittest.TestCase):
    def test_size_mismatch_and_missing_consent_do_not_write(self):
        import os
        import stat
        writes = []
        sizes = {"zero": False}
        original = (cutover.os.open, cutover.os.fstat, cutover.os.close, cutover._size_fd)

        def fake_open(path, flags, mode=0o600):
            if flags & os.O_RDWR:
                writes.append(path)
            return 11 if str(path).endswith("source") else 12

        def fake_fstat(fd):
            return type("S", (), {"st_mode": stat.S_IFBLK | 0o660, "st_rdev": fd})()

        def fake_size(fd):
            if sizes["zero"]:
                return 0
            return 64 if fd == 11 else 32

        cutover.os.open, cutover.os.fstat, cutover.os.close = fake_open, fake_fstat, lambda fd: None
        cutover._size_fd = fake_size
        try:
            with self.assertRaises(SystemExit) as mismatch:
                cutover.helper_main("/dev/source", "/dev/dest", 64)
            sizes["zero"] = True
            with self.assertRaises(SystemExit):
                cutover.helper_main("/dev/source", "/dev/dest", 0)
        finally:
            cutover.os.open, cutover.os.fstat, cutover.os.close, cutover._size_fd = original
        self.assertEqual(writes, [])
        self.assertIn("not opened", str(mismatch.exception))
        withheld = _request(confirm_overwrite_destination=False)
        self.assertEqual(next_action(world(), withheld)[0], "refuse")
        self.assertIn("confirm-overwrite-destination", next_action(world(), withheld)[1][0])
        retained = world(source_reclaim="Delete")
        self.assertEqual(next_action(retained, _request())[0], "refuse")
        self.assertIn("not Retain", next_action(retained, _request())[1][0])
        self.assertEqual(next_action(retained, _request(allow_set_retain=True))[0], "set_retain")
        bare = _request(confirm_overwrite_destination=False, allow_set_retain=False)
        args = render_bundle(bare)[-1]["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertNotIn("--confirm-overwrite-destination", args)
        self.assertNotIn("--allow-set-retain", args)
        both = _request(confirm_overwrite_destination=True, allow_set_retain=True)
        chosen = render_bundle(both)[-1]["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertIn("--confirm-overwrite-destination", chosen)
        self.assertIn("--allow-set-retain", chosen)

    def test_metadata_is_preserved_and_conflicts_fail(self):
        state = world()
        claim = state["source_pvc"]
        claim["metadata"]["labels"]["example.com/team"] = "platform"
        claim["metadata"]["annotations"]["example.com/operator"] = "nightly"
        claim["metadata"]["annotations"]["pv.kubernetes.io/bind-completed"] = "yes"
        claim["metadata"]["annotations"]["example.test/internal"] = "old"
        claim["metadata"]["annotations"]["trident.netapp.io/internal"] = "not-this-driver"
        claim["status"]["capacity"]["storage"] = "80Mi"
        rebuilt = rebuilt_claim(claim, state["destination_pv"], "lab", "run1")
        self.assertEqual(rebuilt["metadata"]["labels"]["example.com/team"], "platform")
        self.assertEqual(rebuilt["metadata"]["annotations"]["example.com/operator"], "nightly")
        self.assertNotIn("pv.kubernetes.io/bind-completed", rebuilt["metadata"]["annotations"])
        self.assertNotIn("example.test/internal", rebuilt["metadata"]["annotations"])
        self.assertEqual(rebuilt["metadata"]["annotations"]["trident.netapp.io/internal"], "not-this-driver")
        self.assertEqual(rebuilt["spec"]["resources"]["requests"]["storage"], "64Mi")
        self.assertEqual(rebuilt["spec"]["accessModes"], ["ReadWriteOnce"])
        claim["spec"]["selector"] = {"matchLabels": {"app": "db"}}
        with self.assertRaises(CutoverError) as rejected:
            rebuilt_claim(claim, state["destination_pv"], "lab")
        self.assertIn("selector", str(rejected.exception))
        claim["spec"].pop("selector")
        claim["spec"]["accessModes"] = ["ReadWriteMany"]
        with self.assertRaises(CutoverError):
            rebuilt_claim(claim, state["destination_pv"], "lab")
        source_pv = state["source_pv"]
        destination_pv = state["destination_pv"]
        source_pv["metadata"]["labels"] = {"example.com/dataset": "ledger", "example.com/team": "platform"}
        destination_pv["metadata"]["annotations"] = {
            "pv.kubernetes.io/provisioned-by": "csi.example.test",
            "example.test/backend": "opaque",
        }
        rebuilt["metadata"]["uid"] = "new-pvc"
        updated = with_claim_ref(destination_pv, rebuilt, source_pv)
        self.assertEqual(updated["metadata"]["labels"]["example.com/dataset"], "ledger")
        self.assertEqual(updated["metadata"]["annotations"]["example.test/backend"], "opaque")
        self.assertEqual(updated["metadata"]["annotations"]["pv.kubernetes.io/provisioned-by"], "csi.example.test")
        self.assertEqual(updated["spec"]["csi"]["volumeHandle"], "handle-nvme")
        destination_pv["metadata"]["labels"] = {"example.com/dataset": "other"}
        with self.assertRaises(CutoverError) as conflict:
            with_claim_ref(destination_pv, rebuilt, source_pv)
        self.assertIn("conflict", str(conflict.exception))
        destination_pv["metadata"]["labels"] = {"example.com/temporary": "yes"}
        _labels, _annotations, conflicts = merge_transfer_metadata(source_pv["metadata"], destination_pv["metadata"])
        self.assertTrue(any("temporary" in item for item in conflicts))

    def test_driver_change_and_pv_conflicts_do_not_expose_annotation_values(self):
        data = world()
        snapshot = data["source_pvc"]
        snapshot["metadata"]["annotations"]["old.example/volume"] = "opaque"
        snapshot["metadata"]["annotations"]["team.example/name"] = "ledger"
        rebuilt = rebuilt_claim(snapshot, data["destination_pv"], "lab", source_driver="csi.old.example")
        self.assertNotIn("old.example/volume", rebuilt["metadata"]["annotations"])
        self.assertEqual(rebuilt["metadata"]["annotations"]["team.example/name"], "ledger")
        _, _, conflicts = merge_transfer_metadata(
            {"annotations": {"team.example/name": "private-value"}},
            {"annotations": {"team.example/name": "other-value"}},
        )
        self.assertIn("team.example/name", str(conflicts))
        self.assertNotIn("private-value", str(conflicts))
        self.assertNotIn("other-value", str(conflicts))

    def test_each_run_gets_its_own_account(self):
        one = run_object_name("lab", "run-one")
        two = run_object_name("lab", "run-two")
        other = run_object_name("other-ns", "run-one")
        self.assertNotEqual(one, two)
        self.assertNotEqual(one, other)
        self.assertEqual(one, run_object_name("lab", "run-one"))
        self.assertNotEqual(run_object_name("a.b", "run-1"), run_object_name("ab", "run1"))
        first = render_bundle(_request(run_id="run-one"))
        second = render_bundle(_request(run_id="run-two", namespace="other-ns"))
        self.assertNotEqual(first[0]["metadata"]["name"], second[0]["metadata"]["name"])
        self.assertEqual(first[3]["metadata"]["name"], first[0]["metadata"]["name"])
        self.assertNotEqual(first[3]["metadata"]["name"], second[3]["metadata"]["name"])
        creates = [rule for rule in first[1]["rules"] if "create" in rule["verbs"] and not rule.get("resourceNames")]
        self.assertTrue(creates)

    def test_controller_or_attachment_blocks_the_copy(self):
        api = MemoryApi()
        seed_pair(api)
        api.put("/apis/apps/v1/namespaces/lab/deployments/db", {
            "metadata": {"name": "db", "namespace": "lab", "uid": "dep", "resourceVersion": "3"},
            "spec": {"replicas": 0, "template": {"spec": {"volumes": [{"persistentVolumeClaim": {"claimName": "data"}}]}}},
        })
        eng = engine(api)
        with self.assertRaises(CutoverError) as caught:
            eng.execute()
        self.assertIn("Deployment/db", str(caught.exception))
        self.assertFalse(any("/pods/" in path for path, _body in api.deletes))
        api.objects.pop("/apis/apps/v1/namespaces/lab/deployments/db")
        api.put("/apis/storage.k8s.io/v1/volumeattachments/va1", {
            "metadata": {"name": "va1", "uid": "va", "resourceVersion": "3"},
            "spec": {"source": {"persistentVolumeName": "pv-iscsi"}},
        })
        with self.assertRaises(CutoverError) as attached:
            eng.execute()
        self.assertIn("attached", str(attached.exception))
        self.assertFalse(any(path.endswith("/pods/" + helper_pod_name("lab", "run1")) for path, _body in api.deletes))

    def test_crash_after_create_recognizes_our_claim(self):
        api = MemoryApi()
        rebuilt = pvc("data", "new-pvc", "pv-nvme", "example-storage-nvme")
        intent = rebuilt_claim(world()["source_pvc"], world()["destination_pv"], "lab", "run1")
        rebuilt["metadata"]["labels"].update(intent["metadata"]["labels"])
        rebuilt["metadata"]["annotations"].update(intent["metadata"]["annotations"])
        rebuilt["spec"] = intent["spec"]
        api.put("/api/v1/namespaces/lab/persistentvolumeclaims/data", rebuilt)
        api.put("/api/v1/persistentvolumes/pv-iscsi", pv("pv-iscsi", "src-pv", "src-pvc", "data", "handle-iscsi", "example-storage-iscsi", phase="Released"))
        api.put("/api/v1/persistentvolumes/pv-nvme", pv("pv-nvme", "dst-pv", "new-pvc", "data", "handle-nvme", "example-storage-nvme"))
        record = {
            "verified_sha256": "a" * 64, "bytes": 64, "phase": "creating-rebuilt", "rebuilt_intent": intent,
            "source_driver": "csi.example.test", "destination_driver": "csi.example.test",
            "source_uid": "src-pvc", "destination_uid": "dst-pvc", "source_pv_uid": "src-pv", "destination_pv_uid": "dst-pv",
            "source_handle": "handle-iscsi", "destination_handle": "handle-nvme", "record_uid": "record-uid",
        }
        api.put(f"/api/v1/namespaces/lab/configmaps/{record_config_name('lab', 'run1')}", {
            "metadata": {"name": record_config_name("lab", "run1"), "namespace": "lab", "uid": "record-uid", "resourceVersion": "4"},
            "data": {"record": json.dumps(record)},
        })
        eng = engine(api)
        result = eng.execute()
        self.assertEqual(result["action"], "complete")
        saved = json.loads(api.objects[f"/api/v1/namespaces/lab/configmaps/{record_config_name('lab', 'run1')}"]["data"]["record"])
        self.assertEqual(saved["rebuilt_uid"], "new-pvc")
        self.assertIn("/api/v1/namespaces/lab/persistentvolumeclaims/data", api.objects)
        rebuilt["spec"]["volumeName"] = "pv-other"
        api.put("/api/v1/namespaces/lab/persistentvolumeclaims/data", rebuilt)
        saved.pop("rebuilt_uid", None)
        api.objects[f"/api/v1/namespaces/lab/configmaps/{record_config_name('lab', 'run1')}"]["data"]["record"] = json.dumps(saved)
        with self.assertRaises(CutoverError) as mismatch:
            eng.observe()
        self.assertIn("volumeName", str(mismatch.exception))

    def test_saved_digest_cleans_only_the_pinned_helper(self):
        api = MemoryApi()
        seed_pair(api)
        token = "token-1"
        pod = helper_pod("lab", "run1", "data", "data-nvme", "k8ator:test", None, token, 67108864)
        pod["metadata"]["uid"] = "helper-uid"
        pod["metadata"]["resourceVersion"] = "7"
        pod["status"] = {"phase": "Succeeded"}
        name = helper_pod_name("lab", "run1")
        api.put(f"/api/v1/namespaces/lab/pods/{name}", pod)
        record = {
            "verified_sha256": "a" * 64, "phase": "copied", "helper_token": token, "helper_uid": "helper-uid",
            "copy_bytes": 67108864, "source_driver": "csi.example.test", "destination_driver": "csi.example.test",
            "record_uid": "record-uid", "record_generation": 2,
        }
        api.put(f"/api/v1/namespaces/lab/configmaps/{record_config_name('lab', 'run1')}", {
            "metadata": {"name": record_config_name("lab", "run1"), "namespace": "lab", "uid": "record-uid", "resourceVersion": "8"},
            "data": {"record": json.dumps(record)},
        })
        eng = engine(api)
        eng.request["source_driver"] = eng.request["destination_driver"] = "csi.example.test"
        eng._ensure_locks()
        eng._recheck({"source": "src-pvc", "destination": "dst-pvc"}, cleanup_helper=True)
        self.assertNotIn(f"/api/v1/namespaces/lab/pods/{name}", api.objects)
        self.assertEqual(len(api.deletes), 1)
        foreign = helper_pod("lab", "run1", "data", "data-nvme", "k8ator:test", None, "someone-else", 67108864)
        foreign["metadata"]["uid"] = "other-helper"
        foreign["metadata"]["resourceVersion"] = "9"
        api.put(f"/api/v1/namespaces/lab/pods/{name}", foreign)
        with self.assertRaises(CutoverError):
            eng._recheck({"source": "src-pvc", "destination": "dst-pvc"}, cleanup_helper=True)
        self.assertEqual(len(api.deletes), 1)
        self.assertEqual(api.objects[f"/api/v1/namespaces/lab/pods/{name}"]["metadata"]["uid"], "other-helper")

    def test_stale_same_run_cannot_overwrite_a_newer_record(self):
        api = MemoryApi()
        seed_pair(api)
        eng = engine(api)
        eng._ensure_locks()
        eng.save_record({"phase": "pinned", "source_driver": "csi.example.test", "destination_driver": "csi.example.test"})
        stored = api.objects[f"/api/v1/namespaces/lab/configmaps/{record_config_name('lab', 'run1')}"]
        current = json.loads(stored["data"]["record"])
        current["record_generation"] = 4
        current["phase"] = "copied"
        stored["data"]["record"] = json.dumps(current)
        with self.assertRaises(CutoverError) as caught:
            eng.save_record({"phase": "copying", "record_generation": 1, "record_uid": stored["metadata"]["uid"]})
        self.assertIn("stale", str(caught.exception))
        self.assertEqual(json.loads(stored["data"]["record"])["phase"], "copied")



    def test_same_execution_reloads_the_record_before_copy(self):
        api = MemoryApi()
        seed_pair(api)
        eng = engine(api, allow_set_retain=True)
        seen = {}

        def capture(observed):
            seen["observed"] = (observed.get("record") or {}).get("record_generation")
            seen["loaded"] = eng.record()["record_generation"]
            raise CutoverError(["stop-before-helper"])

        eng._copy = capture
        with self.assertRaises(CutoverError) as caught:
            eng.execute()
        self.assertIn("stop-before-helper", str(caught.exception))
        self.assertEqual(seen["observed"], seen["loaded"])
        self.assertGreaterEqual(seen["observed"], 1)



    def test_exact_ids_do_not_collide_after_punctuation_or_shared_prefix(self):
        from k8ator.block_cutover import _dns_token, helper_pod_name, lock_config_name
        self.assertEqual(_dns_token("run-1", 32), _dns_token("run1", 32))
        self.assertNotEqual(run_object_name("ns.a", "run-1"), run_object_name("nsa", "run1"))
        self.assertNotEqual(record_config_name("lab", "run-1"), record_config_name("lab", "run1"))
        shared = "fix38f6c42d7f4019053"
        self.assertNotEqual(helper_pod_name("lab", shared + "0"), helper_pod_name("lab", shared + "1"))
        dashed = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        plain = dashed.replace("-", "")
        self.assertEqual(_dns_token(dashed, 32), _dns_token(plain, 32))
        self.assertNotEqual(lock_config_name(dashed), lock_config_name(plain))

    def test_untrusted_helper_shapes_are_not_adopted(self):
        from k8ator.block_cutover import helper_trust_reasons
        pod = helper_pod("lab", "run1", "data", "data-nvme", "k8ator:test", None, "token-1", 64)
        self.assertEqual(helper_trust_reasons(pod), [])
        sidecar = json.loads(json.dumps(pod))
        sidecar["spec"]["containers"].append({"name": "sidecar", "image": "pause"})
        self.assertTrue(any("sidecar" in reason for reason in helper_trust_reasons(sidecar)))
        host = json.loads(json.dumps(pod))
        host["spec"]["hostPID"] = True
        self.assertTrue(any("hostPID" in reason for reason in helper_trust_reasons(host)))
        privileged = json.loads(json.dumps(pod))
        privileged["spec"]["containers"][0]["securityContext"]["privileged"] = True
        self.assertTrue(any("privileged" in reason for reason in helper_trust_reasons(privileged)))
        mounted = json.loads(json.dumps(pod))
        mounted["spec"]["containers"][0]["volumeMounts"] = [{"name": "extra", "mountPath": "/tmp"}]
        mounted["spec"]["volumes"].append({"name": "extra", "emptyDir": {}})
        self.assertTrue(helper_trust_reasons(mounted))
        argued = json.loads(json.dumps(pod))
        argued["spec"]["containers"][0]["args"] = ["--evil"]
        self.assertTrue(any("args" in reason for reason in helper_trust_reasons(argued)))
        api = MemoryApi()
        seed_pair(api)
        eng = engine(api)
        eng.request["source_driver"] = eng.request["destination_driver"] = "csi.example.test"
        eng._ensure_locks()
        name = pod["metadata"]["name"]
        sidecar["metadata"]["uid"] = "side"
        sidecar["metadata"]["resourceVersion"] = "3"
        sidecar["spec"]["volumes"] = []
        for container in sidecar["spec"]["containers"]:
            container["volumeDevices"] = []
        api.put(f"/api/v1/namespaces/lab/pods/{name}", sidecar)
        observed = eng.observe()
        observed["record"] = {"helper_token": "token-1", "copy_bytes": 64, "source_snapshot": observed["source_pvc"]}
        with self.assertRaises(CutoverError) as caught:
            eng._copy(observed)
        self.assertIn("sidecar", str(caught.exception))
        self.assertEqual(api.deletes, [])
        self.assertIn(f"/api/v1/namespaces/lab/pods/{name}", api.objects)

    def test_helper_module_entrypoint_does_not_write_on_mismatch(self):
        import os
        import stat
        writes = []
        original = (cutover.os.open, cutover.os.fstat, cutover.os.close, cutover._size_fd)

        def fake_open(path, flags, mode=0o600):
            if flags & os.O_RDWR:
                writes.append(path)
            return 11 if str(path).endswith("source") else 12

        cutover.os.open = fake_open
        cutover.os.fstat = lambda fd: type("S", (), {"st_mode": stat.S_IFBLK | 0o660, "st_rdev": fd})()
        cutover.os.close = lambda fd: None
        cutover._size_fd = lambda fd: 64 if fd == 11 else 32
        try:
            with self.assertRaises(SystemExit) as caught:
                cutover.main(["helper", "--source", "/dev/source", "--dest", "/dev/dest", "--bytes", "64"])
        finally:
            cutover.os.open, cutover.os.fstat, cutover.os.close, cutover._size_fd = original
        self.assertEqual(writes, [])
        self.assertIn("not opened", str(caught.exception))

    def test_prehash_record_is_refused(self):
        from k8ator.block_cutover import legacy_record_config_name
        api = MemoryApi()
        seed_pair(api)
        name = legacy_record_config_name("run1")
        api.put(f"/api/v1/namespaces/lab/configmaps/{name}", {
            "metadata": {"name": name, "namespace": "lab", "uid": "old-record", "resourceVersion": "2"},
            "data": {"record": json.dumps({"run_id": "run1", "phase": "copying"})},
        })
        eng = engine(api)
        with self.assertRaises(CutoverError) as caught:
            eng.execute()
        self.assertIn("pre-hash record", str(caught.exception))
        self.assertIn(name, str(caught.exception))
        self.assertFalse(any("/pods/" in path for path, _body in api.deletes))


if __name__ == "__main__":
    unittest.main()
