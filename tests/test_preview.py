import json
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from k8ator.__main__ import make_handler, serve_ui
from k8ator.inventory import inventory, migration_preview, storage_classes

ROOT = Path(__file__).resolve().parents[1]
CLASSES = [
    {"name": "standard", "provisioner": "disk.example", "reclaimPolicy": "Delete",
     "volumeBindingMode": "Immediate", "allowVolumeExpansion": False, "default": True, "parameterKeys": []},
    {"name": "fast", "provisioner": "fast.example", "reclaimPolicy": "Retain",
     "volumeBindingMode": "WaitForFirstConsumer", "allowVolumeExpansion": True, "default": False, "parameterKeys": []},
]


def claim(**overrides):
    row = {
        "ns": "shop", "name": "data", "uid": "uid-data", "pv": "pv-data", "sc": "standard",
        "pvClassPresent": True, "pvClass": "standard", "pvcClassPresent": True, "pvcClass": "standard",
        "mode": "Filesystem", "access": "RWO", "accessModes": ["ReadWriteOnce"],
        "capacity": "1Gi", "request": "1Gi", "phase": "Bound", "risk": "", "pods": [], "consumers": [],
    }
    row.update(overrides)
    return row


def consumer(owner="Deployment/web", pod="web-0", mount="/var/lib/data", device=""):
    return {
        "pod": pod, "node": "worker-a", "owner": owner,
        "chain": ["ReplicaSet/web-r", owner],
        "volumeMounts": [f"app {mount}"] if mount else [],
        "volumeDevices": [f"app {device}"] if device else [],
    }


class PreviewTests(unittest.TestCase):
    def test_bulk_preview_resolves_per_claim_classes_in_one_workload(self):
        selected = [claim(consumers=[consumer("Deployment/cart", "web")]),
                    claim(name="logs", uid="uid-logs", consumers=[consumer("Deployment/cart", "web")])]
        uids = [item["uid"] for item in selected]
        mapping = {"uid-data": "fast", "uid-logs": "standard"}
        result = migration_preview({"claims": selected}, CLASSES, uids, "", destination={"kind": "storageClass", "name": ""}, target_classes=mapping)
        self.assertFalse(result["writes"])
        self.assertEqual([row["destinationClass"] for row in result["claims"]], ["fast", "standard"])
        self.assertIn("both standard", str(result["claims"][1]["blockers"]))
        self.assertIn("cannot be frozen independently", str(result["claims"][0]["blockers"]))
        with self.assertRaises(ValueError):
            migration_preview({"claims": selected}, CLASSES, uids, "", target_classes={"uid-data": "fast"})

    def test_only_known_filesystems_are_exposed_for_class_selection(self):
        class Api:
            def items(self, path):
                return [{"metadata": {"name": name}, "parameters": {key: name}}
                        for key, name in [("fsType", "cifs"), ("csi.storage.k8s.io/fstype", "nfs4"),
                                          ("fsType", "xfs"), ("fsType", "unexpected")]]

        self.assertEqual({r["name"]: r.get("fsType") for r in storage_classes(Api())},
                         {"cifs": "cifs", "nfs4": "nfs4", "xfs": "xfs", "unexpected": None})

    def test_storage_class_list_omits_parameter_values(self):
        class Api:
            def items(self, path):
                self.path = path
                return [{"metadata": {"name": "fast", "annotations": {"storageclass.kubernetes.io/is-default-class": "true"}},
                         "provisioner": "example.com/fast", "reclaimPolicy": "Retain",
                         "volumeBindingMode": "WaitForFirstConsumer", "allowVolumeExpansion": True,
                         "parameters": {"secret": "do-not-leak", "csi.storage.k8s.io/provisioner-secret-name": "s3cr3t"}}]

            def get(self, path):
                raise AssertionError("listing StorageClasses must not GET each object")

        api = Api()
        rows = storage_classes(api)
        blob = json.dumps(rows)
        self.assertEqual(api.path, "/apis/storage.k8s.io/v1/storageclasses")
        self.assertNotIn("do-not-leak", blob)
        self.assertNotIn("s3cr3t", blob)
        self.assertEqual(rows[0]["parameterKeys"], ["csi.storage.k8s.io/provisioner-secret-name", "secret"])
        self.assertTrue(rows[0]["default"])
        self.assertNotIn("done", rows[0])

    def test_missing_and_same_class_are_blockers_without_progress(self):
        snapshot = {"claims": [claim()]}
        missing = migration_preview(snapshot, CLASSES, ["uid-data"], "missing-class")
        same = migration_preview(snapshot, CLASSES, ["uid-data"], "standard")
        for plan in (missing, same):
            self.assertFalse(plan["writes"])
            self.assertIsNone(plan["progress"])
            self.assertEqual(plan["status"], "Blocked")
            blob = json.dumps(plan)
            self.assertNotIn("percent", blob)
            self.assertNotIn("Verified", blob)
            self.assertNotIn('"done"', blob)
        self.assertIn("not in the storage.k8s.io/v1 list", missing["blockers"][0])
        self.assertIn("same class is not a migration", same["claims"][0]["blockers"][0])

    def test_same_class_replacement_needs_a_distinct_destination(self):
        snapshot = {"claims": [claim()]}
        def plan(value):
            return migration_preview(snapshot, CLASSES, ["uid-data"], "standard", destination_names={"uid-data": value})["claims"][0]
        self.assertTrue(plan("data")["blockers"])
        self.assertFalse(plan("data-stage")["blockers"])
        self.assertTrue(any("replaces the underlying PV" in msg for msg in plan("data-stage")["unknowns"]))

    def test_shared_workload_filesystem_and_idle_block_are_distinct(self):
        shared = consumer()
        claims = [
            claim(name="data", uid="uid-data", consumers=[shared]),
            claim(name="logs", uid="uid-logs", consumers=[dict(shared, volumeMounts=["app /var/log/app"])]),
            claim(name="extra", uid="uid-extra", consumers=[dict(shared, volumeMounts=["app /var/extra"])]),
            claim(name="disk", uid="uid-disk", sc="standard", mode="Block", access="RWOP",
                  accessModes=["ReadWriteOncePod"], consumers=[], request="4Gi"),
        ]
        plan = migration_preview({"claims": claims}, CLASSES, ["uid-data", "uid-logs"], "fast")
        self.assertEqual(plan["status"], "Blocked")
        self.assertIsNone(plan["progress"])
        data = plan["claims"][0]
        self.assertEqual(data["namespace"], "shop")
        self.assertEqual(data["sourceClass"], "standard")
        self.assertEqual(data["destinationClass"], "fast")
        self.assertEqual(data["volumeMode"], "Filesystem")
        self.assertEqual(data["requested"], "1Gi")
        self.assertEqual(data["accessModes"], ["ReadWriteOnce"])
        self.assertEqual(data["consumers"][0]["volumeMounts"], ["app /var/lib/data"])
        self.assertEqual(data["consumers"][0]["chain"][-1], "Deployment/web")
        blob = json.dumps(plan)
        self.assertIn("cannot be frozen independently", blob)
        self.assertIn("unselected claims extra", blob)
        self.assertIn("native NFSv4 ACLs", blob)
        self.assertIn("WaitForFirstConsumer", blob)
        idle = migration_preview({"claims": claims}, CLASSES, ["uid-disk"], "fast")
        self.assertEqual(idle["claims"][0]["volumeMode"], "Block")
        self.assertIsNone(idle["progress"])
        self.assertTrue(any("does not apply" in item for item in idle["claims"][0]["unknowns"]))
        self.assertTrue(any("not proof the volume is idle" in item for item in idle["claims"][0]["unknowns"]))
        self.assertFalse(any("NFSv4 ACLs and Windows SMB security descriptors were not read" in item for item in idle["claims"][0]["unknowns"]))

    def test_explicit_empty_class_is_not_todays_default(self):
        row = claim(sc="", pvcClass="", pvcClassPresent=True, pvClassPresent=False, pvClass=None, consumers=[])
        plan = migration_preview({"claims": [row]}, CLASSES, ["uid-data"], "fast")
        self.assertFalse(plan["claims"][0]["sourceClassFromDefault"])
        self.assertEqual(plan["claims"][0]["sourceClass"], "")
        self.assertFalse(any("same class" in item for item in plan["claims"][0]["blockers"]))
        self.assertTrue(any("current default was not substituted" in item for item in plan["claims"][0]["unknowns"]))
        self.assertIsNone(plan["progress"])
        self.assertNotIn("phase", plan["claims"][0])
        verified = claim(sc="", pvcClass="", pvcClassPresent=True, pvClassPresent=True, pvClass="fast", consumers=[])
        used = migration_preview({"claims": [verified]}, CLASSES, ["uid-data"], "standard")
        self.assertEqual(used["claims"][0]["sourceClass"], "fast")
        self.assertFalse(used["claims"][0]["sourceClassFromDefault"])

    def test_manual_destination_keeps_storageclass_choice_and_marks_unready_work(self):
        row = claim(sc="", pvcClass="", pvcClassPresent=True, pvClassPresent=True, pvClass="", consumers=[],
                    classDisplay="no class", volumeSource={"type": "local", "path": "/mnt/data"},
                    affinity={"requiredTerms": 1, "summary": "1 required node selector term(s)"},
                    binding={"volumeName": "pv-data", "phase": "Bound", "claimNamespace": "shop", "claimName": "data", "claimUID": "uid-data"})
        classic = migration_preview({"claims": [row]}, CLASSES, ["uid-data"], "fast")
        self.assertEqual(classic["destination"]["kind"], "storageClass")
        self.assertEqual(classic["targetStorageClass"], "fast")
        named = migration_preview({"claims": [row]}, CLASSES, ["uid-data"], "", {
            "kind": "persistentVolume", "namespace": "", "name": "manual-pv", "uid": "",
        })
        self.assertEqual(named["destination"]["name"], "manual-pv")
        self.assertEqual(named["targetStorageClass"], "")
        self.assertTrue(named["classless"])
        self.assertEqual(named["destinationPv"], "manual-pv")
        self.assertEqual(named["destinationPvUid"], "")
        self.assertEqual(named["destinationPvResourceVersion"], "")
        self.assertFalse(classic["classless"])
        self.assertEqual(classic["destinationPv"], "")
        self.assertFalse(any("Choose a destination StorageClass" in item for item in named["blockers"]))
        self.assertEqual(named["claims"][0]["classDisplay"], "no class")
        self.assertEqual(named["claims"][0]["volumeSource"]["type"], "local")
        self.assertIn("shop", named["claims"][0]["binding"]["claimNamespace"])
        gates = {item["capability"]: item for item in named["eligibility"]}
        self.assertTrue(gates["read-only-preview"]["eligible"])
        self.assertFalse(gates["final-cutover"]["eligible"])
        self.assertFalse(gates["reserve-manual-pv"]["eligible"])
        self.assertFalse(gates["schedule"]["eligible"])
        self.assertFalse(gates["smb"]["eligible"])
        self.assertFalse(named["writes"])


    def test_served_ui_uses_live_frontend(self):
        page = serve_ui()
        self.assertIn(b'data-runtime="server"', page)
        self.assertNotIn(b'data-runtime="preview"', page)
        self.assertIn(b"/live.js", page)
        self.assertIn(b"../k8ator/help.js", page)
        from k8ator.__main__ import get_route
        status, script, mime = get_route("/k8ator/help.js", local=True, state=None, current=None)
        self.assertEqual(status, 200)
        self.assertEqual(script, (ROOT / "k8ator" / "help.js").read_bytes())
        self.assertIn("javascript", mime)
        self.assertIn(b'data-view="plan"', page)


class Api:
    def __init__(self):
        self.paths = []

    def items(self, path):
        base = path.split("?", 1)[0]
        self.paths.append(("list", base))
        if base.endswith("/replicasets"):
            return [{"metadata": {"uid": "rs", "name": "web-r", "ownerReferences": [
                {"controller": True, "kind": "Deployment", "name": "web", "uid": "dep"}]}}]
        if base.endswith("/jobs"):
            return []
        if base.endswith("/pods"):
            return [{"metadata": {"name": "web-0", "uid": "pod", "ownerReferences": [
                {"controller": True, "kind": "ReplicaSet", "name": "web-r", "uid": "rs"}]},
                "spec": {"nodeName": "worker-a", "volumes": [
                    {"name": "data", "persistentVolumeClaim": {"claimName": "data"}},
                    {"name": "logs", "persistentVolumeClaim": {"claimName": "logs"}},
                    {"name": "extra", "persistentVolumeClaim": {"claimName": "extra"}},
                ], "containers": [{"name": "app", "volumeMounts": [
                    {"name": "data", "mountPath": "/var/lib/data"},
                    {"name": "logs", "mountPath": "/var/log/app"},
                    {"name": "extra", "mountPath": "/var/extra"},
                ]}]}}]
        if base.endswith("/persistentvolumeclaims"):
            def pvc(name):
                return {"metadata": {"name": name, "uid": "uid-" + name, "labels": {}, "annotations": {}},
                        "spec": {"volumeName": "pv-" + name, "storageClassName": "standard", "volumeMode": "Filesystem",
                                 "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}},
                        "status": {"phase": "Bound", "capacity": {"storage": "1Gi"}}}
            return [pvc("data"), pvc("extra"), pvc("logs")]
        if base.endswith("/storageclasses"):
            return [
                {"metadata": {"name": "fast"}, "provisioner": "fast.example", "volumeBindingMode": "WaitForFirstConsumer",
                 "parameters": {"secret": "super-secret-value"}},
                {"metadata": {"name": "standard", "annotations": {"storageclass.kubernetes.io/is-default-class": "true"}},
                 "provisioner": "disk.example"},
            ]
        raise AssertionError(base)

    def get(self, path):
        self.paths.append(("get", path))
        if "/storageclasses/" in path:
            raise AssertionError(path)
        uid = path.rsplit("/", 1)[-1].replace("pv-", "uid-")
        return {"spec": {"claimRef": {"uid": uid}, "csi": {"driver": "test.csi"}, "persistentVolumeReclaimPolicy": "Delete"}}


class HandlerTests(unittest.TestCase):
    def test_inventory_matches_dynamic_provisioner_to_driver(self):
        class Volumes(Api):
            def get(self, path):
                pv = super().get(path)
                pv["spec"]["storageClassName"] = "ordinary"
                driver = {"pv-data": "test.csi", "pv-extra": "different.csi"}.get(path.rsplit("/", 1)[-1])
                if driver:
                    pv["metadata"] = {"annotations": {"pv.kubernetes.io/provisioned-by": driver}}
                return pv

        claims = inventory(Volumes(), ["shop"])["claims"]
        self.assertEqual({c["name"]: c["dynamicCSI"] for c in claims},
                         {"data": True, "extra": False, "logs": False})

    def test_live_preview_endpoint_reads_classes_and_does_not_write(self):
        api = Api()
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        handler = make_handler(False, api, ["shop"], Path(state.name))
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_address[1]}"
            with urllib.request.urlopen(base + "/api/storageclasses", timeout=5) as response:
                listed = json.load(response)
            self.assertEqual(listed["mode"], "cluster")
            self.assertNotIn("super-secret-value", json.dumps(listed))
            body = json.dumps({"targetStorageClass": "fast", "uids": ["uid-data", "uid-logs"]}).encode()
            request = urllib.request.Request(base + "/api/migration-plan", data=body, method="POST",
                                              headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=5) as response:
                plan = json.load(response)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertEqual(plan["kind"], "MigrationPlanPreview")
        self.assertFalse(plan["writes"])
        self.assertIsNone(plan["progress"])
        self.assertEqual([row["name"] for row in plan["claims"]], ["data", "logs"])
        self.assertIn("unselected claims extra", json.dumps(plan))
        self.assertIn("app /var/lib/data", json.dumps(plan["claims"][0]["consumers"]))
        self.assertTrue(any(kind == "list" and path.endswith("/storageclasses") for kind, path in api.paths))
        self.assertFalse(any("/storageclasses/" in path for _, path in api.paths))
        self.assertFalse(any(path.endswith("/persistentvolumeclaims") and kind != "list" for kind, path in api.paths))
        # The same read model feeds the pure preview used by the endpoint.
        direct = migration_preview(inventory(api, ["shop"]), storage_classes(api), ["uid-data"], "fast")
        self.assertEqual(direct["claims"][0]["consumers"][0]["chain"][-1], "Deployment/web")
