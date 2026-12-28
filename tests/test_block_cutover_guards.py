import io
import json
import unittest
from urllib.error import HTTPError

from k8ator.block_cutover import (
    Api, CutoverError, Engine, KubectlApi, completion_blockers, delete_options, eligibility_blockers,
    helper_pod, helper_pod_name, lock_config_name, next_action, pre_delete_guard, record_config_name,
    render_bundle,
)
from tests.test_block_cutover import pvc, pv, request, world


def _request():
    req = request(image="k8ator:test", run_id="run1")
    req["source_pv"] = "pv-iscsi"
    req["destination_pv"] = "pv-nvme"
    return req


class MemoryApi:
    def __init__(self):
        self.objects = {}
        self.logs = {}
        self.deletes = []
        self.conflict = False
        self.on_delete = None
        self.after_delete = None
        self.fail_creates = False
        self._seq = 100

    def _bump(self):
        self._seq += 1
        return str(self._seq)

    def put(self, path, obj):
        stored = json.loads(json.dumps(obj))
        stored.setdefault("metadata", {})
        stored["metadata"].setdefault("uid", path.rstrip("/").split("/")[-1])
        stored["metadata"].setdefault("resourceVersion", "10")
        stored["metadata"].setdefault("name", path.rstrip("/").split("/")[-1])
        self.objects[path] = stored
        return stored

    def get(self, path):
        path = path.split("?", 1)[0]
        if path.endswith("/log"):
            pod_path = path[:-4]
            if pod_path not in self.objects:
                raise CutoverError([f"GET {path} returned HTTP 404: NotFound"])
            return {"log": self.logs.get(pod_path, "")}
        last = path.rstrip("/").split("/")[-1]
        collections = {
            "pods", "configmaps", "persistentvolumeclaims", "persistentvolumes", "deployments",
            "replicasets", "statefulsets", "daemonsets", "jobs", "cronjobs", "horizontalpodautoscalers",
            "volumeattachments",
        }
        if last in collections:
            prefix = path.rstrip("/") + "/"
            items = [json.loads(json.dumps(obj)) for key, obj in sorted(self.objects.items())
                     if key.startswith(prefix) and "/" not in key[len(prefix):]]
            return {"items": items}
        if path not in self.objects:
            raise CutoverError([f"GET {path} returned HTTP 404: NotFound"])
        return json.loads(json.dumps(self.objects[path]))

    def create(self, path, body):
        if self.fail_creates:
            raise CutoverError([f"POST {path} returned HTTP 500: injected"])
        name = body["metadata"]["name"]
        dest = path.rstrip("/") + "/" + name
        if dest in self.objects:
            raise CutoverError([f"POST {path} returned HTTP 409: AlreadyExists"])
        stored = json.loads(json.dumps(body))
        stored["metadata"]["uid"] = f"uid-{self._bump()}"
        stored["metadata"]["resourceVersion"] = self._bump()
        self.objects[dest] = stored
        return json.loads(json.dumps(stored))

    def replace(self, path, body):
        if path not in self.objects:
            raise CutoverError([f"PUT {path} returned HTTP 404: NotFound"])
        current = self.objects[path]
        if str(body.get("metadata", {}).get("resourceVersion")) != str(current["metadata"]["resourceVersion"]):
            raise CutoverError([f"PUT {path} returned HTTP 409: Conflict"])
        stored = json.loads(json.dumps(body))
        stored["metadata"]["uid"] = current["metadata"]["uid"]
        stored["metadata"]["resourceVersion"] = self._bump()
        self.objects[path] = stored
        return json.loads(json.dumps(stored))

    def delete(self, path, body):
        self.deletes.append((path, json.loads(json.dumps(body)) if body is not None else None))
        if not body or "preconditions" not in (body or {}):
            raise CutoverError(["DELETE lacked DeleteOptions preconditions"])
        if self.on_delete:
            self.on_delete(path, body)
        if path not in self.objects:
            raise CutoverError([f"DELETE {path} returned HTTP 404: NotFound"])
        obj = self.objects[path]
        pre = body["preconditions"]
        if self.conflict or pre.get("uid") != obj["metadata"]["uid"] or str(pre.get("resourceVersion")) != str(obj["metadata"]["resourceVersion"]):
            raise CutoverError([f"DELETE {path} returned HTTP 409: Conflict"])
        del self.objects[path]
        if self.after_delete:
            self.after_delete(path)
        return {}


def seed_pair(api):
    api.put("/api/v1/namespaces/lab/persistentvolumeclaims/data", pvc("data", "src-pvc", "pv-iscsi", "example-storage-iscsi"))
    api.put("/api/v1/namespaces/lab/persistentvolumeclaims/data-nvme", pvc("data-nvme", "dst-pvc", "pv-nvme", "example-storage-nvme"))
    api.put("/api/v1/persistentvolumes/pv-iscsi", pv("pv-iscsi", "src-pv", "src-pvc", "data", "handle-iscsi", "example-storage-iscsi"))
    api.put("/api/v1/persistentvolumes/pv-nvme", pv("pv-nvme", "dst-pv", "dst-pvc", "data-nvme", "handle-nvme", "example-storage-nvme"))


def engine(api, **overrides):
    req = _request()
    req.update(overrides)
    return Engine(api, req, sleep=lambda _seconds: None, detach_wait=0)


class GuardTests(unittest.TestCase):
    def test_helper_source_is_readonly_and_has_no_credentials(self):
        helper = helper_pod("lab", "run1", "data", "data-nvme", "k8ator:test", 6)
        volumes = {item["name"]: item["persistentVolumeClaim"] for item in helper["spec"]["volumes"]}
        self.assertTrue(volumes["source"]["readOnly"])
        self.assertNotIn("readOnly", volumes["destination"])
        self.assertEqual([item["devicePath"] for item in helper["spec"]["containers"][0]["volumeDevices"]], ["/dev/source", "/dev/dest"])
        self.assertFalse(helper["spec"]["automountServiceAccountToken"])
        self.assertNotIn("serviceAccountName", helper["spec"])
        security = helper["spec"]["containers"][0]["securityContext"]
        self.assertEqual(security["capabilities"], {"drop": ["ALL"]})
        self.assertFalse(security["allowPrivilegeEscalation"])
        self.assertNotIn("privileged", security)
        self.assertEqual(helper["metadata"]["name"], helper_pod_name("lab", "run1"))

    def test_rendered_rbac_can_read_controllers_but_not_delete_attachments(self):
        req = _request()
        bundle = render_bundle(req)
        role = next(item for item in bundle if item["kind"] == "Role")
        cluster = next(item for item in bundle if item["kind"] == "ClusterRole")
        encoded = json.dumps(bundle)
        self.assertIn("statefulsets", encoded)
        self.assertIn("cronjobs", encoded)
        self.assertIn("horizontalpodautoscalers", encoded)
        self.assertIn(record_config_name("lab", "run1"), encoded)
        self.assertIn(lock_config_name("src-pv"), encoded)
        self.assertIn(lock_config_name("dst-pv"), encoded)
        self.assertNotIn('"delete"', json.dumps(cluster))
        attachment_rule = cluster["rules"][1]
        self.assertEqual(attachment_rule["resources"], ["volumeattachments"])
        self.assertNotIn("delete", attachment_rule["verbs"])
        pod_delete = next(rule for rule in role["rules"] if rule["resources"] == ["pods"] and "delete" in rule["verbs"])
        self.assertEqual(pod_delete["resourceNames"], [helper_pod_name("lab", "run1")])

    def test_quiesced_controllers_and_autoscalers_stay_ineligible(self):
        # The StatefulSet generates data-db-0. Its bare template name alone
        # does not refer to the separate PVC mounted by the Deployment.
        claims = ["data", "data-nvme", "data-db-0"]
        deployment = {"kind": "Deployment", "metadata": {"name": "db"}, "spec": {"replicas": 0, "template": {"spec": {"volumes": [{"persistentVolumeClaim": {"claimName": "data"}}]}}}}
        stateful = {"kind": "StatefulSet", "metadata": {"name": "db"}, "spec": {"replicas": 0, "volumeClaimTemplates": [{"metadata": {"name": "data"}}]}}
        job = {"kind": "Job", "metadata": {"name": "batch"}, "spec": {"template": {"spec": {"volumes": [{"persistentVolumeClaim": {"claimName": "data-nvme"}}]}}}}
        cron = {"kind": "CronJob", "metadata": {"name": "nightly"}, "spec": {"jobTemplate": {"spec": {"template": {"spec": {"volumes": [{"persistentVolumeClaim": {"claimName": "data"}}]}}}}}}
        scaler = {"kind": "HorizontalPodAutoscaler", "metadata": {"name": "db-hpa"}, "spec": {"scaleTargetRef": {"kind": "Deployment", "name": "db"}}}
        reasons = eligibility_blockers(claims, [deployment, stateful, job, cron, scaler])
        self.assertTrue(any("Deployment/db" in reason for reason in reasons))
        self.assertTrue(any("StatefulSet/db" in reason for reason in reasons))
        self.assertTrue(any("Job/batch" in reason for reason in reasons))
        self.assertTrue(any("CronJob/nightly" in reason for reason in reasons))
        self.assertTrue(any("HorizontalPodAutoscaler/db-hpa" in reason for reason in reasons))

    def test_pre_delete_guard_rejects_drift_attachment_and_reservation_changes(self):
        state = world()
        req = _request()
        req["source_driver"] = "csi.example.test"
        req["destination_driver"] = "csi.example.test"
        self.assertEqual(pre_delete_guard(state["source_pv"], state["destination_pv"], req, [], [], [], {"source": "src-pvc", "destination": "dst-pvc"}), [])
        attached = pre_delete_guard(state["source_pv"], state["destination_pv"], req, [], [], [{"pv": "pv-iscsi"}], {"source": "src-pvc", "destination": "dst-pvc"})
        self.assertTrue(any("attached" in reason for reason in attached))
        changed = json.loads(json.dumps(state["destination_pv"]))
        changed["spec"]["csi"]["driver"] = "other.example.test"
        self.assertTrue(any("CSI identity" in reason for reason in pre_delete_guard(state["source_pv"], changed, req, [], [], [], {"source": "src-pvc", "destination": "dst-pvc"})))
        cleared = json.loads(json.dumps(state["destination_pv"]))
        cleared["spec"]["claimRef"] = {}
        self.assertTrue(any("cleared" in reason for reason in pre_delete_guard(state["source_pv"], cleared, req, [], [], [], {"source": "src-pvc", "destination": "dst-pvc"})))
        foreign = json.loads(json.dumps(state["destination_pv"]))
        foreign["spec"]["claimRef"]["uid"] = "someone-else"
        self.assertTrue(any("someone-else" in reason for reason in pre_delete_guard(state["source_pv"], foreign, req, [], [], [], {"source": "src-pvc", "destination": "dst-pvc"})))
        consumer = {"metadata": {"name": "new-reader"}, "spec": {"volumes": [{"persistentVolumeClaim": {"claimName": "data"}}]}}
        self.assertTrue(any("new-reader" in reason for reason in pre_delete_guard(state["source_pv"], state["destination_pv"], req, [consumer], [], [], {"source": "src-pvc", "destination": "dst-pvc"})))

    def test_next_action_refuses_cleared_foreign_and_mismatched_identity(self):
        record = {"verified_sha256": "a" * 64, "rebuilt_uid": "new-pvc"}
        rebuilt = pvc("data", "new-pvc", "pv-nvme", "example-storage-nvme", phase="Pending")
        state = world(source=None, destination=None, rebuilt=rebuilt, record=record, source_phase="Released", dest_phase="Released")
        state["destination_pv"]["spec"]["claimRef"] = {}
        action, reasons = next_action(state, _request())
        self.assertEqual(action, "refuse")
        self.assertTrue(reasons)
        state["destination_pv"]["spec"]["claimRef"] = {"uid": "foreign", "name": "data", "namespace": "lab"}
        self.assertEqual(next_action(state, _request())[0], "refuse")
        state = world(record={"verified_sha256": "a" * 64})
        state["destination_pv"]["spec"]["csi"]["volumeHandle"] = "changed"
        self.assertEqual(next_action(state, _request())[0], "refuse")
        req = _request()
        req["destination_driver"] = "csi.example.test"
        state = world(record={"verified_sha256": "a" * 64})
        state["destination_pv"]["spec"]["csi"]["driver"] = "other.example.test"
        self.assertEqual(next_action(state, req)[0], "refuse")
        foreign = pvc("data", "incumbent", "pv-other", "example-storage-iscsi")
        self.assertEqual(next_action(world(source=foreign, record=record), _request())[0], "refuse")

    def test_completion_requires_the_recorded_volume(self):
        req = _request()
        req["source_driver"] = req["destination_driver"] = "csi.example.test"
        rebuilt = pvc("data", "new-pvc", "pv-nvme", "example-storage-nvme")
        state = world(source=None, destination=None, rebuilt=rebuilt, source_phase="Released")
        state["destination_pv"]["spec"]["claimRef"] = {"uid": "new-pvc", "name": "data", "namespace": "lab"}
        record = {"rebuilt_uid": "new-pvc"}
        self.assertEqual(completion_blockers(state["source_pv"], state["destination_pv"], rebuilt, req, record, [], [], []), [])
        rebuilt["spec"]["volumeName"] = "pv-other"
        self.assertTrue(completion_blockers(state["source_pv"], state["destination_pv"], rebuilt, req, record, [], [], []))


class EngineTests(unittest.TestCase):
    def test_delete_sends_uid_and_resource_version_once(self):
        api = MemoryApi()
        seed_pair(api)
        eng = engine(api)
        eng._delete_pvc("data", "src-pvc")
        eng._delete_pvc("data-nvme", "dst-pvc")
        self.assertEqual(len(api.deletes), 2)
        for path, body in api.deletes:
            self.assertEqual(set(body["preconditions"]), {"uid", "resourceVersion"})
            self.assertTrue(body["preconditions"]["uid"])
            self.assertEqual(body["preconditions"]["resourceVersion"], "10")
            self.assertNotIn(path, api.objects)

    def test_conflict_rereads_and_does_not_retry(self):
        api = MemoryApi()
        seed_pair(api)
        api.conflict = True
        eng = engine(api)
        with self.assertRaises(CutoverError) as caught:
            eng._delete_pvc("data", "src-pvc")
        self.assertEqual(len(api.deletes), 1)
        self.assertIn("not retrying", str(caught.exception))
        self.assertIn("/api/v1/namespaces/lab/persistentvolumeclaims/data", api.objects)
        self.assertEqual(api.objects["/api/v1/namespaces/lab/persistentvolumeclaims/data"]["metadata"]["uid"], "src-pvc")
        api.conflict = False
        api.on_delete = lambda path, body: api.objects[path]["metadata"].__setitem__("uid", "incumbent")
        with self.assertRaises(CutoverError) as caught:
            eng._delete_pvc("data-nvme", "dst-pvc")
        self.assertEqual(len(api.deletes), 2)
        self.assertIn("replaced", str(caught.exception))
        self.assertEqual(api.objects["/api/v1/namespaces/lab/persistentvolumeclaims/data-nvme"]["metadata"]["uid"], "incumbent")

    def test_new_incumbent_after_deletion_is_not_deleted(self):
        api = MemoryApi()
        seed_pair(api)
        def replace(path):
            incumbent = pvc("data", "incumbent", "pv-other", "example-storage-iscsi")
            api.put(path, incumbent)
        api.after_delete = replace
        eng = engine(api)
        with self.assertRaises(CutoverError) as caught:
            eng._delete_pvc("data", "src-pvc")
        self.assertIn("incumbent", str(caught.exception))
        self.assertEqual(len(api.deletes), 1)
        self.assertEqual(api.objects["/api/v1/namespaces/lab/persistentvolumeclaims/data"]["metadata"]["uid"], "incumbent")

    def test_foreign_helper_is_not_deleted(self):
        api = MemoryApi()
        seed_pair(api)
        eng = engine(api)
        eng.request["source_driver"] = eng.request["destination_driver"] = "csi.example.test"
        eng._ensure_locks()
        name = helper_pod_name("lab", "run1")
        path = f"/api/v1/namespaces/lab/pods/{name}"
        api.put(path, {"metadata": {"name": name, "namespace": "lab", "uid": "foreign-helper", "labels": {"k8ator.example/block-cutover-run": "run1"}},
                       "spec": {"volumes": [{"persistentVolumeClaim": {"claimName": "data"}}, {"persistentVolumeClaim": {"claimName": "data-nvme"}}]},
                       "status": {"phase": "Succeeded"}})
        observed = eng.observe()
        observed["record"] = {"helper_uid": "recorded-helper", "source_snapshot": observed["source_pvc"]}
        with self.assertRaises(CutoverError):
            eng._copy(observed)
        self.assertEqual(api.deletes, [])
        self.assertFalse(eng._is_pinned_helper(api.get(path), {"helper_uid": "recorded-helper", "helper_token": "not-the-pod"}))
        self.assertIn(path, api.objects)

    def test_overlapping_pv_lock_and_record_replacement(self):
        api = MemoryApi()
        seed_pair(api)
        first = engine(api, run_id="run-one")
        first._ensure_locks()
        second = engine(api, run_id="run-two")
        with self.assertRaises(CutoverError) as caught:
            second._ensure_locks()
        self.assertIn("already locked", str(caught.exception))
        swapped = engine(api, run_id="run-swap", source_pv_uid="dst-pv", destination_pv_uid="src-pv")
        with self.assertRaises(CutoverError):
            swapped._ensure_locks()
        first.save_record({"phase": "pinned", "source_driver": "csi.example.test", "destination_driver": "csi.example.test"})
        stored = api.objects[f"/api/v1/namespaces/lab/configmaps/{record_config_name('lab', 'run-one')}"]
        stored["metadata"]["uid"] = "replaced-record"
        with self.assertRaises(CutoverError) as caught:
            first.record()
        self.assertIn("replaced", str(caught.exception))
        other = engine(api, run_id="run-other", source_pv_uid="other-src", destination_pv_uid="other-dst")
        other._ensure_locks()
        self.assertIn(f"/api/v1/namespaces/lab/configmaps/{lock_config_name('other-src')}", api.objects)
        self.assertIn(f"/api/v1/namespaces/lab/configmaps/{record_config_name('lab', 'run-one')}", api.objects)

    def test_complete_rechecks_identity_and_releases_only_these_locks(self):
        api = MemoryApi()
        rebuilt = pvc("data", "new-pvc", "pv-nvme", "example-storage-nvme")
        api.put("/api/v1/namespaces/lab/persistentvolumeclaims/data", rebuilt)
        api.put("/api/v1/persistentvolumes/pv-iscsi", pv("pv-iscsi", "src-pv", "src-pvc", "data", "handle-iscsi", "example-storage-iscsi", phase="Released"))
        dest = pv("pv-nvme", "dst-pv", "new-pvc", "data", "handle-nvme", "example-storage-nvme")
        api.put("/api/v1/persistentvolumes/pv-nvme", dest)
        record = {
            "verified_sha256": "a" * 64, "bytes": 64, "rebuilt_uid": "new-pvc", "phase": "copied",
            "record_uid": "record-uid",
            "source_driver": "csi.example.test", "destination_driver": "csi.example.test",
            "source_uid": "src-pvc", "destination_uid": "dst-pvc",
            "source_pv_uid": "src-pv", "destination_pv_uid": "dst-pv",
            "source_handle": "handle-iscsi", "destination_handle": "handle-nvme",
        }
        api.put(
            f"/api/v1/namespaces/lab/configmaps/{record_config_name('lab', 'run1')}",
            {"metadata": {"name": record_config_name("lab", "run1"), "namespace": "lab", "uid": "record-uid", "resourceVersion": "4"},
             "data": {"record": json.dumps(record)}},
        )
        eng = engine(api)
        result = eng.execute()
        self.assertEqual(result["action"], "complete")
        self.assertEqual(result["verified_sha256"], "a" * 64)
        self.assertNotIn(f"/api/v1/namespaces/lab/configmaps/{lock_config_name('src-pv')}", api.objects)
        self.assertNotIn(f"/api/v1/namespaces/lab/configmaps/{lock_config_name('dst-pv')}", api.objects)
        self.assertIn(f"/api/v1/namespaces/lab/configmaps/{record_config_name('lab', 'run1')}", api.objects)
        self.assertNotIn("/api/v1/namespaces/lab/persistentvolumeclaims/data", [path for path, _body in api.deletes])

    def test_native_delete_sends_preconditions_and_stops_on_409(self):
        captured = {}

        class Response:
            def __init__(self, payload):
                self.payload = payload
            def read(self):
                return self.payload
            def __enter__(self):
                return self
            def __exit__(self, *_args):
                return False

        def opener(http_request):
            captured["method"] = http_request.get_method()
            captured["data"] = json.loads(http_request.data.decode())
            if captured["data"]["preconditions"]["uid"] == "stale":
                raise HTTPError(http_request.full_url, 409, "Conflict", hdrs=None, fp=io.BytesIO(b"{\"message\":\"conflict\"}"))
            return Response(b"{}")

        api = Api("https://kubernetes.default.svc", opener)
        self.assertEqual(api.delete("/api/v1/namespaces/lab/persistentvolumeclaims/data", delete_options("uid-1", "15")), {})
        self.assertEqual(captured["method"], "DELETE")
        self.assertEqual(captured["data"]["preconditions"], {"uid": "uid-1", "resourceVersion": "15"})
        with self.assertRaises(CutoverError) as caught:
            api.delete("/api/v1/namespaces/lab/persistentvolumeclaims/data", delete_options("stale", "15"))
        self.assertIn("HTTP 409", str(caught.exception))
        with self.assertRaises(CutoverError):
            api.delete("/api/v1/namespaces/lab/persistentvolumeclaims/data", None)

    def test_host_execute_and_host_delete_are_disabled(self):
        with self.assertRaises(CutoverError) as caught:
            KubectlApi("sample-context").delete("/api/v1/namespaces/lab/persistentvolumeclaims/data", delete_options("uid", "1"))
        self.assertIn("disabled", str(caught.exception))
        import k8ator.block_cutover as mod
        original = mod.in_cluster_execution
        mod.in_cluster_execution = lambda: False
        try:
            with self.assertRaises(CutoverError) as caught:
                mod.main(["execute", "--namespace", "lab", "--source", "data", "--destination", "data-nvme",
                          "--source-uid", "src-pvc", "--destination-uid", "dst-pvc", "--source-pv", "pv-iscsi",
                          "--destination-pv", "pv-nvme", "--source-pv-uid", "src-pv", "--destination-pv-uid", "dst-pv",
                          "--source-handle", "handle-iscsi", "--destination-handle", "handle-nvme", "--run-id", "run1",
                          "--confirm-overwrite-destination"])
        finally:
            mod.in_cluster_execution = original
        self.assertIn("rendered Job", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
