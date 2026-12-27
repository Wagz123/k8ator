"""Controller discovery tests using only a fake Kubernetes API and a loopback server."""
import json
import os
import threading
import unittest
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from k8ator import __main__ as server, controller, discovery, inventory
from k8ator.schedule import ConfigMapScheduleStore, ScheduleError


ACCOUNT = "system:serviceaccount:control:k8ator-controller"
HEADER = "X-K8ator-Namespace-Uid"
NS_LIST = "/api/v1/namespaces"
PVC_LIST = "/api/v1/persistentvolumeclaims"


def config(mode="quickstart"):
    return {"K8ATOR_CONTROLLER": "scoped", "K8ATOR_DISCOVERY": mode, "K8ATOR_NAMESPACES": "",
            "K8ATOR_SCHEDULE_NAMESPACE": "", "K8ATOR_EXECUTOR": ACCOUNT, "K8ATOR_CUTOVER_IMAGE": "worker",
            **({"K8ATOR_RECONCILE": "1"} if mode == "quickstart" else {})}


def namespace(name, uid=None, phase="Active"):
    return {"kind": "Namespace", "metadata": {"name": name, "uid": uid or "uid-" + name},
            "status": {"phase": phase}}


def claim(ns, name="data"):
    return {"metadata": {"name": name, "namespace": ns, "uid": ns + "-" + name, "resourceVersion": "4",
                         "annotations": {"hidden": "sensitive"}, "labels": {"private": "sensitive"}},
            "spec": {"volumeName": "disk-" + ns, "accessModes": ["ReadWriteOnce"], "storageClassName": "fast",
                     "resources": {"requests": {"storage": "1Gi"}}},
            "status": {"phase": "Bound", "capacity": {"storage": "1Gi"}}}


class FakeCluster:
    proxied = False

    def __init__(self):
        self.names = {name: namespace(name) for name in ("control", "default", "shop", "empty")}
        self.claims = [claim("shop"), claim("default")]
        self.reads, self.reviews = [], []
        self.deny = None

    def kube(self, method, path, body, token):
        if method == "GET" and path.startswith(NS_LIST + "/"):
            self.reads.append(path)
            return self.names.get(path.rsplit("/", 1)[1], {"code": 404})
        if method == "POST" and path.endswith("/selfsubjectreviews"):
            return {"status": {"userInfo": {"username": ACCOUNT}}}
        if method == "POST" and path.endswith("/selfsubjectaccessreviews"):
            attr = body["spec"]["resourceAttributes"]
            self.reviews.append(attr)
            return {"status": {"allowed": attr["resource"] != self.deny}}
        raise AssertionError((method, path))

    def items(self, path):
        self.reads.append(path)
        if path == PVC_LIST:
            return list(self.claims)
        if path == NS_LIST:
            return list(self.names.values())
        if path == inventory.STORAGE_CLASSES:
            return [{"metadata": {"name": "fast"}, "provisioner": "example.test"}]
        if path.endswith(("/pods", "/replicasets", "/jobs")):
            if self.deny == path:
                raise HTTPError(path, 403, "denied", {}, None)
            return []
        raise AssertionError(path)

    def get(self, path):
        self.reads.append(path)
        if path.startswith("/api/v1/persistentvolumes/disk-"):
            ns = path.split("disk-", 1)[1]
            return {"metadata": {"uid": "disk-uid-" + ns}, "spec": {
                "claimRef": {"uid": ns + "-data"}, "storageClassName": "fast",
                "csi": {"driver": "example.test", "fsType": "ext4"}}}
        if "/configmaps?" in path:
            return {"items": []}
        raise AssertionError(path)

    def access(self):
        return controller.Access(inventory.namespaces(), "scoped", ACCOUNT, self.kube, lambda: "projected")


@contextmanager
def console(api, access, **callbacks):
    handler = server.make_handler(False, api, (), None, access=access, **callbacks)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as httpd:
        task = threading.Thread(target=httpd.serve_forever, args=(0.01,), daemon=True)
        task.start()

        def call(path, payload=None, uid=None, **extra):
            host = "127.0.0.1:" + str(httpd.server_port)
            headers = {"Host": host, "Origin": "http://" + host, "Content-Type": "application/json",
                       "X-K8ator-Request": "console", **extra}
            if uid is not None:
                headers[HEADER] = uid
            client = HTTPConnection(host, timeout=3)
            try:
                client.request("POST" if payload is not None else "GET", path,
                               None if payload is None else json.dumps(payload), headers)
                response = client.getresponse()
                return response.status, json.loads(response.read())
            finally:
                client.close()

        try:
            yield call
        finally:
            httpd.shutdown()
            task.join()


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.api = FakeCluster()
        env = patch.dict(os.environ, config(), clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_empty_discovery_never_inherits_controller_namespace(self):
        for mode in ("quickstart", "inventory"):
            with patch.dict(os.environ, config(mode), clear=True):
                self.assertEqual(inventory.namespaces(), [])
                self.assertEqual(self.api.access().scope, ())
                for key in ("K8ATOR_NAMESPACES", "K8ATOR_SCHEDULE_NAMESPACE"):
                    with patch.dict(os.environ):
                        del os.environ[key]
                        with self.assertRaises(ValueError):
                            self.api.access()
        for change in [{"K8ATOR_DISCOVERY": ""}, {"K8ATOR_DISCOVERY": "global"},
                       {"K8ATOR_CONTROLLER": "lab"}, {"K8ATOR_SCHEDULE_NAMESPACE": "shop"},
                       {"K8ATOR_NAMESPACES": "shop"}, {"K8ATOR_NAMESPACE_UIDS": "{}"},
                       {"K8ATOR_HANDOFF_QUEUE": "enabled"}, {"K8ATOR_DISCOVERY": "inventory"}]:
            with patch.dict(os.environ, change), self.assertRaises(ValueError):
                self.api.access()
        with self.assertRaises(ValueError):
            server.serve(SimpleNamespace(local=True))

    def test_legacy_and_local_modes_keep_their_existing_contract(self):
        with patch.dict(os.environ, {"K8ATOR_NAMESPACES": "shop"}, clear=True):
            access = self.api.access()
            self.assertIsNone(access.discovery)
            self.assertTrue(access.check()["ready"])
            self.assertEqual(self.api.reviews, list(controller.required_access(["shop"])))
            self.assertNotIn("discoveryMode", access.check())
            with self.assertRaises(ValueError):
                controller.Access([], "scoped", ACCOUNT, None, None)
            _, data, _ = server.get_route("/api/inventory", local=True, state=None, current=None)
            self.assertEqual(data, {"mode": "local", "claims": [], "namespaces": []})

    def test_inventory_only_has_no_extended_reads_or_actions(self):
        with patch.dict(os.environ, config("inventory"), clear=True):
            access = self.api.access()
            with console(self.api, access) as call:
                status, data = call("/api/inventory")
                self.assertEqual(status, 200)
                self.assertEqual(data["discoveryMode"], "inventory")
                self.assertEqual(data["writableNamespaces"], [])
                self.assertEqual(data["namespaceUids"], {})
                self.assertEqual(data["namespaces"], ["control", "default", "empty", "shop"])
                self.assertNotIn("sensitive", json.dumps(data))
                for row in data["claims"]:
                    self.assertTrue(row["readOnly"] and row["risk"] and row["readOnlyReason"])
                    self.assertTrue({"pv", "labels", "annotations", "consumers", "pods"}.isdisjoint(row))
                self.assertEqual(call("/api/activity"), (200, {"items": [], "unreadable": 0}))
                for path in ("prepare", "untracked", "handoff", "schedule/reconcile", "group-warm",
                             "cutover-eligibility", "manual-pv-stage", "migration-plan", "group-review"):
                    self.assertEqual(call("/api/" + path, {"namespace": "shop"}, "uid-shop")[0], 403)
            self.assertEqual(set(self.api.reads), {NS_LIST, PVC_LIST, inventory.STORAGE_CLASSES})
            self.assertEqual({(a["resource"], a["verb"]) for a in self.api.reviews},
                             {("namespaces", "list"), ("persistentvolumeclaims", "list"),
                              ("storageclasses", "get"), ("storageclasses", "list")})

    def test_protected_namespaces_and_terminating_rows_are_minimal(self):
        names = set(discovery.PROTECTED) | {prefix + "agent" for prefix in discovery.PREFIXES} | {"control"}
        self.api.names = {name: namespace(name) for name in names}
        self.api.names["deleting"] = namespace("deleting", phase="Terminating")
        self.api.names["gone"] = namespace("gone")
        self.api.names["gone"]["metadata"]["deletionTimestamp"] = "now"
        self.api.claims = [claim(name) for name in self.api.names] + [claim("missing")]
        access = self.api.access()
        data = inventory.cluster_inventory(self.api, access)
        self.assertEqual(data["writableNamespaces"], [])
        self.assertEqual(len(data["claims"]), len(self.api.claims))
        self.assertEqual(self.api.reads, [PVC_LIST, NS_LIST])
        for row in data["claims"]:
            self.assertFalse(access.live(row["ns"], "uid-" + row["ns"]))
            self.assertTrue(row["readOnly"])
            self.assertNotIn("pv", row)

    def test_refresh_tracks_future_namespaces_and_new_claims(self):
        access = self.api.access()
        with console(self.api, access) as call:
            first = call("/api/inventory")[1]
            self.assertEqual(first["writableNamespaces"], ["empty", "shop"])
            self.assertEqual(first["namespaceUids"], {"shop": "uid-shop", "empty": "uid-empty"})
            self.assertIn("/api/v1/persistentvolumes/disk-shop", self.api.reads)
            self.assertFalse(any("disk-default" in p or "/namespaces/default" in p for p in self.api.reads))
            self.api.names["future"] = namespace("future")
            self.assertIn("future", call("/api/inventory")[1]["namespaces"])
            self.api.claims.append(claim("future"))
            data = call("/api/inventory")[1]
            self.assertEqual(call("/api/controller")[1]["writableNamespaces"], ["empty", "future", "shop"])
            row = next(row for row in data["claims"] if row["ns"] == "future")
            self.assertEqual((row["pv"], row["namespaceUid"]), ("disk-future", "uid-future"))
            self.assertNotIn("readOnly", row)
            self.assertIn("consumers", row)
            del self.api.names["future"]
            self.assertNotIn("future", call("/api/inventory")[1]["writableNamespaces"])

    def test_access_denials_fail_closed_and_do_not_expose_details(self):
        self.api.deny = "pods"
        access = self.api.access()
        self.assertFalse(access.check()["ready"])
        self.assertEqual(server._background_namespaces(access, self.api, []), {})
        with console(self.api, access) as call:
            self.assertEqual(call("/readyz")[0], 503)
            self.assertEqual(call("/api/group-warm", {"namespace": "shop"}, "uid-shop")[0], 503)
            self.assertEqual(call("/api/inventory")[1]["writableNamespaces"], [])
        self.api.deny = "/api/v1/namespaces/shop/pods"
        data = inventory.cluster_inventory(self.api, self.api.access())
        self.assertNotIn("shop", data["writableNamespaces"])
        self.assertTrue(all(row["readOnly"] for row in data["claims"]))

    def test_access_work_is_constant_and_probes_do_not_wait_for_the_api(self):
        self.api.names.update((str(i), namespace(str(i))) for i in range(4000))
        access = self.api.access()
        gate, entered = threading.Event(), threading.Event()

        def blocked(*args):
            entered.set()
            gate.wait(3)
            return self.api.kube(*args)

        access.kube = blocked
        try:
            self.assertFalse(access.probe()["ready"])
            self.assertTrue(entered.wait(1))
            self.assertFalse(access.probe()["ready"])
        finally:
            gate.set()
        self.assertTrue(access.check()["ready"])
        with console(self.api, access) as call:
            self.assertEqual(call("/readyz")[0], 200)
            self.assertEqual(len(call("/api/controller")[1]["writableNamespaces"]), 4002)
        self.assertLess(len(self.api.reviews), 100)
        self.assertFalse(any("namespace" in attr for attr in self.api.reviews))
        self.assertEqual(self.api.reads, [NS_LIST])

    def test_recreated_namespaces_require_a_new_selection_and_origin_checks(self):
        access = self.api.access()
        schedule = Mock(return_value=(200, {"accepted": True}))
        body = {"namespace": "shop", "runId": "demo"}
        path = "/api/group-warm"
        with console(self.api, access, schedule=schedule) as call:
            uid = call("/api/inventory")[1]["namespaceUids"]["shop"]
            self.assertEqual(call(path, body)[0], 403)
            self.assertEqual(call(path, body, uid, Origin="http://elsewhere")[0], 403)
            self.assertEqual(call(path, body, uid, Authorization="Bearer unexpected")[0], 403)
            self.assertEqual(call(path, {"namespace": "default"}, "uid-default")[0], 403)
            self.assertEqual(call(path, {**body, "namespaceUid": "earlier"}, uid)[0], 403)
            self.assertEqual(call(path, {**body, "members": [{"namespace": "default"}]}, uid)[0], 403)
            self.assertEqual(call("/api/schedule", {**body, "request": {"namespace": "default"}}, uid)[0], 403)
            self.api.names["shop"] = namespace("shop", "uid-replaced")
            for operation in ("group-warm", "group-control", "group-readback", "prepare", "manual-pv-stage",
                              "cutover", "cutover-resume", "schedule/reconcile", "schedule/cancel", "group-review"):
                self.assertEqual(call("/api/" + operation, body, uid)[0], 409, operation)
            self.assertEqual(call("/api/group-status?namespace=shop&runId=demo", uid=uid)[0], 403)
            self.assertEqual(call("/api/group-status?namespace=shop&executorNamespace=control&runId=demo",
                                  uid="uid-replaced")[0], 403)
            schedule.assert_not_called()
            fresh = call("/api/inventory")[1]["namespaceUids"]["shop"]
            self.assertEqual(fresh, "uid-replaced")
            self.assertEqual(call(path, body, fresh), (200, {"accepted": True}))
            schedule.assert_called_once()

    def test_preview_only_accepts_current_writable_claim_uids(self):
        self.api.names["second"] = namespace("second")
        self.api.claims.append(claim("second"))
        with console(self.api, self.api.access()) as call:
            body = {"uids": ["shop-data"], "targetStorageClass": "fast"}
            path = "/api/migration-plan"
            for extra in [{"uids": ["default-data"]}, {"uids": ["shop-data", "default-data"]},
                          {"uids": ["shop-data", "second-data"]}, {"uids": ["unknown"]},
                          {"destination": {"kind": "persistentVolumeClaim", "namespace": "default", "name": "data"}},
                          {"destination": {"kind": "persistentVolumeClaim", "namespace": "shop", "name": "data",
                                           "uid": "default-data"}}]:
                self.assertEqual(call(path, {**body, **extra})[0], 403)
            status, preview = call(path, body)
            self.assertEqual(status, 200)
            self.assertFalse(preview["writes"])
            self.assertNotIn("default-data", json.dumps(preview))
            self.api.claims[0]["metadata"]["uid"] = "another-claim"
            self.assertEqual(call(path, body)[0], 403)

    def test_approval_rechecks_claim_uid_before_any_patch(self):
        access = self.api.access()
        body = {"namespace": "shop", "action": "approve", "rows": [{"name": "data", "uid": "shop-data"}]}
        with console(self.api, access) as call, patch.object(server, "_caller_kube") as kube:
            kube.return_value = claim("shop")
            kube.return_value["metadata"]["uid"] = "different"
            self.assertEqual(call("/api/prepare", body, "uid-shop")[0], 409)
            self.assertEqual([entry.args[0] for entry in kube.call_args_list], ["GET"])
            kube.reset_mock()
            self.api.claims[0]["metadata"]["uid"] = "different"
            self.assertEqual(call("/api/prepare", body, "uid-shop")[0], 409)
            kube.assert_not_called()

    def test_guard_covers_cluster_writes_and_fixed_namespace_during_operation(self):
        access = self.api.access()
        path = "/api/v1/namespaces/shop/configmaps"
        with discovery.operation(access, "shop", "uid-shop"):
            self.assertTrue(discovery.permitted("POST", path))
            self.assertTrue(discovery.permitted("PATCH", "/api/v1/persistentvolumes/disk"))
            self.assertFalse(discovery.permitted("GET", "/api/v1/namespaces/control/configmaps"))
            self.assertFalse(discovery.permitted("POST", "/apis/batch/v1/namespaces/kube-system/jobs"))
            self.assertTrue(discovery.matches_operation({"namespace": "shop", "namespaceUid": "uid-shop"}))
            self.assertFalse(discovery.matches_operation({"namespace": "shop", "namespaceUid": "old"}))
            self.api.names["shop"] = namespace("shop", "replacement")
            self.assertEqual(server._caller_kube("PUT", path, {}, "projected")["code"], 403)
            self.assertFalse(discovery.permitted("POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles"))
        self.assertIsNone(discovery.operation_uid("shop"))

    def test_scheduler_activity_and_pool_follow_new_workloads_only(self):
        access = self.api.access()
        with console(self.api, access) as call:
            self.assertEqual(call("/api/activity")[0], 200)
            self.assertFalse(any("/default/" in path or "/empty/" in path for path in self.api.reads))
            self.api.names["later"] = namespace("later")
            self.api.claims.append(claim("later"))
            self.assertEqual(call("/api/activity")[0], 200)
            self.assertTrue(any("/later/configmaps?" in path for path in self.api.reads))
        watched, publish = server._pool_pass(access, self.api)
        self.assertEqual(watched, {"shop": "uid-shop", "later": "uid-later"})
        with self.assertRaises(ValueError):
            publish("/api/v1/namespaces/default/configmaps/plan", {})
        self.api.names["later"] = namespace("later", "replacement")
        with patch.object(server, "_pod_token", return_value="projected"):
            self.assertEqual(publish("/api/v1/namespaces/later/configmaps/plan", {})["code"], 403)
        with patch.object(server, "_reconcile_delegated") as reconcile:
            server._reconcile_namespace(access, self.api, "later", "uid-later", None)
            server._reconcile_namespace(access, self.api, "default", "uid-default", None)
            reconcile.assert_not_called()
            server._reconcile_namespace(access, self.api, "shop", "uid-shop", None)
            reconcile.assert_called_once_with("shop")
        self.api.claims.clear()
        self.assertEqual(access.discovery.workloads(self.api), {"shop": "uid-shop"})

    def test_dynamic_scheduler_ignores_delegations_for_another_namespace_identity(self):
        def record(uid):
            return {"namespace": "shop", "plan": {"namespace": "shop"},
                    "delegation": {"namespace": "shop", "namespaceUid": uid}}

        def item(data):
            return {"metadata": {"resourceVersion": "1"}, "data": {"schedule": json.dumps(data)}}

        kube = Mock(return_value={"items": [item(record("old")), item(record("current")),
                                           item({**record("current"), "plan": {"namespace": "default"}})]})
        store = ConfigMapScheduleStore(kube, "projected", namespace_uid="current")
        self.assertEqual([r["record"] for r in store.list_namespace("shop")], [record("current")])
        kube.return_value = item(record("old"))
        with self.assertRaises(ScheduleError):
            store.get("shop", "demo")

    def test_dynamic_scheduler_starts_even_with_no_namespaces_at_install(self):
        self.api.metadata = Mock()
        for mode in ("quickstart", "inventory"):
            with (patch.dict(os.environ, config(mode), clear=True), patch.object(server, "Cluster", return_value=self.api),
                  patch.object(server, "ThreadingHTTPServer"), patch.object(server, "make_handler"),
                  patch.object(controller.Access, "probe", return_value={"ready": False}),
                  patch("threading.Thread") as start, patch("builtins.print")):
                server.serve(SimpleNamespace(port=8080, local=False, state=None))
                names = {call.kwargs["name"] for call in start.call_args_list}
                expected = {"k8ator-schedule", "k8ator-copy-pool"} if mode == "quickstart" else set()
                self.assertEqual(names, expected)
