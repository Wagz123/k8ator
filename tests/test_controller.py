import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from k8ator import controller as c
from k8ator.cutover_api import _live_claim, CutoverAdmissionError
from k8ator.group_cutover import plan_config_name
from k8ator.inventory import inventory

ACCOUNT = "system:serviceaccount:control:k8ator-controller"


class ControllerTests(unittest.TestCase):
    def test_no_ambient_or_foreign_console_writes(self):
        h = {"Host": "127.0.0.1:18082", "Origin": "http://127.0.0.1:18082",
             "X-K8ator-Request": "console", "Content-Type": "application/json; charset=utf-8"}
        self.assertTrue(c.local_request(h, True))
        self.assertTrue(c.local_request({"Host": "localhost"}))
        for key, value in [("Host", "other"), ("Origin", "http://localhost:18082"), ("Origin", "null"),
                           ("X-K8ator-Request", ""), ("Content-Type", "text/plain"), ("Sec-Fetch-Site", "cross-site"),
                           ("Forwarded", "for=proxy"), ("Authorization", "Bearer unexpected")]:
            self.assertFalse(c.local_request({**h, key: value}, True))
        for key in h:
            self.assertFalse(c.local_request({k: v for k, v in h.items() if k != key}, True))

    def test_scope_including_scheduled_request_and_executor(self):
        scope = ("app", "data")
        body = {"namespace": "app", "request": {"namespace": "app"}}
        self.assertTrue(c.in_scope("/api/schedule", scope, body))
        for ns in ["data", "", "kube-system"]:
            body["request"]["namespace"] = ns
            self.assertFalse(c.in_scope("/api/schedule", scope, body))
        self.assertFalse(c.in_scope("/api/new", scope, body))
        self.assertFalse(c.in_scope("/api/prepare", scope, {"namespace": "system"}))
        for query in ["namespace=app&namespace=data", "namespace=app&executorNamespace=system", ""]:
            self.assertFalse(c.in_scope("/api/group-status", scope, query=query))
        self.assertTrue(c.in_scope("/api/group-status", scope, query="namespace=app&executorNamespace=data"))
        for invalid in [[], ["control"], ["default"], ["kube-system"]]:
            with self.assertRaises(ValueError):
                c.Access(invalid, "scoped", ACCOUNT, None, None)

    def test_identity_and_access_are_checked_once_concurrently(self):
        calls = []
        def review(method, path, body, token):
            self.assertEqual((method, token), ("POST", "projected"))
            calls.append(body)
            return {"status": {"userInfo": {"username": ACCOUNT}, "allowed": True}}
        access = c.Access(["app"], "scoped", ACCOUNT, review, lambda: "projected")
        with ThreadPoolExecutor(6) as pool:
            results = list(pool.map(lambda _: access.check(), range(12)))
        self.assertTrue(all(s["ready"] for s in results))
        self.assertEqual(len(calls), 1 + len(list(c.required_access(["app"]))))
        self.assertNotIn("projected", json.dumps(results))
        self.assertIn({"group": "", "namespace": "app", "resource": "pods", "subresource": "log",
                       "verb": "get"}, list(c.required_access(["app"])))

    def test_fails_closed_and_reports_permission_without_token(self):
        review = Mock(return_value={"status": {"userInfo": {"username": "wrong"}}})
        access = c.Access(["app"], "scoped", ACCOUNT, review, lambda: "projected")
        self.assertFalse(access.check()["ready"])
        self.assertEqual(review.call_count, 1)
        def deny(method, path, body, token):
            attr = body.get("spec", {}).get("resourceAttributes", {})
            return {"status": {"userInfo": {"username": ACCOUNT}, "allowed": attr.get("subresource") != "log"}}
        access.kube = deny
        access.expires = 0
        self.assertEqual(access.check()["problems"], ["app · get pods/log"])
        access.expires = 0
        access.kube = Mock(side_effect=OSError("projected"))
        self.assertNotIn("projected", str(access.check()))
        self.assertFalse(access.check()["ready"])

    def test_history_pages_validate_identity_and_redact(self):
        def page(url):
            if "continue=next" in url:
                return {"items": [{"data": {"journal": "invalid"}, "metadata": {}}]}
            if "%3Dtrue" in url:
                return {"items": []}
            record = {"namespace": "app", "runId": "run", "members": [{"sourceClaim": "original"}], "extra": "private"}
            return {"items": [{"metadata": {"name": plan_config_name("app", "run")},
                               "data": {"plan.json": json.dumps(record)}}], "metadata": {"continue": "next"}}
        api = Mock()
        api.get.side_effect = page
        history = c.activity(api, ["app"])
        self.assertEqual(history["unreadable"], 1)
        self.assertEqual(history["items"][0]["claims"], ["original"])
        self.assertNotIn("private", str(history))

    def test_run_state_never_a_candidate(self):
        obj = {"metadata": {"name": "state", "labels": {"app.kubernetes.io/name": "k8ator-run-state"}}, "spec": {}}
        api = Mock()
        api.items.side_effect = lambda path: [obj] if path.endswith("persistentvolumeclaims") else []
        self.assertEqual(inventory(api, ["app"])["claims"], [])
        api.get.assert_not_called()
        with self.assertRaisesRegex(CutoverAdmissionError, "recovery data"):
            _live_claim(Mock(return_value=obj), "token", "app", "state")

    def setUp(self):
        self.snapshot = {"classes": [{"name": "new"}], "inventory": {"claims": [
            {"name": n, "uid": n+"-id", "ns": "app", "pv": n+"-pv", "phase": "Bound",
             "mode": "Block", "accessModes": ["ReadWriteOnce"], "capacity": "2Gi"} for n in ("a", "b")]}}
        self.rows = [{"name": name, "uid": name+"-id", "storageClass": "new", "destination": name+"-new"}
                     for name in ["a", "b"]]

    def test_batch_rejects_stale_or_reused_targets_before_writes(self):
        for change in [{"uid": "stale"}, {"destination": "a-new"}, {"destination": "b"},
                       {"storageClass": "missing"}, {"storageClass": []}, {"volumeName": "wrong"}]:
            kube = Mock()
            with self.assertRaises(c.PreparationError):
                c.prepare(dict(namespace="app", action="provision", rows=[self.rows[0], {**self.rows[1], **change}]),
                          self.snapshot, kube, "token")
            kube.assert_not_called()

    def test_batch_matches_bound_shape_and_reports_partial_creation(self):
        def kube(method, path, obj, token):
            if method == "GET" and path.endswith("/resourcequotas"):
                return {"items": []}
            self.assertEqual(method, "POST")
            self.assertEqual(obj["spec"], {"volumeMode": "Block", "accessModes": ["ReadWriteOnce"],
                                           "storageClassName": "new", "resources": {"requests": {"storage": "2Gi"}}})
            if obj["metadata"]["name"] == "b-new":
                raise OSError()
            obj["metadata"]["uid"] = "created"
            return obj
        with self.assertRaisesRegex(c.PreparationError, "after 1 confirmed"):
            c.prepare(dict(namespace="app", action="provision", rows=self.rows), self.snapshot, kube, "token")

    def test_approval_pins_uid_and_resource_version(self):
        def kube(method, path, obj, token):
            if method == "GET":
                return {"metadata": {"resourceVersion": "7", "uid": "a-id"}, "spec": {"volumeName": "a-pv"},
                        "status": {"phase": "Bound"}}
            self.assertEqual(method, "PATCH")
            self.assertEqual(obj["metadata"]["resourceVersion"], "7")
            self.assertEqual(obj["metadata"]["uid"], "a-id")
            return {"metadata": {**obj["metadata"], "name": "a", "namespace": "app"}}
        payload = dict(namespace="app", action="approve", rows=[{"name": "a", "uid": "a-id"}])
        response = c.prepare(payload, self.snapshot, kube, "token")
        self.assertEqual(response["updated"], ["a"])
        self.assertEqual(response["claimUids"], {"a": "a-id"})


    def test_status_distinguishes_initial_copy_from_final_or_offline_work(self):
        journal = dict(namespace="app", runId="test", phase="warm", scheduleKind="final",
                       destinationWritten=True, members={"x": {"step": "copied", "written": True}})
        status = c.timed_status(journal, {})
        self.assertTrue(status["canFinalize"])
        self.assertEqual(status["transferStep"], "online")
        queued = c.timed_status(journal, {"control": json.dumps({"action": "finalize"})})
        self.assertEqual(queued["transferStep"], "final")
        self.assertNotIn("canFinalize", queued)
        pending = dict(journal, phase="waiting-start", scheduleKind="offline", destinationWritten=False)
        for action, step in (("start", "offline"), ("cancel", "cancelling")):
            update = c.timed_status(pending, {"control": json.dumps({"action": action})})
            self.assertEqual(update["transferStep"], step)
            self.assertNotIn("scheduleKind", update)
        for args, expected in [
            (dict(phase="finalizing"), "final"),
            (dict(phase="copying", finalRequested=True), "final"),
            (dict(phase="swapping"), "switch"),
            (dict(phase="copying", scheduleKind=None), "offline"),
            (dict(phase="waiting-start", scheduleKind="offline"), None),
            (dict(phase="copying", scheduleKind="offline", startClaimed=True), "offline"),
            (dict(phase="failed"), None),
        ]:
            with self.subTest(args=args):
                self.assertEqual(c.timed_status({**journal, **args}, {}).get("transferStep"), expected)

    def test_schedule_window_survives_refresh_and_can_be_cancelled(self):
        from k8ator.schedule import start_window
        when = "2030-01-01T00:00:00+00:00"
        now = 1893456000
        j = dict(namespace="app", runId="test", phase="warm", scheduleKind="final",
                 destinationWritten=True, refreshNumber=0, members={"x": {"step": "copied", "written": True}})
        data = {"journal": json.dumps(j)}
        def control(action, stamp=None):
            data["control"] = c.next_control(data, "app", "test", action, stamp, now-60)
        for bad in ("2029-01-01T00:00:00Z", None, "2030-01-01T00:00:00"):
            with self.assertRaises(c.ScheduleError):
                control("schedule", bad)
        control("schedule", when)
        self.assertEqual(c.timed_status(j, data)["scheduledFor"], when)
        self.assertEqual([start_window(when, now+i) for i in (-1, 0, 899, 900)],
                         ["waiting", "due", "due", "missed"])
        control("refresh")
        self.assertEqual(json.loads(data["control"]), dict(n=1, action="refresh", notBefore=when))
        control("unschedule")
        self.assertEqual(json.loads(data["control"]), dict(n=1, action="refresh"))
        data["journal"] = json.dumps(dict(j, refreshNumber=1))
        control("finalize")
        with self.assertRaises(c.ScheduleError):
            control("schedule", when)
        data = {"journal": json.dumps(dict(j, scheduleKind="offline", phase="waiting-start"))}
        control("schedule", when)
        control("unschedule")
        self.assertEqual(json.loads(data["control"])["action"], "cancel")
        with self.assertRaises(c.ScheduleError):
            control("schedule", when)

    def test_scheduled_start_uses_calendar_clock_and_excludes_race(self):
        from k8ator.group_cutover import GroupEngine
        from k8ator.block_cutover import CutoverError
        engine = Mock()
        engine.writer_uid = "worker"
        engine.generation = 5
        engine.now.return_value = 500
        engine.plan = {"quiesce": "manual"}
        engine.claim_names.return_value = {"src", "dst"}
        engine.list_objects.return_value = []
        engine._journal_body.return_value = {"data": {}}
        meta = dict(uid="journal", resourceVersion="7")
        j = dict(phase="waiting-start", generation=5, writerPodUid="worker")
        current = dict(metadata=meta, data={"journal": json.dumps(j)})
        control = dict(notBefore="2030-01-01T00:00:00Z", n=0)
        def fire():
            return GroupEngine.claim_scheduled_start(engine, current, control, "start")
        with patch("k8ator.group_cutover.time.time", return_value=1893456000):
            engine.api.replace.side_effect = CutoverError(["HTTP 409 Conflict"])
            self.assertFalse(fire())
            engine.api.replace.side_effect = lambda path, body: dict(body, metadata=meta)
            self.assertTrue(fire())
            self.assertEqual(engine._journal_body.call_args.args[1:3], ("7", "journal"))
            engine.now.assert_not_called()
        with patch("k8ator.group_cutover.time.time", return_value=1893456900):
            self.assertFalse(fire())
        self.assertEqual(engine.api.replace.call_count, 2)

    def test_staged_commands_do_not_overwrite_pending_operations(self):
        data = {"journal": json.dumps(dict(namespace="app", runId="run", phase="warm",
                                           destinationWritten=True, refreshNumber=0))}
        def control(action):
            return c.next_control(data, "app", "run", action)
        first = control("refresh")
        self.assertEqual(json.loads(first), dict(action="refresh", n=1))
        data["control"] = first
        for action in ("refresh", "finalize"):
            with self.assertRaises(c.ScheduleError):
                control(action)
        data["journal"] = json.dumps({**json.loads(data["journal"]), "refreshNumber": 1})
        busy = dict(json.loads(data["journal"]), passGeneration=2, onlineSeeds={"source": {"pass": 2}})
        for pending in (busy, dict(busy, phase="refreshing"),
                        dict(busy, onlineSeeds={"source": {"pass": 1, "deleted": True}})):
            with self.assertRaises(c.ScheduleError):
                c.next_control(dict(data, journal=json.dumps(pending)), "app", "run", "finalize")
        data["control"] = control("finalize")
        with self.assertRaises(c.ScheduleError):
            control("refresh")
        for phase in ("copying", "failed", "complete", "finalizing"):
            data["journal"] = json.dumps({**json.loads(data["journal"]), "phase": phase})
            data["control"] = first
            with self.assertRaises(c.ScheduleError):
                control("finalize")

    def test_external_deletion_rules_block_but_ownership_metadata_survives(self):
        from k8ator.inventory import replacement_risk
        self.assertFalse(replacement_risk({"finalizers": ["kubernetes.io/pvc-protection"],
                                           "annotations": {"meta.helm.sh/release-name": "team"}}))
        self.assertTrue(replacement_risk({"annotations": {"helm.sh/hook": "post-install"}}))
        self.assertTrue(replacement_risk({"finalizers": ["example.com/cleanup"]}))

    def test_finished_nonterminating_pods_are_not_active_consumers(self):
        from k8ator.inventory import consumer_index
        pod = {"metadata": {"name": "check"}, "spec": {"volumes": [
            {"name": "data", "persistentVolumeClaim": {"claimName": "data"}}]},
            "status": {"phase": "Succeeded"}}
        self.assertEqual(consumer_index([pod], {}), ({}, {}))
        pod["metadata"]["deletionTimestamp"] = "now"
        self.assertIn("data", consumer_index([pod], {})[0])
