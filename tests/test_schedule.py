import json
import unittest
from datetime import datetime, timedelta, timezone

from k8ator.group_cutover import GroupEngine

from k8ator.schedule import (
    ConfigMapScheduleStore,
    MemoryScheduleStore,
    ScheduleError,
    allow_cutover,
    cancel,
    classify_job,
    create_schedule,
    delegation_matches,
    fixed_dispatch_job,
    grants_to_revoke,
    identify,
    observe_job,
    plan_digest,
    reconcile,
    schedule_name,
    validate,
)


NOW = datetime(2026, 12, 11, 18, 5, tzinfo=timezone.utc)


def plan(namespace, run_id="run1"):
    return {
        "namespace": namespace,
        "runId": run_id,
        "mode": "cutover",
        "notBefore": (NOW - timedelta(minutes=1)).isoformat(),
        "request": {
            "namespace": namespace,
            "runId": run_id,
            "sourceClaim": "src",
            "destinationClaim": "dst",
            "sourcePv": "pv-src",
            "destinationPv": "pv-dst",
            "targetStorageClass": "",
            "quiesce": "manual",
            "expected": {
                "source": {"claimUid": "c1", "pvUid": "p1"},
                "destination": {"claimUid": "c2", "pvUid": "p2"},
            },
        },
    }


def allow_namespace(allowed):
    def allow(principal, namespace, verb, group, resource, name=""):
        del verb, group, resource, name
        if namespace == "":
            return any(item[0] == principal for item in allowed)
        return (principal, namespace) in allowed

    return allow


class ScheduleTests(unittest.TestCase):
    def test_optional_manager_survives_scheduling_and_changes_plan_identity(self):
        request = plan("team")
        ordinary = validate(request)["plan"]
        self.assertNotIn("pauseManager", ordinary)
        request["request"]["pauseManager"] = "Deployment/web"
        selected = validate(request)["plan"]
        self.assertEqual(selected["pauseManager"], "Deployment/web")
        self.assertNotEqual(plan_digest(ordinary), plan_digest(selected))
        for bad in (True, {}, "", "Application/unsafe", "Deployment/other/web"):
            request["request"]["pauseManager"] = bad
            with self.assertRaises(ScheduleError):
                validate(request)

    def test_scheduled_block_geometry_and_live_manual_fence(self):
        request = plan("one")
        self.assertNotIn("blockGeometry", validate(request)["plan"])
        for geometry in ("zero-tail", "exact"):
            request["request"]["blockGeometry"] = geometry
            self.assertEqual(validate(request)["plan"]["blockGeometry"], geometry)
        request["request"]["blockGeometry"] = "truncate"
        with self.assertRaises(ScheduleError):
            validate(request)
        request["request"]["externalWriterExclusion"] = "operator-asserted"
        with self.assertRaisesRegex(ScheduleError, "at cutover time"):
            validate(request)

    def test_unrecorded_new_grant_survives_concurrent_reconciliation(self):
        now = datetime(2026, 12, 12, 7, tzinfo=timezone.utc)
        grant = {"metadata": {"uid": "new", "name": "delegated", "namespace": "lab",
                              "resourceVersion": "1", "creationTimestamp": now.isoformat()}}
        self.assertEqual(grants_to_revoke([], [grant], [], now), [])
        self.assertEqual(grants_to_revoke([], [grant], [], now + timedelta(minutes=6))[0]["uid"], "new")
        terminal = {"status": "Failed", "delegation": {"roleUid": "new"}}
        self.assertEqual(grants_to_revoke([terminal], [grant], [], now)[0]["uid"], "new")

    def test_stale_identity_duplicate_and_restart_fire_once(self):
        store = MemoryScheduleStore()
        create_schedule(store, plan("one"), "alice", allow_namespace({("alice", "one")}))
        create_schedule(store, plan("two"), "bob", allow_namespace({("bob", "two")}))
        fires = []
        created = set()

        def fire(body):
            fires.append(body)
            created.add(body["runId"])
            return {"httpStatus": 201, "created": True}

        def exists(body):
            return body["runId"] in created

        stale = reconcile(store, "alice", "one", NOW, lambda body: {
            "source": {"uid": "changed", "pvUid": "p1"},
            "destination": {"uid": "c2", "pvUid": "p2"},
        }, fire, exists)
        self.assertEqual(fires, [])
        self.assertFalse(stale[0]["fired"])
        self.assertEqual(stale[0]["status"], "Scheduled")

        def live(body):
            self.assertEqual(set(body), {"namespace", "runId", "sourceClaim", "destinationClaim", "sourcePv", "destinationPv", "targetStorageClass", "quiesce", "scale", "expected"})
            self.assertNotIn("token", json.dumps(body))
            return {"source": {"uid": "c1", "pvUid": "p1"}, "destination": {"uid": "c2", "pvUid": "p2"}}

        first = reconcile(store, "alice", "one", NOW, live, fire, exists)
        second = reconcile(store, "alice", "one", NOW, live, fire, exists)
        restarted = reconcile(store, "alice", "one", NOW, live, fire, exists)
        self.assertEqual(len(fires), 1)
        self.assertTrue(first[0]["fired"])
        self.assertFalse(second[0]["fired"])
        self.assertFalse(restarted[0]["fired"])
        self.assertEqual(second[0]["status"], "Submitted")
        crossed = reconcile(store, "alice", "two", NOW, live, fire, exists)
        self.assertFalse(crossed[0]["fired"])
        self.assertIn("Another caller", crossed[0]["reason"])
        self.assertEqual(len(fires), 1)
        self.assertNotEqual(schedule_name("one", "run1"), schedule_name("two", "run1"))

    def test_authorization_is_per_namespace_and_a_canceled_record_does_not_fire(self):
        store = MemoryScheduleStore()
        with self.assertRaises(ScheduleError) as denied:
            create_schedule(store, plan("two"), "alice", allow_namespace({("alice", "one")}))
        self.assertEqual(denied.exception.status, 403)
        self.assertEqual(store.list_namespace("two"), [])
        create_schedule(store, plan("one"), "alice", allow_namespace({("alice", "one")}))
        self.assertEqual(cancel(store, "alice", "one", "run1")["status"], "Canceled")
        fires = []
        result = reconcile(store, "alice", "one", NOW, lambda body: {"source": {"uid": "c1", "pvUid": "p1"}, "destination": {"uid": "c2", "pvUid": "p2"}}, lambda body: fires.append(body))
        self.assertEqual(fires, [])
        self.assertEqual(result[0]["status"], "Canceled")

    def test_named_volume_and_selected_scale_are_authorized(self):
        store = MemoryScheduleStore()

        def allow(principal, namespace, verb, group, resource, name=""):
            del principal, group
            if resource == "jobs":
                return namespace == "one" and verb == "create"
            if resource == "persistentvolumes":
                return name == "pv-src" and verb in {"get", "update", "patch"}
            return False

        with self.assertRaises(ScheduleError) as missing_pv:
            create_schedule(store, plan("one"), "alice", allow)
        self.assertEqual(missing_pv.exception.status, 403)
        self.assertIn("pv-dst", str(missing_pv.exception))
        self.assertEqual(store.list_namespace("one"), [])
        scaled = plan("one")
        scaled["request"]["scale"] = [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}]

        def allow_scale(principal, namespace, verb, group, resource, name=""):
            del principal, group
            if resource == "persistentvolumes":
                return name in {"pv-src", "pv-dst"} and verb in {"get", "update", "patch"}
            if resource == "jobs":
                return namespace == "one" and verb == "create"
            if resource == "deployments/scale":
                return False
            if resource == "deployments":
                return name == "web" and verb == "get"
            return False

        with self.assertRaises(ScheduleError) as missing_scale:
            create_schedule(store, scaled, "alice", allow_scale)
        self.assertIn("scale", str(missing_scale.exception))

    def test_claimed_record_creates_the_missing_job_once_after_a_crash(self):
        store = MemoryScheduleStore()
        create_schedule(store, plan("one"), "alice", allow_namespace({("alice", "one")}))
        item = store.list_namespace("one")[0]
        claimed = dict(item["record"])
        claimed["status"] = "Firing"
        store.replace("one", "run1", claimed, item["resourceVersion"])
        fires = []

        def fire(body):
            fires.append(body["runId"])
            return {"httpStatus": 201, "created": True}

        def exists(body):
            del body
            return bool(fires)

        live = lambda body: {"source": {"uid": "c1", "pvUid": "p1"}, "destination": {"uid": "c2", "pvUid": "p2"}}
        first = reconcile(store, "alice", "one", NOW, live, fire, exists)
        second = reconcile(store, "alice", "one", NOW, live, fire, exists)
        self.assertEqual(fires, ["run1"])
        self.assertTrue(first[0]["fired"])
        self.assertFalse(second[0]["fired"])
        self.assertEqual(second[0]["status"], "Submitted")
        revoked = reconcile(store, "alice", "one", NOW, live, fire, lambda body: False, lambda record: False)
        self.assertEqual(fires, ["run1"])
        self.assertIn("revoked", revoked[0]["reason"])

    def test_configmap_cas_keeps_two_namespaces_and_a_lost_race_does_not_fire(self):
        objects = {}

        def kube(method, path, body, token):
            del token
            if method == "POST" and path.endswith("/configmaps"):
                namespace = path.split("/")[4]
                name = body["metadata"]["name"]
                key = (namespace, name)
                if key in objects:
                    return {"code": 409}
                version = "1"
                saved = {"metadata": {"name": name, "namespace": namespace, "resourceVersion": version, "labels": body["metadata"]["labels"]}, "data": body["data"]}
                objects[key] = saved
                return saved
            if method == "GET" and "labelSelector=" in path:
                namespace = path.split("/")[4]
                return {"items": [item for (item_namespace, _name), item in objects.items() if item_namespace == namespace]}
            if method == "GET":
                namespace, name = path.split("/")[4], path.split("/")[6]
                return objects.get((namespace, name)) or {"code": 404}
            if method == "PUT":
                namespace, name = path.split("/")[4], path.split("/")[6]
                current = objects[(namespace, name)]
                if current["metadata"]["resourceVersion"] != body["metadata"]["resourceVersion"]:
                    return {"code": 409}
                version = str(int(current["metadata"]["resourceVersion"]) + 1)
                saved = {"metadata": {"name": name, "namespace": namespace, "resourceVersion": version, "labels": body["metadata"]["labels"]}, "data": body["data"]}
                objects[(namespace, name)] = saved
                return saved
            return {"code": 404}

        store = ConfigMapScheduleStore(kube, "caller-token-value-0123456789")
        create_schedule(store, plan("one"), "alice", allow_namespace({("alice", "one")}))
        create_schedule(store, plan("two", "run1"), "alice", allow_namespace({("alice", "two")}))
        self.assertEqual({item["record"]["namespace"] for item in store.list_namespace("one")}, {"one"})
        fires = []
        original = store.replace

        def lose_once(namespace, run_id, record, resource_version):
            if record["status"] == "Firing" and not fires:
                current = store.list_namespace(namespace)[0]
                moved = dict(current["record"])
                moved["status"] = "Expired"
                original(namespace, run_id, moved, current["resourceVersion"])
                return original(namespace, run_id, record, resource_version)
            return original(namespace, run_id, record, resource_version)

        store.replace = lose_once
        result = reconcile(store, "alice", "one", NOW, lambda body: {"source": {"uid": "c1", "pvUid": "p1"}, "destination": {"uid": "c2", "pvUid": "p2"}}, lambda body: fires.append(body) or {"httpStatus": 201, "created": True})
        self.assertEqual(fires, [])
        self.assertFalse(result[0]["fired"])
        self.assertNotIn("caller-token", json.dumps(list(objects.values())))


class ScheduledDeliveryTests(unittest.TestCase):
    def setUp(self):
        from k8ator import __main__ as app
        from unittest.mock import patch
        import os
        self.app = app
        self.now = datetime.now(timezone.utc)
        self.store = MemoryScheduleStore()
        executor = "system:serviceaccount:control:scheduler"
        image = "example.invalid/k8ator:test"
        body = plan("one")
        body["notBefore"] = (self.now - timedelta(seconds=30)).isoformat()
        request = validate(body)["plan"]
        self.job = fixed_dispatch_job(request, image)
        name = self.job["metadata"]["name"]
        self.roles = app._delegated_job_binding("one", name, executor, None, request)
        self.watch = app._observation_binding(self.roles, request, name)
        for prefix, pair in [("submit", self.roles), ("watch", self.watch)]:
            for kind, obj in pair.items():
                obj["metadata"].update(uid=prefix + kind, resourceVersion="1")
        spec = dict(executor=executor, jobName=name, namespace="one", planDigest=plan_digest(request),
                    role=self.roles["role"]["metadata"]["name"], binding=self.roles["binding"]["metadata"]["name"],
                    roleUid="submitrole", bindingUid="submitbinding", roleRules=self.roles["role"]["rules"],
                    roleRef=self.roles["binding"]["roleRef"], subject=self.roles["binding"]["subjects"][0],
                    observer={"roleUid": "watchrole", "bindingUid": "watchbinding"},
                    expires=(self.now + timedelta(minutes=1)).isoformat())
        create_schedule(self.store, body, "alice", lambda *args: True, None, spec)
        self.posts, self.deleted, self.reads = [], set(), []
        self.job_found = {"code": 404}
        self.timeout = False
        self.before_create = None
        self.changed = False
        for ctx in (patch.dict(os.environ, {"K8ATOR_CUTOVER_IMAGE": image}),
                    patch.object(app, "identify", return_value=executor),
                    patch.object(app, "ConfigMapScheduleStore", return_value=self.store),
                    patch.object(app, "_caller_kube", self.api), patch.object(app, "_live_claim", self.live)):
            ctx.start()
            self.addCleanup(ctx.stop)

    def live(self, kube, token, ns, claim):
        return dict(pv="pv-" + claim, uid="changed" if self.changed else ("c1" if claim == "src" else "c2"),
                    pvUid="p1" if claim == "src" else "p2")

    def api(self, method, path, data, token):
        if "labelSelector=" in path:
            kind = "binding" if "/rolebindings?" in path else "role"
            return {"items": [pair[kind] for pair in (self.roles, self.watch)]}
        if method == "DELETE":
            self.deleted.add(data["preconditions"]["uid"])
            return {}
        if method == "POST" and path.endswith("/jobs"):
            self.posts.append(data)
            self.job_found = {"metadata": dict(data["metadata"], uid="original")}
            if self.timeout:
                raise TimeoutError()
            return self.job_found
        self.assertEqual(method, "GET")
        if "/roles/" in path:
            return self.roles["role"]
        if "/rolebindings/" in path:
            return self.roles["binding"]
        self.assertIn("/jobs/", path)
        if self.before_create and len(self.reads) == 1:
            callback, self.before_create = self.before_create, None
            callback()
        return self.reads.pop(0) if self.reads else self.job_found

    def step(self):
        return self.app._reconcile_delegated("one", caller_token="fixture", now=self.now)[0]

    def test_error_on_either_read_does_not_consume_attempt(self):
        for response in (None, [], {}, {"metadata": []}, {"code": 403}, {"code": 429}, {"code": 503}):
            for prefix in ([], [{"code": 404}]):
                self.reads = prefix + [response]
                self.assertEqual(self.step()["status"], "Firing")
                self.assertFalse(self.posts)
        self.assertTrue(self.step()["fired"])

    def test_disappearance_replacement_and_unknown_status(self):
        self.assertTrue(self.step()["fired"])
        self.assertEqual(self.deleted, {"submitrole", "submitbinding"})
        original = self.job_found["metadata"]
        for value in ({"code": 503}, {"metadata": original, "status": []},
                      {"metadata": dict(original, uid="replacement")}, {"metadata": original, "status": {"failed": 1}}):
            self.job_found = value
            self.assertEqual(self.step()["status"], "Submitted")
        self.job_found = {"code": 404}
        self.assertEqual(self.step()["status"], "NeedsReview")
        self.assertEqual(self.step()["jobUid"], "original")
        self.assertEqual(len(self.posts), 1)
        self.assertEqual(len(self.deleted), 4)

    def test_lost_response_then_job_deleted_before_first_observation(self):
        self.timeout = True
        with self.assertRaises(TimeoutError):
            self.step()
        self.job_found = {"code": 404}
        self.assertEqual(self.step()["status"], "Dispatching")
        self.now += timedelta(minutes=2)
        self.assertEqual(self.step()["status"], "NeedsReview")
        self.assertEqual(len(self.posts), 1)

    def test_lost_response_requires_the_matching_attempt_and_observes_after_expiry(self):
        self.timeout = True
        with self.assertRaises(TimeoutError):
            self.step()
        annotations = self.job_found["metadata"]["annotations"]
        key = "k8ator.example/dispatch-id"
        dispatch = annotations.pop(key)
        self.assertEqual(self.step()["status"], "Dispatching")
        annotations[key] = dispatch
        self.now += timedelta(minutes=2)
        self.assertEqual(self.step()["jobUid"], "original")
        self.assertEqual(self.deleted, {"submitrole", "submitbinding"})
        self.reads = [{"code": 503}]
        self.assertEqual(self.step()["status"], "Submitted")
        self.assertEqual(self.deleted, {"submitrole", "submitbinding"})
        self.job_found["status"] = {"conditions": [{"type": "Complete", "status": "True"}]}
        self.assertEqual(self.step()["status"], "Succeeded")
        self.assertEqual(len(self.deleted), 4)
        self.assertEqual(len(self.posts), 1)

    def test_racing_reconciler_can_create_and_lose_job_between_reads(self):
        def competing():
            self.reads.clear()
            self.assertTrue(self.step()["fired"])
            self.job_found = {"code": 404}
        self.before_create = competing
        self.reads = [{"code": 404}] * 2
        self.assertFalse(self.step()["fired"])
        self.assertEqual(self.step()["jobUid"], "original")
        self.assertEqual(len(self.posts), 1)

    def test_last_identity_check_fails_closed(self):
        self.before_create = lambda: setattr(self, "changed", True)
        self.reads = [{"code": 404}] * 2
        self.assertFalse(self.step()["fired"])
        self.assertFalse(self.posts)

    def test_old_firing_record_is_ambiguous(self):
        record = next(iter(self.store.rows.values()))["record"]
        record.pop("dispatchProtocol")
        record["status"] = "Firing"
        self.assertEqual(self.step()["status"], "NeedsReview")
        self.assertFalse(self.posts)

    def test_deadline_and_grant_expiry_are_exclusive(self):
        self.reads = [{"code": 503}]
        self.step()
        self.now += timedelta(minutes=1)
        self.assertEqual(self.step()["status"], "Expired")
        self.assertEqual(len(self.deleted), 4)
        self.assertFalse(self.posts)
        self.assertTrue(all("create" not in rule["verbs"] for rule in self.watch["role"]["rules"]))


class WorkerIdentityTests(unittest.TestCase):
    def test_each_transition_reads_identity_before_a_write(self):
        writes = []

        class Api:
            def get(self, path):
                if "/configmaps/" in path:
                    return None  # Fresh run, no earlier executor.
                if path.endswith("/src"):
                    return {"metadata": {"uid": "changed"}, "spec": {"volumeName": "pv-src"}}
                if path.endswith("/pv-src"):
                    return {"metadata": {"uid": "p1"}}
                if path.endswith("/dst"):
                    return {"metadata": {"uid": "c2"}, "spec": {"volumeName": "pv-dst"}}
                return {"metadata": {"uid": "p2"}}

            def create(self, path, body):
                writes.append((path, body))

        plan = {
            "namespace": "one", "runId": "run1", "fidelity": "posix", "quiesce": "manual",
            "confirmOverwriteDestination": True, "allowSetRetain": True,
            "members": [{
                "sourceClaim": "src", "destinationClaim": "dst", "targetStorageClass": "",
                "sourcePv": "pv-src", "destinationPv": "pv-dst",
                "expected": {"source": {"claimUid": "c1", "pvUid": "p1"}, "destination": {"claimUid": "c2", "pvUid": "p2"}},
            }],
        }
        engine = GroupEngine(Api(), plan, "writer")
        with self.assertRaises(Exception) as refused:
            engine.run()
        self.assertIn("UID changed", str(refused.exception))
        self.assertEqual(writes, [])

    def test_post_swap_expects_the_journal_rebuilt_claim_and_target_pv(self):
        class Api:
            def __init__(self, uid):
                self.uid = uid

            def get(self, path):
                if path.endswith("/src"):
                    return {"metadata": {"uid": self.uid}, "spec": {"volumeName": "pv-dst"}}
                if path.endswith("/pv-dst"):
                    return {"metadata": {"uid": "p2"}}
                return {"metadata": {"uid": "other"}}

            def create(self, path, body):
                raise AssertionError("post-swap check must not write")

        plan = {
            "namespace": "one", "runId": "run1", "fidelity": "posix", "quiesce": "manual",
            "members": [{
                "sourceClaim": "src", "destinationClaim": "dst", "targetStorageClass": "",
                "sourcePv": "pv-src", "destinationPv": "pv-dst",
                "expected": {"source": {"claimUid": "c1", "pvUid": "p1"}, "destination": {"claimUid": "c2", "pvUid": "p2"}},
            }],
        }
        engine = GroupEngine(Api("new-uid"), plan, "writer")
        engine.journal = {"members": {"src": {"step": "rebound", "rebuiltUid": "new-uid", "destinationPv": "pv-dst", "destinationPvUid": "p2"}}}
        engine._require_expected()
        stale = GroupEngine(Api("c1"), plan, "writer")
        stale.journal = engine.journal
        with self.assertRaises(Exception) as refused:
            stale._require_expected()
        self.assertIn("post-swap", str(refused.exception))

    def test_named_local_volume_does_not_need_a_csi_handle(self):
        class Api:
            def get(self, path):
                name = path.rsplit("/", 1)[-1]
                claim = "src" if name == "due-src-pv" else "dst"
                uid = "c1" if claim == "src" else "c2"
                return {"metadata": {"name": name, "uid": "p1" if claim == "src" else "p2"}, "spec": {"local": {"path": "/" + claim}, "accessModes": ["ReadWriteOnce"], "volumeMode": "Filesystem", "capacity": {"storage": "16Mi"}, "claimRef": {"uid": uid, "name": claim, "namespace": "one"}, "nodeAffinity": {"required": {"nodeSelectorTerms": [{"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": ["sample-worker-1"]}]}]}}}}

        plan = {
            "namespace": "one", "runId": "run1", "fidelity": "posix", "quiesce": "manual",
            "members": [{"sourceClaim": "src", "destinationClaim": "dst", "targetStorageClass": "", "sourcePv": "due-src-pv", "destinationPv": "due-dst-pv"}],
        }
        engine = GroupEngine(Api(), plan, "writer")
        engine.journal = {"members": {"src": {}}}
        source = {"metadata": {"uid": "c1", "name": "src"}, "spec": {"volumeName": "due-src-pv", "volumeMode": "Filesystem", "resources": {"requests": {"storage": "16Mi"}}}}
        destination = {"metadata": {"uid": "c2", "name": "dst"}, "spec": {"volumeName": "due-dst-pv", "volumeMode": "Filesystem", "resources": {"requests": {"storage": "16Mi"}}}}
        member = {"sourceClaim": "src"}
        engine._record_pair(member, source, destination)
        for size in (0, 10752):
            with self.subTest(replayed_file_bytes=size):
                member.update(step="copied", bytes=size, digest="recorded")
                engine._record_pair(member, source, destination)
                self.assertEqual(member["bytes"], size)


class PrincipalTests(unittest.TestCase):
    def test_access_review_is_the_token_holder_and_the_requested_namespace(self):
        calls = []

        def kube(method, path, body, token):
            calls.append((path, body, token))
            if path.endswith("/selfsubjectreviews"):
                return {"status": {"userInfo": {"username": "alice"}}}
            allowed = body["spec"]["resourceAttributes"]["namespace"] == "one" if "namespace" in body["spec"]["resourceAttributes"] else True
            return {"status": {"allowed": allowed}}

        self.assertEqual(identify(kube, "alice-token"), "alice")
        self.assertTrue(allow_cutover(kube, "alice-token", "alice", "one"))
        self.assertFalse(allow_cutover(kube, "alice-token", "bob", "one"))
        self.assertFalse(allow_cutover(kube, "alice-token", "alice", "two"))
        self.assertTrue(all(item[2] == "alice-token" for item in calls))


class DispatchGuardTests(unittest.TestCase):
    def test_foreign_job_name_and_noncanonical_fields_do_not_dispatch(self):
        body = plan("one")
        body["request"]["command"] = ["sh"]
        with self.assertRaises(ScheduleError):
            validate(body)
        allowed = plan("one")["request"]
        regenerated = fixed_dispatch_job(allowed, "example.invalid/k8ator:test")
        container = regenerated["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(container["command"], ["python", "-m", "k8ator.group_cutover"])
        self.assertNotIn("sh", json.dumps(container))
        self.assertEqual(container["image"], "example.invalid/k8ator:test")
        digest = plan_digest(allowed)
        foreign = {"metadata": {"name": regenerated["metadata"]["name"], "namespace": "one", "uid": "other", "annotations": {"k8ator.example/plan-digest": "nope"}}}
        self.assertEqual(classify_job(foreign, name=regenerated["metadata"]["name"], namespace="one", digest=digest, job_uid="ours"), "collision")
        ours = {"metadata": {"name": regenerated["metadata"]["name"], "namespace": "one", "uid": "ours", "annotations": {"k8ator.example/plan-digest": digest}}}
        self.assertEqual(classify_job(ours, name=regenerated["metadata"]["name"], namespace="one", digest=digest, job_uid="ours"), "ours")
        store = MemoryScheduleStore()
        create_schedule(store, plan("one"), "alice", allow_namespace({("alice", "one")}))
        item = store.list_namespace("one")[0]
        claimed = dict(item["record"])
        claimed["status"] = "Firing"
        store.replace("one", "run1", claimed, item["resourceVersion"])
        result = reconcile(store, "alice", "one", NOW, lambda body: {"source": {"uid": "c1", "pvUid": "p1"}, "destination": {"uid": "c2", "pvUid": "p2"}}, lambda body: self.fail("dispatch"), lambda body: "collision")
        self.assertFalse(result[0]["fired"])
        self.assertIn("different Job", result[0]["reason"])
        self.assertEqual(result[0]["status"], "Firing")
        item = store.list_namespace("one")[0]
        submitted = dict(item["record"])
        submitted["status"] = "Submitted"
        submitted["jobUid"] = "ours"
        store.replace("one", "run1", submitted, item["resourceVersion"])
        identities = lambda body: {"source": {"uid": "c1", "pvUid": "p1"}, "destination": {"uid": "c2", "pvUid": "p2"}}
        collided = reconcile(store, "alice", "one", NOW, identities, lambda body: self.fail("dispatch"), lambda body: {"state": "ours", "uid": "other", "terminal": "Failed"})
        self.assertEqual(collided[0]["status"], "Submitted")
        self.assertEqual(collided[0]["jobUid"], "ours")
        self.assertIn("different Job", collided[0]["reason"])
        done = reconcile(store, "alice", "one", NOW, identities, lambda body: self.fail("dispatch"), lambda body: {"state": "ours", "uid": "ours", "terminal": "Succeeded"})
        self.assertEqual(done[0]["status"], "Succeeded")
        self.assertEqual(done[0]["jobUid"], "ours")
        retrying = {"metadata": {"name": "job", "namespace": "one", "uid": "ours", "annotations": {"k8ator.example/plan-digest": digest}}, "status": {"failed": 1}}
        self.assertIsNone(observe_job(retrying, name="job", namespace="one", digest=digest, job_uid="ours")["terminal"])
        done_job = {"metadata": retrying["metadata"], "status": {"succeeded": 1, "failed": 1, "conditions": [{"type": "Complete", "status": "True"}]}}
        self.assertEqual(observe_job(done_job, name="job", namespace="one", digest=digest, job_uid="ours")["terminal"], "Succeeded")

    def test_delegation_requires_uids_subject_and_expiry_and_finished_grants_are_revoked(self):
        now = NOW
        spec = {
            "roleUid": "role-uid", "bindingUid": "bind-uid", "namespace": "one",
            "subject": {"kind": "ServiceAccount", "name": "pkg", "namespace": "one"},
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "k8ator-del"},
            "expires": (now + timedelta(minutes=5)).isoformat(),
        }
        role = {"metadata": {"uid": "role-uid", "namespace": "one", "name": "k8ator-del", "resourceVersion": "3"}, "rules": [{"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["create"]}]}
        binding = {"metadata": {"uid": "bind-uid", "namespace": "one", "name": "k8ator-del", "resourceVersion": "4"}, "subjects": [spec["subject"]], "roleRef": spec["roleRef"]}
        self.assertTrue(delegation_matches(role, binding, spec, now))
        pinned = dict(spec, roleRules=role["rules"])
        self.assertTrue(delegation_matches(role, binding, pinned, now))
        widened = dict(role, rules=role["rules"] + [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}])
        self.assertFalse(delegation_matches(widened, binding, pinned, now))
        wrong = dict(binding)
        wrong["subjects"] = [{"kind": "ServiceAccount", "name": "other", "namespace": "one"}]
        self.assertFalse(delegation_matches(role, wrong, spec, now))
        self.assertFalse(delegation_matches(role, binding, spec, now + timedelta(hours=1)))
        named = {"metadata": role["metadata"], "rules": [{"apiGroups": ["batch"], "resources": ["jobs"], "resourceNames": ["job"], "verbs": ["create"]}]}
        self.assertFalse(delegation_matches(named, binding, spec, now))
        expired = {"namespace": "one", "runId": "run1", "status": "Expired", "delegation": {"roleUid": "role-uid", "bindingUid": "bind-uid"}}
        live = {"namespace": "one", "runId": "kept", "status": "Firing", "delegation": {"roleUid": "keep-role", "bindingUid": "keep-bind"}}
        foreign = {"metadata": {"uid": "role-uid", "name": "k8ator-del", "namespace": "one", "resourceVersion": "3"}}
        kept = {"metadata": {"uid": "keep-role", "name": "kept", "namespace": "one", "resourceVersion": "1"}}
        revoked = grants_to_revoke([expired, live], [foreign, kept], [{"metadata": {"uid": "bind-uid", "name": "k8ator-del", "namespace": "one", "resourceVersion": "4"}}])
        self.assertIn("role-uid", {item["uid"] for item in revoked})
        self.assertNotIn("keep-role", {item["uid"] for item in revoked})


if __name__ == "__main__":
    unittest.main()
