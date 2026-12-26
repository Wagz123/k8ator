import copy
import json
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from k8ator import worker_policy as policy
from k8ator.block_cutover import ApiStatusError, CutoverError
from k8ator.group_cutover import helper_pod, render_bundle


def migration(ns="lab", count=1):
    return dict(namespace=ns, runId="move", quiesce="manual", fidelity="posix", fileOwners=True,
                members=[dict(sourceClaim=f"app-{i}", destinationClaim=f"new-{i}",
                              volumeMode="Filesystem", targetStorageClass="new") for i in range(count)])


def engine_for(ns="lab", count=1):
    bundle = render_bundle(migration(ns, count))
    config = next(o for o in bundle if o["kind"] == "ConfigMap" and "plan.json" in o["data"])
    engine = Mock(plan=json.loads(config["data"]["plan.json"]), journal={})
    engine.save_journal.side_effect = copy.deepcopy
    engine.api.create.side_effect = lambda path, p: copy.deepcopy(p)
    return engine


def permit(pod):
    worker, = pod["spec"]["containers"]
    features = ("--await-mount" in worker["command"],
                any(v.get("downwardAPI") for v in pod["spec"]["volumes"]),
                any(m["name"] == "write-permit" and m["readOnly"] for m in worker["volumeMounts"]))
    assert len(set(features)) == 1
    return features[0]


class AutoStartup(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, dict(K8ATOR_FILE_STARTUP_RECOVERY="auto",
            K8ATOR_POD_PREFLIGHT="1", K8ATOR_FILE_WORKER_ACCOUNT="files"), clear=True))
        self.enterContext(patch("builtins.print"))

    def test_allowed_and_bounded_for_200_claims(self):
        engine = engine_for(count=200)
        policy.select_startup_recovery(engine, "online")
        self.assertIs(engine.journal["filesystemStartupRecovery"], True)
        path, pod = engine.api.create.call_args.args
        self.assertEqual(path, "/api/v1/namespaces/lab/pods?dryRun=All")
        self.assertTrue(permit(pod))
        self.assertTrue(pod["metadata"]["name"].startswith("k8ator-check-"))
        self.assertEqual("files", pod["spec"]["serviceAccountName"])
        self.assertFalse(pod["spec"]["automountServiceAccountToken"])
        self.assertTrue(pod["spec"]["schedulingGates"])
        self.assertTrue(pod["spec"]["volumes"][0]["persistentVolumeClaim"]["readOnly"])
        policy.select_startup_recovery(engine, "online")
        engine.api.create.assert_called_once()
        engine.save_journal.assert_called_once()

    def test_recheck_before_final_and_preserve_on_restart(self):
        engine = engine_for()
        policy.select_startup_recovery(engine, "online")
        def deny(path, p):
            if permit(p):
                raise ApiStatusError("POST", path, 403, "{}")
            return copy.deepcopy(p)
        engine.api.create.side_effect = deny
        policy.select_startup_recovery(engine, "final")
        self.assertFalse(engine.journal["filesystemStartupRecovery"])
        self.assertEqual(engine.api.create.call_count, 3)
        other = engine_for()
        other.journal = copy.deepcopy(engine.journal)
        policy.select_startup_recovery(other, "final")
        other.api.create.assert_not_called()
        self.assertFalse(other.journal["filesystemStartupRecovery"])

    def test_optional_422_requires_safe_baseline(self):
        engine = engine_for()
        def deny(path, p):
            if permit(p):
                raise ApiStatusError("POST", path, 422, "{}")
            changed = copy.deepcopy(p)
            changed["spec"]["securityContext"]["fsGroup"] = 123
            return changed
        engine.api.create.side_effect = deny
        with self.assertRaisesRegex(CutoverError, "Unsafe admission"):
            policy.select_startup_recovery(engine, "final")
        self.assertEqual(2, engine.api.create.call_count)
        engine.save_journal.assert_not_called()

    def test_no_fallback_on_unsafe_mutation_or_unavailable_api(self):
        def mutate(path, p):
            answer = copy.deepcopy(p)
            answer["spec"]["volumes"].pop()
            return answer
        for effect in [mutate, ApiStatusError("POST", "/", 401, "{}"), ApiStatusError("POST", "/", 500, "{}"),
                       ApiStatusError("POST", "/", 429, "{}"), TimeoutError()]:
            engine = engine_for()
            engine.api.create.side_effect = effect
            with self.assertRaises((CutoverError, TimeoutError)):
                policy.select_startup_recovery(engine, "final")
            engine.api.create.assert_called_once()
            engine.save_journal.assert_not_called()

    def test_both_denied(self):
        engine = engine_for()
        engine.api.create.side_effect = ApiStatusError("POST", "/", 403, "{}")
        with self.assertRaisesRegex(CutoverError, "403"):
            policy.select_startup_recovery(engine, "online")
        self.assertEqual(2, engine.api.create.call_count)
        engine.save_journal.assert_not_called()

    def test_controller_preflight_and_job_identity(self):
        bundle = render_bundle(migration(count=200))
        requests = []
        def admit(method, path, p, token):
            self.assertTrue(path.endswith("/pods?dryRun=All"))
            self.assertEqual(token, "controller")
            requests.append(p)
            return {"code": 403} if permit(p) else copy.deepcopy(p)
        policy.check_admission(bundle, admit, "controller")
        self.assertEqual([True, False, False], list(map(permit, requests)))
        job = next(o for o in bundle if o["kind"] == "Job")
        worker, = job["spec"]["template"]["spec"]["containers"]
        self.assertIn(dict(name="K8ATOR_FILE_STARTUP_RECOVERY", value="auto"), worker["env"])
        engine = engine_for()
        policy.select_startup_recovery(engine, "online")
        self.assertTrue(engine.journal["filesystemStartupRecovery"])

    def test_explicit_controls(self):
        engine = engine_for()
        engine.api.create.side_effect = ApiStatusError("POST", "/", 403, "{}")
        with patch.dict(os.environ, {"K8ATOR_FILE_STARTUP_RECOVERY": "1"}):
            with self.assertRaisesRegex(CutoverError, "403"):
                policy.select_startup_recovery(engine, "final")
        engine.api.create.assert_called_once()
        engine.api.create.reset_mock()
        del os.environ["K8ATOR_FILE_STARTUP_RECOVERY"]
        policy.select_startup_recovery(engine, "final")
        engine.api.create.assert_not_called()
        engine.save_journal.assert_not_called()

    def test_independent_namespaces_and_no_process_mutation(self):
        def run(n):
            engine = engine_for("ns-" + str(n))
            engine.api.create.side_effect = lambda path, p: (
                {"code": 403} if n % 2 and permit(p) else copy.deepcopy(p))
            policy.select_startup_recovery(engine, "online")
            plan = engine.plan
            pod = helper_pod(plan["namespace"], "move", plan["members"][0], plan, "token",
                             startup_recovery=engine.journal["filesystemStartupRecovery"])
            return permit(pod)
        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(list(pool.map(run, range(32))), [True, False] * 16)
        self.assertEqual(os.getenv("K8ATOR_FILE_STARTUP_RECOVERY"), "auto")

    def test_block_and_non_posix_excluded(self):
        for profile in ("block", "nfs4-frozen", "smb-clone"):
            engine = engine_for()
            engine.plan["fidelity"] = profile
            policy.select_startup_recovery(engine, "final")
            engine.api.create.assert_not_called()
            engine.save_journal.assert_not_called()
