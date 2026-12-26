from copy import deepcopy
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock

from k8ator import app_mounts, fresh_read
from k8ator.block_cutover import CutoverError


def ref(kind, uid):
    return dict(kind=kind, uid=uid, controller=True)


def pod(uid, owner, *claims, mounted=False):
    return dict(metadata=dict(uid=uid, ownerReferences=[owner]),
                spec=dict(volumes=[dict(persistentVolumeClaim=dict(claimName=n)) for n in claims]),
                status=dict(phase="Running" if mounted else "Pending"))


class PassiveStartup(TestCase):
    def setUp(self):
        self.rows = {"a": dict(kind="Deployment", uid="d", replicas=2),
                     "b": dict(kind="StatefulSet", uid="s", replicas=2)}
        self.pods = [pod("p1", ref("ReplicaSet", "rs"), "a", "b", mounted=True),
                     pod("p2", ref("ReplicaSet", "rs"), "a", "b"),
                     pod("s0", ref("StatefulSet", "s"), "d-0", mounted=True),
                     pod("s1", ref("StatefulSet", "s"), "d-1"),
                     pod("other", ref("StatefulSet", "other"), "d-1", mounted=True)]
        self.events = [dict(reason="FailedMount", involvedObject=dict(
            uid=uid, namespace="ns", kind="Pod")) for uid in ("p2", "s1")]
        self.rs = [dict(metadata=dict(uid="rs", ownerReferences=[ref("Deployment", "d")]))]
        self.api = Mock(spec=["get"])
        self.api.get.side_effect = lambda path: dict(items=self.rs if path.endswith("/replicasets")
            else self.pods if path.endswith("/pods") else self.events)
        self.e = SimpleNamespace(namespace="ns", api=self.api,
            journal=dict(scale=self.rows, members=dict.fromkeys(("a", "b", "d-0", "d-1"))))

    def test_multi_claim_multi_replica_and_ordinal(self):
        sampled = app_mounts.observe(self.e, self.rows)
        self.assertEqual(sampled["a"], dict(pods=2, mounted=1, claims={"a", "b"}))
        self.assertEqual(sampled["b"], dict(pods=2, mounted=1, claims={"d-0"}))
        result = {"a": {}, "b": {}}
        self.assertTrue(app_mounts.diagnose(self.e, self.rows, result))
        self.assertEqual([r["startup"] for r in result.values()], ["mount-wait"] * 2)
        self.assertEqual(self.api.get.call_count, 5)
        for p in self.pods:
            p["status"]["phase"] = "Running"
        self.assertFalse(app_mounts.diagnose(self.e, self.rows, {"a": {}, "b": {}}))
        self.assertEqual(app_mounts.observe(self.e, self.rows)["b"]["claims"], {"d-0", "d-1"})

    def test_stale_events_and_changed_owner(self):
        self.rs[0]["metadata"]["ownerReferences"][0]["uid"] = "other"
        self.events[1]["involvedObject"]["uid"] = "old"
        self.assertFalse(app_mounts.diagnose(self.e, self.rows, {"a": {}, "b": {}}))
        self.assertEqual(app_mounts.observe(self.e, self.rows)["a"]["pods"], 0)

    def test_prior_container_exit_is_visible(self):
        self.pods[0]["status"]["containerStatuses"] = [dict(restartCount=1)]
        self.assertTrue(app_mounts.observe(self.e, self.rows)["a"]["restart"])

    def test_inventory_failure_never_releases_slot(self):
        self.api.get.side_effect = None
        self.api.get.return_value = dict(items=[], metadata={"continue": "next"})
        with self.assertRaises(CutoverError):
            app_mounts.observe(self.e, self.rows)
        self.assertFalse(app_mounts.diagnose(self.e, self.rows, {}))


class HandoffProof(TestCase):
    def test_stale_or_swapped_proof(self):
        journal = dict(phase="complete", generation=8, runId="run",
            members={n: dict(step="rebound", digest="hash-"+n, rebuiltUid=n, destinationPv=n,
                             destinationPvUid="pv-"+n) for n in "ab"})
        j = fresh_read.issue_fresh_verifier(journal, job_uid="job", pod_uid="reader")
        j["freshClient"] = dict(generation=8, claims={"a": "hash-a", "b": "hash-b"})
        self.assertTrue(fresh_read.check_restart_receipt(j))
        for change in ("uid", "claims", "run", "generation", "seq"):
            bad = deepcopy(j)
            if change == "uid":
                bad["members"]["a"]["destinationPvUid"] = "pv-b"
            elif change == "claims":
                bad["freshClient"]["claims"] = {"a": "hash-b", "b": "hash-a"}
            elif change == "run":
                bad["runId"] = "new"
            elif change == "seq":
                bad["freshSeq"] += 1
            else:
                bad["freshClient"]["generation"] = 7
            self.assertFalse(fresh_read.check_restart_receipt(bad))
