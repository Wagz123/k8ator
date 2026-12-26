import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from k8ator import handoff_queue as queue, smb_delta, smb_tree, smb_targets, private_executor, smb_binding
from k8ator.run_state import save


class Delta(unittest.TestCase):
    def test_remove_bottom_up_preserve_equal_and_detect_metadata(self):
        with smb_tree.survey_index() as db:
            idx = smb_delta.Index(db)
            old, new = idx.collect(1), idx.collect(0)
            for f in (old, new):
                f(b"", "", True, b"root")
                f(b"a", "a", False, b"stable")
            old(b"b", "b", True, b"subdir")
            old(b"b\0c", "b\\c", False, b"child")
            new(b"b", "b", False, b"leaf")
            old(b"c", "c", False, b"acl1")
            new(b"c", "c", False, b"acl2")
            removed = []
            self.assertEqual(idx.reconcile(lambda p, d: removed.append((p, d))),
                             dict(filesReused=1, entriesReplaced=2, entriesRemoved=1))
            self.assertEqual(removed, [("c", False), ("b\\c", False), ("b", True)])
            self.assertTrue(idx.unchanged(b"a"))
            self.assertFalse(idx.unchanged(b"b"))

    def test_seed_defers_only_directory_metadata(self):
        def scan(changes, domains, *, portable, record, seed_dirs, capture_seed):
            for k, is_dir in [(b"", True), (b"f", False)]:
                record(k, k.decode(), is_dir, changes.get(k, b"original"))
            return {"sha256": "full"}
        with patch.object(smb_tree, "scan", side_effect=scan):
            def digest(values):
                return smb_delta.seed_scan(values, [])[1]
            self.assertEqual(digest({}), digest({b"": b"defer"}))
            self.assertNotEqual(digest({}), digest({b"f": b"changed"}))

    def test_first_listing_updates_synthetic_creation_before_receipt(self):
        for gap in (1, 10_000, 40_000_000):
            before = (100, 100, 100 + gap, 500, 16)
            after = (100 + gap, 101 + gap, 100 + gap, 500, 16)
            self.assertEqual(smb_tree._seed_directory_creation(before, after), after[0])
            # A real, stable creation time stays exactly as supplied.
            stable = (100, 101 + gap, 100 + gap, 500, 16)
            self.assertEqual(smb_tree._seed_directory_creation(before, stable), 100)

    def test_directory_race_blocks_seed(self):
        before = (100, 100, 200, 300, 16)
        for changed in ((199, 250, 200, 300, 16), (200, 150, 200, 300, 16),
                        (100, 250, 201, 300, 16), (100, 250, 200, 301, 16),
                        (100, 250, 200, 300, 16 | 0x400)):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                smb_tree._seed_directory_creation(before, changed)

    def test_only_initial_staging_observes_post_listing_time(self):
        with patch.object(smb_tree, "scan", return_value={}) as scan:
            smb_delta.seed_scan({}, [])
            self.assertFalse(scan.call_args.kwargs["capture_seed"])
            smb_delta.seed_scan({}, [], staging=True)
            self.assertTrue(scan.call_args.kwargs["capture_seed"])
        with self.assertRaises(ValueError):
            smb_tree.scan({}, [], portable=True, capture_seed=True)

    def test_reject_tampered_seed_before_any_writes(self):
        binding = dict(uid="claim")
        seed = dict(contract=smb_delta.SEED, cutoverEligible=False, binding=smb_delta.receipt_digest(binding),
                    sha256="a"*64)
        with patch.object(smb_tree, "scan", return_value=dict(sha256="b"*64)), patch.object(smb_delta, "session") as connect:
            with self.assertRaises(ValueError):
                smb_delta.finish(binding, {}, {}, [], seed)
            self.assertFalse(smb_tree.scan.call_args.kwargs.get("capture_seed", False))
            connect.assert_not_called()
        with self.assertRaises(ValueError):
            smb_delta.validate({"uid": "new"}, seed)


class Commands(unittest.TestCase):
    def setUp(self):
        check = patch("k8ator.block_cutover.in_cluster_execution", return_value=True)
        check.start()
        self.addCleanup(check.stop)
        self.row = queue.stamp(queue.approval(dict(executor="ops", deployment="app", portable=True,
            twoStage=True, automatic=True, kubernetesOnly=True, siteDigest='approved', binding=dict(contract=smb_binding.CONTRACT,
            namespace="tenant", runId="run", source=dict(claim="a", claimUid="before"),
            destination=dict(claim="b", claimUid="after")))), "Ready")
        self.body = dict(namespace="tenant", ids=["a"*64,"b"*64], step="seed", confirm=True, confirmClusterOnly=True)

    def test_batch_one_cas_no_partial_acceptance(self):
        data = {k:json.dumps(self.row) for k in self.body["ids"]}
        calls = []

        def kube(verb, path, body, token):
            if verb == "GET":
                return dict(data=data, metadata=dict(uid="q", resourceVersion="7"))
            calls.append(body)
            return body

        with patch.dict(os.environ, K8ATOR_HANDOFF_QUEUE="enabled", K8ATOR_CONSOLE_NAMESPACE="ops"):
            with self.assertRaises(ValueError):
                queue.enqueue(kube, "", self.body)
            self.assertFalse(calls)
            data["b"*64] = json.dumps(dict(self.row, deployment="other", sourceUid="c", destinationUid="d"))
            result = queue.enqueue(kube, "", self.body)
            self.assertEqual(result["queued"], 2)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["metadata"]["resourceVersion"], "7")

    def test_time_only_on_downtime_and_seed_requires_approval(self):
        for step in ("release", "switch"):
            with self.assertRaises(ValueError):
                queue.request(dict(self.row, step=step), step, "2090-01-02T00:00Z")
        with self.assertRaises(ValueError):
            queue.request(dict(self.row, twoStage=False), "seed")
        with self.assertRaises(ValueError):
            queue.request(self.row, "final")
        self.assertTrue(queue.visible_row(queue.request(self.row, "seed", "2090-01-02T00:00Z")))

    def test_missed_stop_window_returns_to_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = private_executor.Runner.__new__(private_executor.Runner)
            r.state, r.key, r.portable = Path(tmp)/"state", "id", object()
            save(r.state, dict(key=r.key, mailbox="m", row=self.row))
            current = queue.request(self.row, "stage", "2001-01-01T00:00Z")
            r.mailbox = lambda: dict(metadata=dict(uid="m"), data=dict(id=json.dumps(current)))
            with patch.object(r, "send") as send, patch.object(r, "execute") as execute:
                self.assertTrue(r.once())
                execute.assert_not_called()
                self.assertEqual(send.call_args.args[1]["issue"], "expired")
                self.assertNotIn("notBefore", send.call_args.args[1])

    def test_no_substitution_of_reserved_target(self):
        slot = dict(sourceUid="a", sourcePvUid="b", claim="new", pv="new-pv", pvUid="c", loginUid="s")
        policy = dict(targets=dict(team=[slot]))
        binding = dict(namespace="team", source=dict(claimUid="a",pvUid="b"),
                       destination=dict(claim="new",pv="new-pv",pvUid="c",loginUid="s"))
        smb_targets.confirm(policy, binding)
        binding["destination"]["pvUid"] = "changed"
        with self.assertRaises(ValueError):
            smb_targets.confirm(policy, binding)
