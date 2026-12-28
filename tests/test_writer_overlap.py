"""The Job controller can replace a Pod before its termination grace period ends."""
import json
import unittest
from unittest.mock import patch

from k8ator.block_cutover import CutoverError
from k8ator.group_cutover import GroupEngine
from tests.test_group_cutover import Clock, MemoryApi
from tests.test_swap_replay import world


class WriterOverlap(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.api = MemoryApi()
        pairs, old, _ = world("copied")
        self.api.store.update(pairs.store)
        plan = dict(old.plan, confirmOverwriteDestination=True)
        self.engine = GroupEngine(self.api, plan, "replacement", now=self.clock.now,
                                  sleep=self.finish_old, adopt_wait=5)
        self.key = self.engine.config_path()
        self.previous = "/api/v1/namespaces/lab/pods/old"
        self.api.add(self.previous, {"kind": "Pod", "metadata": {
            "uid": "writer-1", "name": "old", "namespace": "lab", "deletionTimestamp": "2026-01-01T00:00:00Z"},
            "status": {"phase": "Running"}})
        self.api.add(self.key, {"kind": "ConfigMap", "metadata": {
            "name": self.engine.names(), "uid": "original", "resourceVersion": "3"},
            "data": {"journal": json.dumps(old.journal)}})
        self.break_identity = None

    def finish_old(self, seconds):
        # The last old-writer transaction changes both the claim and the
        # journal. The new writer must compare against the latter generation.
        self.assertEqual(self.api.writes, [])
        self.clock.sleep(seconds)
        api, old, _ = world("destination-released", claim_ref_name="data", claim_ref_uid="rebuilt-uid")
        del self.api.store["/api/v1/namespaces/lab/persistentvolumeclaims/data-nvme"]
        self.api.store.update(api.store)
        old.journal.update(generation=4, reopenAuthorized=False)
        old.journal["members"]["data"]["step"] = "rebound"
        cfg = self.api.store[self.key]
        cfg["data"]["journal"] = json.dumps(old.journal)
        cfg["metadata"]["resourceVersion"] = "4"
        if self.break_identity == "claim":
            self.api.store["/api/v1/namespaces/lab/persistentvolumeclaims/data"]["metadata"]["uid"] = "foreign"
        if self.break_identity == "journal":
            cfg["metadata"]["uid"] = "recreated"
        if self.break_identity == "writer":
            cfg["data"]["journal"] = json.dumps(dict(old.journal, writerPodUid="third"))
        self.api.store[self.previous]["status"]["phase"] = "Failed"

    def test_replacement_waits_and_only_adopts_final_generation(self):
        check = self.engine._require_expected
        def compare():
            self.assertEqual(self.api.store[self.previous]["status"]["phase"], "Failed")
            check()
        with patch.object(self.engine, "_require_expected", side_effect=compare), \
             patch.object(self.engine, "ensure_identified", side_effect=StopIteration):
            with self.assertRaises(StopIteration):
                self.engine.run()
        saved = self.engine.read_journal()
        self.assertEqual(self.api.writes, [("replace", self.key, "ConfigMap")])
        self.assertEqual((saved["generation"], saved["writerPodUid"], saved["coordinatorRestarts"]),
                         (5, "replacement", 1))
        self.assertFalse(saved["reopenAuthorized"])
        self.assertEqual(saved["members"]["data"]["rebuiltUid"], "rebuilt-uid")

    def test_rebuilt_claim_replaced_after_the_last_commit(self):
        self.break_identity = "claim"
        with self.assertRaisesRegex(CutoverError, "post-swap original-name PVC"):
            self.engine.run()
        self.assertFalse(self.api.writes)

    def test_recreated_record_or_racing_writer_never_adopted(self):
        for identity in ("journal", "writer"):
            with self.subTest(identity=identity):
                self.setUp()
                self.break_identity = identity
                with self.assertRaisesRegex(CutoverError, "while waiting"):
                    self.engine.run()
                self.assertFalse(self.api.writes)

    def test_expired_grace_period_does_not_grant_a_write(self):
        self.engine.sleep = self.clock.sleep
        with self.assertRaisesRegex(CutoverError, "not proven terminated"):
            self.engine.run()
        self.assertFalse(self.api.writes)

    def test_replacement_between_final_exclusion_and_cas(self):
        save = self.engine.save_journal
        def replace(journal, **options):
            self.api.store[self.key]["metadata"]["uid"] = "foreign"
            return save(journal, **options)
        with patch.object(self.engine, "save_journal", side_effect=replace):
            with self.assertRaisesRegex(CutoverError, "changed before adoption"):
                self.engine.run()
        self.assertEqual(self.api.writes, [])
