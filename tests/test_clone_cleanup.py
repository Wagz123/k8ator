"""Group cleanup must prove every copy has detached and been reclaimed."""
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from k8ator import clone_seed as seeds, progress
from k8ator.block_cutover import ApiStatusError, CutoverError
from k8ator.clone_cleanup import ATTACHMENTS


class GroupCleanup(unittest.TestCase):
    def setUp(self):
        self.clock = 0
        self.names = ["one", "two", "three"]
        self.records = {n: {"uid": n, "pv": "pv-" + n, "pvUid": "volume-" + n, "pass": 2,
                            "handleDigest": "digest-" + n} for n in self.names}
        journal = dict(phase="warm", passGeneration=2, onlineSeeds=self.records, destinationWritten=True,
                       members={n: dict(sourceClaim=n, digest="proof", step="copied") for n in self.names})
        plan = dict(namespace="app", runId="migration")
        self.claims = {seeds.name_for(plan, n): self.obj(n) for n in self.names}
        self.volumes = {"pv-" + n: self.obj("volume-" + n) for n in self.names}
        self.attachments = {}
        self.calls = []
        self.removed = []
        self.advance = lambda: None
        self.auto = True
        self.engine = SimpleNamespace(journal=journal, namespace="app", plan=plan, api=self,
                                      now=lambda: self.clock, sleep=self.sleep, pvc=self.claims.get,
                                      pod=lambda name: None, assert_locks=Mock(), assert_writer=Mock(),
                                      save_journal=Mock(side_effect=deepcopy))
        validate = patch.object(seeds, "check")
        self.check = validate.start()
        self.addCleanup(validate.stop)

    def obj(self, uid):
        return dict(metadata=dict(uid=uid, resourceVersion="42"))

    def sleep(self, delay):
        self.assertFalse(progress.online_ready(self.engine.journal))
        self.clock += delay
        self.advance()

    def get(self, path):
        self.calls.append(path)
        if path == ATTACHMENTS:
            return {"items": list(self.attachments.values())}
        table = (self.attachments if path.startswith(ATTACHMENTS) else
                 self.claims if "persistentvolumeclaims/" in path else self.volumes)
        try:
            return table[path.split("/")[-1]]
        except KeyError:
            raise ApiStatusError("GET", path, 404, "{}") from None

    def delete(self, path, body):
        self.assertIn("/persistentvolumeclaims/", path)
        meta = self.claims.pop(path.split("/")[-1])["metadata"]
        self.assertEqual(body["preconditions"], meta)
        self.removed.append(meta["uid"])
        if self.auto:
            del self.volumes["pv-" + meta["uid"]]

    def release(self):
        seeds.release(self.engine)

    def test_group_detach_and_concurrent_reclamation(self):
        self.attachments["a"] = dict(metadata=dict(name="a", uid="attach"),
                                     spec=dict(source=dict(persistentVolumeName="pv-two")))
        self.attachments["other"] = dict(spec=dict(source=dict(persistentVolumeName="unrelated")))
        self.auto = False

        def advance():
            if "a" in self.attachments:
                self.assertFalse(self.removed)
                del self.attachments["a"]
            else:
                self.assertCountEqual(self.removed, self.names)
                self.volumes.pop(next(iter(self.volumes)))

        self.advance = advance
        self.release()
        self.assertTrue(progress.online_ready(self.engine.journal))
        self.assertEqual(self.calls.count(ATTACHMENTS), 3)
        self.assertEqual(self.engine.save_journal.call_count, 1)
        self.assertEqual(self.check.call_count, 3)

    def test_slow_reclaim_blocks_whole_pass_and_resume_never_replays_deletes(self):
        self.auto = False
        self.volumes = {"pv-three": self.volumes["pv-three"]}
        with self.assertRaisesRegex(CutoverError, "pv-three"):
            self.release()
        self.assertFalse(progress.online_ready(self.engine.journal))
        self.engine.save_journal.assert_not_called()
        self.volumes.clear()
        self.release()
        self.assertTrue(progress.online_ready(self.engine.journal))
        self.assertCountEqual(self.removed, self.names)

    def test_replaced_pv_on_resume_preserved(self):
        self.claims.clear()
        self.volumes["pv-one"] = self.obj("another")
        with self.assertRaisesRegex(CutoverError, "original temporary PV"):
            self.release()
        self.assertFalse(self.removed)
        self.engine.save_journal.assert_not_called()

    def test_incomplete_group_or_old_generation_cannot_delete_anything(self):
        for change in ({"pass": 1}, {"pvUid": ""}):
            with patch.dict(self.records["three"], change), self.assertRaisesRegex(CutoverError, "receipt"):
                self.release()
        del self.records["three"]
        with self.assertRaisesRegex(CutoverError, "records"):
            self.release()
        self.assertFalse(self.removed)

    def test_lost_writer_or_replaced_claim_never_deleted(self):
        key = seeds.name_for(self.engine.plan, "one")
        with patch.dict(self.claims, {key: self.obj("another")}), self.assertRaisesRegex(CutoverError, "replaced"):
            self.release()
        self.engine.assert_writer.side_effect = CutoverError(["lost writer"])
        with self.assertRaisesRegex(CutoverError, "lost writer"):
            self.release()
        self.assertFalse(self.removed)

    def test_denial_with_not_found_text_is_not_proof_of_absence(self):
        normal = self.get
        def denied(path):
            if "/persistentvolumes/" in path:
                raise ApiStatusError("GET", path, 403, "not found")
            return normal(path)
        with patch.object(self, "get", side_effect=denied), self.assertRaisesRegex(CutoverError, "403"):
            self.release()
        self.engine.save_journal.assert_not_called()

    def test_stuck_attachment_blocks_all_deletes(self):
        self.attachments["a"] = dict(metadata=dict(name="a", uid="attached"),
                                     spec=dict(source=dict(persistentVolumeName="pv-three")))
        with self.assertRaisesRegex(CutoverError, "temporary volume attachment"):
            self.release()
        self.assertEqual(self.clock, 120)
        self.assertFalse(self.removed)
        self.engine.save_journal.assert_not_called()

    def test_attachment_created_during_reclaim_blocks_ready(self):
        self.auto = False
        def advance():
            self.attachments["late"] = dict(metadata=dict(name="late", uid="id"),
                                            spec=dict(source=dict(persistentVolumeName="pv-one")))
            self.volumes.clear()
        self.advance = advance
        with self.assertRaisesRegex(CutoverError, "attachment"):
            self.release()
        self.assertFalse(progress.online_ready(self.engine.journal))
        self.engine.save_journal.assert_not_called()

    def test_failed_second_request_can_resume_without_redeleting_first(self):
        original = self.delete

        def interrupt(path, body):
            if self.removed:
                raise CutoverError(["interrupted"])
            original(path, body)

        with patch.object(self, "delete", side_effect=interrupt), self.assertRaisesRegex(CutoverError, "interrupted"):
            self.release()
        self.assertEqual(self.removed, ["one"])
        self.engine.save_journal.assert_not_called()
        self.release()
        self.assertEqual(self.removed, self.names)
        self.assertTrue(progress.online_ready(self.engine.journal))

    def test_snapshot_release_waits_for_last_temporary_pv(self):
        self.engine.plan["snapshotClass"] = "example"
        self.auto = False
        with patch("k8ator.online_snapshot.release") as drop_snapshot:
            with self.assertRaisesRegex(CutoverError, "temporary PV"):
                self.release()
            drop_snapshot.assert_not_called()
            self.volumes.clear()
            self.release()
            self.assertEqual(drop_snapshot.call_count, len(self.names))
            self.assertTrue(progress.online_ready(self.engine.journal))
