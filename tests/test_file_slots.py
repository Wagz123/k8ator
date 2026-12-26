"""The application can demonstrate a safe lower bound without a published maximum."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from k8ator import auto_slots as slots, group_cutover as gc, worker_loss
from test_auto_slots import worker
from test_large_cutover import plan


class FileSlots(unittest.TestCase):
    def setUp(self):
        self.plan = plan(7, parallelCopies="auto", parallelDrivers=["disk.example"], stateClaim="scratch")
        self.node = worker()
        self.node["metadata"]["uid"] = "original"
        self.driver = dict(name="disk.example")
        self.volumes, self.attached, self.rows = [], [], {}
        for m in self.plan["members"]:
            row = dict(m, step="pending")
            self.rows[m["sourceClaim"]] = row
            for side in ("source", "destination"):
                row[side+"Classification"] = "dynamic-csi"
                row[side+"Driver"] = "disk.example"
                name = m[side+"Pv"]
                meta = dict(name=name, uid=m["expected"][side]["pvUid"],
                            annotations={"pv.kubernetes.io/provisioned-by": "disk.example"})
                self.volumes.append(dict(metadata=meta, spec=dict(csi=dict(driver="disk.example", volumeHandle=name))))
            self.attached.append(self.attachment(m["sourcePv"]))
        self.engine = SimpleNamespace(api=self, plan=self.plan, journal=dict(members=self.rows))
        self.inventory = dict(items=self.attached)
        self.api = {"/api/v1/nodes/worker": self.node,
                    "/api/v1/namespaces/shop/resourcequotas": dict(items=[]),
                    slots.STORAGE+"csinodes/worker": dict(metadata=dict(name="worker"), spec=dict(drivers=[self.driver])),
                    slots.STORAGE+"volumeattachments": self.inventory}

    def attachment(self, name):
        return dict(metadata=dict(uid="uid-"+name), status=dict(attached=True),
                    spec=dict(nodeName="worker", attacher="disk.example", source=dict(persistentVolumeName=name)))

    def get(self, path):
        return self.api[path]

    def capture(self):
        return slots.source_placement(self.engine)

    def choose(self, source):
        return slots.select(self.plan, self.volumes, self, source=source)

    def test_wait_for_all_detaches_then_budget_scratch_and_other_users(self):
        source = self.capture()
        self.assertEqual(self.choose(source).copies, 1)
        self.attached.clear()
        self.assertEqual(self.choose(source), slots.Selection(3, 7, "released", "worker"))
        other = self.attachment("other")
        other["status"]["attached"] = False
        self.attached.append(other)
        self.assertEqual(self.choose(source).copies, 2)
        self.driver["allocatable"] = dict(count=20)
        self.assertEqual(self.choose(source).copies, 2)
        self.driver["allocatable"]["count"] = 4
        self.assertEqual(self.choose(source).copies, 1)

    def test_ambiguous_or_incomplete_evidence(self):
        first = self.attached[0]
        for record, changes in [(first["spec"], dict(nodeName="elsewhere")), (first["metadata"], dict(uid="")),
                (first["status"], dict(attached=False)), (first["status"], dict(attachError={"time": "now"})),
                (first["metadata"], dict(deletionTimestamp="now")), (self.inventory, dict(metadata={"continue":"next"})),
                (self.rows["source-0"], dict(sourceClassification="manual-csi")), (self.plan, dict(copyLimit=1)),
                (self.plan, dict(autoNode="other")), (self.plan, dict(quiesce="manual")), (self.plan, dict(parallelDrivers=[])),
                (self.driver, dict(allocatable={"count": 10})), (self.driver, dict(allocatable={"count": 0}))]:
            with self.subTest(changes=changes), patch.dict(record, changes):
                self.assertIsNone(self.capture())
        self.attached.pop()
        self.assertIsNone(self.capture())
        self.assertEqual(self.choose(None), slots.Selection(1, 7, "mobile"))

    def test_live_pressure_and_duplicates_only_reduce_new_starts(self):
        self.engine._source_placement = self.capture()
        self.rows["source-0"].update(step="copying", helperUid="mounted")
        self.engine._running_helpers = {"mounted"}
        self.attached[:] = [self.attachment(n) for n in ("old-0", "new-0")]
        def live():
            return slots.file_window(self.engine, self.volumes)
        self.assertEqual(live(), 3)
        self.attached.append(self.attachment("other"))
        self.assertEqual(live(), 2)
        self.attached.append(self.attachment("new-0"))
        self.assertEqual(live(), 1)
        self.attached.clear()
        self.node["metadata"]["uid"] = "replaced"
        self.assertEqual(live(), 1)
        self.assertEqual(self.choose(self.engine._source_placement).copies, 1)
        self.api.clear()
        self.assertEqual(live(), 1)

    def test_final_pass_only_and_independent_handles_required(self):
        self.plan["warm"] = True
        self.engine.journal["stagePass"] = "initial"
        self.assertIsNone(self.capture())
        for r in self.rows.values():
            r.update(step="copied", helperUid="previous")
        source = self.capture()
        self.attached.clear()
        self.assertEqual(self.choose(source).copies, 3)
        self.volumes[0]["spec"]["csi"]["volumeHandle"] = "new-0"
        self.assertEqual(self.choose(source).copies, 1)

    def test_same_node_affinity_preserves_fenced_recovery(self):
        p = dict(self.plan, parallelCopies=3, releasedNode="worker", image="test")
        row = self.rows["source-0"]
        self.assertTrue(worker_loss.file_copy(p, row))
        spec = gc.helper_pod("shop", "r1", row, p, "example")["spec"]
        self.assertEqual(spec["affinity"], gc.same_node_affinity("worker"))
        self.assertNotIn("nodeName", spec)

    def test_attached_is_not_published_and_previous_helper_cannot_authorize_new_start(self):
        self.engine._source_placement = self.capture()
        self.attached[:] = [self.attachment(n) for n in ("old-0", "new-0")]
        self.rows["source-0"].update(step="copying", helperUid="pending")
        self.engine._running_helpers = {"previous"}
        with patch.object(self, "get", side_effect=AssertionError("unnecessary inventory")):
            self.assertEqual(slots.file_window(self.engine, self.volumes), 1)
        self.engine._running_helpers.add("pending")
        self.assertEqual(slots.file_window(self.engine, self.volumes), 3)
        self.rows["source-0"]["helperUid"] = "replacement"
        self.assertEqual(slots.file_window(self.engine, self.volumes), 1)

    def test_no_new_launch_until_both_attachments_are_confirmed(self):
        self.engine._source_placement = self.capture()
        self.rows["source-0"].update(step="copying", helperUid="mounted")
        self.engine._running_helpers = {"mounted"}
        self.attached.clear()
        for name in ("old-0", "new-0"):
            self.assertEqual(slots.file_window(self.engine, self.volumes), 1)
            self.attached.append(self.attachment(name))
        self.attached[-1]["status"]["attached"] = False
        self.assertEqual(slots.file_window(self.engine, self.volumes), 1)
        self.attached[-1]["status"]["attached"] = True
        self.assertEqual(slots.file_window(self.engine, self.volumes), 3)

    def shared_publication(self):
        e = self.engine
        e._source_placement = self.capture()
        e.namespace, e.now = "shop", lambda: 1
        e._running_helpers, e._publishing_helpers = set(), {"pending": 0}
        e._retiring_helpers = {}
        e.pressure = Mock()
        e.pressure.holding.return_value = False
        self.plan.update(unixNfs="both", automaticRequests=True)
        e.journal["transferStats"] = dict(selection="released", slotNodeUid="original", slotNode="worker")
        for row in self.rows.values():
            row.update(sourceSnapshot=dict(spec=dict(accessModes=["ReadWriteMany"])))
        for pv in self.volumes:
            pv["spec"]["accessModes"] = ["ReadWriteMany"]
        self.rows["source-0"].update(step="copying", helperUid="pending")
        self.rows["source-1"].update(step="copied", digest="receipt")
        self.attached[:] = [self.attachment(n) for n in ("old-0", "new-0")]
        events = self.api["/api/v1/namespaces/shop/events?fieldSelector=type%3DWarning"] = dict(items=[])
        return events

    def test_pending_shared_publications_need_healthy_live_evidence(self):
        events = self.shared_publication()
        e = self.engine
        def width():
            return slots.file_window(e, self.volumes)
        self.assertEqual(width(), 3)
        for obj, changes in [
                (self.plan, dict(automaticRequests=False)), (self.plan, dict(warm=True)),
                (self.rows["source-1"], dict(digest=None)), (self.rows["source-2"], dict(fileMountRetry=True)),
                (e.journal, dict(coordinatorRestarts=1)), (e._publishing_helpers, {"pending":-20}),
                (self.volumes[1]["spec"], dict(accessModes=["ReadWriteOnce"])),
                (self.attached[0]["metadata"], dict(uid="uid-new-0")),
                (self.attached[0]["status"], dict(attached=False)),
                (events, dict(metadata=dict(remainingItemCount=1))),
                (events, dict(items=[dict(reason="FailedMount", involvedObject=dict(uid="pending"))]))]:
            with self.subTest(changes=changes), patch.dict(obj, changes):
                self.assertEqual(width(), 1)
        e.pressure.holding.return_value = True
        self.assertEqual(width(), 1)
        e.pressure.holding.return_value = False
        self.attached.pop()
        self.assertEqual(width(), 1)

    def test_rwo_overlap_does_not_include_mixed_or_pod_exclusive_pairs(self):
        events = self.shared_publication()
        e = self.engine
        e.plan.pop("unixNfs")
        for m in self.rows.values():
            m["sourceSnapshot"]["spec"]["accessModes"] = ["ReadWriteOnce"]
        for pv in self.volumes:
            pv["spec"]["accessModes"] = ["ReadWriteOnce"]
        self.assertEqual(slots.file_window(e, self.volumes), 3)
        for mode in ["ReadWriteOncePod", "ReadWriteMany"]:
            with patch.dict(self.volumes[-1]["spec"], accessModes=[mode]):
                self.assertEqual(slots.file_window(e, self.volumes), 1)
            with patch.dict(self.rows["source-2"]["sourceSnapshot"]["spec"], accessModes=[mode]):
                self.assertEqual(slots.file_window(e, self.volumes), 1)
        with patch.dict(events, items=[dict(reason="FailedAttachVolume",involvedObject=dict(uid="pending"))]):
            self.assertEqual(slots.file_window(e, self.volumes), 1)
        self.rows["source-2"].update(step="copying", helperUid="second")
        e._publishing_helpers["second"] = 0
        self.attached.extend(self.attachment(n) for n in ("old-2", "new-2"))
        self.assertEqual(slots.file_window(e, self.volumes), 1)

    def test_only_live_verified_drains_can_coexist_with_new_publications(self):
        self.shared_publication()
        e = self.engine
        e._retiring_helpers = {"source-1": ("done", 0)}
        done = self.rows["source-1"]
        done["helperUid"] = "done"
        self.attached.extend(self.attachment(n) for n in ("new-1", "old-1"))
        def width():
            return slots.file_window(e, self.volumes)
        # Seven source disks minus scratch and two lingering disks. The live
        # queue still counts both generators, so a third cannot start here.
        self.assertEqual(width(), 2)
        self.attached[-1]["metadata"]["deletionTimestamp"] = "now"
        self.assertEqual(width(), 2)
        for obj, changes in [(done,dict(helperUid="replacement")), (done,dict(step="pending")),
                (e._retiring_helpers, {"source-1":("done",-19)}),
                (self.attached[-1]["status"], dict(detachError={"time":"now"})),
                (self.attached[-1]["spec"], dict(nodeName="elsewhere")),
                (self.attached[0]["metadata"], dict(deletionTimestamp="now"))]:
            with self.subTest(changes=changes), patch.dict(obj, changes):
                self.assertEqual(width(), 1)
        self.attached.pop()
        self.assertEqual(width(), 2)
        e._retiring_helpers.clear()
        self.assertEqual(width(), 1)
        self.attached.pop()
        self.assertEqual(width(), 3)

    def test_only_exact_terminal_worker_receipts_can_be_reconciled(self):
        engine = gc.GroupEngine(self, self.plan, "writer")
        engine.journal = self.engine.journal
        original = engine.plan
        m = self.rows["source-0"]
        m.update(step="copying", helperUid="pod", intent="copy", helperToken="token", receiptBinding={"runId":"r1"})
        state = dict(ceiling=3, slotNode="worker", slotNodeUid="original", selection="released")
        pod = dict(metadata=dict(uid="pod"), spec=dict(nodeName="worker"), status=dict(phase="Succeeded"))
        engine.pod = Mock(return_value=pod)
        calls = []
        engine.copy_member = lambda n: calls.append((n, engine.plan["collectOnly"], engine.plan["parallelCopies"]))
        for obj, changes in [(pod["metadata"],dict(uid="other")), (pod["status"],dict(phase="Running")),
                (pod["spec"],dict(nodeName="other")), (pod["metadata"],dict(deletionTimestamp="now")),
                (self.node["metadata"],dict(uid="new")), (m,dict(helperToken="")), (m,dict(receiptBinding=None))]:
            with patch.dict(obj, changes):
                engine._collect_released_copies(state)
        self.assertFalse(calls)
        engine._collect_released_copies(state)
        self.assertIs(original,engine.plan)
        self.assertEqual(calls,[("source-0",True,3)])

    def test_disappearing_terminal_pod_never_recreated(self):
        api = Mock()
        engine = gc.GroupEngine(api, self.plan, "writer")
        engine.plan.update(collectOnly=True, releasedNode="worker", parallelCopies=3, image="test")
        engine.journal = self.engine.journal
        m = self.rows["source-0"]
        m.update(step="copying", helperUid="pod", intent="copy", helperToken="token", receiptBinding={"runId":"r1"})
        engine.live_binding = lambda m: dict(runId="r1")
        engine.save_journal = lambda j:j
        engine.pod = Mock(side_effect=[dict(metadata=dict(uid="pod")),None])
        with patch.object(gc, "helper_pod", return_value=dict(metadata=dict(name="issued"))), self.assertRaisesRegex(gc.CutoverError, "No replacement"):
            next(engine._helper_steps(m))
        api.create.assert_not_called()
