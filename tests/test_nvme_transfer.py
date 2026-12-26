import json
import os
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from k8ator import group_cutover as gc, nvme_discovery as nv, nvme_transfer as t, raw_policy


class TransferTests(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(mode="Block", source="/source", destination="/dest")
        self.nqn = "nqn.example.test"
        self.member = dict(helperUid="copy", writePermit="copy")
        self.items = []
        for i, side in enumerate(t.SIDES, 1):
            self.member.update({side + "Classification": "dynamic-csi", side + "Pv": side,
                                side + "Driver": "test.csi"})
            self.items.append(dict(metadata=dict(uid=str(i)),
                                   spec=dict(attacher="test.csi", source=dict(persistentVolumeName=side)),
                                   status=dict(attached=True, attachmentMetadata={
                                       "example": self.nqn, "nsUUID": f"12345678-1111-1111-1111-11111111111{i}"})))
        self.pins = t.attachment_pins(self.member, self.items)
        self.assertEqual(set(self.pins), set(t.SIDES))
        self.member["copyPlacement"] = dict(podUid="copy", nvme=self.pins)
        self.payload = t.encode(self.pins)
        self.devices = self.enterContext(patch.object(nv, "verify_disks", return_value={"a": (1, 3), "b": (2, 4)}))
        self.paths = self.enterContext(patch.object(nv, "live"))
        self.paths.return_value = {"a": (self.nqn, "tcp", 12)}
        self.guard = t.TransferGuard(self.args, self.payload)
        self.guard.sample()

    def test_device_disappearing_while_opening_guard_reports_prewrite_loss(self):
        from io import StringIO
        self.args.detect_missing = True
        for field in ("uuid", "diskseq"):
            with self.subTest(field=field):
                stream = StringIO()
                self.devices.side_effect = FileNotFoundError(2, "gone", "/sys/dev/block/259:12/"+field)
                with patch.object(gc.block_ready, "wait_for_permit", return_value=self.payload), \
                        patch.object(gc.block_ready, "missing_device", side_effect=["259:12", "259:13"]), \
                        patch.object(gc, "_copy_main") as copy, patch("sys.stdout", stream):
                    self.assertEqual(gc.copy_main(self.args), 1)
                    copy.assert_not_called()
                failure = json.loads(stream.getvalue())
                self.assertTrue(failure["beforeWrite"])
                self.assertEqual(failure["missingDevices"], {"source": "259:12", "destination": "259:13"})
                self.assertNotIn("restart", failure)
                self.assertIsNone(t.CURRENT.get())

    def test_missing_identity_attribute_requires_matching_absent_device(self):
        self.args.detect_missing = True
        self.devices.side_effect = FileNotFoundError(2, "gone", "/sys/dev/block/259:12/uuid")
        with patch.object(gc.block_ready, "wait_for_permit", return_value=self.payload), \
                patch.object(gc.block_ready, "missing_device", side_effect=[None, "259:13"]), \
                patch.object(gc, "_copy_main") as copy:
            with self.assertRaises(FileNotFoundError):
                gc.copy_main(self.args)
            copy.assert_not_called()

    def test_initial_loss_report_excludes_existing_progress_and_filesystems(self):
        self.devices.side_effect = FileNotFoundError(2, "gone", "/sys/dev/block/259:12/uuid")
        for mode, prefix in (("Block", "existing"), ("Filesystem", None)):
            with self.subTest(mode=mode), patch.object(gc.block_ready, "wait_for_permit", return_value=self.payload), \
                    patch.object(gc.block_ready, "missing_device") as missing:
                self.args.detect_missing = self.args.await_mount = True
                self.args.mode, self.args.restart_prefix = mode, prefix
                with self.assertRaises(FileNotFoundError):
                    gc.copy_main(self.args)
                missing.assert_not_called()

    def test_error_after_guard_entry_is_never_treated_as_prewrite_loss(self):
        self.args.detect_missing = True
        error = FileNotFoundError(2, "gone", "/sys/dev/block/259:12/uuid")
        with patch.object(gc.block_ready, "wait_for_permit", return_value=self.payload), \
                patch.object(gc, "_copy_main", side_effect=error), \
                patch.object(gc.block_ready, "missing_device") as missing:
            with self.assertRaises(FileNotFoundError):
                gc.copy_main(self.args)
            missing.assert_not_called()
        self.assertIsNone(t.CURRENT.get())

    def test_raw_activity_error_never_emits_success(self):
        from io import StringIO
        from k8ator import block_cutover
        self.args.detect_missing = True
        self.args.bytes = 1024

        def transfer(*a, **kw):
            kw["activity"](512, phase="block", total=1024)
            self.assertEqual(t.CURRENT.get().completed, 512)
            raise block_cutover.BlockCopyError("full-device digests do not match")

        stream = StringIO()
        with patch.object(gc.block_ready, "wait_for_permit", return_value=self.payload), \
                patch.object(gc.block_ready, "check_copy_devices"), \
                patch.object(block_cutover, "transfer_raw_block", side_effect=transfer), \
                patch.object(gc, "emit_copy_progress"), patch("sys.stdout", stream):
            self.assertEqual(gc.copy_main(self.args), 1)
        out = json.loads(stream.getvalue())
        self.assertIn("blockFailure", out)
        self.assertNotIn("nvmeTransfer", out)
        self.assertNotIn("restart", out)
        self.assertIsNone(t.CURRENT.get())

    def test_no_receipt_on_bad_tree(self):
        from io import StringIO
        self.args.cutover_pass = "final-quiesced"
        self.args.profile = "posix"
        self.args.state = "/state"
        stream = StringIO()
        with t.monitor(self.args, self.payload), patch("sys.stdout", stream), \
                patch.object(gc, "final_owned_result", side_effect=ValueError("mtime mismatch")):
            with self.assertRaisesRegex(ValueError, "mtime mismatch"):
                gc._filesystem_pass(self.args, {})
        self.assertEqual(stream.getvalue(), "")

    def test_one_remaining_path_and_unrelated_paths(self):
        self.paths.return_value["x"] = ("other", "rdma", 13)
        self.guard.sample()
        self.assertTrue(self.guard.ready.is_set())
        self.assertEqual(self.guard.count, 0)
        self.paths.return_value.pop("a")
        self.guard.sample()
        self.assertFalse(self.guard.ready.is_set())

    def test_pause_then_same_incarnation(self):
        g = self.guard
        g.checkpoint(4096)
        self.paths.return_value = {}
        g.sample()
        self.assertFalse(g.ready.is_set())
        self.assertEqual(g.first, 4096)
        self.paths.return_value = {"b": (self.nqn, "tcp", 19)}
        g.sample()
        g.checkpoint(8192)
        self.assertEqual((g.count, g.completed), (1, 8192))

    def test_clone_is_pinned_instead_of_application_volume(self):
        seed = {"pv": "snapshot-restore"}
        self.assertFalse(t.attachment_pins(self.member, self.items, seed))
        self.items[0]["spec"]["source"]["persistentVolumeName"] = seed["pv"]
        self.assertEqual(t.attachment_pins(self.member, self.items, seed), self.pins)
        self.assertFalse(t.attachment_pins(self.member, self.items))

    def test_stale_attach_error_does_not_hide_a_successful_attachment(self):
        old = self.items[0]["status"]
        old["attachError"] = {"message": "previous attempt failed"}
        self.assertEqual(t.attachment_pins(self.member, self.items), self.pins)
        old["attached"] = False
        self.assertFalse(t.attachment_pins(self.member, self.items))
        old.update(attached=True, detachError=dict(message="not released"))
        self.assertFalse(t.attachment_pins(self.member, self.items))

    def test_missing_or_replaced_target_cannot_downgrade_a_verified_stage(self):
        from k8ator.block_cutover import CutoverError
        row = dict(self.member, nvmeTarget=self.pins["destination"][1])
        t.check_continuity(row)
        row.pop("copyPlacement")
        with self.assertRaises(CutoverError):
            t.check_continuity(row)
        row["nvmePermit"] = {"nvme": {**self.pins, "destination": self.pins["source"]}}
        with self.assertRaises(CutoverError):
            t.check_continuity(row)

    def test_independent_pass_receipts_and_bounded_history(self):
        first = dict(self.member, copyPass="warm")
        second = dict(self.member, copyPass="warm")
        for _ in range(20):
            first.update(nvmeTransfer=dict(pauses=2, waitMs=26000, pins=self.payload))
            t.retire_pass(first)
        self.assertEqual(first["nvmeHistory"], {"warm": dict(passes=20, pauses=40, waitMs=520000)})
        self.assertNotIn("nvmeTransfer", first)
        self.assertNotIn("nvmeHistory", second)

    def test_online_and_pinned_observation_cannot_grant_worker_relocation(self):
        from k8ator import worker_loss
        member = dict(self.member, volumeMode="Filesystem")
        member.pop("writePermit")
        member.pop("copyPlacement")
        pod = dict(metadata=dict(uid="copy"), spec=dict(nodeName="worker"))
        for item in self.items:
            item["spec"]["nodeName"] = "worker"
        with patch.object(t, "enabled", return_value=True), \
                patch.object(worker_loss, "_attachments", return_value=self.items):
            for options in (dict(warm=True), dict(copyNode="worker")):
                plan = dict(confirmOverwriteDestination=True, **options)
                engine = SimpleNamespace(plan=plan)
                row = member.copy()
                t.pin_local_copy(engine, row, pod)
                self.assertEqual(t.placement(row)["nvme"], self.pins)
                self.assertNotIn("copyPlacement", row)
                self.assertFalse(worker_loss.eligible(plan, row))
                t.retire_pass(row)
                self.assertFalse(t.placement(row))
            self.items[1]["spec"]["nodeName"] = "elsewhere"
            t.pin_local_copy(engine, row, pod)
            self.assertFalse(t.placement(row))

    def test_reattached_block_rechecks_both_disks_without_relocation(self):
        from k8ator import worker_loss
        from k8ator.block_cutover import CutoverError
        row = dict(self.member, volumeMode="Block", blockNode="worker", step="copying", intent="copy",
                   copyRecovery=dict(waiting=False, uid="previous", node="worker"))
        row.pop("writePermit")
        row.pop("copyPlacement")
        pod = dict(metadata=dict(uid="copy"), spec=dict(nodeName="worker"))
        for item in self.items:
            item["spec"]["nodeName"] = "worker"
        engine = SimpleNamespace(plan=dict(confirmOverwriteDestination=True))
        with patch.object(t, "enabled", return_value=True), \
                patch.object(worker_loss, "_attachments", return_value=self.items):
            for change in (dict(waiting=True), dict(node="other"), dict(uid="copy")):
                bad = dict(row, copyRecovery={**row["copyRecovery"], **change})
                t.pin_local_copy(engine, bad, pod)
                self.assertFalse(t.placement(bad))
            t.pin_local_copy(engine, row, pod)
        self.assertEqual(t.placement(row), dict(nvme=self.pins, podUid="copy"))
        self.assertFalse(worker_loss.eligible(engine.plan, row))
        row["copyRecovery"]["previousNvme"] = self.pins
        t.check_continuity(row)
        for side in t.SIDES:
            row["nvmePermit"]["nvme"] = {**self.pins, side: ["different", "disk"]}
            with self.assertRaises(CutoverError):
                t.check_continuity(row)
        row.pop("nvmePermit")
        with self.assertRaises(CutoverError):
            t.check_continuity(row)

    def test_second_outage_and_alternate_path(self):
        g = self.guard
        for n in range(2):
            g.checkpoint(100 + n)
            self.paths.return_value = {}
            g.sample()
            self.assertFalse(g.ready.is_set())
            self.paths.return_value = {"path": (self.nqn, "tcp", n + 21)}
            g.sample()
            g.checkpoint()
        self.assertEqual((g.count, g.first), (2, 100))

    def test_device_reuse_at_same_number(self):
        self.devices.return_value = {"a": (1, 3), "b": (2, 88)}
        with self.assertRaisesRegex(ValueError, "incarnation"):
            self.guard.sample()

    def test_approved_raw_attempt_waits_beyond_deadline_only_for_the_same_disks(self):
        for flag in ("block_attempt", "restart_prefix"):
            args = SimpleNamespace(**vars(self.args), detect_missing=True, **{flag: "proof"})
            guard = t.TransferGuard(args, self.payload)
            guard.sample()
            guard.checkpoint(4096)
            self.paths.return_value = {}
            guard.sample()
            guard.since -= 3 * t.MAX_WAIT
            guard.sample()
            self.assertFalse(guard.ready.is_set())
            self.paths.return_value = {"a": (self.nqn, "tcp", 12)}
            guard.sample()
            guard.checkpoint()
            self.assertEqual((guard.count, guard.first), (1, 4096))
            self.assertGreaterEqual(guard.seconds, 3 * t.MAX_WAIT)
            with patch.object(guard, "identities", return_value={"a": (1, 90), "b": (2, 4)}):
                with self.assertRaisesRegex(ValueError, "incarnation"):
                    guard.sample()

    def test_reconnect_after_deadline_cannot_clear_timeout(self):
        self.paths.return_value = {}
        self.guard.sample()
        self.guard.since -= t.MAX_WAIT
        self.paths.return_value = {"a": (self.nqn, "tcp", 12)}
        with self.assertRaisesRegex(ValueError, "deadline"):
            self.guard.sample()

    def test_terminal_path_loss_and_io_error_do_not_issue_receipts(self):
        with self.assertRaisesRegex(ValueError, "unavailable"):
            with t.monitor(self.args, self.payload) as g:
                self.paths.return_value = {}
                g.finish()
        self.assertIsNone(t.CURRENT.get())
        self.paths.return_value = {"a": (self.nqn, "tcp", 12)}
        with self.assertRaises(OSError):
            with t.monitor(self.args, self.payload):
                raise OSError("fsync failed")
        self.assertIsNone(t.CURRENT.get())

    def test_worker_threads_share_gate_and_watch_error_unblocks_safely(self):
        with patch.object(t, "INTERVAL", 0.01), self.assertRaises(ValueError):
            with t.monitor(self.args, self.payload) as g:
                progress = gc._CopyProgress()
                self.assertIs(progress.guard, g)
                self.paths.return_value = {}
                self.assertTrue(self.waiting(g))
                errors = []

                def copy():
                    try:
                        progress.report("copy", 10)
                    except ValueError:
                        errors.append(1)

                workers = [threading.Thread(target=copy) for _ in range(4)]
                for worker in workers:
                    worker.start()
                self.paths.side_effect = OSError("read failure")
                for worker in workers:
                    worker.join(timeout=2)
                self.assertEqual(len(errors), 4)
                g.finish()

    @staticmethod
    def waiting(g):
        for _ in range(100):
            if not g.ready.is_set():
                return True
            threading.Event().wait(0.01)
        return False

    def test_approval_requires_the_same_worker_and_pins(self):
        with t.monitor(self.args, self.payload) as g:
            proof = g.finish()
        report = {"nvmeTransfer": proof}
        self.assertTrue(t.validate(self.member, report))
        self.assertFalse(t.validate(self.member, {}))
        self.assertFalse(t.validate({}, report))
        self.assertTrue(t.validate({}, {}))
        for changes in ({"pins": "different"}, {"pauses": True}, {"waitMs": -5}, {"extra": 1}):
            self.assertFalse(t.validate(self.member, {"nvmeTransfer": {**proof, **changes}}))
        self.member["writePermit"] = "another"
        self.assertFalse(t.validate(self.member, report))

    def test_no_opt_in_for_nfs_unmonitored_or_ambiguous_attachment(self):
        self.assertTrue(t.enabled({}))
        for option in ("warm", "cloneSeed", "linkAware"):
            self.assertTrue(t.enabled({option: True}))
        self.assertFalse(t.enabled({"unixNfs": "source"}))
        for items in ([], self.items[:1], self.items + self.items):
            self.assertFalse(t.attachment_pins(self.member, items))
        self.items[1]["status"] = self.items[0]["status"]
        self.assertFalse(t.attachment_pins(self.member, self.items))
        self.assertNotIn(self.nqn, self.payload)
        self.assertNotIn("12345678-", self.payload)
        with self.assertRaises(ValueError):
            t.TransferGuard(self.args, json.dumps(dict(source=["a", "b"])))
