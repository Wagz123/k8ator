"""Production default regressions. Fake requests never talk to a cluster."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from k8ator import scan_walk as walk
from k8ator import block_cutover as block, controller, destination_access as access, group_cutover as group
from test_customer_tree import _identity, _mountinfo
from test_group_cutover import Clock, MemoryApi, claim, volume
from test_large_cutover import plan


class Filesystem(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.src, self.dst, self.state = (Path(tmp.name)/name for name in ("src", "dst", "state"))
        for root in self.src, self.dst, self.state:
            root.mkdir(mode=0o700)
        (self.src/"sequence").write_bytes(b"transaction 1")
        (self.src/"ledger").write_bytes(b"unchanged")
        os.setxattr(self.src/"ledger", "user.test", b"account")

    def seed(self, mutate):
        copy = group._copy_directory
        def advance(*args, **kwargs):
            copy(*args, **kwargs)
            mutate()
        with patch.object(group, "_copy_directory", advance):
            return group.initial_owned_copy(self.src, self.dst, "posix", _identity(), self.state,
                                            _mountinfo(self.src, self.dst))

    def advance(self):
        tmp = self.src / "new"
        tmp.write_bytes(b"transaction 2")
        tmp.replace(self.src/"sequence")

    def raced(self, name, when, *, live=True, second=False, fault=None):
        # Start with the ordinary independent baseline. Between that read and
        # the copy, the simulated application stages one atomic publication.
        directory, scan, open_at = group._copy_directory, os.scandir, os.open
        temporary = self.src / name
        fired = []
        def publish():
            if fired:
                return
            fired.append(name)
            if fault:
                raise fault
            temporary.replace(self.src / "sequence")
        class Race:
            def __init__(self, parent):
                self.entries = scan(parent)
            def __enter__(self):
                return self
            def __exit__(self, *args):
                self.entries.close()
            def __iter__(self):
                rows = {e.name:e for e in self.entries}
                if when == "stat":
                    publish()
                yield rows.pop(name)
                if second:
                    (selfsrc / "another").unlink()
                    yield rows.pop("another")
                yield from rows.values()
        selfsrc = self.src
        def raced_open(path, flags, *other, **kw):
            if (when == "open" and path == name and "dir_fd" in kw and
                    not flags & os.O_DIRECTORY and not flags & os.O_CREAT):
                publish()
            return open_at(path, flags, *other, **kw)
        def run(*args, **kw):
            temporary.write_bytes(b"transaction 2")
            if second:
                (self.src / "another").write_bytes(b"second")
            def source_scan(path):
                return Race(path) if os.path.samefile(path, self.src) else scan(path)
            token = group._file_workers.set(1)
            try:
                with patch.object(os, "scandir", source_scan), patch.object(os, "open", raced_open):
                    directory(*args, **kw)
            finally:
                group._file_workers.reset(token)
            self.assertEqual(fired, [name])
        with patch.object(group, "_copy_directory", run):
            if live:
                return group.initial_owned_copy(self.src, self.dst, "posix", _identity(), self.state,
                                                _mountinfo(self.src, self.dst))
            return group.copy_tree(self.src, self.dst, "posix", _mountinfo(self.src, self.dst))

    def interrupt_scans(self, events, calls):
        scan = group.manifest_summary
        def observe(root):
            calls.append(root)
            event = events.get(len(calls))
            if event:
                raise event
            return scan(root)
        return patch.object(group, "manifest_summary", observe)

    def test_live_scan_starts_over_from_root_and_brackets_readback(self):
        calls = []
        with self.interrupt_scans({1: walk.ScanMovement("directory changed")}, calls):
            self.assertTrue(self.seed(lambda: None)["exactFullTree"])
        self.assertEqual(calls, [self.src, self.src, self.src, self.dst, self.src])
        self.assertEqual((self.dst/"ledger").read_bytes(), b"unchanged")

    def test_one_allowance_scan_then_disappearance(self):
        calls = []
        with self.interrupt_scans({1: walk.ScanMovement("directory changed")}, calls):
            with self.assertRaisesRegex(ValueError, "changed repeatedly"):
                self.raced("next-281", "stat")
        self.assertEqual(calls, [self.src, self.src])
        self.assertFalse((self.state/"checkpoint.json").exists())

    def test_one_allowance_disappearance_then_scan(self):
        calls = []
        with self.interrupt_scans({2: walk.ScanMovement("directory changed")}, calls):
            with self.assertRaisesRegex(ValueError, "changed repeatedly"):
                self.raced("invoice-248", "open")
        self.assertEqual(calls, [self.src, self.src])
        self.assertFalse((self.state/"checkpoint.json").exists())

    def test_live_scan_does_not_retry_repeated_movement(self):
        calls = []
        with self.interrupt_scans({1: walk.ScanMovement(), 2: walk.ScanMovement()}, calls):
            with self.assertRaises(walk.ScanMovement):
                self.seed(lambda: None)
        self.assertEqual(calls, [self.src, self.src])
        self.assertFalse(list(self.dst.iterdir()))

    def test_live_scan_does_not_stack_reconciliation(self):
        calls = []
        with self.interrupt_scans({1: walk.ScanMovement()}, calls), patch.object(group, "_sync_owned_locked") as sync:
            with self.assertRaisesRegex(ValueError, "target readback"):
                self.seed(self.advance)
        sync.assert_not_called()

    def test_failed_scan_cannot_continue_on_replaced_root(self):
        def swap(root):
            root.rename(root.with_name("original"))
            root.mkdir(mode=0o700)
            raise walk.ScanMovement()
        with patch.object(group, "manifest_summary", side_effect=swap) as scan:
            with self.assertRaisesRegex(ValueError, "source root changed"):
                self.seed(lambda: None)
        self.assertEqual(scan.call_count, 1)
        self.assertFalse(list(self.dst.iterdir()))

    def test_ordinary_failed_source_summary_never_retries(self):
        for error in (walk.ScanError("directory changed"), PermissionError(13, "denied"), OSError(5, "io")):
            with self.subTest(error=error), patch.object(group, "manifest_summary", side_effect=error) as scan:
                with self.assertRaises(type(error)):
                    group.copy_tree(self.src, self.dst, "posix", _mountinfo(self.src, self.dst), live_seed=True)
                self.assertEqual(scan.call_count, 1)

    def test_destination_summary_never_retries(self):
        calls = []
        with self.interrupt_scans({3: walk.ScanMovement()}, calls):
            with self.assertRaises(walk.ScanMovement):
                self.seed(lambda: None)
        self.assertEqual(calls, [self.src, self.src, self.dst])

    def test_stopped_source_summary_never_retries(self):
        calls = []
        with self.interrupt_scans({1: walk.ScanMovement()}, calls):
            with self.assertRaises(walk.ScanMovement):
                group.copy_tree(self.src, self.dst, "posix", _mountinfo(self.src, self.dst))
        self.assertEqual(calls, [self.src])

    def test_summary_status_not_error_text_controls_native_movement(self):
        import subprocess
        import sys
        with patch.object(walk, "NATIVE_SCANNER", sys.executable):
            for status, expected in ((1, walk.ScanError), (5, walk.ScanMovement)):
                result = subprocess.CompletedProcess([], status, b"", b"directory changed")
                with patch("subprocess.run", return_value=result) as scan:
                    with self.assertRaises(expected) as caught:
                        walk.manifest_summary(self.src)
                    self.assertIs(type(caught.exception), expected)
                    self.assertEqual(scan.call_count, 1)

    def test_general_scanner_sees_actual_rename(self):
        fired = []
        def publish(parent, name):
            if not fired:
                fired.append(name)
                (self.src/name).rename(self.src/"renamed")
        with self.assertRaises(walk.ScanMovement):
            walk.manifest_tree(self.src, before_open=publish)

    def test_parallel_io_error_cannot_be_hidden_by_scan_movement(self):
        def failed(parent, name, *args):
            if name == "ledger":
                raise OSError(5, "storage failure")
            raise walk.ScanMovement()
        with patch.object(walk, "hash_regular_at", failed):
            with self.assertRaises((OSError, walk.ScanError)) as caught:
                walk.manifest_tree(self.src, workers=2, batch=1)
        self.assertNotIsInstance(caught.exception, walk.ScanMovement)

    def test_atomic_publish_before_entry_stat(self):
        self.assertTrue(self.raced(".transaction", "stat")["exactFullTree"])
        self.assertEqual((self.dst/"sequence").read_bytes(), b"transaction 2")
        self.assertFalse((self.dst/".transaction").exists())

    def test_unrelated_filename_publish_before_open(self):
        self.assertTrue(self.raced("next-batch-7359", "open")["exactFullTree"])
        self.assertEqual((self.dst/"sequence").read_bytes(), b"transaction 2")

    def test_live_seed_disallows_ongoing_churn(self):
        with self.assertRaisesRegex(ValueError, "changed repeatedly"):
            self.raced("invoice", "stat", second=True)
        self.assertFalse((self.state/"checkpoint.json").exists())

    def test_reappearing_source_name_is_not_a_confirmed_disappearance(self):
        with patch.object(group.os, "stat", return_value=object()):
            with self.assertRaisesRegex(ValueError, "reappeared"):
                group._LiveSeedMovement().confirm_missing(9, "same", "same", FileNotFoundError(2, "absent"))

    def test_no_acceptance_when_source_advances_again_during_independent_read(self):
        manifest = group.manifest_summary
        def change(root):
            result = manifest(root)
            if root == self.dst:
                (self.src/"sequence").write_bytes(b"transaction 3")
            return result
        with patch.object(group, "manifest_summary", change):
            with self.assertRaisesRegex(ValueError, "kept changing"):
                self.raced("atomic-write", "stat")
        self.assertFalse((self.state/"checkpoint.json").exists())

    def test_missing_name_does_not_mask_corrupt_target(self):
        manifest = group.manifest_summary
        def damaged(root):
            if root == self.dst:
                (self.dst/"ledger").write_bytes(b"bad")
            return manifest(root)
        with patch.object(group, "manifest_summary", damaged):
            with self.assertRaisesRegex(ValueError, "target readback"):
                self.raced("atomic-write", "open")
        self.assertFalse((self.state/"checkpoint.json").exists())

    def test_stopped_rename_is_fatal(self):
        with self.assertRaises(FileNotFoundError):
            self.raced("arbitrary", "open", live=False)

    def test_source_open_permission_failure_is_not_churn(self):
        with self.assertRaises(PermissionError):
            self.raced("arbitrary", "open", fault=PermissionError(13, "denied"))

    def test_source_open_io_error_is_not_churn(self):
        with self.assertRaisesRegex(OSError, "storage fault"):
            self.raced("arbitrary", "open", fault=OSError(5, "storage fault"))

    def test_interrupted_destination_write_is_never_a_missing_source(self):
        with patch.object(group, "_copy_new_contents", side_effect=FileNotFoundError(2, "staging fault")):
            with self.assertRaisesRegex(FileNotFoundError, "staging fault"):
                self.seed(lambda: None)
        self.assertFalse((self.state/"checkpoint.json").exists())

    def move_after_write(self, damage=lambda: None):
        # The last source name was already copied. Publish another file
        # during the native verification scan, before any checkpoint.
        calls = []
        def publish():
            damage()
            self.advance()
        with self.interrupt_scans({2: walk.ScanMovement()}, calls):
            return self.seed(publish)

    def test_one_post_copy_publication_is_verified_before_and_after_delta(self):
        from k8ator.fresh_read import verify_tree
        (self.src / "nested").mkdir()
        (self.src / "nested" / "extra").write_bytes(b"static")
        with patch.object(group, "_apply_manifest_diff", wraps=group._apply_manifest_diff) as diff:
            result = self.move_after_write()
        self.assertEqual(diff.call_count, 1)
        self.assertTrue(result["sourceAdvanced"] and result["exactFullTree"])
        self.assertEqual((self.dst / "sequence").read_bytes(), b"transaction 2")
        self.assertEqual(verify_tree(self.dst), verify_tree(self.src))
        self.assertFalse((self.state / "receipt.json").exists())

    def reject_post_copy_damage(self, damage):
        with patch.object(group, "_apply_manifest_diff") as diff:
            with self.assertRaisesRegex(ValueError, "target readback|identity or metadata"):
                self.move_after_write(damage)
        diff.assert_not_called()
        self.assertFalse((self.state / "checkpoint.json").exists())

    def test_prior_version_needs_same_length_and_time_content_readback(self):
        def damage():
            path = self.dst / "sequence"
            original = path.stat()
            path.write_bytes(b"transaction x")
            os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
            self.assertEqual(path.stat().st_size, original.st_size)
        self.reject_post_copy_damage(damage)

    def test_renamed_source_cannot_cover_damaged_application_xattr(self):
        self.reject_post_copy_damage(lambda: os.setxattr(self.dst / "ledger", "user.test", b"changed"))

    def test_equal_tree_on_replaced_source_directory_is_insufficient(self):
        from k8ator import seed_readback
        proof = seed_readback.SeedProof()
        proof.pin(self.src)
        self.src.rename(self.src.with_name("former"))
        self.src.mkdir(mode=0o700)
        with patch.object(seed_readback, "verify_tree", return_value=proof.settled) as read:
            with self.assertRaisesRegex(ValueError, "kept changing"):
                proof.require(self.src)
        read.assert_not_called()

    def test_verified_delta_rejects_incomplete_target_metadata(self):
        from k8ator import seed_readback
        read = seed_readback.verify_tree
        def observe(root):
            result = read(root)
            if Path(root) == self.dst:
                result["complete"] = False
            return result
        with patch.object(seed_readback, "verify_tree", observe):
            with self.assertRaisesRegex(ValueError, "independent online readback"):
                self.move_after_write()
        self.assertFalse((self.state / "receipt.json").exists())

    def test_renamed_source_cannot_cover_damaged_timestamp(self):
        self.reject_post_copy_damage(lambda: os.utime(self.dst / "sequence", ns=(0, 0)))

    def test_renamed_source_cannot_cover_changed_permissions(self):
        path = self.dst / "ledger"
        self.reject_post_copy_damage(lambda: path.chmod((path.stat().st_mode & 0o777) ^ 0o100))

    def test_recheck_rejects_continued_churn_even_if_next_copy_would_match(self):
        from k8ator import seed_readback
        read = seed_readback.verify_tree
        def change(root):
            result = read(root)
            (self.src / "sequence").write_bytes(b"transaction 3")
            return result
        with patch.object(seed_readback, "verify_tree", change), patch.object(group, "_apply_manifest_diff") as diff:
            with self.assertRaisesRegex(ValueError, "kept changing"):
                self.move_after_write()
        diff.assert_not_called()

    def test_post_copy_metadata_churn_during_delta_prevents_receipt(self):
        apply = group._apply_manifest_diff
        def change(*args):
            apply(*args)
            os.setxattr(self.src / "ledger", "user.test", b"changed")
        with patch.object(group, "_apply_manifest_diff", change):
            with self.assertRaisesRegex(ValueError, "readback"):
                self.move_after_write()
        self.assertFalse((self.state / "receipt.json").exists())

    def test_new_proof_does_not_repeat_access_or_read_error(self):
        from k8ator import seed_readback
        for error in (PermissionError(13, "access"), OSError(5, "io"), walk.ScanMovement()):
            with self.subTest(error=error), patch.object(seed_readback, "verify_tree", side_effect=error) as scan:
                with self.assertRaises(type(error)):
                    seed_readback.SeedProof().pin(self.src)
                self.assertEqual(scan.call_count, 1)

    def test_interrupted_verification_does_not_retry_a_destination_failure(self):
        calls = []
        with self.interrupt_scans({2: walk.ScanMovement(), 3: OSError(5, "target")}, calls):
            with self.assertRaisesRegex(OSError, "target"):
                self.seed(self.advance)
        self.assertEqual(calls, [self.src, self.src, self.dst])

    def test_missing_write_proof_fails_closed_without_repair(self):
        from k8ator import seed_readback
        with patch.object(seed_readback, "_MAX_ENTRIES", 1), patch.object(group, "_apply_manifest_diff") as diff:
            with self.assertRaisesRegex(ValueError, "bounded metadata"):
                self.move_after_write()
        diff.assert_not_called()

    def test_bounded_reconcile(self):
        result = self.seed(self.advance)
        self.assertTrue(result["sourceAdvanced"])
        self.assertTrue(result["exactFullTree"])
        self.assertEqual((self.dst/"sequence").read_bytes(), b"transaction 2")
        self.assertEqual(os.getxattr(self.dst/"ledger", "user.test"), b"account")
        self.assertFalse((self.state/"receipt.json").exists())

    def test_detect_corrupt_stable_file_even_as_source_moves(self):
        def fault():
            self.advance()
            (self.dst/"ledger").write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError, "target readback"):
            self.seed(fault)
        self.assertFalse((self.state/"checkpoint.json").exists())

    def test_retry_cannot_hide_corruption(self):
        apply = group._apply_manifest_diff
        def corrupt(*args):
            apply(*args)
            (self.dst/"ledger").write_bytes(b"corrupt")
        with patch.object(group, "_apply_manifest_diff", side_effect=corrupt) as retries:
            with self.assertRaisesRegex(ValueError, "readback failed"):
                self.seed(self.advance)
        self.assertEqual(retries.call_count, 1)
        self.assertFalse((self.state/"receipt.json").exists())

    def test_stopped_copy_does_not_accept_earlier_version(self):
        copy = group._copy_directory
        def moved(*args, **kwargs):
            copy(*args, **kwargs)
            self.advance()
        with patch.object(group, "_copy_directory", moved):
            with self.assertRaisesRegex(ValueError, "target readback"):
                group.copy_tree(self.src, self.dst, "posix", _mountinfo(self.src, self.dst))

    def test_writable_but_non_owned_destination(self):
        self.dst.chmod(0o777)
        info = self.dst.stat()
        with patch.object(access.os, "geteuid", return_value=info.st_uid + 1):
            self.assertEqual(access.inspect_target(self.dst), "owner")
        self.assertFalse(list(self.dst.iterdir()))
        self.assertEqual(access.inspect_target(self.dst), "ready")

    def test_recovery_directory(self):
        self.assertEqual(access.inspect_target(self.dst), "ready")
        folder = self.dst/"lost+found"
        folder.mkdir()
        (folder/"recovered").write_bytes(b"keep")
        self.assertEqual(access.inspect_target(self.dst), "populated")
        real = os.open
        def denied(path, *args, **kwargs):
            if path == "lost+found":
                raise PermissionError
            return real(path, *args, **kwargs)
        with patch.object(os, "open", side_effect=denied):
            self.assertEqual(access.inspect_target(self.dst), "recovery")
        self.assertEqual((folder/"recovered").read_bytes(), b"keep")
        folder.rename(self.state/"safe")
        folder.symlink_to(self.state/"safe")
        self.assertEqual(access.inspect_target(self.dst), "populated")


class DestinationProbe(unittest.TestCase):
    def test_refusal_precedes_scale_and_pv_policy_changes(self):
        api = MemoryApi()
        api.destination_access = "recovery"
        api.add("/apis/apps/v1/namespaces/lab/deployments/web", {
            "apiVersion":"apps/v1","kind":"Deployment",
            "metadata":dict(name="web",namespace="lab",uid="uid-web",resourceVersion="3"),
            "spec":dict(replicas=2,template=dict(spec=dict(volumes=[
                dict(name="data",persistentVolumeClaim=dict(claimName="alpha"))])))})
        for name, uid, pv, pvid in (("alpha","s","old","o"), ("stage","d","new","n")):
            api.add("/api/v1/namespaces/lab/persistentvolumeclaims/"+name, claim(name, uid, pv))
            api.add("/api/v1/persistentvolumes/"+pv, volume(pv,pvid,name,uid))
        spec = dict(namespace="lab",runId="check",fidelity="posix",quiesce="selected",
                    confirmOverwriteDestination=True,allowSetRetain=True,
                    scale=[dict(apiVersion="apps/v1",kind="Deployment",name="web")],
                    members=[dict(sourceClaim="alpha",destinationClaim="stage",sourcePv="old",destinationPv="new",
                                  targetStorageClass="example-storage-iscsi",volumeMode="Filesystem",
                                  expected=dict(source=dict(claimUid="s",pvUid="o"),
                                                destination=dict(claimUid="d",pvUid="n")))])
        clock = Clock()
        engine = group.GroupEngine(api,spec,"worker",sleep=clock.sleep,now=clock.now)
        with self.assertRaisesRegex(block.CutoverError,"lost[+]found"):
            engine.run()
        self.assertFalse(any("/scale" in path for _,path,_ in api.writes))
        self.assertTrue(engine.journal["preflightStopped"])
        self.assertIn("lost+found",controller.timed_status(engine.journal,{})["reason"])
        self.assertFalse(any("/pods/" in key for key in api.store))
        for name in ("old","new"):
            self.assertFalse(group.lock_holder(engine.pv(name)))
            self.assertEqual(engine.pv(name)["spec"]["persistentVolumeReclaimPolicy"], "Delete")
        check = access._pod(engine,engine.journal["members"]["alpha"])["spec"]
        self.assertEqual(check["securityContext"]["runAsUser"],65532)
        self.assertEqual(len(check["volumes"]),1)
        self.assertTrue(check["volumes"][0]["persistentVolumeClaim"]["readOnly"])
        self.assertTrue(check["containers"][0]["volumeMounts"][0]["readOnly"])
        self.assertFalse(check["automountServiceAccountToken"])


class Control(unittest.TestCase):
    def setUp(self):
        clock = Clock()
        self.api = MemoryApi()
        member = dict(sourceClaim="data", destinationClaim="stage", targetStorageClass="example-storage-iscsi",
                      sourcePv="old", destinationPv="new", volumeMode="Filesystem",
                      expected=dict(source=dict(claimUid="s", pvUid="o"), destination=dict(claimUid="d", pvUid="n")))
        for name, uid, pv, pvid in (("data","s","old","o"), ("stage","d","new","n")):
            self.api.add("/api/v1/namespaces/lab/persistentvolumeclaims/"+name, claim(name, uid, pv))
            self.api.add("/api/v1/persistentvolumes/"+pv, volume(pv,pvid,name,uid))
        self.plan = dict(namespace="lab", runId="seed", fidelity="posix", confirmOverwriteDestination=True,
                         allowSetRetain=True, members=[member], warm=True, quiesce="manual")
        engine = group.GroupEngine(self.api, self.plan, "worker", sleep=clock.sleep, now=clock.now)
        self.engine = engine
        engine.adopt_writer()
        engine.ensure_identified()
        engine.acquire_locks()
        engine.journal["members"]["data"].update(written=True, digest="a"*64, step="copied", intent="")
        engine.journal.update(phase="warm", destinationWritten=True, stagePass="initial", refreshNumber=0)
        engine.journal = engine.save_journal(engine.journal)
        self.data = self.api.store[engine.config_path()]["data"]

    def command(self, action):
        return controller.next_control(self.data, "lab", "seed", action)

    def test_cancel_and_repeat_after_crash(self):
        self.assertTrue(controller.timed_status(self.engine.journal, self.data)["canCancelSeed"])
        self.data["control"] = self.command("cancel")
        self.assertEqual(self.command("cancel"), self.data["control"])
        for action in ("refresh","finalize","schedule","unschedule"):
            with self.assertRaises(controller.ScheduleError):
                self.command(action)
        with patch.object(self.engine, "release_all_locks", side_effect=RuntimeError("crash")):
            with self.assertRaisesRegex(RuntimeError,"crash"):
                self.engine.wait_for_warm_control()
        clock = Clock()
        replacement = group.GroupEngine(self.api, self.plan, "other", sleep=clock.sleep, now=clock.now)
        self.assertEqual(replacement.run()["action"],"aborted")
        self.assertEqual(replacement.run()["action"],"aborted")
        self.data = self.api.store[replacement.config_path()]["data"]
        self.assertEqual(self.command("cancel"), self.data["control"])
        self.assertEqual(controller.timed_status(replacement.journal, self.data)["status"],"Cancelled")
        self.assertFalse(any(w[0]=="delete" or "/scale" in w[1] for w in self.api.writes))
        for name in ("old","new"):
            self.assertFalse(group.lock_holder(replacement.pv(name)))

    def test_winning_control_prevents_cancel(self):
        for action in ("refresh","finalize"):
            self.data.pop("control",None)
            self.data["control"] = self.command(action)
            with self.assertRaises(controller.ScheduleError):
                self.command("cancel")
            self.assertNotIn("canCancelSeed",controller.timed_status(self.engine.journal,self.data))

    def test_moved_binding_prohibits_cancel(self):
        self.data["control"] = self.command("cancel")
        self.api.store["/api/v1/persistentvolumes/new"]["metadata"]["uid"]="replacement"
        with self.assertRaises(block.CutoverError):
            self.engine.rollback(cancel=True,waiting=True)
        self.assertNotEqual(self.engine.journal["phase"],"aborted")


class Reads(unittest.TestCase):
    def test_named_scope_and_new_observation(self):
        api = block.Api("",block.ClusterRequests(None,None))
        self.addCleanup(api.close)
        calls = []
        def get(path):
            calls.append(path)
            return dict(metadata=dict(name=path.rsplit("/",1)[1],uid=revision))
        api.get = get
        owner = group.GroupEngine(api,plan(200,parallelCopies=2,copyNode="node"),"writer")
        with patch.dict(os.environ,K8ATOR_BULK_PV_INVENTORY="0"):
            for revision in ("first","second"):
                calls.clear()
                with owner._validation_view():
                    for _ in range(3):
                        for i in range(200):
                            for side in ("old","new"):
                                self.assertEqual(owner.pv(f"{side}-{i}")["metadata"]["uid"], revision)
                    self.assertIsNone(owner.pv("unrelated"))
                self.assertEqual(len(set(calls)),400)
                self.assertEqual(len(calls),400)
                self.assertIsNone(owner._view)

    def test_large_named_scan_earns_width_and_stops_on_pressure(self):
        api = block.Api("", block.ClusterRequests(None, None))
        self.addCleanup(api.close)
        engine = group.GroupEngine(api, plan(64, parallelCopies=2, copyNode="node"), "writer")
        widths, singles = [], []
        def batch(paths, *, wide=False):
            widths.append(wide)
            if len(widths) == 2:
                engine.pressure.observe(.1, 429)
            return [dict(metadata=dict(name=p.rsplit("/", 1)[1])) for p in paths]
        api.read_batch = batch
        def one(path):
            singles.append(path)
            return dict(metadata=dict(name=path.rsplit("/", 1)[1]))
        api.get = one
        with patch.dict(os.environ, K8ATOR_BULK_PV_INVENTORY="0"), engine._validation_view():
            self.assertEqual(engine.pv("old-0")["metadata"]["name"], "old-0")
        self.assertEqual(widths, [False, True])
        self.assertEqual(len(set(singles)), 96)

    def test_pinned_copy_records_intent_and_token_before_pod_creation(self):
        from copy import deepcopy
        api = MemoryApi()
        engine = group.GroupEngine(api, plan(1), "writer")
        item = dict(engine.plan["members"][0], step="pending")
        engine.journal = dict(members={"source-0":item}, phase="identified")
        saved = []
        def save(journal):
            saved.append(deepcopy(journal))
            return deepcopy(journal)
        def placement(row):
            if saved:
                raise block.CutoverError(["placement changed before create"])
        with patch.object(engine, "check_copy_placement", side_effect=placement), \
             patch.object(engine, "live_binding", return_value={"generation": 7}), \
             patch.object(engine, "capacity_bytes", return_value=42), \
             patch.object(engine, "save_journal", side_effect=save), \
             patch.object(group, "helper_pod", return_value={"metadata":{"name":"test"}}), \
             patch.object(engine, "pod", return_value=None), \
             self.assertRaisesRegex(block.CutoverError, "placement changed"):
            list(engine.copy_steps("source-0"))
        self.assertEqual(len(saved), 1)
        row = saved[0]["members"]["source-0"]
        self.assertEqual(row["intent"], "copy")
        self.assertEqual(row["receiptBinding"], {"generation": 7})
        self.assertTrue(row["helperToken"])
        self.assertFalse(api.writes)
