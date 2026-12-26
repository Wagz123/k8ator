"""Initial, warm, and final on one owned mount. The handoff reprints the final receipt."""
import io
import json
import os
import stat
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from k8ator.fresh_read import DIGEST_FORMAT, verify_tree
from k8ator.group_cutover import (
    consume_matching_receipt, copy_main, helper_pod, initial_owned_copy, owned_identity,
    refuse_identical_replacement, sync_owned_tree,
)


def _identity(run_id="owned1", cluster_uid="cluster-uid", namespace_uid="ns-uid"):
    return owned_identity("k8ator-int-guard", run_id, "src-uid", "src-pv", "dst-uid", "dst-pv", cluster_uid, namespace_uid)


def named_acl(principal):
    entries = ((1, 6, 0xffffffff), (2, 4, principal), (4, 4, 0xffffffff),
               (16, 4, 0xffffffff), (32, 0, 0xffffffff))
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *entry) for entry in entries)


class Args:
    def __init__(self, source, destination, cutover_pass, state):
        self.mode = "Filesystem"
        self.profile = "posix"
        self.source = str(source)
        self.destination = str(destination)
        self.cutover_pass = cutover_pass
        self.namespace = "k8ator-int-guard"
        self.run_id = "owned1"
        self.generation = 3
        self.source_uid = "src-uid"
        self.source_pv_uid = "src-pv"
        self.destination_uid = "dst-uid"
        self.destination_pv_uid = "dst-pv"
        self.cluster_uid = "cluster-uid"
        self.namespace_uid = "ns-uid"
        self.bytes = None
        self.state = str(state)


class OwnedHandoffTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "source"
        self.dest = self.root / "dest"
        self.source.mkdir()
        self.dest.mkdir()
        (self.dest / "lost+found").mkdir(mode=0o700)
        (self.source / "lost+found").mkdir(mode=0o700)
        self.state = self.root / "state"
        os.mkdir(self.state, 0o700)
        (self.source / "keep.txt").write_bytes(b"keep-v1")
        (self.source / "old.txt").write_bytes(b"old-bytes")
        (self.source / "gone.txt").write_bytes(b"gone-bytes")
        self.identity = _identity()
        self.mountinfo = "\n".join([
            f"10 1 98:1 /export/src {self.source} rw - ext4 /dev/loop20 rw",
            f"11 1 98:2 /export/dst {self.dest} rw - ext4 /dev/loop21 rw",
        ])

    def _run(self, cutover_pass, single_phase=False):
        buf = io.StringIO()
        args = Args(self.source, self.dest, cutover_pass, self.state)
        args.mountinfo = self.mountinfo
        args.single_phase = single_phase
        with redirect_stdout(buf):
            self.assertEqual(copy_main(args), 0)
        lines = [line for line in buf.getvalue().splitlines() if line.strip()]
        return lines[-1]

    def test_unix_refresh_metadata_only_and_directories(self):
        from unittest.mock import patch
        with patch("k8ator.unix_nfs._devices", {self.source.stat().st_dev: ("ext4", False)}):
            self._run("initial")
            path = self.source / "keep.txt"
            inode = (self.dest / "keep.txt").stat().st_ino
            path.chmod(0o600)
            (self.source / "new").mkdir(mode=0o750)
            self._run("warm")
            self.assertEqual(stat.S_IMODE((self.dest / "keep.txt").stat().st_mode), 0o600)
            self.assertEqual((self.dest / "keep.txt").stat().st_ino, inode)
            path.chmod(0o640)
            (self.source / "new").chmod(0o700)
            self._run("final-quiesced")
            self.assertEqual(stat.S_IMODE((self.dest / "keep.txt").stat().st_mode), 0o640)
            self.assertEqual(stat.S_IMODE((self.dest / "new").stat().st_mode), 0o700)

    def test_unix_refresh_rejects_foreign_permission_change(self):
        from unittest.mock import patch
        with patch("k8ator.unix_nfs._devices", {self.source.stat().st_dev: ("ext4", False)}):
            self._run("initial")
            (self.dest / "keep.txt").chmod(0o400)
            with self.assertRaisesRegex(ValueError, "destination manifest does not match"):
                self._run("warm")
            self.assertEqual(stat.S_IMODE((self.dest / "keep.txt").stat().st_mode), 0o400)

    def _partial(self):
        from unittest.mock import patch
        args = Args(self.source, self.dest, "final-quiesced", self.state)
        args.single_phase, args.link_aware = True, False
        args.mountinfo, args.file_attempt = self.mountinfo, "attempt"
        def interrupted(src, dst, *unused):
            os.write(dst, os.pread(src, 3, 0))
            raise RuntimeError("simulated power loss")
        with patch("k8ator.group_cutover._copy_new_contents", interrupted), self.assertRaisesRegex(RuntimeError, "power loss"):
            copy_main(args)
        args.recover_files = args.file_attempt
        args.file_attempt = None
        return args

    def test_offline_restart_rechecks_full_file_and_metadata(self):
        from unittest.mock import patch
        os.setxattr(self.source / "old.txt", "user.app", b"proof")
        args = self._partial()
        stream = io.StringIO()
        with patch("k8ator.posix_tree.filesystem_of_fd", return_value="ext4"), redirect_stdout(stream):
            copy_main(args)
        report = json.loads(stream.getvalue().splitlines()[-1])
        self.assertTrue(report["cutoverEligible"])
        self.assertTrue(report["exactFullTree"])
        self.assertEqual(report["readbackDigest"], verify_tree(self.source)["sha256"])
        self.assertEqual(verify_tree(self.dest)["mtimeDigest"], verify_tree(self.source)["mtimeDigest"])
        self.assertEqual(os.getxattr(self.dest / "old.txt", "user.app"), b"proof")

    def test_crash_zero_pages_are_repaired_only_in_a_short_file(self):
        from unittest.mock import patch
        source, target = self.source / "payload", self.dest / "payload"
        data = b"a" * 4096 + b"b" * 4096 + b"c" * 8192
        source.write_bytes(data)
        args = self._partial()
        partial = data[:4096] + bytes(4096) + data[8192:12288]
        with patch("k8ator.posix_tree.filesystem_of_fd", return_value="ext4"):
            for conflict in (partial + data[-4096:], data[:4096] + b"x" + bytes(4095), data[:4096] + bytes(100)):
                target.write_bytes(conflict)
                with self.assertRaisesRegex(ValueError, "Unexpected data"):
                    copy_main(args)
                self.assertEqual(target.read_bytes(), conflict)
            target.write_bytes(partial)
            with redirect_stdout(io.StringIO()):
                copy_main(args)
            self.assertEqual(target.read_bytes(), data)

    def test_wrong_identity_marker_unknown_name_and_conflicting_bytes_stop_before_writes(self):
        from unittest.mock import patch
        args = self._partial()
        args.recover_files = "wrong"
        with self.assertRaisesRegex(ValueError, "does not match"):
            copy_main(args)
        args.recover_files = "attempt"
        foreign = self.dest / "unrelated"
        foreign.write_bytes(b"untouched")
        with patch("k8ator.posix_tree.filesystem_of_fd", return_value="ext4"):
            with self.assertRaisesRegex(ValueError, "Unexpected path"):
                copy_main(args)
            self.assertEqual(foreign.read_bytes(), b"untouched")
            foreign.unlink()
            target = next(p for p in self.dest.iterdir() if p.is_file())
            target.write_bytes(b"BAD")
            with self.assertRaisesRegex(ValueError, "Unexpected data"):
                copy_main(args)
            self.assertEqual(target.read_bytes(), b"BAD")

    def test_unpublished_zero_change_refresh_keeps_the_previous_checkpoint(self):
        from unittest.mock import patch
        self._run("initial")
        checkpoint = self.state / "checkpoint.json"
        previous = checkpoint.read_bytes()
        self.assertFalse((self.state / "checkpoint.idx").exists())
        with patch("k8ator.private_state.os.replace", side_effect=OSError("publication interrupted")):
            with self.assertRaisesRegex(OSError, "publication interrupted"):
                self._run("warm")
        self.assertEqual(checkpoint.read_bytes(), previous)
        self.assertFalse(list(self.state.glob(".checkpoint-*")))
        result = json.loads(self._run("final-quiesced"))
        self.assertTrue(result["cutoverEligible"])
        self.assertEqual(stat.S_IMODE(checkpoint.stat().st_mode), 0o600)

    def test_application_attributes_on_root_directory_and_file_follow_source(self):
        os.mkdir(self.source / "dir")
        paths = ("", "dir", "keep.txt")
        raw_name = b"user.key\\xff"
        for path in paths:
            os.setxattr(self.source / path, raw_name, b"\\x00\\xff")
            os.setxattr(self.source / path, "user.Old", b"")
        self._run("initial")
        inode = (self.dest / "keep.txt").stat().st_ino
        for path in paths:
            self.assertEqual(os.getxattr(self.dest / path, raw_name), b"\\x00\\xff")
            os.removexattr(self.source / path, "user.Old")
            os.setxattr(self.source / path, "user.old", b"")
            os.setxattr(self.source / path, raw_name, b"\\xff\\t\\n")
        receipt = json.loads(self._run("final-quiesced"))
        self.assertTrue(receipt["cutoverEligible"])
        self.assertEqual((self.dest / "keep.txt").stat().st_ino, inode)
        for path in paths:
            self.assertEqual(os.getxattr(self.dest / path, raw_name), b"\\xff\\t\\n")
            self.assertEqual(os.getxattr(self.dest / path, "user.old"), b"")
            self.assertNotIn("user.Old", os.listxattr(self.dest / path))
            self.assertEqual((self.dest / path).stat().st_mtime_ns, (self.source / path).stat().st_mtime_ns)

    def test_owned_stage_tracks_changed_named_acl_and_default_acl_without_touching_mode(self):
        file = self.source / "keep.txt"
        os.setxattr(file, "system.posix_acl_access", named_acl(1234))
        self._run("initial")
        inode = (self.dest / "keep.txt").stat().st_ino
        os.setxattr(file, "system.posix_acl_access", named_acl(2345))
        os.setxattr(self.source, "system.posix_acl_default", named_acl(3456))
        self._run("warm")
        self.assertEqual(os.getxattr(self.dest / "keep.txt", "system.posix_acl_access"), named_acl(2345))
        self.assertEqual(os.getxattr(self.dest, "system.posix_acl_default"), named_acl(3456))
        os.removexattr(self.source, "system.posix_acl_default")
        os.removexattr(file, "system.posix_acl_access")
        self.assertTrue(json.loads(self._run("final-quiesced"))["cutoverEligible"])
        self.assertNotIn("system.posix_acl_default", os.listxattr(self.dest))
        self.assertNotIn("system.posix_acl_access", os.listxattr(self.dest / "keep.txt"))
        self.assertEqual((self.dest / "keep.txt").stat().st_ino, inode)
        self.assertEqual((self.dest / "keep.txt").stat().st_mode, file.stat().st_mode)

    def test_stage_only_acl_blocks_even_if_source_payload_changed(self):
        os.setxattr(self.source / "keep.txt", "system.posix_acl_access", named_acl(1234))
        self._run("initial")
        os.setxattr(self.dest / "keep.txt", "system.posix_acl_access", named_acl(2345))
        (self.source / "keep.txt").write_bytes(b"new payload")
        with self.assertRaisesRegex(ValueError, "POSIX security does not match"):
            self._run("final-quiesced")
        self.assertEqual((self.dest / "keep.txt").read_bytes(), b"keep-v1")
        self.assertEqual(os.getxattr(self.dest / "keep.txt", "system.posix_acl_access"), named_acl(2345))

    def test_foreign_root_acl_is_never_adopted_as_owned(self):
        os.setxattr(self.dest, "system.posix_acl_default", named_acl(1234))
        self._run("initial")
        self.assertFalse(json.loads((self.state / "checkpoint.json").read_text())["rootSecurityMatched"])
        with self.assertRaises(ValueError):
            self._run("final-quiesced")
        self.assertEqual(os.getxattr(self.dest, "system.posix_acl_default"), named_acl(1234))

    def test_legacy_acl_checkpoint_requires_live_agreement_before_upgrade(self):
        self._run("initial")
        path = self.state / "checkpoint.json"
        saved = json.loads(path.read_text())
        for key in ("posixSecurityDigest", "rootSecurityMatched"):
            saved.pop(key)
        path.write_text(json.dumps(saved))
        os.setxattr(self.source, "system.posix_acl_default", named_acl(1234))
        with self.assertRaisesRegex(ValueError, "POSIX security does not match"):
            self._run("warm")
        os.removexattr(self.source, "system.posix_acl_default")
        self._run("warm")
        self.assertTrue(json.loads(path.read_text())["rootSecurityMatched"])

    def test_stage_application_attribute_drift_blocks_before_copy(self):
        self._run("initial")
        os.setxattr(self.dest / "keep.txt", "user.changed", b"stage-only")
        (self.source / "keep.txt").write_bytes(b"new source payload")
        with self.assertRaisesRegex(ValueError, "extended attributes do not match"):
            self._run("final-quiesced")
        self.assertEqual((self.dest / "keep.txt").read_bytes(), b"keep-v1")
        self.assertEqual(os.getxattr(self.dest / "keep.txt", "user.changed"), b"stage-only")
        self.assertFalse((self.state / "receipt.json").exists())

    def test_legacy_checkpoint_allows_new_source_attributes_only_on_clean_stage(self):
        self._run("initial")
        checkpoint = self.state / "checkpoint.json"
        saved = json.loads(checkpoint.read_bytes())
        saved.pop("applicationXattrDigest")
        checkpoint.write_text(json.dumps(saved))
        os.setxattr(self.dest, "user.foreign", b"")
        with self.assertRaisesRegex(ValueError, "extended attributes do not match"):
            self._run("warm")
        os.removexattr(self.dest, "user.foreign")
        os.setxattr(self.source, "user.new", b"")
        self.assertTrue(json.loads(self._run("final-quiesced"))["cutoverEligible"])
        self.assertEqual(os.getxattr(self.dest, "user.new"), b"")

    def test_initial_preserves_foreign_application_attribute_on_destination_root(self):
        os.setxattr(self.dest, "user.foreign", b"")
        with self.assertRaisesRegex(ValueError, "destination root"):
            self._run("initial")
        self.assertEqual(os.getxattr(self.dest, "user.foreign"), b"")
        self.assertFalse((self.dest / "keep.txt").exists())

    def test_single_phase_copies_a_fresh_empty_target_and_reads_it_back(self):
        result = json.loads(self._run("final-quiesced", single_phase=True))
        self.assertTrue(result["exactFullTree"])
        self.assertTrue(result["cutoverEligible"])
        self.assertRegex(result["readbackDigest"], "^[a-f0-9]{64}$")
        self.assertEqual((self.dest / "keep.txt").read_bytes(), b"keep-v1")
        self.assertEqual(json.loads(self._run("final-quiesced", single_phase=True)), result)

    def test_single_phase_refuses_foreign_data_and_partial_state(self):
        foreign = self.dest / ".k8ator"
        foreign.write_bytes(b"customer")
        with self.assertRaises(ValueError):
            self._run("final-quiesced", single_phase=True)
        self.assertEqual(foreign.read_bytes(), b"customer")
        foreign.unlink()
        (self.state / "interrupted").touch()
        with self.assertRaises(ValueError):
            self._run("final-quiesced", single_phase=True)
        self.assertFalse((self.dest / "keep.txt").exists())

    def test_initial_warm_final_and_exact_handoff_receipt(self):
        initial = json.loads(self._run("initial"))
        self.assertEqual(initial["pass"], "initial")
        self.assertFalse(initial["cutoverEligible"])
        self.assertIsNone(initial["names"])
        self.assertEqual(sorted(p.name for p in self.dest.iterdir() if p.is_file()), ["gone.txt", "keep.txt", "old.txt"])
        keep = self.dest / "keep.txt"
        keep_inode = keep.stat().st_ino
        (self.source / "keep.txt").write_bytes(b"keep-v2")
        (self.source / "old.txt").rename(self.source / "renamed.txt")
        (self.source / "gone.txt").unlink()
        (self.source / "added.txt").write_bytes(b"added-bytes")
        warm = json.loads(self._run("warm"))
        self.assertEqual(warm["pass"], "warm")
        self.assertIsNone(warm["names"])
        self.assertEqual(sorted(p.name for p in self.dest.iterdir() if p.is_file()), ["added.txt", "keep.txt", "renamed.txt"])
        self.assertEqual((self.dest / "keep.txt").read_bytes(), b"keep-v2")
        self.assertEqual((self.dest / "renamed.txt").read_bytes(), b"old-bytes")
        self.assertEqual((self.dest / "added.txt").read_bytes(), b"added-bytes")
        self.assertFalse((self.dest / "old.txt").exists())
        self.assertFalse((self.dest / "gone.txt").exists())
        renamed_inode = (self.dest / "renamed.txt").stat().st_ino
        self.assertNotEqual((self.dest / "keep.txt").stat().st_ino, keep_inode)
        final_text = self._run("final-quiesced")
        final = json.loads(final_text)
        self.assertTrue(final["cutoverEligible"])
        self.assertEqual(final["pass"], "final-quiesced")
        self.assertIsNone(final["names"])
        self.assertEqual((self.dest / "renamed.txt").stat().st_ino, renamed_inode)
        again = self._run("final-quiesced")
        self.assertEqual(again, final_text)
        self.assertEqual((self.dest / "renamed.txt").stat().st_ino, renamed_inode)
        stored = (self.state / "receipt.json").read_text(encoding="utf-8")
        self.assertEqual(stored, final_text)
        self.assertFalse((self.dest / ".k8ator").exists())
        handoff = Args(self.source, self.dest, "final-quiesced", self.state)
        handoff.run_id = "handoff9"
        handoff.generation = 11
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(copy_main(handoff), 0)
        reused = json.loads(buf.getvalue())
        self.assertEqual(reused["sha256"], final["sha256"])
        self.assertEqual(reused["names"], final["names"])
        self.assertEqual(reused["bytes"], final["bytes"])
        self.assertEqual(reused["runId"], "handoff9")
        self.assertEqual(reused["generation"], 11)
        self.assertTrue(reused["cutoverEligible"])
        self.assertEqual((self.dest / "renamed.txt").stat().st_ino, renamed_inode)
        self.assertEqual((self.state / "receipt.json").read_text(encoding="utf-8"), stored)

    def test_unowned_marker_is_not_cleared_or_accepted_as_first_use(self):
        marker_root = self.root / "unowned"
        marker_root.mkdir(mode=0o777)
        marker = marker_root / "marker"
        marker.write_bytes(b"k8ator-int-guard\n")
        os.chmod(marker_root, 0o777)
        with self.assertRaises(ValueError):
            initial_owned_copy(self.source, marker_root, "posix", self.identity, self.state)
        with self.assertRaises(ValueError):
            sync_owned_tree(self.source, marker_root, "posix", self.identity, self.state)
        self.assertEqual(marker.read_bytes(), b"k8ator-int-guard\n")
        self.assertEqual(stat.S_IMODE(marker_root.stat().st_mode), 0o777)
        self.assertFalse((marker_root / ".k8ator").exists())

    def test_tampered_destination_is_not_rewritten_over_its_receipt(self):
        self._run("initial")
        (self.source / "keep.txt").write_bytes(b"keep-v2")
        text = self._run("final-quiesced")
        self.assertIn('"names":null', text)
        self.assertIn('"sha256":"', text)
        (self.dest / "keep.txt").write_bytes(b"tampered")
        with self.assertRaises(ValueError):
            consume_matching_receipt(self.source, self.dest, self.identity, self.state)
        self.assertEqual((self.dest / "keep.txt").read_bytes(), b"tampered")

    def test_wrong_cluster_uid_does_not_prune(self):
        initial_owned_copy(self.source, self.dest, "posix", self.identity, self.state, self.mountinfo)
        initial_root = self.dest.stat()
        stray = self.dest / "stray.txt"
        stray.write_bytes(b"stray")
        lock = (self.state / "lease").stat()
        wrong = _identity(cluster_uid="other-cluster")
        with self.assertRaises(ValueError):
            sync_owned_tree(self.source, self.dest, "posix", wrong, self.state)
        self.assertEqual(stray.read_bytes(), b"stray")
        self.assertEqual(self.dest.stat().st_ino, initial_root.st_ino)
        self.assertEqual((self.state / "lease").stat().st_ino, lock.st_ino)

    def test_later_run_prunes_only_after_volume_proof(self):
        initial_owned_copy(self.source, self.dest, "posix", self.identity, self.state, self.mountinfo)
        initial_root = self.dest.stat()
        stray = self.dest / "stray.txt"
        stray.write_bytes(b"stray")
        # The checkpoint is the initial tree. A stray file makes the live manifest differ,
        # so pruning is refused until the checkpoint is the manifest we are allowed to edit.
        # Put the stray in place only after recording it as the checkpoint by using a matching tree.
        stray.unlink()
        keep_inode = (self.dest / "keep.txt").stat().st_ino
        (self.dest / "extra.txt").write_bytes(b"extra")
        # extra is not in the checkpoint, so the manifest differs and prune is refused.
        with self.assertRaises(ValueError):
            sync_owned_tree(self.source, self.dest, "posix", _identity(run_id="warm-2"), self.state)
        self.assertTrue((self.dest / "extra.txt").exists())
        (self.dest / "extra.txt").unlink()
        os.utime(self.dest, ns=(initial_root.st_atime_ns, initial_root.st_mtime_ns))
        (self.source / "gone.txt").unlink()
        sync_owned_tree(self.source, self.dest, "posix", _identity(run_id="warm-2"), self.state)
        self.assertFalse((self.dest / "gone.txt").exists())
        self.assertEqual((self.dest / "keep.txt").stat().st_ino, keep_inode)
        initial = json.loads((self.state / "initial.json").read_text())
        with self.assertRaises(ValueError):
            refuse_identical_replacement(self.dest, "keep.txt", initial)

    def test_unchanged_stage_has_a_frozen_receipt_without_rewriting_payload(self):
        initial = json.loads(self._run("initial"))
        payload = self.dest / "keep.txt"
        before = payload.stat()
        final = json.loads(self._run("final-quiesced"))
        self.assertEqual(initial["sha256"], final["sha256"])
        self.assertTrue(final["cutoverEligible"])
        self.assertEqual(final["readbackDigest"], verify_tree(self.source)["sha256"])
        self.assertEqual(final["digestFormat"], DIGEST_FORMAT)
        self.assertEqual((before.st_ino, before.st_mtime_ns), (payload.stat().st_ino, payload.stat().st_mtime_ns))

    def test_identical_bytes_do_not_admit_a_replaced_claim_or_volume(self):
        self._run("initial")
        for field in ("source_uid", "source_pv_uid", "destination_uid", "destination_pv_uid"):
            with self.subTest(field=field):
                args = Args(self.source, self.dest, "final-quiesced", self.state)
                setattr(args, field, "replacement")
                with self.assertRaisesRegex(ValueError, "staging binding does not match"):
                    copy_main(args)
                self.assertFalse((self.state / "receipt.json").exists())

    def test_source_timestamp_only_update_is_copied_and_receipted(self):
        self._run("initial")
        when = 1700000000123456789
        for path in (self.source, self.source / "keep.txt"):
            os.utime(path, ns=(path.stat().st_atime_ns, when))
        receipt = json.loads(self._run("final-quiesced"))
        self.assertEqual((self.dest / "keep.txt").stat().st_mtime_ns, when)
        self.assertEqual(self.dest.stat().st_mtime_ns, when)
        self.assertEqual(receipt["mtimeDigest"], verify_tree(self.dest)["mtimeDigest"])

    def test_destination_timestamp_only_change_refuses_without_repair(self):
        self._run("initial")
        file = self.dest / "keep.txt"
        when = file.stat().st_mtime_ns - 1
        os.utime(file, ns=(file.stat().st_atime_ns, when))
        with self.assertRaisesRegex(ValueError, "modification times"):
            self._run("final-quiesced")
        self.assertEqual(file.stat().st_mtime_ns, when)
        self.assertFalse((self.state / "receipt.json").exists())

    def test_same_bytes_do_not_certify_a_changed_hard_link_relationship(self):
        self._run("initial")
        original = self.source / "keep.txt"
        linked = self.source / "linked"
        os.link(original, linked)
        (self.dest / "linked").write_bytes(original.read_bytes())
        self.assertFalse(verify_tree(self.source)["complete"])
        self.assertRegex(verify_tree(self.source)["metadataReason"], "hard-link topology")
        with self.assertRaises(ValueError):
            self._run("final-quiesced")
        self.assertFalse((self.state / "receipt.json").exists())

    def test_unchanged_payload_with_different_root_metadata_is_refused(self):
        self._run("initial")
        before = (self.dest / "keep.txt").read_bytes()
        self.dest.chmod(0o711)
        with self.assertRaises(ValueError):
            self._run("final-quiesced")
        self.assertEqual((self.dest / "keep.txt").read_bytes(), before)
        self.assertFalse((self.state / "receipt.json").exists())

    def test_filesystem_helper_has_no_fs_group(self):
        pod = helper_pod("lab", "run1", {"sourceClaim": "src", "destinationClaim": "dst"}, {"image": "k8ator:test", "fidelity": "posix"}, "t" * 8)
        self.assertNotIn("fsGroup", json.dumps(pod))
        mounts = pod["spec"]["containers"][0]["volumeMounts"]
        self.assertEqual(mounts[0]["mountPath"], "/src")
        self.assertTrue(mounts[0]["readOnly"])
        self.assertEqual(mounts[1]["mountPath"], "/dst")
        self.assertNotIn("readOnly", mounts[1])


if __name__ == "__main__":
    unittest.main()
