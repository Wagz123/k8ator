"""Durable staged resume never obtains authority from customer files."""
from pathlib import Path
import errno
import os
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from k8ator import group_cutover as group, link_stage


class DurableStage(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.src, self.dst, self.state = [Path(work.name) / d for d in ("src", "dst", "state")]
        for d in (self.src, self.dst, self.state):
            d.mkdir(mode=0o700)
        self.identity = group.owned_identity("app", "run", "a", "b", "c", "d", "e", "f")
        self.args = SimpleNamespace(source=str(self.src), destination=str(self.dst), state=str(self.state),
                                    mode="Filesystem", run_id="run", namespace="app", generation=1,
                                    source_uid="a", source_pv_uid="b", destination_uid="c", destination_pv_uid="d",
                                    single_phase=False, link_aware=False, durable_stage=True)
        self.file = self.src / "data"
        self.file.write_bytes(b"a" * 16384)
        (self.src / "same").write_bytes(b"never edit")
        (self.src / ".hidden").write_bytes(b"old")

    def copy(self, step, retry=False):
        self.args.cutover_pass = step
        self.args.generation += 1
        self.args.file_attempt = None if retry else step
        self.args.recover_files = step if retry else None
        with patch.object(group, "mount_identity_problems", return_value=[]), \
             patch.object(link_stage.trees, "filesystem_of_fd", return_value="ext4"):
            return link_stage.copy(self.args, self.identity)

    def fail(self, step):
        def lost(src, dst, *unused, **kwargs):
            os.pwrite(dst, os.pread(src, 4096, 0), 0)
            os.fsync(dst)
            raise RuntimeError("worker lost")
        with patch("k8ator.transfer.copy_fds", side_effect=lost), self.assertRaisesRegex(RuntimeError, "worker lost"):
            self.copy(step)

    def partial(self, step="final-quiesced"):
        self.assertFalse(self.copy("initial")["cutoverEligible"])
        self.file.write_bytes(b"z" * 16384)
        (self.src / ".hidden").unlink()
        self.fail(step)
        self.assertEqual((self.dst / "data").read_bytes(), b"z" * 4096 + b"a" * 12288)

    def test_initial_failure_refresh_and_frozen_pass(self):
        self.fail("initial")
        self.assertFalse(self.copy("initial", True)["cutoverEligible"])
        self.file.write_bytes(b"b" * 16384)
        self.fail("warm")
        self.assertFalse(self.copy("warm", True)["cutoverEligible"])
        self.file.write_bytes(b"c" * 16384)
        self.fail("final-quiesced")
        receipt = self.copy("final-quiesced", True)
        self.assertTrue(receipt["cutoverEligible"])
        self.assertEqual(self.file.read_bytes(), (self.dst / "data").read_bytes())
        self.assertGreaterEqual(receipt["fidelity"]["metadata"]["partialBytesChecked"], 16384)
        from k8ator.fresh_read import verify_tree
        self.assertEqual(receipt["readbackDigest"], verify_tree(self.dst)["sha256"])

    def test_repeated_retry_same_original_attempt(self):
        self.partial()
        for _ in range(2):
            with patch("k8ator.transfer.copy_fds", side_effect=RuntimeError), self.assertRaises(RuntimeError):
                self.copy("final-quiesced", True)
        self.assertTrue(self.copy("final-quiesced", True)["cutoverEligible"])
        self.assertFalse((self.dst / ".hidden").exists())

    def test_conflict_or_unexpected_path_refused_before_any_change(self):
        self.partial()
        data = self.dst / "data"
        with data.open("r+b") as out:
            out.seek(11500)
            out.write(b"X")
        prior = data.read_bytes()
        with self.assertRaisesRegex(ValueError, "outside both"):
            self.copy("final-quiesced", True)
        self.assertEqual(prior, data.read_bytes())
        data.write_bytes(b"a" * 16384)
        (self.dst / "zz").write_bytes(b"unknown")
        with self.assertRaisesRegex(ValueError, "Unexpected path"):
            self.copy("final-quiesced", True)
        self.assertEqual(data.read_bytes(), b"a" * 16384)

    def test_live_source_and_ledger_drift(self):
        self.partial()
        previous = self.state / "previous-entries"
        original = previous.read_bytes()
        previous.write_bytes(b"unowned")
        with self.assertRaisesRegex(ValueError, "inventory changed"):
            self.copy("final-quiesced", True)
        previous.write_bytes(original)
        self.file.write_bytes(b"q" * 16384)
        with self.assertRaisesRegex(ValueError, "Frozen source changed"):
            self.copy("final-quiesced", True)

    def test_different_stage_or_binding_rejected(self):
        self.partial()
        with self.assertRaisesRegex(ValueError, "different attempt"):
            self.copy("warm", True)
        self.identity["sourceClaimUid"] = "changed"
        with self.assertRaisesRegex(ValueError, "different attempt"):
            self.copy("final-quiesced", True)

    def test_link_mode_is_explicit_and_preserves_aliases(self):
        (self.src / "dangling").symlink_to("../missing")
        os.link(self.file, self.src / "zz")
        with self.assertRaisesRegex(ValueError, "Link preservation"):
            self.copy("initial")
        self.args.link_aware = True
        self.partial()
        self.assertTrue(self.copy("final-quiesced", True)["cutoverEligible"])
        self.assertEqual(os.readlink(self.dst / "dangling"), "../missing")
        self.assertTrue((self.dst / "data").samefile(self.dst / "zz"))

    def interrupted(self, number, expect, step="final-quiesced"):
        if not self.args.single_phase:
            self.copy("initial")
            self.copy("warm")
        self.args.await_mount = True
        self.file.write_bytes(b"b" * 16384)
        actual = os.write
        calls = []
        def interrupted(fd, data):
            if (self.dst / "data").exists() and os.path.samestat(os.fstat(fd), (self.dst / "data").stat()):
                if calls:
                    raise OSError(number, "injected")
                calls.append(fd)
                count = actual(fd, data[:4096])
                os.fsync(fd)
                return count
            return actual(fd, data)
        with patch("os.write", side_effect=interrupted), self.assertRaises(expect) as caught:
            self.copy(step)
        suffix = b"" if self.args.single_phase else b"a"*12288
        self.assertEqual((self.dst / "data").read_bytes(), b"b"*4096 + suffix)
        return caught.exception

    def test_interrupted_final_write_requires_the_original_private_proof(self):
        from k8ator import stage_retry
        fault = self.interrupted(errno.EIO, stage_retry.Interrupted)
        number, attempt, proof = fault.args
        self.assertEqual((number, attempt), (errno.EIO, "final-quiesced"))
        self.args.stage_proof = "0"*64
        with self.assertRaisesRegex(ValueError, "checkpoint changed"):
            self.copy(attempt, True)
        self.assertEqual((self.dst / "data").read_bytes(), b"b"*4096 + b"a"*12288)
        self.args.stage_proof = proof
        receipt = self.copy(attempt, True)
        self.assertEqual(receipt["fidelity"]["metadata"]["stageProof"], proof)
        self.assertGreaterEqual(receipt["fidelity"]["metadata"]["partialBytesChecked"], 16384)
        self.assertEqual((self.dst / "data").read_bytes(), self.file.read_bytes())

    def test_disk_full_does_not_request_resume(self):
        self.interrupted(errno.ENOSPC, OSError)

    def test_refresh_does_not_request_resume(self):
        self.interrupted(errno.ESTALE, OSError, "warm")

    def test_interrupted_target_and_source_conflicts_block_writes(self):
        from k8ator import stage_retry
        error = self.interrupted(errno.ENODEV, stage_retry.Interrupted)
        self.args.stage_proof = error.args[2]
        path = self.dst / "data"
        with path.open("r+b") as out:
            out.seek(8192)
            out.write(b"unexpected")
        old = path.read_bytes()
        with self.assertRaisesRegex(ValueError, "outside both"):
            self.copy("final-quiesced", True)
        self.file.chmod(0o400)
        with self.assertRaisesRegex(ValueError, "Frozen source"):
            self.copy("final-quiesced", True)
        self.assertEqual(old, path.read_bytes())

    def one_pass_error(self, links=False):
        from k8ator import stage_retry
        self.args.single_phase = True
        self.args.link_aware = links
        if links:
            os.link(self.file, self.src / "shared")
            (self.src / "pointer").symlink_to("../missing")
        fault = self.interrupted(errno.EIO, stage_retry.Interrupted)
        self.args.stage_proof = fault.args[2]
        self.assertFalse((self.state / "previous-entries").exists())
        self.assertFalse((self.state / "verified-stage.json").exists())
        return self.dst / "data"

    def test_single_phase_rechecks_partial_data_and_restores_links(self):
        for links in (False, True):
            with self.subTest(links=links):
                self.setUp()
                path = self.one_pass_error(links)
                receipt = self.copy("final-quiesced", True)
                self.assertTrue(receipt["cutoverEligible"])
                self.assertEqual(receipt["fidelity"]["metadata"]["stageProof"], self.args.stage_proof)
                self.assertGreaterEqual(receipt["fidelity"]["metadata"]["partialBytesChecked"], 4096)
                self.assertEqual(path.read_bytes(), self.file.read_bytes())
                if links:
                    self.assertTrue(path.samefile(self.dst / "shared"))
                    self.assertEqual(os.readlink(self.dst / "pointer"), "../missing")
                with self.assertRaisesRegex(ValueError, "completed checkpoint"):
                    self.copy("final-quiesced", True)

    def test_single_phase_refuses_unproved_target_before_any_write(self):
        for change in ("torn", "zero", "symlink", "unknown", "source", "state", "dual", "extra"):
            with self.subTest(change=change):
                self.setUp()
                path = self.one_pass_error()
                if change == "torn":
                    path.write_bytes(b"X" + path.read_bytes()[1:])
                if change == "zero":
                    path.write_bytes(bytes(4096))
                if change == "symlink":
                    (self.dst / "late").symlink_to(self.file)
                if change == "unknown":
                    (self.dst / "unknown").write_bytes(b"unrelated")
                if change == "source":
                    self.file.write_bytes(b"b"*8192 + b"z"*8192)
                if change == "state":
                    (self.state / "active-pass.json").unlink()
                if change == "dual":
                    self.args.single_phase = False
                if change == "extra":
                    path.write_bytes(self.file.read_bytes()+b"x")
                before = path.read_bytes()
                with patch("k8ator.transfer.copy_fds") as write, self.assertRaises((ValueError, FileNotFoundError)):
                    self.copy("final-quiesced", True)
                write.assert_not_called()
                self.assertEqual(path.read_bytes(), before)

    def test_single_phase_does_not_adopt_an_existing_target(self):
        self.args.single_phase = self.args.await_mount = True
        (self.dst / "data").write_bytes(b"a")
        with self.assertRaisesRegex(ValueError, "empty target"):
            self.copy("final-quiesced")
        self.assertFalse((self.state / "active-pass.json").exists())
