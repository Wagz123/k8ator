"""Regression checks for loss of a lock response and changes at a reader boundary."""
import errno
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from k8ator import block_ready, raw_policy
from k8ator.block_cutover import CutoverError
from k8ator.group_cutover import GroupEngine, copy_tree, lock_holder
from test_group_cutover import MemoryApi, sts_plan, sts_world


class RecoveryBoundaries(unittest.TestCase):
    def test_crash_after_first_persisted_lock(self):
        api = MemoryApi()
        sts_world(api)

        def writer(run, pod):
            engine = GroupEngine(api, dict(sts_plan(), runId=run), pod)
            # Isolate the PV lock protocol. Writer adoption is tested separately.
            engine.assert_writer = lambda: None
            engine.journal = {"members": {"data-db-0": {
                "sourcePv": "pv-0", "sourcePvUid": "pvu-0",
                "destinationPv": "pv-1", "destinationPvUid": "pvu-1"}}}
            return engine

        original = writer("first", "old")
        replace = api.replace

        def interrupt(path, body):
            replace(path, body)
            raise ConnectionResetError("replace committed but response lost")

        with patch.object(api, "replace", side_effect=interrupt), self.assertRaises(ConnectionResetError):
            original.acquire_locks()
        self.assertEqual(lock_holder(original.pv_by_uid("pvu-0")), original.lock_token)
        self.assertIsNone(lock_holder(original.pv_by_uid("pvu-1")))
        with self.assertRaisesRegex(CutoverError, "locked"):
            writer("competing", "other").acquire_locks()
        successor = writer("first", "new")
        successor.acquire_locks()
        for uid in successor.pv_uids():
            self.assertEqual(lock_holder(successor.pv_by_uid(uid)), original.lock_token)

    def test_direct_posix_copy_never_silently_flattens_links(self):
        for kind in ("hard", "symbolic"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as root:
                src, dst = Path(root) / "src", Path(root) / "dst"
                src.mkdir()
                dst.mkdir()
                original = Path(root) / "outside"
                original.write_bytes(b"preserve me")
                (os.link if kind == "hard" else os.symlink)(original, src / "alias")
                table = (f"10 1 98:0 /one {src} rw - ext4 /dev/loop10 rw\n"
                         f"11 1 98:1 /two {dst} rw - ext4 /dev/loop11 rw")
                error = "hard-link topology" if kind == "hard" else "symlink"
                with self.assertRaisesRegex(ValueError, error):
                    copy_tree(src, dst, "posix", table)
                self.assertFalse(os.path.lexists(dst / "alias"))
                self.assertEqual(original.read_bytes(), b"preserve me")

    def test_unprivileged_reader_reopens_on_transient_device_loss(self):
        with patch.object(block_ready, "read_device", side_effect=[OSError(errno.ENXIO, "gone"), "digest"]) as read, \
                patch.object(block_ready, "missing_device") as missing, patch.object(block_ready.time, "sleep"):
            self.assertEqual(block_ready.observe(512, 512, 512, 5, recover=False), "digest")
            self.assertEqual(read.call_count, 2)
            missing.assert_not_called()

    def test_failed_reader_takeover_waits_for_writer_and_attachment(self):
        from k8ator.group_cutover import journal_config_name
        from k8ator.progress import group_status

        api = MemoryApi()
        base = "/api/v1/namespaces/lab/"
        config = journal_config_name("lab", "move")
        journal = dict(generation=1, phase="swapping", writerPodUid="old",
                       reopenAuthorized=False, destinationWritten=True, scale={},
                       members={"data": dict(sourceClaim="data", destinationClaim="next",
                                             sourcePv="a", destinationPv="b", step="rebound",
                                             sourcePvUid="u1", destinationPvUid="u2",
                                             volumeMode="Block", bytes=4096, digest="d"*64)},
                       deviceCheck=dict(state="failed", stage="handoff", claim="data",
                                        reason="device unreadable"))
        api.add(base + "configmaps/" + config, dict(
            kind="ConfigMap", metadata=dict(name=config, namespace="lab", uid="cm", resourceVersion="2"),
            data={"journal": json.dumps(journal)}))
        api.add(base + "pods/original", dict(kind="Pod", metadata=dict(name="original", uid="old"),
                                            status=dict(phase="Running")))
        plan = dict(contract="k8ator.group-cutover.v1", namespace="lab", runId="move", fidelity="block",
                    quiesce="manual", members=[dict(sourceClaim="data", destinationClaim="next",
                                                    targetStorageClass="new", volumeMode="Block")])
        replacement = GroupEngine(api, plan, "new", adopt_wait=0)
        with self.assertRaisesRegex(CutoverError, "not proven terminated"):
            replacement.adopt_writer()
        del api.store[base + "pods/original"]
        attachment = "/apis/storage.k8s.io/v1/volumeattachments/reader"
        api.add(attachment, dict(kind="VolumeAttachment", metadata=dict(name="reader", uid="v"),
                                 spec={"source": {"persistentVolumeName": "b"}}, status={"attached": True}))
        with self.assertRaisesRegex(CutoverError, "not proven terminated"):
            replacement.adopt_writer()
        self.assertEqual(api.writes, [])
        del api.store[attachment]  # Simulate the cluster completing detach on its own.
        replacement.adopt_writer()
        self.assertEqual(replacement.journal["writerPodUid"], "new")
        self.assertEqual(replacement.journal["deviceCheck"], journal["deviceCheck"])
        self.assertFalse(replacement.journal["reopenAuthorized"])
        status = group_status(replacement.journal)
        self.assertEqual(status["status"], "Failed")
        self.assertFalse(status["cutover"])
        self.assertEqual([write[1] for write in api.writes], [base + "configmaps/" + config])
