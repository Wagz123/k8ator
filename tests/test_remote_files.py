import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from k8ator import remote_block as block
from k8ator import remote_files as files
from k8ator import remote_block_setup as workers
from k8ator import split_block_setup as handoff
from k8ator.static_volume import topology_reasons


class RemoteFilesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.src, self.dst = Path(tmp.name)/"src", Path(tmp.name)/"dst"
        self.src.mkdir()
        self.dst.mkdir()
        (self.src/"dir").mkdir()
        (self.src/"dir"/"file").write_bytes(b"0123456789" * 120000)
        os.link(self.src/"dir"/"file", self.src/"dir-alias")
        os.symlink("../outside", self.src/"literal")
        os.setxattr(self.src/"dir"/"file", "user.test", b"file-tag")
        os.chmod(self.src/"dir"/"file", 0o640)
        self.plan = dict(contract=block.FILE_CONTRACT, namespace="work", runId="move", namespaceUid="app-uid")
        for side in ("source", "destination"):
            self.plan[side] = dict(bytes=2000000, node="node-"+side, claim=side, pv=side+"-pv", claimUid=side+"-c",
                                   pvUid=side+"-v", localPath="/var/lib/k8ator-local/"+side)
        self.opts = dict(uid=1000, gid=1000, device_gid=1000, image="worker:1")
        self.reader = dict(self.opts, namespace="ops", account="mover", exclusive=True)
        mount = patch("k8ator.posix_tree.filesystem_of_fd", return_value="ext4")
        mount.start()
        self.addCleanup(mount.stop)

    def stream(self, mode):
        wire = io.BytesIO()
        block.header_out(wire, {"mode": mode})
        offset = wire.tell()
        wire.seek(0)
        files.send_tree(wire, self.plan, lambda: None, self.src)
        return wire.getvalue()[offset:]

    def receive(self, mode, data=None):
        wire = io.BytesIO(self.stream(mode) if data is None else data)
        return files.receive_tree(wire, self.plan, mode, lambda: None, self.dst)

    def test_one_payload_per_family_and_no_payload_during_verify(self):
        result = self.receive("copy")
        self.assertEqual(1200000, result["bytesWritten"])
        self.assertTrue(result["matched"])
        self.assertTrue(os.path.samefile(self.dst/"dir-alias", self.dst/"dir"/"file"))
        self.assertEqual("../outside", os.readlink(self.dst/"literal"))
        self.assertEqual(b"file-tag", os.getxattr(self.dst/"dir-alias", "user.test"))
        self.assertLess(len(self.stream("verify")), 256)
        with self.assertRaises(ValueError):
            handoff.plan(self.plan, result, **self.reader)
        protected = handoff.plan(self.plan, self.receive("verify"), **self.reader)
        for part in ("prepare", "rebind", "finish", "abort"):
            self.assertTrue(handoff.render(protected, part))
        pod = handoff.probe(protected, "source", "nonce")
        files.check_mount(pod["spec"], "device", True)
        src, _, dst, _ = handoff.private_aliases(protected)
        self.assertTrue(topology_reasons(src, dst, split_local_block=True))
        self.assertFalse(topology_reasons(src, dst, split_local_files=True))
        os.chmod(self.dst/"dir-alias", 0o600)
        with self.assertRaises(ValueError):
            handoff.plan(self.plan, self.receive("verify"), **self.reader)

    def test_partial_tree_stays_quarantined(self):
        with self.assertRaises(ValueError):
            self.receive("copy", self.stream("copy")[:-10])
        with self.assertRaisesRegex(ValueError, "empty"):
            self.receive("copy")

    def test_alias_to_unselected_data_stops_before_transfer(self):
        os.link(self.src/"dir-alias", self.src.parent/"another")
        with self.assertRaisesRegex(ValueError, "crosses"):
            self.stream("copy")
        self.assertEqual([], list(self.dst.iterdir()))

    def test_no_remote_extraction_through_symlinks_or_parent_paths(self):
        for path in ("../thief", "/tmp/file", "a/../b", "dir//f", "bad\x00file", ""):
            with self.assertRaises(ValueError):
                files._path(path)
        with self.assertRaises(ValueError):
            self.receive("copy", self.stream("copy").replace(b'"dir/file"', b'"lit/file"'))

    def test_foreign_destination_is_left_intact(self):
        (self.dst/"important").write_text("intact")
        with self.assertRaises(ValueError):
            self.receive("copy")
        self.assertEqual("intact", (self.dst/"important").read_text())

    def test_worker_mount_and_alias_refusals(self):
        obj, = workers.render(self.plan, "copy", operator="admin", **self.opts)
        files.check_mount(obj["spec"], "data", False)
        obj["spec"]["containers"][0]["volumeMounts"][-1]["subPath"] = "hidden"
        with self.assertRaises(ValueError):
            files.check_mount(obj["spec"], "data", False)
        for path in ("/", "/var/lib/k8ator-local", self.plan["source"]["localPath"] + "/other"):
            self.assertFalse(files.disjoint(self.plan, {"spec": {"hostPath": {"path": path}}}))
        self.assertTrue(files.disjoint(self.plan, {"spec": {"local": {"path": "/other"}}}))

    def test_wrong_capacity_and_hidden_attributes_refused(self):
        self.plan["source"]["bytes"] = 4096
        with self.assertRaisesRegex(ValueError, "capacity"):
            self.stream("copy")
        row = dict(kind="file", uid=os.geteuid(), gid=os.getegid(), mode=0o600, user={"security.foo": "abc"}, acl={})
        with self.assertRaises(ValueError):
            files._qualify(row)

    def test_capture_and_status_are_scoped(self):
        from k8ator import __main__, controller, progress
        path = "/api/remote-files-plan"
        body = dict(namespace="work", runId="move", sourceClaim="source", destinationClaim="destination")
        self.assertFalse(controller.in_scope(path, ["other"], body))
        self.assertTrue(controller.in_scope(path, ["work"], body))
        with patch.object(block, "binding", return_value=self.plan) as capture:
            status, result = __main__.post_route(path, body, local=False, refresh=None, authorization="Bearer " + "x"*32)
            self.assertEqual(200, status)
            self.assertEqual(result, self.plan)
            self.assertTrue(capture.call_args.kwargs["files"])
        journal = dict(fidelity="posix", namespace="work", runId="move", members={"source": dict(sourceClaim="source")})
        with self.assertRaises(ValueError):
            progress.private_handoff_status(journal)
        journal.update(transferContract=block.FILE_CONTRACT)
        self.assertEqual(progress.private_handoff_status(journal)["profile"], "Two-node filesystem")

    def test_revoked_guard_stops_before_first_entry(self):
        def revoke():
            raise ValueError("guard removed")
        with self.assertRaisesRegex(ValueError, "guard removed"):
            files.receive_tree(io.BytesIO(self.stream("copy")), self.plan, "copy", revoke, self.dst)
        self.assertEqual([], list(self.dst.iterdir()))
