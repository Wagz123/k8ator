"""Mounted copy must not delete or truncate a file it does not own."""
import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path

from k8ator.smb_mount_copy import fresh_sha256, prove_mounts, stage_mounted
from k8ator.smb_native_gate import assess_native


MOUNTINFO = "\n".join([
    "10 1 0:1 / / rw - ext4 /dev/root rw",
    "20 10 0:20 / /volumes/source ro,relatime - cifs //files.example/share-a/tree rw,username=not-a-secret",
    "21 10 0:21 / /volumes/target rw,relatime - cifs //files.example/share-b/tree rw,username=not-a-secret",
])


def _identity():
    return {
        "clusterUid": "cluster-1",
        "namespaceUid": "namespace-1",
        "namespace": "lab",
        "runId": "run1",
        "sourceClaimUid": "src-claim",
        "sourcePvUid": "src-pv",
        "destinationClaimUid": "dst-claim",
        "destinationPvUid": "dst-pv",
    }


class MountProofTests(unittest.TestCase):
    def test_proof_drops_the_mount_source(self):
        proof = prove_mounts(MOUNTINFO, "/volumes/source", "/volumes/target")
        self.assertTrue(proof["proven"])
        self.assertEqual(proof["source"]["fstype"], "cifs")
        self.assertTrue(proof["source"]["readOnly"])
        self.assertFalse(proof["target"]["readOnly"])
        encoded = str(proof)
        self.assertNotIn("files.example", encoded)
        self.assertNotIn("not-a-secret", encoded)
        self.assertNotIn("username", encoded)

    def test_same_mount_and_missing_mount_are_not_proof(self):
        same = "5 1 0:5 / /volumes/source rw - nfs files:/export rw\n"
        self.assertEqual(prove_mounts(same, "/volumes/source", "/volumes/target")["reason"], "mount-missing")
        shared = "5 1 0:5 / /data rw - nfs files:/export rw\n"
        self.assertEqual(prove_mounts(shared, "/data", "/data")["reason"], "same-mount")


class StageTests(unittest.TestCase):
    def _tree(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        source = root / "source"
        target = root / "target"
        state = root / "state"
        source.mkdir()
        target.mkdir()
        state.mkdir(mode=0o700)
        return source, target, state

    def test_writable_preexisting_marker_and_content_are_preserved(self):
        source, target, _state = self._tree()
        (source / "a.bin").write_bytes(b"alpha-one")
        marker = target / "preexisting-marker.bin"
        content = target / "preexisting-content.bin"
        marker.write_bytes(b"marker-v1\n")
        content.write_bytes(b"content-v1\n")
        marker_mode = stat.S_IMODE(marker.stat().st_mode)
        content_mode = stat.S_IMODE(content.stat().st_mode)
        self.assertTrue(marker_mode & 0o200)
        self.assertTrue(content_mode & 0o200)
        refused = stage_mounted(source, target)
        owned = stage_mounted(source, target, identity=_identity(), state_root=_state)
        self.assertEqual(refused["reason"], "unproven-identity")
        self.assertFalse(refused["mutated"])
        self.assertEqual(owned["reason"], "foreign-entries")
        self.assertFalse(owned["mutated"])
        self.assertEqual(marker.read_bytes(), b"marker-v1\n")
        self.assertEqual(content.read_bytes(), b"content-v1\n")
        self.assertEqual(stat.S_IMODE(marker.stat().st_mode), marker_mode)
        self.assertEqual(stat.S_IMODE(content.stat().st_mode), content_mode)
        self.assertFalse((target / "a.bin").exists())

    def test_resume_does_not_truncate_existing_content(self):
        source, target, state = self._tree()
        original = b"original-content"
        (source / "content.bin").write_bytes(b"new-bytes-complete")
        content = target / "content.bin"
        content.write_bytes(original)
        (target / "content.bin.k8ator-new").write_bytes(b"par")
        # Plant the owned record without going through a truncate.
        import json
        digest = hashlib.sha256(original).hexdigest()
        (state / "binding.json").write_text(json.dumps({"version": 1, **_identity()}, sort_keys=True))
        (state / "checkpoint.json").write_text(json.dumps({
            "version": 1,
            "files": {"content.bin": {"sha256": digest, "size": len(original)}},
            "directories": [],
        }, sort_keys=True))
        os.chmod(state / "binding.json", 0o600)
        os.chmod(state / "checkpoint.json", 0o600)
        result = stage_mounted(source, target, identity=_identity(), state_root=state, resume=True)
        self.assertEqual(result["reason"], "interrupted-temp")
        self.assertFalse(result["mutated"])
        self.assertEqual(content.read_bytes(), original)
        self.assertEqual((target / "content.bin.k8ator-new").read_bytes(), b"par")

    def test_owned_refresh_prunes_only_a_recorded_file_and_stops_for_a_writer(self):
        source, target, state = self._tree()
        (source / "keep.bin").write_bytes(b"keep-v1")
        (source / "gone.bin").write_bytes(b"gone-v1")
        first = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertTrue(first["verified"])
        self.assertEqual((target / "keep.bin").read_bytes(), b"keep-v1")
        self.assertEqual((target / "gone.bin").read_bytes(), b"gone-v1")
        (source / "gone.bin").unlink()
        second = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertTrue(second["verified"])
        self.assertEqual(second["removed"], ["gone.bin"])
        self.assertFalse((target / "gone.bin").exists())
        self.assertEqual((target / "keep.bin").read_bytes(), b"keep-v1")
        (target / "keep.bin").write_bytes(b"writer-changed")
        third = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertEqual(third["reason"], "intervening-writer")
        self.assertFalse(third["mutated"])
        self.assertEqual((target / "keep.bin").read_bytes(), b"writer-changed")
        self.assertEqual(fresh_sha256(target / "keep.bin"), hashlib.sha256(b"writer-changed").hexdigest())

    def test_symlink_is_not_followed(self):
        source, target, state = self._tree()
        outside = source.parent / "outside.bin"
        outside.write_bytes(b"secret-bytes")
        (source / "real.bin").write_bytes(b"visible")
        (source / "link.bin").symlink_to(outside)
        result = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertEqual(result["reason"], "foreign-entries")
        self.assertFalse(result["mutated"])
        self.assertFalse((target / "real.bin").exists())
        self.assertFalse((target / "link.bin").exists())
        self.assertEqual(outside.read_bytes(), b"secret-bytes")

    def test_native_gate_does_not_treat_dacl_as_full_fidelity(self):
        calls = []

        def query():
            calls.append("called")
            return {"daclVerified": True, "ownerVerified": True, "groupVerified": True}

        refused = assess_native(secret_name="smb-provision-cred", fstype_source="cifs", fstype_target="cifs", query=query)
        self.assertEqual(refused["reason"], "provisioner-credential")
        self.assertEqual(calls, [])
        absent = assess_native(secret_name="", fstype_source="cifs", fstype_target="cifs", query=query)
        self.assertEqual(absent["reason"], "no-scoped-credential")
        partial = assess_native(secret_name="k8ator-smb-data", fstype_source="cifs", fstype_target="cifs", query=query)
        self.assertEqual(partial["state"], "incomplete")
        self.assertEqual(partial["reason"], "sacl-not-verified")
        self.assertFalse(partial["daclEqualsFull"])

    def test_indexed_reports_keep_customer_names_and_bound_response(self):
        import json
        source, target, state = self._tree()
        (source / "lost+found").mkdir()
        (source / "lost+found" / "original.k8ator-new").write_bytes(b"customer")
        for i in range(135):
            (source / f"f{i:04}").touch()
        first = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertTrue(first["wholeMount"])
        self.assertEqual(first["counts"]["hashes"], 136)
        self.assertEqual(len(first["hashes"]), 64)
        self.assertTrue(first["truncated"])
        self.assertEqual((target / "lost+found" / "original.k8ator-new").read_bytes(), b"customer")
        marker = state / "checkpoint.json"
        self.assertLess(marker.stat().st_size, 128)
        self.assertEqual(json.loads(marker.read_text())["version"], 2)
        (source / "f0100").write_bytes(b"changed")
        new = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertFalse(new["verified"])
        self.assertEqual(new["replaceDenied"], ["f0100"])
        self.assertEqual((target / "f0100").read_bytes(), b"")

    def test_old_checkpoint_migrates_with_large_file_map_and_detects_a_missing_index(self):
        import json
        source, target, state = self._tree()
        empty = hashlib.sha256(b"").hexdigest()
        files = {}
        for i in range(330):
            key = f"legacy-{i}"
            (source / key).touch()
            (target / key).touch()
            files[key] = dict(size=0, sha256=empty)
        (state / "binding.json").write_text(json.dumps({"version": 1, **_identity()}))
        (state / "checkpoint.json").write_text(json.dumps(dict(files=files, directories=[], version=1)))
        result = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertTrue(result["verified"])
        self.assertEqual(result["files"], 330)
        (state / "owned.sqlite").unlink()
        result = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertEqual(result["reason"], "binding-missing")
        self.assertEqual(len(list(target.iterdir())), 330)

    def test_post_close_target_change_requires_a_complete_fresh_read(self):
        from unittest.mock import patch
        from k8ator import smb_mount_copy as mod
        source, target, state = self._tree()
        (source / "a").write_bytes(b"before")
        calls = []
        survey = mod._survey
        def after_close(db, side, root):
            calls.append(side)
            if calls == ["source", "target", "target"]:
                (target / "a").write_bytes(b"after")
                raise ValueError("intervening-writer")
            return survey(db, side, root)
        with patch.object(mod, "_survey", after_close), patch.object(mod.time, "sleep"):
            result = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertEqual(calls, ["source", "target", "target", "target"])
        self.assertFalse(result["verified"])
        self.assertFalse(result["wholeMount"])

    def test_directory_only_and_unowned_extra_directory(self):
        source, target, state = self._tree()
        (source / "empty").mkdir()
        first = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertTrue(first["verified"])
        self.assertEqual(first["emptyDirectories"], ["empty"])
        (source / "empty").rmdir()
        after = stage_mounted(source, target, identity=_identity(), state_root=state)
        self.assertFalse(after["verified"])
        self.assertEqual(after["removalDenied"], ["empty"])
        (target / "foreign").mkdir()
        self.assertEqual(stage_mounted(source, target, identity=_identity(), state_root=state)["reason"], "foreign-entries")

    def test_full_width_inode_in_directory_frontier(self):
        from k8ator.scan_walk import _encode_chains, _decode_chains
        chains = [[(b"tenant", 0x100000015, 0xabab00000002)]]
        self.assertEqual(_decode_chains(_encode_chains(chains)), chains)

    def test_worker_source_has_no_fixture_path(self):
        root = Path(__file__).resolve().parents[1]
        for relative in ("k8ator/smb_warm_worker.py", "k8ator/smb_mount_copy.py", "k8ator/smb_admit.py", "k8ator/smb_native_gate.py"):
            text = (root / relative).read_text(encoding="utf-8")
            self.assertNotIn("job-subset1", text)
            self.assertNotIn("worker-warm3", text)
            self.assertNotIn("base.bin", text)
            self.assertNotIn('open("wb"', text)
            self.assertNotIn("O_TRUNC", text)
