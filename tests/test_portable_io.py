"""Portable acceleration must never change ownership, integrity or failure semantics."""
import contextlib
import errno
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch, Mock

from k8ator import block_cutover as bc, group_cutover as gc, copy_control
from k8ator.bounded_io import changed_ranges, io_pool, poll_delays


class PortableIO(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.a, self.b = (Path(temp.name) / s for s in ("a", "b"))
        self.a.mkdir()
        self.b.mkdir()

    def test_parallel_order_and_drain(self):
        gate = threading.Event()
        completed = threading.Event()

        def work(item):
            if item == 0:
                self.assertTrue(gate.wait(3))
                raise OSError("unreadable")
            gate.set()
            completed.set()

        with io_pool(2) as ordered:
            with self.assertRaisesRegex(OSError, "unreadable"):
                list(ordered(work, range(16)))
            self.assertTrue(completed.is_set())
            self.assertEqual(list(ordered(lambda n: n, range(30))), list(range(30)))
        for width in (0, 9, True):
            with self.assertRaises(ValueError), io_pool(width):
                pass

    def test_descriptor_lifetime_when_scanner_fails(self):
        running = threading.Event()
        finish = threading.Event()
        results = []

        def generate():
            yield 0
            self.assertTrue(running.wait(3))
            finish.set()
            raise ValueError("interrupted scan")

        def write(_):
            running.set()
            self.assertTrue(finish.wait(3))
            results.append("done")

        with io_pool(2) as ordered:
            with self.assertRaisesRegex(ValueError, "interrupted"):
                list(ordered(write, generate()))
            self.assertEqual(results, ["done"])

    def test_small_file_sync_requires_whole_local_filesystem_and_writeback_reporting(self):
        def check(fs="ext4", root="/", release="5.8.0", profile="posix", path="/dst"):
            info = f"1 0 8:2 {root} /dst rw - {fs} /dev/vol rw"
            with patch.object(os, "uname", return_value=Mock(sysname="Linux", release=release)):
                return gc._can_batch_sync(Path(path), profile, info)
        self.assertTrue(check())
        self.assertTrue(check(fs="xfs", release="6.8.0-custom"))
        for kw in (dict(fs="nfs4"), dict(fs="cifs"), dict(root="/subpath"),
                   dict(release="5.7.12"), dict(release="unknown"), dict(profile="smb"), dict(path="/tmp")):
            self.assertFalse(check(**kw))

    def test_small_file_sync_drains_complete_batches_and_tail(self):
        for n in range(515):
            (self.a / str(n)).write_bytes(b"x")
        (self.a / "big").write_bytes(b"b" * (1 << 20))
        calls = []
        def flush(fd):
            self.assertTrue(os.path.samestat(os.fstat(fd), self.b.stat()))
            calls.append(threading.get_ident())
        with patch("k8ator.tree_index.flush_volume", flush), patch.object(os, "fsync") as file_sync:
            gc._copy_directory(self.a, self.b, "posix", batch=True)
        self.assertEqual([threading.get_ident()] * 2, calls)
        self.assertEqual(1, file_sync.call_count)
        self.assertEqual(gc.manifest_summary(self.a), gc.manifest_summary(self.b))

    def test_batch_flush_failure_prevents_readback_receipt(self):
        (self.a / "small").write_text("still dirty")
        with patch.object(gc, "mount_identity_problems", return_value=[]), \
             patch.object(gc, "_can_batch_sync", return_value=True), \
             patch("k8ator.tree_index.flush_volume", side_effect=OSError(errno.EIO, "writeback failed")), \
             patch.object(gc, "manifest_summary") as summary:
            with self.assertRaisesRegex(OSError, "writeback failed"):
                gc.copy_tree(self.a, self.b, "posix")
            summary.assert_not_called()

    def test_disjoint_files_and_monotonic_progress(self):
        for i in range(75):
            d = self.a / str(i % 3)
            d.mkdir(exist_ok=True)
            (d / str(i)).write_bytes(bytes([i]) * 8192)
        calls = []
        with patch.object(gc, "emit_copy_progress", lambda n, **kw: calls.append(n)):
            gc._copy_directory(self.a, self.b, "posix")
        self.assertEqual(sorted(calls), calls)
        self.assertEqual(calls[-1], 75 * 8192)
        for f in self.a.rglob("*"):
            if f.is_file():
                self.assertEqual(f.read_bytes(), (self.b / f.relative_to(self.a)).read_bytes())

    def test_concurrent_link_or_existing_destination_refused(self):
        for n in range(16):
            (self.a / str(n)).write_text("file")
        foreign = self.b.parent / "foreign"
        foreign.write_text("keep")
        (self.b / "3").symlink_to(foreign)
        with self.assertRaises(FileExistsError):
            gc._copy_directory(self.a, self.b, "posix")
        self.assertEqual(foreign.read_text(), "keep")
        self.assertTrue((self.b / "3").is_symlink())

    def test_hardlinks_not_split_by_standard_copy(self):
        (self.a / "a").write_text("shared")
        os.link(self.a / "a", self.a / "b")
        with self.assertRaisesRegex(ValueError, "hard-link"):
            gc._copy_directory(self.a, self.b, "posix")

    def test_refresh_reflink_fallback_and_failed_publish(self):
        source, dest = self.a / "f", self.b / "f"
        old = b"a" * (4 << 20)
        source.write_bytes(b"b" + old[1:])
        dest.write_bytes(old)
        a, b = [os.open(p, os.O_DIRECTORY) for p in (self.a, self.b)]
        self.addCleanup(os.close, a)
        self.addCleanup(os.close, b)
        with patch.object(gc.fcntl, "FICLONE", 1, create=True):
            with patch.object(gc.fcntl, "ioctl", side_effect=OSError(errno.EIO, "broken")):
                with self.assertRaises(OSError):
                    gc._copy_regular(a, b, "f", "posix", refresh=True)
            self.assertEqual(list(self.b.iterdir()), [dest])
            self.assertEqual(dest.read_bytes(), old)
            with patch.object(gc.fcntl, "ioctl", side_effect=OSError(errno.EOPNOTSUPP, "unsupported")):
                gc._copy_regular(a, b, "f", "posix", refresh=True)
        self.assertEqual(dest.read_bytes(), source.read_bytes())

    def test_read_ahead_hash_order_and_late_failure(self):
        from k8ator.bounded_io import ordered_sha256
        data = os.urandom((8 << 20) + 512)
        with tempfile.TemporaryFile() as src, tempfile.TemporaryFile() as dst:
            src.write(data)
            src.seek(0)
            dst.truncate(len(data) + 512)
            digest, count = bc._copy_differences(src.fileno(), dst.fileno(), len(data), len(data) + 512, lambda n: None)
            self.assertEqual(digest, hashlib.sha256(data).hexdigest())
            self.assertEqual(bc._digest_fd(dst.fileno(), len(data)), digest)
            self.assertEqual(dst.read(), bytes(512))
            self.assertEqual(count, len(data))
        with patch("k8ator.bounded_io.hashlib.sha256") as factory:
            factory.return_value.update.side_effect = RuntimeError("digest failed")
            with self.assertRaisesRegex(RuntimeError, "digest failed"):
                with ordered_sha256(len(data)) as (_, update):
                    update(data)

    def test_unavailable_writeback_hint_keeps_verified_transfer(self):
        size = 32 << 20
        chunk = b"x" * (1 << 20)
        with tempfile.TemporaryFile() as src, tempfile.TemporaryFile() as dst:
            for _ in range(32):
                src.write(chunk)
            src.seek(0)
            dst.truncate(size)
            with patch.object(bc, "_start_writeback", return_value=False) as hint:
                digest, count = bc._copy_differences(src.fileno(), dst.fileno(), size, size, lambda done: None)
                hint.assert_called_once_with(dst.fileno(), 0, 16 << 20)
            self.assertEqual(count, size)
            dst.seek(0)
            self.assertEqual(hashlib.file_digest(dst, "sha256").hexdigest(), digest)

    def test_partial_block_last_sector_and_unchanged(self):
        data = bytearray(2 * 1048576 + 512)
        for offset in (4096, 8192, 1048576 + 4096, len(data)-1):
            data[offset] = 7
        self.assertEqual(list(changed_ranges(b"abcd", b"abcd", 2)), [])
        with tempfile.TemporaryFile() as src, tempfile.TemporaryFile() as dst:
            src.write(data)
            dst.truncate(len(data))
            for expected in (3 * 4096 + 512, 0):
                src.seek(0)
                dst.seek(0)
                samples = []
                digest, count = bc._copy_differences(src.fileno(), dst.fileno(), len(data), len(data), samples.append)
                self.assertEqual(count, expected)
                self.assertEqual(samples[-1], len(data))
                self.assertEqual(digest, hashlib.sha256(data).hexdigest())
                dst.seek(0)
                self.assertEqual(dst.read(), data)

    def test_driver_defaults_and_group_budget(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(copy_control.allowed_drivers(), set())
        with patch.dict(os.environ, {"K8ATOR_PARALLEL_DRIVERS":"plain.example"}):
            self.assertEqual(copy_control.allowed_drivers(), {"plain.example"})
        for width in range(2, 9):
            cmd = gc.helper_command(dict(sourceClaim="a"), dict(fidelity="posix", parallelCopies=width))
            workers = int(cmd[cmd.index("--file-workers")+1])
            self.assertLessEqual(workers * width, 8)
            self.assertGreaterEqual(workers, 1)

    def test_get_batch_returns_in_order_and_propagates_failure(self):
        api = bc.Api("https://kubernetes.default.svc", bc.ClusterRequests(None, None))
        self.addCleanup(api.close)
        barrier = threading.Barrier(4, timeout=5)
        def read(path):
            barrier.wait()
            if path == "missing":
                raise bc.ApiStatusError("GET", path, 404, "missing")
            if path == "bad":
                raise bc.ApiStatusError("GET", path, 403, "denied")
            return path
        api.get = read
        self.assertEqual(api.read_batch(["one","missing","three","four"]), ["one",None,"three","four"])
        with self.assertRaises(bc.ApiStatusError):
            api.read_batch(["one","bad","three","four"])

    def test_retry_after_attachment_rechecks_identities(self):
        engine = Mock(spec=gc.GroupEngine)
        engine.now = Mock(return_value=1)
        engine.sleep = Mock()
        engine.idle_wait = 20
        engine.plan = {}
        engine._validation_view = lambda **_: contextlib.nullcontext()
        engine.list_objects.return_value = []
        engine._require_expected.side_effect = [None, bc.CutoverError(["replaced"])]
        engine.attachments_present.side_effect = [True, False]
        with patch.object(gc.ownership, "check_hold"), patch.object(gc, "workload_blockers", return_value=[]):
            with self.assertRaisesRegex(bc.CutoverError, "replaced"):
                gc.GroupEngine.before_write(engine)
        engine.sleep.assert_called_once_with(0.25)
        delays = poll_delays()
        self.assertEqual([next(delays) for _ in range(12)][-2:], [2,2])


class BindingNotification(unittest.TestCase):
    def setUp(self):
        self.engine = Mock(spec=gc.GroupEngine)
        self.engine.namespace = "orders"
        self.engine.api = Mock()
        self.intent = {"metadata": {"annotations": {"k8ator.example/handoff-creation-id": "abc", "owner": "data"}}}
        self.member = dict(sourceClaim="invoices", rebuiltUid="uid", destinationPvUid="pv",
                           rebuiltIntent=self.intent)
        self.claim = gc._awaiting_reservation(self.intent)
        self.claim["metadata"].update(uid="uid", resourceVersion="8")
        self.pv = dict(metadata={"uid": "pv"}, spec=dict(claimRef=dict(uid="uid", name="invoices", namespace="orders")))
        self.engine.api.patch.return_value = {"metadata": {"uid": "uid", "annotations": {"owner": "data"}}}

    def notify(self):
        return gc.GroupEngine._notify_reservation(self.engine, "invoices", self.member, self.claim, self.pv)

    def test_only_own_transient_key_is_removed_under_preconditions(self):
        self.assertNotIn(gc.BINDING_PENDING, self.intent["metadata"]["annotations"])
        self.assertTrue(self.notify())
        self.engine.before_write.assert_called_once()
        self.engine._require_rebuilt_claim.assert_called_once()
        self.engine.api.patch.assert_called_once_with(
            "/api/v1/namespaces/orders/persistentvolumeclaims/invoices",
            {"metadata":{"uid":"uid", "resourceVersion":"8","annotations":{gc.BINDING_PENDING:None}}})
        del self.claim["metadata"]["annotations"][gc.BINDING_PENDING]
        self.assertFalse(self.notify())
        self.engine.api.patch.assert_called_once()

    def test_pending_then_delayed_notification_or_early_binding(self):
        for phase in ("Pending", "Bound"):
            with self.subTest(phase=phase):
                self.engine.api.patch.reset_mock()
                self.claim["status"] = {"phase": "Pending"}
                ann = self.claim["metadata"]["annotations"]
                ann[gc.BINDING_PENDING] = "abc"
                self.engine.api.patch.return_value = {
                    "metadata": {"uid": "uid", "annotations": {gc.BINDING_PENDING: "reserved-abc"}}}
                self.assertTrue(self.notify())
                patch_body = self.engine.api.patch.call_args.args[1]
                self.assertEqual(patch_body["metadata"]["annotations"], {gc.BINDING_PENDING: "reserved-abc"})
                ann[gc.BINDING_PENDING] = "reserved-abc"
                self.claim["metadata"]["resourceVersion"] = "9"
                self.assertFalse(gc.GroupEngine._notify_reservation(
                    self.engine, "invoices", self.member, self.claim, self.pv, defer_removal=True))
                self.engine.api.patch.assert_called_once()
                self.claim["status"]["phase"] = phase
                self.engine.api.patch.return_value = {"metadata": {"uid": "uid"}}
                self.assertTrue(gc.GroupEngine._notify_reservation(
                    self.engine, "invoices", self.member, self.claim, self.pv, defer_removal=phase == "Bound"))
                removal = self.engine.api.patch.call_args.args[1]["metadata"]
                self.assertEqual(removal["resourceVersion"], "9")
                self.assertIsNone(removal["annotations"][gc.BINDING_PENDING])
                del ann[gc.BINDING_PENDING]
                self.assertFalse(self.notify())
                self.assertEqual(self.engine.api.patch.call_count, 2)

    def test_never_patch_a_replacement_or_an_unreserved_volume(self):
        for obj, field, other in [(self.claim["metadata"],"uid","someone"),
                                  (self.claim["metadata"],"deletionTimestamp","now"),
                                  (self.claim["metadata"]["annotations"],gc.BINDING_PENDING,"other"),
                                  (self.pv["spec"]["claimRef"],"uid","staging"),
                                  (self.pv["metadata"],"uid","changed"),
                                  (self.pv["spec"]["claimRef"],"namespace","elsewhere")]:
            with self.subTest(key=field), patch.dict(obj,{field:other}), self.assertRaises(bc.CutoverError):
                self.notify()
        self.engine.api.patch.assert_not_called()

    def test_collision_belongs_to_application(self):
        self.intent["metadata"]["annotations"][gc.BINDING_PENDING] = "keep"
        self.assertIs(gc._awaiting_reservation(self.intent), self.intent)
        self.assertFalse(self.notify())
        self.engine.api.patch.assert_not_called()

    def test_conflict_demands_fresh_read_and_access_denial_stops(self):
        self.engine.api.patch.side_effect = bc.ApiStatusError("PATCH","/pvc",409,"Conflict")
        self.assertTrue(self.notify())
        self.engine.api.patch.assert_called_once()
        self.engine.api.patch.side_effect = bc.ApiStatusError("PATCH","/pvc",403,"Denied")
        with self.assertRaises(bc.ApiStatusError):
            self.notify()

    def test_metadata_follows_observed_drivers(self):
        key = "storage.example/team"
        self.assertEqual(bc.classify_metadata_key(key, ()), "transfer")
        self.assertEqual(bc.classify_metadata_key(key, ("csi.storage.example",)), "backend")
        self.assertEqual(bc.classify_metadata_key(key, ("other.driver",)), "transfer")
        self.assertEqual(bc.classify_metadata_key("trident.netapp.io/info", ()), "transfer")
