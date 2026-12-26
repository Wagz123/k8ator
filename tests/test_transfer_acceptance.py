import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from k8ator.block_cutover import CutoverError, _copy_differences
from k8ator.cutover_api import CutoverAdmissionError, _capacity_trace
from k8ator.group_cutover import GroupEngine, StageLease, _copy_new_contents, _copy_regular
from k8ator.posix_tree import PosixRefusal, copy_posix_tree


class TransferAcceptance(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_live_or_pending_helper_holds_pv_locks_without_recorded_uid(self):
        engine = Mock()
        engine.plan = {"runId":"test", "members":[{"sourceClaim":"data"}]}
        engine.namespace = "example"
        engine.journal = {"members":{"data":{"sourceClaim":"data", "intent":"copy"}}}
        for phase in ("Pending", "Running", "Unknown"):
            engine.pod.return_value = {"status":{"phase":phase}}
            self.assertFalse(GroupEngine.copy_helpers_stopped(engine))
        for helper in (None, {"status":{"phase":"Failed"}}, {"status":{"phase":"Succeeded"}}):
            engine.pod.return_value = helper
            self.assertTrue(GroupEngine.copy_helpers_stopped(engine))

    def test_zero_tail_needs_opt_in_and_cannot_shrink(self):
        def side(size):
            return {"volumeMode":"Block", "request":"1Mi", "pvCapacity":size, "pvcCapacity":size}
        for src,dst,mode in [("2Mi","4Mi","exact"),("4Mi","2Mi","zero-tail"),("2Mi","2Mi","zero-tail")]:
            with self.subTest(src=src,dst=dst), self.assertRaises(CutoverAdmissionError):
                _capacity_trace(side(src),side(dst),mode)
        self.assertEqual(_capacity_trace(side("2Mi"),side("4Mi"),"zero-tail")["capacity"]["target"],4<<20)

    def test_block_delta_clears_dirty_tail_once(self):
        size=2<<20
        before=b"A"*(1<<20)+bytes(1<<20)
        target=b"A"*(1<<20)+b"B"*(1<<20)+b"C"*(1<<20)
        src=self.root/"source";dst=self.root/"dest"
        src.write_bytes(before);dst.write_bytes(target)
        for expected in (2<<20,0):
            with src.open("rb") as a, dst.open("r+b") as b:
                digest,written=_copy_differences(a.fileno(),b.fileno(),size,len(target),lambda _:None)
            self.assertEqual(written,expected)
            self.assertEqual(digest,hashlib.sha256(before).hexdigest())
            self.assertEqual(dst.read_bytes(),before+bytes(1<<20))

    def test_sparse_inside_mixed_transfer_chunks_and_stale_existing_bytes(self):
        from k8ator.transfer import copy_fds, CHUNK
        src, dst = self.root / "sparse", self.root / "new"
        with src.open("w+b") as a, dst.open("w+b") as b:
            for i in (0, CHUNK // 2, 7 * CHUNK - 4):
                a.seek(i)
                a.write(b"data")
            a.flush()
            size = src.stat().st_size
            copy_fds(a.fileno(), b.fileno(), size, lambda n: None)
            self.assertEqual(src.read_bytes(), dst.read_bytes())
            if src.stat().st_blocks * 512 < CHUNK:
                self.assertLess(dst.stat().st_blocks * 512, CHUNK)
            os.pwrite(b.fileno(), b"old bytes", 8192)
            copy_fds(a.fileno(), b.fileno(), size, lambda n: None)
            self.assertEqual(src.read_bytes(), dst.read_bytes())

    def test_sparse_new_file_and_kernel_copy_fallback(self):
        src=self.root/"source"
        with src.open("wb") as f:
            f.write(b"front");f.seek(16<<20);f.write(b"end");f.truncate(32<<20)
        for fallback in (False,True):
            dst=self.root/str(fallback)
            original=os.copy_file_range
            def copy(*args):
                if fallback:raise OSError(18,"cross-device")
                return original(*args)
            with src.open("rb") as a, dst.open("xb") as b, patch("os.copy_file_range",side_effect=copy):
                _copy_new_contents(a.fileno(),b.fileno())
            self.assertEqual(src.read_bytes(),dst.read_bytes())
            if src.stat().st_blocks*512<src.stat().st_size//8:
                self.assertLess(dst.stat().st_blocks*512, dst.stat().st_size//8)

    def test_posix_refresh_splits_a_previous_hard_link(self):
        src=self.root/"source";dst=self.root/"target";src.mkdir();(src/"a").write_bytes(b"first")
        os.link(src/"a",src/"b");os.symlink("a",src/"link")
        copy_posix_tree(src,dst,lambda **unused:None)
        (src/"b").unlink();(src/"b").write_bytes(b"independent")
        copy_posix_tree(src,dst,lambda **unused:None)
        self.assertEqual([(dst/n).read_bytes() for n in ("a","b")],[b"first",b"independent"])
        self.assertNotEqual((dst/"a").stat().st_ino,(dst/"b").stat().st_ino)
        self.assertEqual(os.readlink(dst/"link"),"a")

    def test_partial_lock_acquisition_preserves_inherited_locks(self):
        engine=Mock(spec=GroupEngine)
        engine.pv_uids.return_value=["held","new","conflict"]
        engine._cas_lock.side_effect=[False,True,CutoverError(["another run owns the last PV"])]
        with self.assertRaises(CutoverError):GroupEngine.acquire_locks(engine)
        engine._release_if_ours.assert_called_once_with("new")

    def test_external_hardlink_refused_without_touching_shared_data(self):
        source = self.root / "source"
        target = self.root / "target"
        source.mkdir()
        target.mkdir()
        shared = self.root / "outside"
        shared.write_bytes(b"original")
        (source / "file").write_bytes(b"new")
        os.link(shared, target / "file")
        with self.assertRaisesRegex(PosixRefusal, "hard-link family"):
            copy_posix_tree(source, target, lambda **unused: None)
        self.assertEqual(shared.read_bytes(), b"original")

    def test_unreadable_or_special_source_leaves_target_untouched(self):
        source = self.root / "source"
        target = self.root / "target"
        source.mkdir()
        target.mkdir()
        path = source / "entry"
        os.mkfifo(path)
        with self.assertRaisesRegex(PosixRefusal, "special file"):
            copy_posix_tree(source, target, lambda **unused: None)
        self.assertFalse(any(target.iterdir()))
        path.unlink()
        path.write_bytes(b"protected")
        if os.geteuid() != 0:
            path.chmod(0)
            with self.assertRaises((PosixRefusal, PermissionError)):
                copy_posix_tree(source, target, lambda **unused: None)
            self.assertFalse(any(target.iterdir()))

    def test_changed_parent_is_not_followed_on_refresh(self):
        source = self.root / "source"
        target = self.root / "target"
        outside = self.root / "outside"
        for path in (source, target, outside, source / "dir"):
            path.mkdir()
        (source / "dir" / "file").write_bytes(b"new")
        (outside / "file").write_bytes(b"keep")
        (target / "dir").symlink_to(outside, target_is_directory=True)
        a = os.open(source, os.O_RDONLY | os.O_DIRECTORY)
        b = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(OSError):
                _copy_regular(a, b, "dir/file", "posix")
        finally:
            os.close(a)
            os.close(b)
        self.assertEqual((outside / "file").read_bytes(), b"keep")

    def test_overlapping_stage_workers_cannot_enter_at_the_same_time(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor
        workers = 8
        start = threading.Barrier(workers)
        finished = threading.Barrier(workers)
        def contend():
            start.wait(timeout=5)
            try:
                with StageLease(self.root):
                    finished.wait(timeout=5)
                    return True
            except ValueError as error:
                self.assertIn("lease is held", str(error))
                finished.wait(timeout=5)
                return False
        with ThreadPoolExecutor(workers) as pool:
            self.assertEqual(sum(pool.map(lambda _: contend(), range(workers))), 1)
        with StageLease(self.root):
            self.assertEqual((self.root / "lease").stat().st_nlink, 1)
