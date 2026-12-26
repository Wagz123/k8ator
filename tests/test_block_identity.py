import io
import errno
import hashlib
from unittest.mock import patch
import json
import os
import stat
import unittest
from contextlib import redirect_stdout

import k8ator.block_cutover as cutover
from k8ator.group_cutover import GroupEngine
from k8ator.static_volume import alias_reasons


class _Nodes:
    def __init__(self, source, dest, source_rdev, dest_rdev, writable_rdev, payload, mode):
        self.source = source
        self.dest = dest
        self.source_rdev = source_rdev
        self.dest_rdev = dest_rdev
        self.writable_rdev = writable_rdev
        self.payload = payload
        self.mode = mode
        self.opens = []
        self.writes = []
        self.next_fd = 40
        self.rdev = {}
        self.kind = {}
        self.data = {}
        self.pos = {}
        self.source_bytes = bytearray(payload)
        self.dest_bytes = bytearray(len(payload))

    def open(self, path, flags, mode=0o600):
        self.opens.append((str(path), flags))
        fd = self.next_fd
        self.next_fd += 1
        self.pos[fd] = 0
        self.kind[fd] = self.mode
        if flags & os.O_RDWR:
            self.rdev[fd] = self.writable_rdev
            self.data[fd] = self.dest_bytes
        elif str(path) == self.source:
            self.rdev[fd] = self.source_rdev
            self.data[fd] = self.source_bytes
        else:
            self.rdev[fd] = self.dest_rdev
            self.data[fd] = self.dest_bytes
        return fd

    def fstat(self, fd):
        return type("S", (), {"st_mode": self.kind[fd], "st_rdev": self.rdev[fd]})()

    def read(self, fd, size):
        start = self.pos[fd]
        chunk = bytes(self.data[fd][start:start + size])
        self.pos[fd] = start + len(chunk)
        return chunk

    def write(self, fd, block):
        self.writes.append(bytes(block))
        start = self.pos[fd]
        self.data[fd][start:start + len(block)] = block
        self.pos[fd] = start + len(block)
        return len(block)

    def lseek(self, fd, offset, whence):
        self.pos[fd] = offset
        return offset


class IdentityTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        self.original = (
            cutover.os.open, cutover.os.fstat, cutover.os.close, cutover.os.read,
            cutover.os.write, cutover.os.lseek, cutover.os.fsync, cutover._size_fd, cutover._logical_sector,
        )
        self.sysfs_root = cutover.SYSFS_ROOT
        self.empty_sysfs = tempfile.TemporaryDirectory()
        Path(self.empty_sysfs.name, "dev", "block").mkdir(parents=True)
        cutover.SYSFS_ROOT = self.empty_sysfs.name

    def tearDown(self):
        (
            cutover.os.open, cutover.os.fstat, cutover.os.close, cutover.os.read,
            cutover.os.write, cutover.os.lseek, cutover.os.fsync, cutover._size_fd, cutover._logical_sector,
        ) = self.original
        cutover.SYSFS_ROOT = self.sysfs_root
        self.empty_sysfs.cleanup()

    def install(self, nodes):
        cutover.os.open = nodes.open
        cutover.os.fstat = nodes.fstat
        cutover.os.close = lambda fd: None
        cutover.os.read = nodes.read
        cutover.os.write = nodes.write
        cutover.os.lseek = nodes.lseek
        cutover.os.fsync = lambda fd: None
        cutover._size_fd = lambda fd: len(nodes.payload)
        cutover._logical_sector = lambda fd: 512

    def test_same_device_different_paths_never_opens_writable(self):
        payload = b"abcd" * 128
        nodes = _Nodes("/dev/disk/by-id/src", "/dev/mapper/same", 7, 7, 7, payload, stat.S_IFBLK | 0o660)
        self.install(nodes)
        with self.assertRaises(SystemExit) as caught:
            cutover.helper_main("/dev/disk/by-id/src", "/dev/mapper/same", 512)
        self.assertIn("same block device", str(caught.exception))
        self.assertIn("not opened", str(caught.exception))
        self.assertFalse(any(flags & os.O_RDWR for _path, flags in nodes.opens))
        self.assertEqual(nodes.writes, [])

    def test_non_block_node_never_opens_writable(self):
        payload = b"abcd" * 128
        nodes = _Nodes("/dev/source", "/dev/dest", 1, 2, 2, payload, stat.S_IFREG | 0o640)
        self.install(nodes)
        with self.assertRaises(SystemExit) as caught:
            cutover.helper_main("/dev/source", "/dev/dest", 512)
        self.assertIn("not a block device", str(caught.exception))
        self.assertFalse(any(flags & os.O_RDWR for _path, flags in nodes.opens))
        self.assertEqual(nodes.writes, [])

    def test_incompatible_sectors_refused_before_writable_open(self):
        payload = bytes(4096)
        nodes = _Nodes("/dev/src", "/dev/dst", 1, 2, 2, payload, stat.S_IFBLK | 0o660)
        self.install(nodes)
        cutover._logical_sector = lambda fd: 512 if nodes.rdev[fd] == 1 else 4096
        with self.assertRaisesRegex(cutover.BlockCopyError, "incompatible logical sectors.*512.*4096"):
            cutover.transfer_raw_block("/dev/src", "/dev/dst", len(payload))
        self.assertFalse(any(flags & os.O_RDWR for _, flags in nodes.opens))
        self.assertEqual(nodes.writes, [])

    def test_writable_reopen_must_match_checked_device(self):
        payload = b"abcd" * 128
        nodes = _Nodes("/dev/source", "/dev/dest", 1, 2, 9, payload, stat.S_IFBLK | 0o660)
        self.install(nodes)
        with self.assertRaises(SystemExit) as caught:
            cutover.helper_main("/dev/source", "/dev/dest", 512)
        self.assertIn("no bytes were written", str(caught.exception))
        self.assertTrue(any(flags & os.O_RDWR for _path, flags in nodes.opens))
        self.assertEqual(nodes.writes, [])

    def test_group_block_logs_real_progress_through_both_readbacks(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from k8ator import block_ready, group_cutover
        payload = b"x" * (4 << 20)
        nodes = _Nodes("/dev/src", "/dev/dst", 1, 2, 2, payload, stat.S_IFBLK | 0o660)
        self.install(nodes)
        args = SimpleNamespace(mode="Block", source=nodes.source, destination=nodes.dest, bytes=len(payload))
        # Simulate a worker that spends far longer than the stall timeout on each pass.
        output = io.StringIO()
        with (redirect_stdout(output), patch.object(cutover, "_PROGRESS", {"at": None}),
              patch.object(cutover.time, "monotonic", side_effect=range(0, 100000, 90)),
              patch.object(cutover, "PROGRESS_EVENT_CAP", 1),
              patch.object(block_ready, "reference", return_value={"sampleSha256": "00" * 32, "logicalSector": 512}),
              patch.object(group_cutover, "eligibility_receipt", return_value={"receipt": True})):
            self.assertEqual(group_cutover.copy_main(args), 0)
        lines = output.getvalue().splitlines()
        self.assertEqual(json.loads(lines[-1]), {"receipt": True})
        markers = [cutover.helper_wait_state({}, line) for line in lines[:-1]]
        self.assertTrue(markers, "the coordinator received no block progress")
        self.assertTrue(all(kind == "progress" for kind, _ in markers))
        by_phase = {}
        previous, evidence = None, 0
        for i, (kind, marker) in enumerate(markers):
            by_phase.setdefault(marker[0], []).append(marker[1])
            action, evidence, previous = cutover.consider_helper(kind, marker, i*90, 0, evidence, previous)
            self.assertEqual(action, "wait")
        self.assertEqual(by_phase["block"], [i << 20 for i in range(1,5)])
        self.assertEqual(by_phase["fsync"], [len(payload)])
        self.assertEqual(by_phase["verify"], [i << 20 for i in range(1,9)])
        action, _, _ = cutover.consider_helper("progress", previous, evidence+240, 0, evidence, previous)
        self.assertEqual(action, "stall-timeout")

    def interrupted(self, *, tail=0):
        size = 3 << 20
        payload = b"a" * size
        nodes = _Nodes("/src", "/dst", 4, 8, 8, payload, stat.S_IFBLK | 0o660)
        nodes.dest_bytes.extend(b"x" * tail)
        self.install(nodes)
        cutover._size_fd = lambda fd: len(nodes.data[fd])
        distinct = patch.object(cutover, "require_distinct_backing", return_value={"status": "distinct-disks"})
        distinct.start()
        self.addCleanup(distinct.stop)

        def fail(fd, data):
            if len(nodes.writes) == 1:
                nodes.write(fd, data[:4096])
                raise OSError(errno.EIO, "partial device write")
            return nodes.write(fd, data)

        def copy(**kw):
            return cutover.transfer_raw_block("/src", "/dst", size, monitor=True,
                                              zero_tail_to=size + tail if tail else None, **kw)
        with patch.object(cutover.os, "write", fail), self.assertRaises(cutover.BlockCopyError) as error:
            copy(checkpoint=True)
        self.assertFalse(error.exception.before_write)
        self.assertEqual(error.exception.device_error, "EIO")
        proof = error.exception.restart
        self.assertEqual(proof, dict(prefixBytes=size, writtenBytes=1 << 20, sector=512,
                                     sha256=hashlib.sha256(payload).hexdigest()))
        nodes.opens.clear()
        nodes.writes.clear()
        return nodes, proof, copy

    def test_raw_retry_rewrites_even_matching_bytes_and_zeroes_larger_tail(self):
        nodes, proof, copy = self.interrupted(tail=4096)
        result = copy(restart=proof)
        self.assertEqual(result["writtenBytes"], len(nodes.dest_bytes))
        self.assertEqual(result["dest_sha256"], proof["sha256"])
        self.assertEqual(nodes.dest_bytes, nodes.source_bytes + bytes(4096))

    def test_raw_retry_changed_unseen_sector_or_short_proof_never_opens_for_write(self):
        nodes, proof, copy = self.interrupted()
        nodes.source_bytes[-1] ^= 1
        for bad in (proof, dict(proof, prefixBytes=1 << 20), dict(proof, sector=4096)):
            with self.assertRaises(cutover.BlockCopyError):
                copy(restart=bad)
        self.assertFalse(nodes.writes)
        self.assertFalse(any(flags & os.O_RDWR for _, flags in nodes.opens))

    def test_raw_retry_second_failure_cannot_request_another_worker(self):
        nodes, proof, copy = self.interrupted()
        with patch.object(cutover.os, "fsync", side_effect=OSError(errno.EIO, "offline")), self.assertRaises(OSError):
            copy(restart=proof)

    def test_partial_device_read_after_write_probes_only_the_missing_sector(self):
        for source_fault in (False, True):
            with self.subTest(source_fault=source_fault):
                size = 3 << 20
                nodes = _Nodes("/src", "/dst", 4, 8, 8, b"a" * size, stat.S_IFBLK | 0o660)
                self.install(nodes)
                cutover._size_fd = lambda fd: len(nodes.data[fd])
                device = nodes.source_bytes if source_fault else nodes.dest_bytes
                probes = []

                def read(fd, length):
                    if nodes.writes and nodes.data[fd] is device:
                        probes.append((fd, nodes.pos[fd], length))
                        if len(probes) == 1:
                            return nodes.read(fd, 4096)
                        raise OSError(errno.EIO, "disconnected")
                    return nodes.read(fd, length)

                with (patch.object(cutover.os, "read", read),
                      patch.object(cutover, "require_distinct_backing", return_value={"status": "distinct-disks"}),
                      self.assertRaises(cutover.BlockCopyError) as error):
                    cutover.transfer_raw_block("/src", "/dst", size, monitor=True, checkpoint=True)
                self.assertEqual(error.exception.device_error, "EIO")
                proof = error.exception.restart
                self.assertEqual(proof["sha256"], hashlib.sha256(nodes.source_bytes).hexdigest())
                self.assertEqual(proof["writtenBytes"], 1 << 20)
                self.assertEqual(len(nodes.writes), 1)
                self.assertEqual(probes, [(probes[0][0], 1 << 20, 1 << 20),
                                          (probes[0][0], (1 << 20) + 4096, proof["sector"])])

    def test_short_read_alone_never_authorizes_a_retry_or_returns_partial_data(self):
        prior = dict(writtenBytes=4096, sector=4096)
        for track, prefix, count in ((None, 4096, 1), (dict(prior, writtenBytes=0), 4096, 1),
                                     (prior, 0, 1), (prior, 512, 1), (prior, 4096, 2)):
            for probe in (b"", bytes(512), bytes(4096)):
                with (patch.object(cutover.os, "read", side_effect=[bytes(prefix), probe]) as read,
                      self.assertRaisesRegex(cutover.BlockCopyError, "short read") as error):
                    cutover._read_copy_chunk(52, 8192, track, "short read")
                self.assertEqual(read.call_count, count)
                self.assertFalse(hasattr(error.exception, "restart"))

    def test_raw_data_errors_exclude_unrelated_or_permanent_failures(self):
        def io(no):
            raise OSError(no, "error")
        for number in (errno.EACCES, errno.EROFS, errno.ENOSPC, errno.EINVAL):
            with self.assertRaises(OSError):
                cutover._device_io(dict(writtenBytes=512), io, number)
        for no in cutover.RAW_IO_ERRORS:
            with self.assertRaises(OSError):
                cutover._device_io({}, io, no)
            with self.assertRaises(cutover.BlockCopyError):
                cutover._device_io(dict(writtenBytes=512), io, no)

    def test_distinct_equal_devices_copy_and_bound_progress(self):
        payload = b"abcd" * 128
        nodes = _Nodes("/dev/disk/by-id/src", "/dev/disk/by-path/dst", 4, 8, 8, payload, stat.S_IFBLK | 0o660)
        self.install(nodes)
        events = []
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            report = cutover.transfer_raw_block(
                "/dev/disk/by-id/src", "/dev/disk/by-path/dst", 512,
                progress=lambda claim, done, total: events.append((claim, done, total)),
                claim="httpsrc",
            )
        self.assertTrue(any(flags & os.O_RDWR for _path, flags in nodes.opens))
        self.assertTrue(nodes.writes)
        self.assertEqual(report["source_size"], 512)
        self.assertEqual(report["source_sha256"], report["dest_sha256"])
        self.assertEqual(report["source_sha256"], report["source_sha256_again"])
        self.assertFalse(report["backing"]["stRdevProvesNonAliasing"])
        self.assertEqual(report["backing"]["status"], "sysfs-not-exposed")
        self.assertLessEqual(len(events), cutover.PROGRESS_EVENT_CAP + 1)
        self.assertTrue(events)
        self.assertEqual(events[-1], ("httpsrc", 1024, 1024))
        self.assertTrue(all(0 <= done <= total for _claim, done, total in events))
        text = stdout.getvalue()
        self.assertEqual(text, "")

    def test_helper_log_keeps_receipt_and_bounded_claim_progress(self):
        receipt = {"source_size": 4, "dest_size": 4, "source_sha256": "ab" * 32, "dest_sha256": "ab" * 32, "source_sha256_again": "ab" * 32}
        text = "\n".join([
            json.dumps({"progress": {"claim": "blocksrc", "namespace": "lab", "done": 4, "total": 8, "phase": "Copying", "mode": "Block"}}),
            json.dumps({"progress": {"claim": "blocksrc", "namespace": "lab", "done": 9, "total": 8, "phase": "Copying"}}),
            json.dumps(receipt),
        ])
        report, progress = cutover.parse_helper_log(text)
        self.assertEqual(report, receipt)
        self.assertEqual(progress["done"], 4)
        row = cutover.ui_progress(progress, "other", "other")
        self.assertEqual(row["name"], "blocksrc")
        self.assertEqual(row["namespace"], "lab")
        self.assertEqual(row["done"], 4)
        self.assertEqual(row["total"], 8)
        self.assertIsNone(cutover.ui_progress({"done": 9, "total": 8}, "lab", "blocksrc"))

    def test_controller_result_carries_panel_progress(self):
        engine = GroupEngine(object(), {
            "namespace": "lab", "runId": "block1", "fidelity": "block", "quiesce": "manual",
            "members": [{"sourceClaim": "blocksrc", "destinationClaim": "blockdst", "targetStorageClass": "dest", "volumeMode": "Block"}],
        }, "writer")
        engine.journal = {"phase": "copying", "members": {"blocksrc": {
            "digest": "ab" * 32, "step": "copied", "progress": {
                "claim": "blocksrc", "namespace": "lab", "done": 128, "total": 128, "phase": "Verified", "mode": "Block",
            },
        }}}
        result = engine.result()
        self.assertEqual(result["members"]["blocksrc"]["digest"], "ab" * 32)
        self.assertEqual(result["progress"]["claims"][0]["done"], 128)
        self.assertEqual(result["progress"]["claims"][0]["total"], 128)
        self.assertEqual(result["progress"]["status"], "Complete")

    def test_limits_keep_api_alias_checks(self):
        self.assertIn("partition", cutover.DEVICE_IDENTITY_LIMIT)
        self.assertIn("does not prove", cutover.DEVICE_IDENTITY_LIMIT)
        self.assertIn("device-mapper", cutover.DEVICE_IDENTITY_LIMIT)
        self.assertTrue(callable(alias_reasons))

    def _tree(self, layout):
        import tempfile
        from pathlib import Path
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        base = Path(root.name)
        for rel, text in layout.items():
            path = base / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            if text is None:
                path.mkdir(exist_ok=True)
            else:
                path.write_text(text)
        return base

    def _pair(self, source_rdev, dest_rdev, root):
        payload = b"abcd" * 128
        nodes = _Nodes("/dev/source", "/dev/dest", source_rdev, dest_rdev, dest_rdev, payload, stat.S_IFBLK | 0o660)
        self.install(nodes)
        cutover.SYSFS_ROOT = str(root)
        return nodes

    def test_whole_disk_and_partition_overlap_is_refused_before_write(self):
        disk = os.makedev(7, 0)
        part = os.makedev(7, 1)
        root = self._tree({
            "devices/sda/dev": "7:0\n", "devices/sda/size": "2048\n",
            "devices/sda/sda1/dev": "7:1\n", "devices/sda/sda1/partition": "1\n",
            "devices/sda/sda1/start": "0\n", "devices/sda/sda1/size": "1024\n",
        })
        (root / "dev/block").mkdir(parents=True)
        (root / "dev/block/7:0").symlink_to(root / "devices/sda")
        (root / "dev/block/7:1").symlink_to(root / "devices/sda/sda1")
        nodes = self._pair(disk, part, root)
        with self.assertRaises(cutover.BlockCopyError) as caught:
            cutover.transfer_raw_block("/dev/source", "/dev/dest", 512, sysfs_root=str(root))
        self.assertIn("overlapping backing extents", str(caught.exception))
        self.assertFalse(any(flags & os.O_RDWR for _path, flags in nodes.opens))
        self.assertEqual(nodes.writes, [])

    def test_disjoint_partitions_are_not_claimed_from_st_rdev(self):
        first = os.makedev(7, 1)
        second = os.makedev(7, 2)
        root = self._tree({
            "devices/sda/dev": "7:0\n", "devices/sda/size": "1000\n",
            "devices/sda/sda1/dev": "7:1\n", "devices/sda/sda1/partition": "1\n",
            "devices/sda/sda1/start": "0\n", "devices/sda/sda1/size": "100\n",
            "devices/sda/sda2/dev": "7:2\n", "devices/sda/sda2/partition": "2\n",
            "devices/sda/sda2/start": "100\n", "devices/sda/sda2/size": "100\n",
        })
        (root / "dev/block").mkdir(parents=True)
        (root / "dev/block/7:1").symlink_to(root / "devices/sda/sda1")
        (root / "dev/block/7:2").symlink_to(root / "devices/sda/sda2")
        nodes = self._pair(first, second, root)
        report = cutover.transfer_raw_block("/dev/source", "/dev/dest", 512, sysfs_root=str(root))
        self.assertTrue(nodes.writes)
        self.assertEqual(report["backing"]["status"], "distinct-extents")
        self.assertFalse(report["backing"]["stRdevProvesNonAliasing"])

    def test_dm_slaves_are_refused_until_extents_are_known(self):
        dm = os.makedev(253, 0)
        disk = os.makedev(8, 0)
        root = self._tree({
            "devices/dm-0/dev": "253:0\n", "devices/dm-0/size": "2048\n",
            "devices/dm-0/slaves/sda": None,
            "devices/sda/dev": "8:0\n", "devices/sda/size": "2048\n",
        })
        (root / "dev/block").mkdir(parents=True)
        (root / "dev/block/253:0").symlink_to(root / "devices/dm-0")
        (root / "dev/block/8:0").symlink_to(root / "devices/sda")
        nodes = self._pair(dm, disk, root)
        with self.assertRaises(cutover.BlockCopyError) as caught:
            cutover.transfer_raw_block("/dev/source", "/dev/dest", 512, sysfs_root=str(root))
        self.assertIn("distinct backing is not established", str(caught.exception))
        self.assertIn("device-mapper slaves", str(caught.exception))
        self.assertFalse(any(flags & os.O_RDWR for _path, flags in nodes.opens))
        self.assertEqual(nodes.writes, [])

    def test_multipath_rejects_physical_alias_and_mismatched_path(self):
        wwid = "60000000000000000000000000000001"
        root = self._tree({
            "devices/dm-0/dev": "253:0", "devices/dm-0/size": "8",
            "devices/dm-0/dm/uuid": "mpath-3" + wwid,
            "devices/dm-0/slaves": None,
            "dev/block": None,
        })
        dm = root / "devices/dm-0"
        (root / "dev/block/253:0").symlink_to(dm)
        for index, name in enumerate(("sda", "sdb", "sdc")):
            path = root / "devices" / name
            (path / "slaves").mkdir(parents=True)
            (path / "dev").write_text(f"8:{index}")
            (path / "wwid").write_text("naa." + (wwid if index < 2 else "5" * 32))
            (path / "size").write_text("8")
            (root / f"dev/block/8:{index}").symlink_to(path)
            if index < 2:
                (dm / "slaves" / name).symlink_to(path)
        def backing(index):
            return cutover.require_distinct_backing(os.makedev(253, 0), os.makedev(8, index), str(root), -1, -1)
        self.assertEqual(backing(2)["source"]["kind"], "multipath")
        with self.assertRaisesRegex(cutover.BlockCopyError, "overlapping"):
            backing(1)
        (root / "devices/sdb/size").write_text("7")
        with self.assertRaisesRegex(cutover.BlockCopyError, "ambiguous"):
            backing(2)
        (root / "devices/sdb/size").write_text("8")
        (root / "devices/sdb/wwid").write_text("naa." + "5" * 32)
        with self.assertRaisesRegex(cutover.BlockCopyError, "ambiguous"):
            backing(2)

    def test_loop_offsets_use_backing_inode(self):
        from unittest.mock import patch
        def extent():
            return {"kind":"loop", "start":0, "end":8, "disk":"loop"}
        for offset, overlap in ((4, True), (8, False)):
            left, right = extent(), extent()
            with patch.object(cutover, "_loop_file", side_effect=[(21, 42, 0), (21, 42, offset)]):
                cutover._resolve_loop_backing(left, right, 1, 2, "/sys")
            self.assertEqual(left["disk"], right["disk"])
            self.assertEqual(cutover._ranges_overlap(left, right), overlap)

    def test_unreadable_partition_extent_is_ambiguous(self):
        part = os.makedev(7, 1)
        other = os.makedev(8, 0)
        root = self._tree({
            "devices/sda/sda1/partition": "1\n", "devices/sda/sda1/dev": "7:1\n",
            "devices/sdb/dev": "8:0\n", "devices/sdb/size": "2048\n",
        })
        (root / "dev/block").mkdir(parents=True)
        (root / "dev/block/7:1").symlink_to(root / "devices/sda/sda1")
        (root / "dev/block/8:0").symlink_to(root / "devices/sdb")
        nodes = self._pair(part, other, root)
        with self.assertRaises(cutover.BlockCopyError) as caught:
            cutover.transfer_raw_block("/dev/source", "/dev/dest", 512, sysfs_root=str(root))
        self.assertIn("ambiguous block topology", str(caught.exception))
        self.assertFalse(any(flags & os.O_RDWR for _path, flags in nodes.opens))


if __name__ == "__main__":
    unittest.main()
