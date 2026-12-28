"""Bounded directory walk. Not a claim that a billion files fit.

Names are raw bytes. A flat directory is enumerated from its open file
descriptor and is not sorted first. Spill runs merge with a fixed fan-in.
The directory frontier and scratch files are bounded and removed on both
success and failure.
"""
import contextlib
import errno
import operator
from functools import lru_cache
import hashlib
import heapq
import os
import itertools
import re
import shutil
import stat
import struct
import tempfile
import threading
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait

CHUNK = 32
LARGE_FILE = 256 * 1024
FAN_IN = 16
FRONTIER_LIMIT = 64


class WalkStats:
    def __init__(self):
        self.directory_passes = 0
        self.file_opens = 0
        self.hash_bytes = 0
        self.confirmed_hole_bytes = 0
        self.injected_seconds = 0.0
        self.peak_open = 0
        self._open = 0
        self.mode = "serial"
        self.chunks = 0
        self.spill_runs = 0
        self.merge_fan_in = FAN_IN
        self._lock = threading.Lock()

    def open_file(self):
        with self._lock:
            self._open += 1
            self.file_opens += 1
            self.peak_open = max(self.peak_open, self._open)

    def close_file(self):
        with self._lock:
            self._open = max(0, self._open - 1)

    def add_bytes(self, count, *, hole=False):
        with self._lock:
            self.hash_bytes += count
            if hole:
                self.confirmed_hole_bytes += count


class ScanError(ValueError):
    """The walk cannot prove a complete manifest."""


class ScanMovement(ScanError):
    """Incomplete observation. Only a live source can restart this summary."""


def escape_component(raw):
    if not isinstance(raw, bytes):
        raise ScanError("a path component must be raw bytes")
    out = []
    for byte in raw:
        if byte == 0x5C:
            out.append("\\\\")
        elif byte == 0x09:
            out.append("\\t")
        elif byte == 0x0A:
            out.append("\\n")
        elif byte == 0x0D:
            out.append("\\r")
        elif 32 <= byte < 127 and byte != 0x2F:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return "".join(out)


_UNSAFE_PATH = re.compile(rb"[^\x20-\x5b\x5d-\x7e]")

def escape_path(path):
    if not path:
        return ""
    joined = path.replace(b"\0", b"/")
    if not _UNSAFE_PATH.search(joined) and b"/" not in path:
        return joined.decode("ascii")
    return "/".join(escape_component(part) for part in path.split(b"\0"))


def unescape_component(text):
    raw = bytearray()
    index = 0
    while index < len(text):
        if text[index] != "\\":
            raw.append(ord(text[index]))
            index += 1
            continue
        nxt = text[index + 1]
        if nxt == "\\":
            raw.append(0x5C)
            index += 2
        elif nxt == "t":
            raw.append(0x09)
            index += 2
        elif nxt == "n":
            raw.append(0x0A)
            index += 2
        elif nxt == "r":
            raw.append(0x0D)
            index += 2
        elif nxt == "x":
            raw.append(int(text[index + 2:index + 4], 16))
            index += 4
        else:
            raise ScanError("a manifest name has a bad escape")
    return bytes(raw)


def unescape_path(text):
    """Inverse of escape_path. Does not drop bytes."""
    if text == "":
        return b""
    return b"\0".join(unescape_component(part) for part in text.split("/"))


def pack_record(record):
    path, kind, mode, uid, gid, size, digest = record
    if len(digest) not in (0, 32):
        raise ScanError("a content digest must be empty or 32 bytes")
    body = struct.pack(">I", len(path)) + path
    body += struct.pack(">BIIIQH", kind, mode, uid, gid, size, len(digest)) + digest
    return struct.pack(">I", len(body)) + body


def unpack_record(body):
    path_len = struct.unpack(">I", body[:4])[0]
    path = body[4:4 + path_len]
    rest = body[4 + path_len:]
    kind, mode, uid, gid, size, dig_len = struct.unpack(">BIIIQH", rest[:23])
    digest = rest[23:23 + dig_len]
    if len(digest) != dig_len:
        raise ScanError("a spill record was truncated")
    return (path, kind, mode, uid, gid, size, digest)


def record_line(record):
    """Encode one public manifest row without its separator. Match the Go scanner."""
    path, kind, mode, uid, gid, size, digest = record
    name = escape_path(path)
    if kind == 2:
        return f"d\t{name}\t{mode:o}\t{uid}\t{gid}"
    return f"f\t{name}\t{size}\t{digest.hex()}\t{mode:o}\t{uid}\t{gid}"


def sort_key(record):
    """Sort on escaped path bytes alone so file type cannot reorder siblings."""
    return escape_path(record[0]).encode("ascii")


def scratch_limit(default):
    value = os.environ.get("K8ATOR_SCAN_SCRATCH_BYTES")
    if value is None:
        return default
    if not re.fullmatch(r"[1-9][0-9]{0,17}", value):
        raise ScanError("K8ATOR_SCAN_SCRATCH_BYTES must be a positive byte count")
    return int(value)


class Scratch:
    def __init__(self, quota):
        self.dir = tempfile.mkdtemp(prefix="k8ator-scan-")
        self.quota = quota
        self.used = 0
        self.live = True

    def _charge(self, count):
        if count > self.quota - self.used:
            raise ScanError("scan scratch quota was exceeded; refusing to continue")

        self.used += count

    def write_bytes(self, payload):
        self._charge(len(payload))
        handle = tempfile.NamedTemporaryFile(delete=False, dir=self.dir)
        with handle:
            handle.write(payload)
        return handle.name

    def new_file(self):
        handle = tempfile.NamedTemporaryFile(delete=False, dir=self.dir)
        handle.close()
        return handle.name

    def write(self, handle, data):
        self._charge(len(data))
        handle.write(data)

    def reserve_merge(self, paths):
        # A sorted merge copies each encoded input record once.
        self._charge(sum(os.path.getsize(path) for path in paths))

    def drop(self, path):
        """Unlink a spill and stop counting bytes that are no longer live."""
        try:
            size = os.path.getsize(path)
        except OSError:
            size = 0
        os.unlink(path)
        self.used = max(0, self.used - size)

    def disarm(self):
        self.live = False

    def cleanup(self):
        if self.dir and os.path.isdir(self.dir):
            shutil.rmtree(self.dir, ignore_errors=True)
        self.dir = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.live:
            self.cleanup()
        return False


def _packed_records(handle):
    while True:
        prefix = handle.read(4)
        if not prefix:
            return
        if len(prefix) != 4:
            raise ScanError("a spill run ended inside a length")
        (size,) = struct.unpack(">I", prefix)
        body = handle.read(size)
        if len(body) != size:
            raise ScanError("a spill run ended inside a record")
        yield prefix, body


def _iter_packed(path):
    with open(path, "rb") as handle:
        for _, body in _packed_records(handle):
            yield unpack_record(body)


def _merge_group(paths, dest):
    def keyed(handle):
        for prefix, body in _packed_records(handle):
            length = struct.unpack_from(">I", body)[0]
            yield escape_path(body[4:4+length]), prefix, body

    with contextlib.ExitStack() as stack:
        streams = [keyed(stack.enter_context(open(path, "rb"))) for path in paths]
        out = stack.enter_context(open(dest, "wb"))
        for _, prefix, body in heapq.merge(*streams, key=operator.itemgetter(0)):
            out.write(prefix)
            out.write(body)


class SpillPaths:
    """Sequential filenames keep the number of in-memory spill references constant."""
    def __init__(self, scratch):
        self.scratch = scratch
        self.directory = tempfile.mkdtemp(dir=scratch.dir)
        self.count = 0

    def append(self, path):
        os.replace(path, os.path.join(self.directory, str(self.count)))
        self.count += 1

    def pop(self):
        if not self.count:
            raise IndexError("empty spill stack")
        self.count -= 1
        return os.path.join(self.directory, str(self.count))

    def __len__(self):
        return self.count

    def merge(self, fan_in, combine):
        if not self.count:
            raise ScanError("no spill files to merge")
        current = self
        while len(current) > 1:
            next_pass = SpillPaths(self.scratch)
            while current:
                paths = [current.pop() for _ in range(min(fan_in, len(current)))]
                next_pass.append(combine(paths) if len(paths) > 1 else paths[0])
            os.rmdir(current.directory)
            current = next_pass
        return current.pop()


class Manifest:
    def __init__(self, records, run_path, scratch):
        self._records = records
        self._run = run_path
        self._scratch = scratch

    def records(self):
        return iter(self._records) if self._records is not None else _iter_packed(self._run)

    def __iter__(self):
        for rec in self.records():
            yield record_line(rec)

    def __eq__(self, other):
        if not hasattr(other, "__iter__"):
            return NotImplemented
        missing = object()
        return all(a == b for a, b in itertools.zip_longest(self, other, fillvalue=missing))

    def summary(self):
        digest = hashlib.sha256()
        files = file_bytes = 0
        first = True
        for record in self.records():
            if not first:
                digest.update(b"\n")
            first = False
            digest.update(record_line(record).encode("ascii"))
            if record[1] == 1:
                files += 1
                file_bytes += record[5]
        return {"sha256":digest.hexdigest(), "files":files, "bytes":file_bytes}

    def canonical_digest(self):
        return self.summary()["sha256"]

    def close(self):
        if self._scratch is not None:
            self._scratch.cleanup()
            self._scratch = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


NATIVE_SCANNER = "/usr/local/bin/k8ator-scan"
_FD_ROOT = "/proc/self/fd/"


class CanonicalManifest(Manifest):
    """Replay the checked, ordered native stream without a second external sort."""
    def __init__(self, path, scratch, report):
        super().__init__(None, path, scratch)
        self._report = {key: report[key] for key in ("sha256", "files", "bytes")}
        with open(path, "rb") as stream:
            self._identity = self._stamp(stream)
            left = os.fstat(stream.fileno()).st_size
            if left > scratch.quota:
                raise ScanError("scan scratch quota was exceeded")
            digest = hashlib.sha256()
            # The final LF terminates the last row but is outside the public digest.
            while left > 1:
                data = stream.read(min(1024 * 1024, left - 1))
                if not data:
                    raise ScanError("short native manifest")
                digest.update(data)
                left -= len(data)
            if ((left and stream.read(2) != b"\n") or self._stamp(stream) != self._identity
                    or digest.hexdigest() != self._report["sha256"]):
                raise ScanError("native manifest does not match its content digest")

    @staticmethod
    def _stamp(stream):
        st = os.fstat(stream.fileno())
        return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns

    @contextlib.contextmanager
    def _reader(self):
        with open(self._run, "rb") as stream:
            if self._stamp(stream) != self._identity:
                raise ScanError("private manifest changed")
            yield stream
            if self._stamp(stream) != self._identity:
                raise ScanError("private manifest changed during readback")

    def summary(self):
        with self._reader():
            return self._report.copy()

    def records(self):
        with self._reader() as stream:
            # Native depth is at most 96, even a fully escaped path fits.
            while line := stream.readline(128 * 1024):
                if not line.endswith(b"\n"):
                    raise ScanError("invalid native record length")
                fields = line[:-1].split(b"\t")
                if len(fields) == 5 and fields[0] == b"d":
                    kind, size, digest = 2, 0, b""
                elif len(fields) == 7 and fields[0] == b"f" and len(fields[3]) == 64:
                    kind, size, digest = 1, int(fields[2]), bytes.fromhex(fields[3].decode("ascii"))
                else:
                    raise ScanError("invalid native manifest record")
                name = fields[1]
                path = (unescape_path(name.decode("ascii")) if b"\\" in name
                        else name.replace(b"/", b"\0"))
                yield path, kind, int(fields[-3], 8), int(fields[-2]), int(fields[-1]), size, digest


def _worth_native(root):
    # A cheap hint only. Avoid a process and a retained scratch file for small
    # roots. Both paths independently open, validate and enumerate the tree.
    try:
        info = os.stat(root, follow_symlinks=False)
    except OSError:
        return False
    return stat.S_ISDIR(info.st_mode) and (info.st_size >= 8192 or info.st_nlink >= 6)


def _native_manifest(root, workers, quota):
    import json
    import subprocess

    with Scratch(quota) as scratch:
        path = scratch.new_file()
        with open(path, "wb") as out:
            args = [NATIVE_SCANNER, "-root", os.fspath(root), "-scratch", scratch.dir,
                    "-scratch-bytes", str(quota), "-manifest-fd", str(out.fileno())]
            if workers:
                args.extend(["-workers", str(workers)])
            result = subprocess.run(args, pass_fds=(out.fileno(),), capture_output=True, check=False)
        if result.returncode == 4:
            return None
        if result.returncode:
            raise ScanError(result.stderr.decode(errors="replace").strip() or "native scan failed")
        manifest = CanonicalManifest(path, scratch, json.loads(result.stdout))
        scratch.disarm()
        return manifest


_ZERO_CHUNK = bytes(1024 * 1024)


@lru_cache(maxsize=32)
def zero_digest(size):
    digest = hashlib.sha256()
    chunks, tail = divmod(size, len(_ZERO_CHUNK))
    for _ in range(chunks):
        digest.update(_ZERO_CHUNK)
    digest.update(memoryview(_ZERO_CHUNK)[:tail])
    return digest.digest()


def entirely_sparse(fd, info):
    if info.st_size < len(_ZERO_CHUNK) or info.st_blocks != 0 or not hasattr(os, "SEEK_DATA"):
        return False
    try:
        os.lseek(fd, 0, os.SEEK_DATA)
    except OSError as error:
        if error.errno == errno.ENXIO:
            return True
        if error.errno not in (errno.EINVAL, errno.EOPNOTSUPP, errno.ENOSYS):
            raise
    os.lseek(fd, 0, os.SEEK_SET)
    return False


def hash_regular_at(parent_fd, name, expected, stats):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent_fd)
    except OSError as error:
        if error.errno == errno.ENOENT and os.fsencode(name) != b"lost+found":
            raise ScanMovement(f"{name!r} vanished before open; refusing") from error
        raise ScanError(f"{name!r} vanished or is unreadable; refusing") from error
    stats.open_file()
    try:
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) != expected or stat.S_ISLNK(info.st_mode):
            raise ScanError(f"{name!r} changed before it was read; refusing")
        if not stat.S_ISREG(info.st_mode):
            raise ScanError(f"{name!r} is not a regular file; refusing")
        before = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if entirely_sparse(fd, info):
            checksum = zero_digest(info.st_size)
            stats.add_bytes(info.st_size, hole=True)
        else:
            digest = hashlib.sha256()
            block_size = min(max(info.st_size, 8192), 1024 * 1024)
            while block := os.read(fd, block_size):
                digest.update(block)
                stats.add_bytes(len(block))
            checksum = digest.digest()
        after = os.fstat(fd)
        if (after.st_dev, after.st_ino) != (info.st_dev, info.st_ino) or (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != before:
            raise ScanError(f"{name!r} changed while it was read; refusing")
        return checksum, info
    finally:
        os.close(fd)
        stats.close_file()


def _chunk(parent_fd, items, stats):
    produced = []
    total = 0
    try:
        for name, seen, path in items:
            digest, info = hash_regular_at(parent_fd, name, seen, stats)
            produced.append((path, 1, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, info.st_size, digest))
            total += info.st_size
        return produced, total
    finally:
        os.close(parent_fd)
        stats.close_file()


def _encode_chains(chains):
    blob = bytearray()
    for chain in chains:
        raw = bytearray()
        for name, dev, ino in chain:
            raw += struct.pack(">I", len(name)) + name + struct.pack(">QQ", dev, ino)
        blob += struct.pack(">I", len(chain)) + raw
    return bytes(blob)


def _decode_chains(data):
    view = memoryview(data)
    offset = 0
    loaded = []
    while offset < len(view):
        (count,) = struct.unpack_from(">I", view, offset)
        offset += 4
        chain = []
        for _ in range(count):
            (nlen,) = struct.unpack_from(">I", view, offset)
            offset += 4
            name = bytes(view[offset:offset + nlen])
            offset += nlen
            dev, ino = struct.unpack_from(">QQ", view, offset)
            offset += 16
            chain.append((name, dev, ino))
        loaded.append(chain)
    return loaded


def _open_chain(root_fd, chain, stats):
    """Reopen a queued directory and check each ancestor against its recorded inode."""
    fd = os.dup(root_fd)
    stats.open_file()
    try:
        for name, dev, ino in chain:
            try:
                nxt = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError as error:
                raise ScanError("a directory vanished or was replaced; refusing") from error
            info = os.fstat(nxt)
            os.close(fd)
            fd = nxt
            if (info.st_dev, info.st_ino) != (dev, ino) or stat.S_ISLNK(info.st_mode):
                raise ScanError("a directory changed during the scan; refusing")
        return fd
    except Exception:
        os.close(fd)
        stats.close_file()
        raise


def _network_mount(fd):
    """Pick a worker budget using the actual open mount, including bind mounts."""
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        mount_id = next((row.split()[1] for row in info if row.startswith("mnt_id:")), None)
    with open("/proc/self/mountinfo", "rb") as mounts:
        for line in mounts:
            if line.split(b" ", 1)[0] == (mount_id or "").encode("ascii"):
                return line.split(b" - ", 1)[1].split(b" ", 1)[0] in {b"nfs", b"nfs4", b"cifs", b"smb3"}
    return False


def _external_scratch(root):
    scratch_dir = os.path.realpath(tempfile.gettempdir())
    source = os.path.realpath(root)
    if os.path.commonpath((source, scratch_dir)) == source:
        raise ScanError("scan scratch must be outside the selected tree")
    return scratch_dir


def manifest_tree(root, *, workers=None, batch=CHUNK, spill_at=8192, stats=None, fan_in=FAN_IN, frontier_limit=FRONTIER_LIMIT, scratch_quota=None, before_open=None):
    """One anchored pass per directory. Hashes are not a second listing."""
    if scratch_quota is None:
        scratch_quota = scratch_limit(32 * 1024 * 1024)
    if workers is not None and (type(workers) is not int or isinstance(workers, bool) or not 1 <= workers <= 16):
        raise ScanError("scan workers must be from 1 to 16")
    if any(type(value) is not int or value < 1 for value in (batch, spill_at, frontier_limit, scratch_quota)):
        raise ScanError("batch, spill, frontier and scratch limits must be positive integers")
    if fan_in < 2 or fan_in > 32:
        raise ScanError("merge fan-in must be from 2 to 32")
    _external_scratch(root)
    if (stats is None and before_open is None and batch == CHUNK and spill_at == 8192
            and fan_in == FAN_IN and frontier_limit == FRONTIER_LIMIT
            and os.path.isfile(NATIVE_SCANNER) and not os.fsdecode(root).startswith(_FD_ROOT)
            and _worth_native(root)):
        found = _native_manifest(root, workers, scratch_quota)
        if found is not None:
            return found
    stats = stats or WalkStats()
    stats.merge_fan_in = fan_in
    with Scratch(scratch_quota) as scratch:
        records = []
        runs = SpillPaths(scratch)
        pool = None
        futures = set()
        seen = 0
        seen_bytes = 0
        parallel = workers is not None and workers > 1
        memory_dirs = [[]]
        disk_dirs = SpillPaths(scratch)

        def flush(force=False):
            if records and (force or len(records) >= spill_at):
                ordered = sorted(records, key=sort_key)
                dest = scratch.new_file()
                with open(dest, "wb") as handle:
                    for rec in ordered:
                        scratch.write(handle, pack_record(rec))
                runs.append(dest)
                stats.spill_runs += 1
                records.clear()

        def take(items):
            records.extend(items)
            flush()

        def harvest(ready):
            for future in ready:
                futures.remove(future)
                lines, _total = future.result()
                take(lines)

        def submit(parent_fd, items):
            nonlocal pool, parallel, seen, seen_bytes
            stats.chunks += 1
            # A queued batch can outlive enumeration of this parent. Transfer ownership of
            # a duplicate descriptor to _chunk, even on the synchronous path.
            held = os.dup(parent_fd)
            stats.open_file()
            if not parallel:
                lines, total = _chunk(held, items, stats)
                seen += len(items)
                seen_bytes += total
                take(lines)
                if workers is None and seen >= batch and seen_bytes / seen >= LARGE_FILE:
                    parallel = True
                    stats.mode = "parallel-chunks"
                    pool = ThreadPoolExecutor(max_workers=4)
                return
            stats.mode = "parallel-chunks"
            if pool is None:
                pool = ThreadPoolExecutor(max_workers=workers or 4)
            futures.add(pool.submit(_chunk, held, items, stats))
            # Bound queued descriptors and results together. The merge sort restores
            # canonical order regardless of which worker finishes first.
            if len(futures) >= (workers or 4):
                ready, _ = wait(futures, return_when=FIRST_COMPLETED)
                harvest(ready)

        def push_dir(chain):
            memory_dirs.append(chain)
            if len(memory_dirs) <= frontier_limit:
                return
            disk_dirs.append(scratch.write_bytes(_encode_chains(memory_dirs)))
            memory_dirs.clear()

        def pop_dir():
            if memory_dirs:
                return memory_dirs.pop()
            if not disk_dirs:
                return None
            path = disk_dirs.pop()
            with open(path, "rb") as handle:
                loaded = _decode_chains(handle.read())
            scratch.drop(path)
            memory_dirs.extend(loaded)
            return memory_dirs.pop()

        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stats.open_file()
        root_info = os.fstat(root_fd)
        try:
            if workers is None and _network_mount(root_fd):
                workers = 16
                parallel = True
                batch = min(batch, 4)
            while True:
                chain = pop_dir()
                if chain is None:
                    break
                dir_fd = root_fd if not chain else _open_chain(root_fd, chain, stats)
                prefix = b"\0".join(name for name, _dev, _ino in chain)
                stats.directory_passes += 1
                batch_items = []
                directory_before = os.fstat(dir_fd)
                try:
                    with os.scandir(_FD_ROOT + str(dir_fd)) as scanned:
                        for entry in scanned:
                            if entry.name in {".", ".."}:
                                continue
                            name = os.fsencode(entry.name)
                            path = name if not prefix else prefix + b"\0" + name
                            if entry.is_symlink():
                                raise ScanError(f"{entry.name!r} is a symlink; refusing")
                            if entry.is_dir(follow_symlinks=False):
                                seen_stat = entry.stat(follow_symlinks=False)
                                child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dir_fd)
                                stats.open_file()
                                try:
                                    info = os.fstat(child)
                                    if info.st_dev != root_info.st_dev or (info.st_dev, info.st_ino) != (seen_stat.st_dev, seen_stat.st_ino):
                                        raise ScanError(f"{entry.name!r} changed identity or crossed a filesystem")
                                    records.append((path, 2, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid, 0, b""))
                                    flush()
                                    push_dir(chain + [(name, info.st_dev, info.st_ino)])
                                finally:
                                    os.close(child)
                                    stats.close_file()
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                raise ScanError(f"{entry.name!r} is not a regular file or directory; refusing")
                            # A directory entry already provides the inode. The open file descriptor
                            # supplies the authoritative metadata and confirms that same inode and device.
                            inode = entry.inode()
                            if not inode:
                                inode = entry.stat(follow_symlinks=False).st_ino
                            if before_open is not None:
                                before_open(dir_fd, entry.name)
                            batch_items.append((entry.name, (root_info.st_dev, inode), path))
                            if len(batch_items) >= batch:
                                submit(dir_fd, batch_items)
                                batch_items = []
                    directory_after = os.fstat(dir_fd)
                    if directory_before.st_ctime_ns != directory_after.st_ctime_ns or directory_before.st_mtime_ns != directory_after.st_mtime_ns:
                        stable = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink")
                        if (directory_before.st_mtime_ns != directory_after.st_mtime_ns and
                                all(getattr(directory_before, k) == getattr(directory_after, k) for k in stable)):
                            raise ScanMovement("directory entries changed during enumeration; refusing")
                        raise ScanError("directory identity or metadata changed during enumeration; refusing")
                    if batch_items:
                        submit(dir_fd, batch_items)
                finally:
                    if dir_fd is not root_fd:
                        os.close(dir_fd)
                        stats.close_file()
            harvest(tuple(futures))
            if not runs:
                records.sort(key=sort_key)
                return Manifest(records, None, None)
            if records:
                flush(force=True)
            def combine(paths):
                dest = scratch.new_file()
                # The output coexists with every input until the full merge succeeds.
                # Reserve peak scratch before writing and release each input only after
                # that point.
                scratch.reserve_merge(paths)
                _merge_group(paths, dest)
                for path in paths:
                    scratch.drop(path)
                stats.spill_runs += 1
                return dest
            final = runs.merge(fan_in, combine)
            manifest = Manifest(None, final, scratch)
            # The caller may replay records after this function returns. Manifest.close
            # now owns the remaining spill and its directory.
            scratch.disarm()
            return manifest
        except ScanMovement:
            # Do not turn a concurrent read error or a second mutation into
            # one retryable observation. Each task owns its own descriptor.
            for future in futures:
                failure = future.exception()
                if failure is not None:
                    raise ScanError("multiple failures during scan") from failure
            raise
        finally:
            os.close(root_fd)
            stats.close_file()
            if pool is not None:
                pool.shutdown(wait=True)


def manifest_summary(root, *, scratch_quota=None):
    """Fresh content counts and canonical digest, with the mounted ext4 fast path."""
    import json
    import subprocess

    if scratch_quota is None:
        scratch_quota = scratch_limit(32 * 1024 * 1024)
    if type(scratch_quota) is not int or scratch_quota < 1:
        raise ScanError("scan scratch must be a positive byte count")
    scratch_dir = _external_scratch(root)
    native = NATIVE_SCANNER
    if os.path.isfile(native):
        result = subprocess.run(
            [native, "-root", os.fspath(root), "-scratch", scratch_dir,
             "-scratch-bytes", str(scratch_quota)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        if result.returncode == 0:
            report = json.loads(result.stdout)
            return {key: report[key] for key in ("files", "bytes", "sha256")}
        if result.returncode == 5:
            raise ScanMovement("source or target changed during native enumeration")
        # Code 4 identifies an unsupported mount or working-set shape. Retry
        # through the bounded general scanner under exactly the same scratch limit.
        if result.returncode != 4:
            raise ScanError(result.stderr.decode(errors="replace").strip() or "native scan failed")
    manifest = manifest_tree(root, scratch_quota=scratch_quota, stats=WalkStats())
    try:
        return manifest.summary()
    finally:
        manifest.close()
