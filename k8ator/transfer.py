"""Staging engine for private directory trees and block images on mounted storage."""
import errno
import hashlib
import json
import os
import re
import ssl
import stat
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from urllib.request import Request, urlopen

from .fidelity import apply_security, capture, check_profile, gated_profile, reject_unqualified_xattrs
from .progress import Pass

CHUNK = 1024 * 1024
ZERO_CHUNK = bytes(CHUNK)
NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?")
API = "https://kubernetes.default.svc"
CREDENTIALS = Path("/var/run/secrets/kubernetes.io/serviceaccount")
DOWNWARD = ("K8ATOR_POD_NAME", "K8ATOR_POD_NAMESPACE", "K8ATOR_POD_UID", "K8ATOR_CONTAINER_NAME")
LEGACY_RESEED = (
    "Legacy staging recorded OS device and inode numbers, which change when a volume is remounted. "
    "Reseed with a new staging plan name or an empty staging directory. This binding was not relabeled."
)
UNKNOWN_RESEED = "Unrecognized staging binding. Reseed with a new staging directory. This binding was not relabeled."
LOCAL_UNPROVABLE = (
    "Local identity cannot be proven on this filesystem because a reused inode cannot be distinguished from the original. "
    "Reseed with a new staging directory. This binding was not relabeled."
)
READ_COMPARE = "Read-compare only; not an application-consistent snapshot."
# _IOR('v', 1, long) on 64-bit and 32-bit. Read-only; it does not modify the source.
_FS_IOC_GETVERSION = (0x80087601, 0x80047601)
_PERSISTENT_K8S = ("kind", "namespace", "name", "pvcUID", "pv", "pvUID", "volumeMode")


class SourceWriteRefusal(ValueError):
    """State aliases a source volume. Callers must not write a run record."""


class LockBusy(OSError):
    """Another process holds the staging lock. The earlier run was not rewritten."""


def _nofollow():
    flag = getattr(os, "O_NOFOLLOW", 0)
    if not flag:
        raise ValueError("This platform cannot open files without following links. Refusing the copy.")
    return flag


JOB_DEST_MODES = {0o700, 0o750}


def _owner_text(st):
    return f"uid {st.st_uid} gid {st.st_gid} mode {stat.S_IMODE(st.st_mode):04o}"


def _lost_found_note(path):
    """Describe a staging-root lost+found without opening it or calling it empty."""
    try:
        st = os.lstat(Path(path) / "lost+found")
    except FileNotFoundError:
        return ""
    except OSError:
        return " lost+found could not be examined and is not treated as empty."
    if stat.S_ISLNK(st.st_mode):
        return " lost+found is a symlink and was not followed."
    return f" lost+found is present ({_owner_text(st)}); it was not opened and is not treated as empty."


def assert_job_owned_destination(path):
    """Accept only a directory this worker already owns, with a known mode.

    A fresh ext4 mount is root-owned mode 0755 and is not accepted. This function
    does not chmod or chown the path.
    """
    path = Path(path)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Staging path {path} is not a real directory. Refusing to create a job directory through it.")
    euid, egid = os.geteuid(), os.getegid()
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid != euid or st.st_gid != egid or mode not in JOB_DEST_MODES:
        raise ValueError(
            f"Staging directory {path} is {_owner_text(st)}, not a job-owned staging destination "
            f"for uid {euid} gid {egid}. Accepted modes are 0700 and 0750, and both owner and group must be the worker. "
            "This worker will not chmod or chown it. A fresh ext4 mount is commonly root-owned mode 0755 with lost+found mode 0700. "
            "NFS root-squash maps even container root to an anonymous user, so a privileged pod does not become the owner. "
            "fsGroup and other operator-selected group changes can make a root-owned mount group-writable; that is not a job-owned destination. "
            f"Create a new directory owned by uid {euid} gid {egid} with mode 0700 or 0750 and pass that path as staging. "
            "The worker will then create a mode 0700 subdirectory for this plan and verify its owner and mode before copying any claim."
            + _lost_found_note(path)
        )
    return st


def create_verified_job_dir(parent, name):
    """Create or reuse <parent>/<name> only when it is uid/gid of this worker and mode 0700.

    A directory this call creates and then cannot verify is removed if it is empty.
    An existing directory is never chmod'd or chowned.
    """
    parent = Path(parent)
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError("Refusing to create a staging subdirectory with an unexpected name")
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | _nofollow())
    created = False
    try:
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
            created = True
        except FileExistsError:
            created = False
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=parent_fd)
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EPERM, errno.ELOOP, errno.ENOTDIR):
            raise ValueError(
                f"Could not create a mode 0700 staging subdirectory {name} in {parent} ({error.strerror}). "
                "This worker will not chmod or chown the destination."
            ) from error
        raise
    finally:
        os.close(parent_fd)
    mode = stat.S_IMODE(st.st_mode)
    euid, egid = os.geteuid(), os.getegid()
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != euid or st.st_gid != egid or mode != 0o700:
        if created:
            try:
                os.rmdir(parent / name)
            except OSError:
                pass
        raise ValueError(
            f"Job staging subdirectory {parent / name} is {_owner_text(st)}, not uid {euid} gid {egid} mode 0700. "
            "Refusing to chmod or chown it or to copy any claim into it."
        )
    return parent / name


def lost_found_disposition(dir_fd):
    """Classify a source-root lost+found without chmod and without treating EACCES as empty.

    Returns 'absent', 'empty', or 'data'. 'data' is not a directory and must be copied.
    An unreadable directory and a nonempty directory raise distinct errors.
    """
    try:
        st = os.lstat("lost+found", dir_fd=dir_fd)
    except FileNotFoundError:
        return "absent"
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("source lost+found is a symlink. Refusing to follow it or to skip it.")
    if not stat.S_ISDIR(st.st_mode):
        return "data"
    try:
        child = os.open("lost+found", os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=dir_fd)
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EPERM):
            raise ValueError(
                f"source lost+found is not readable by uid {os.geteuid()} ({_owner_text(st)}). "
                "Refusing to treat it as empty or to copy this claim. "
                "It may contain recovered files. This worker will not chmod or chown the source."
            ) from error
        raise
    os.close(child)
    return "directory"


def inspect_source_lost_found(source):
    fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | _nofollow())
    try:
        lost_found_disposition(fd)
    finally:
        os.close(fd)


def absolute_nofollow(path, *, must_exist):
    """Absolute path with . and .. collapsed. Symlinks are refused; missing parents are not created."""
    raw = Path(path)
    if not raw.is_absolute():
        raw = Path.cwd() / raw
    stack = []
    for part in raw.parts[1:]:
        if part == ".":
            continue
        if part == "..":
            if stack:
                stack.pop()
            continue
        stack.append(part)
    current = Path(raw.anchor)
    missing = False
    for index, part in enumerate(stack):
        if missing:
            raise ValueError(f"{path} has a missing parent; refusing to create intermediate directories")
        nxt = current / part
        try:
            st = nxt.lstat()
        except FileNotFoundError:
            if must_exist or index != len(stack) - 1:
                raise ValueError(f"{nxt} does not exist")
            missing = True
            current = nxt
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("Symlinks in source, staging, or state paths are refused")
        current = nxt
    if must_exist and missing:
        raise ValueError(f"{path} does not exist")
    return current


def open_directory(path):
    path = Path(path)
    fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=fd)
            except OSError as error:
                if error.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError("Refusing to follow a symlink or unexpected entry") from error
                raise
            os.close(fd)
            fd = nxt
        return fd
    except Exception:
        os.close(fd)
        raise


def open_file(path, flags, mode=0o600):
    path = Path(path)
    parent = open_directory(path.parent)
    try:
        try:
            return os.open(path.name, flags | _nofollow(), mode, dir_fd=parent)
        except OSError as error:
            if error.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValueError("Refusing to follow a symlink or unexpected entry") from error
            raise
    finally:
        os.close(parent)


def _stamp(st):
    return (st.st_dev, st.st_ino, st.st_size, stat.S_IMODE(st.st_mode), st.st_nlink)


class Directory:
    """A directory fd. Child opens use O_NOFOLLOW and never accept .."""

    def __init__(self, path):
        self.path = Path(path)
        self.fd = open_directory(self.path)

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def open_rel(self, rel, flags, mode=0o600):
        """Open a relative scan result, refusing symlinks at each path component."""
        rel = Path(rel)
        parts = [] if rel == Path(".") else list(rel.parts)
        if any(part in ("", ".", "..") for part in parts):
            raise ValueError("Refusing a path outside the tree")
        current = os.dup(self.fd)
        try:
            if not parts:
                return os.open(".", os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=current)
            for part in parts[:-1]:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=current)
                os.close(current)
                current = nxt
            return os.open(parts[-1], flags | _nofollow(), mode, dir_fd=current)
        except OSError as error:
            if error.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValueError("Entry changed or is a symlink; refusing to follow it") from error
            raise
        finally:
            os.close(current)

    def open_checked(self, rel, ident, flags):
        """Reject a replacement or a changed link count between enumeration and open."""
        fd = self.open_rel(rel, flags)
        st = os.fstat(fd)
        expected = ident[Path(rel)]
        if stat.S_ISLNK(st.st_mode) or (st.st_dev, st.st_ino) != expected[:2] or st.st_nlink != expected[4]:
            os.close(fd)
            raise ValueError("Entry changed before it was used; refusing to follow the replacement")
        return fd

    def scan(self):
        files, directories, ident = {}, set(), {}
        root_stat = os.fstat(self.fd)
        ident[Path(".")] = _stamp(root_stat)
        self._scan(self.fd, Path("."), root_stat.st_dev, files, directories, ident)
        return files, directories, ident

    def _scan(self, dir_fd, rel, root_dev, files, directories, ident):
        for name in os.listdir(dir_fd):
            if name in (".", "..") or "/" in name or "\x00" in name:
                raise ValueError("Refusing an unexpected directory entry")
            if name == "lost+found" and rel == Path("."):
                lost_found_disposition(dir_fd)
            try:
                fd = os.open(name, os.O_RDONLY | _nofollow(), dir_fd=dir_fd)
            except OSError as error:
                if error.errno in (errno.ELOOP, errno.EPERM):
                    raise ValueError("Links or reparse points require a qualified metadata mover") from error
                raise
            try:
                st = os.fstat(fd)
                if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                    raise ValueError("Links or reparse points require a qualified metadata mover")
                if st.st_dev != root_dev:
                    raise ValueError("Nested mounts require a separate plan")
                child = rel / name
                ident[child] = _stamp(st)
                if stat.S_ISDIR(st.st_mode):
                    directories.add(child)
                    self._scan(fd, child, root_dev, files, directories, ident)
                elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                    files[child] = st.st_size
                else:
                    raise ValueError("Special files and hardlinks require a qualified metadata mover")
            finally:
                os.close(fd)

    def ensure_dir(self, rel):
        rel = Path(rel)
        if rel == Path("."):
            return
        parent = Path(".") if rel.parent == Path(".") else rel.parent
        parent_fd = self.open_rel(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            try:
                os.mkdir(rel.name, dir_fd=parent_fd)
            except FileExistsError:
                pass
            fd = os.open(rel.name, os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=parent_fd)
            os.close(fd)
        except OSError as error:
            if error.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValueError("Entry changed or is a symlink; refusing to follow it") from error
            raise
        finally:
            os.close(parent_fd)

    def unlink_rel(self, rel):
        rel = Path(rel)
        parent = Path(".") if rel.parent == Path(".") else rel.parent
        parent_fd = self.open_rel(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.unlink(rel.name, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)

    def rmdir_rel(self, rel):
        rel = Path(rel)
        parent = Path(".") if rel.parent == Path(".") else rel.parent
        parent_fd = self.open_rel(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.rmdir(rel.name, dir_fd=parent_fd)
        finally:
            os.close(parent_fd)

    def open_leaf(self, rel, *, create):
        rel = Path(rel)
        parent = Path(".") if rel.parent == Path(".") else rel.parent
        parent_fd = self.open_rel(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            if not create:
                return os.open(rel.name, os.O_RDONLY | _nofollow(), dir_fd=parent_fd)
            try:
                return os.open(rel.name, os.O_RDWR | _nofollow(), dir_fd=parent_fd)
            except FileNotFoundError:
                return os.open(rel.name, os.O_RDWR | os.O_CREAT | os.O_EXCL | _nofollow(), 0o600, dir_fd=parent_fd)
        except OSError as error:
            if error.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ValueError("Entry changed or is a symlink; refusing to follow it") from error
            raise
        finally:
            os.close(parent_fd)


def _size_fd(fd):
    st = os.fstat(fd)
    if stat.S_ISBLK(st.st_mode):
        import array
        import fcntl
        size = array.array("Q", [0])
        fcntl.ioctl(fd, 0x80081272, size, True)  # Linux BLKGETSIZE64 on 64-bit nodes.
        return int(size[0])
    return st.st_size


def _write_sparse_chunk(dst, offset, block):
    """Only beyond the previous EOF. Keep holes inside mixed data chunks."""
    view = memoryview(block)
    page = bytes(4096)
    start = None
    for pos in range(0, len(block), len(page)):
        if view[pos:pos + len(page)] != page:
            if start is None:
                start = pos
        elif start is not None:
            os.lseek(dst, offset + start, os.SEEK_SET)
            _write_full(dst, view[start:pos])
            start = None
    if start is not None:
        os.lseek(dst, offset + start, os.SEEK_SET)
        _write_full(dst, view[start:])


class FileDataError(OSError):
    """An actual file data syscall failed, distinct from scan or scratch errors."""


def copy_fds(src, dst, length, advance, *, sync=True):
    """Return the source digest and charge progress for logical bytes, including holes."""
    before = os.fstat(src)
    if _size_fd(src) != length:
        raise ValueError("Source size changed before copy")
    target = os.fstat(dst)
    if not stat.S_ISREG(target.st_mode):
        raise ValueError("Staging requires a regular destination file")
    if (target.st_dev, target.st_ino) == (before.st_dev, before.st_ino):
        raise ValueError("Source and destination identify the same inode")
    digest = hashlib.sha256()
    offset = 0
    changed = False
    zero = ZERO_CHUNK
    while offset < length:
        try:
            block = os.pread(src, min(CHUNK, length - offset), offset)
            existing = os.pread(dst, len(block), offset) if offset < target.st_size else b""
        except OSError as exc:
            raise FileDataError(exc.errno, "File data read failed") from exc
        if not block:
            raise ValueError("Short source read")
        # Unallocated space beyond EOF already reads as zero after extending a
        # regular file. Avoid allocating holes or reading beyond the old EOF.
        if existing != block and (existing or block != zero[:len(block)]):
            if offset >= target.st_size and before.st_blocks * 512 < length and len(block) > 4096:
                _write_sparse_chunk(dst, offset, block)
            else:
                os.lseek(dst, offset, os.SEEK_SET)
                _write_full(dst, block)
            changed = True
        offset += len(block)
        advance(len(block))
        digest.update(block)
    if os.pread(src, 1, length):
        raise ValueError("Source grew during copy")
    if target.st_size != length:
        os.ftruncate(dst, length)
        changed = True
    if changed and sync:
        os.fsync(dst)
    after = os.fstat(src)
    if (before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError("Source changed during copy")
    return digest.digest()


def _write_full(fd, block):
    """Finish a short write. A zero return is a failed destination, not a skip."""
    view = memoryview(block)
    while len(view):
        try:
            wrote = os.write(fd, view)
        except OSError as exc:
            raise FileDataError(exc.errno, "File data write failed") from exc
        if wrote <= 0:
            raise OSError("Short destination write")
        view = view[wrote:]


def verify_fd(fd, size, expected, advance):
    os.lseek(fd, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    seen = 0
    while seen < size:
        block = os.read(fd, min(CHUNK, size - seen))
        if not block:
            raise ValueError("Size mismatch on readback")
        digest.update(block)
        advance(len(block))
        seen += len(block)
    if os.read(fd, 1):
        raise ValueError("Size mismatch on readback")
    if digest.digest() != expected:
        raise ValueError("Content mismatch on readback")


@contextmanager
def exclusive(path):
    """Non-blocking lock. A busy lock raises LockBusy and does not rewrite the binding."""
    path = Path(path)
    fd = open_file(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_END)
            if os.lseek(fd, 0, os.SEEK_CUR) == 0:
                os.write(fd, b"0")
                os.fsync(fd)
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError as error:
                raise LockBusy("Staging lock is busy. This start did not rewrite the earlier run.") from error
        else:
            import fcntl
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                if error.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    raise LockBusy("Staging lock is busy. This start did not rewrite the earlier run.") from error
                raise
        yield fd
    finally:
        os.close(fd)


def overlap(a, b):
    a, b = Path(a), Path(b)
    return a == b or a in b.parents or b in a.parents


def _readonly_fd(path):
    return open_file(path, os.O_RDONLY)


def filesystem_generation(path):
    """Inode generation, which changes when an inode number is recycled. None if the filesystem has none."""
    import array
    import fcntl
    try:
        fd = _readonly_fd(path)
    except (OSError, ValueError):
        return None
    try:
        for request in _FS_IOC_GETVERSION:
            try:
                buf = array.array("q", [0])
                fcntl.ioctl(fd, request, buf, True)
                return int(buf[0])
            except OSError:
                continue
        return None
    finally:
        os.close(fd)


def birth_time(path):
    """statx birth time as [seconds, nanoseconds], or None when the filesystem does not provide it."""
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, "statx"):
        return None
    libc.statx.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
    libc.statx.restype = ctypes.c_int
    buf = ctypes.create_string_buffer(256)
    # 0x100 is AT_SYMLINK_NOFOLLOW. Birth time is read-only.
    if libc.statx(0, os.fsencode(path), 0x100, 0xFFF, buf) != 0:
        return None
    mask = int.from_bytes(buf.raw[0:4], "little")
    if not mask & 0x800:
        return None
    sec = int.from_bytes(buf.raw[80:88], "little", signed=True)
    nsec = int.from_bytes(buf.raw[88:92], "little")
    if sec == 0 and nsec == 0:
        return None
    return [sec, nsec]


def local_identity(path):
    st = path.lstat()
    if stat.S_ISLNK(st.st_mode):
        raise ValueError("Symlinks are refused as a source, staging, or state identity")
    ident = {"kind": "local", "dev": st.st_dev, "ino": st.st_ino}
    generation = filesystem_generation(path)
    born = birth_time(path)
    if generation is None and born is None:
        ident["unprovable"] = True
        return ident
    if generation is not None:
        ident["generation"] = generation
    if born is not None:
        ident["birth"] = born
    return ident


def _unprovable_local(ident):
    return isinstance(ident, dict) and ident.get("kind") == "local" and ident.get("unprovable") is True


def _api_get(path):
    token = (CREDENTIALS / "token").read_text(encoding="utf-8").strip()
    context = ssl.create_default_context(cafile=str(CREDENTIALS / "ca.crt"))
    request = Request(API + path, headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
    with urlopen(request, context=context, timeout=15) as response:
        return json.load(response)


def _current_pod():
    name = os.environ.get("K8ATOR_POD_NAME", "")
    namespace = os.environ.get("K8ATOR_POD_NAMESPACE", "")
    uid = os.environ.get("K8ATOR_POD_UID", "")
    if not (name and namespace and uid):
        return None
    pod = _api_get(f"/api/v1/namespaces/{namespace}/pods/{name}")
    if pod.get("metadata", {}).get("uid") != uid:
        raise ValueError("Pod UID does not match the downward API; refusing to trust the supplied pod name")
    return pod


def backend_identity(pv):
    """Opaque volume source. A StorageClass is not required. None when the PV has no source.

    spec.csi needs a driver and volumeHandle. Any other single non-metadata spec key is the
    in-tree or static plugin and its value is an opaque handle. PV status.capacity is ignored.
    """
    spec = pv.get("spec") or {}
    if "csi" in spec:
        csi = spec.get("csi") or {}
        driver, handle = csi.get("driver"), csi.get("volumeHandle")
        if not driver or not handle:
            raise ValueError("CSI persistent volume has no driver and volumeHandle; backing storage is unproven")
        return {"kind": "csi", "driver": driver, "volumeHandle": handle}
    meta = {
        "accessModes", "capacity", "claimRef", "mountOptions", "nodeAffinity",
        "persistentVolumeReclaimPolicy", "storageClassName", "volumeMode", "volumeAttributesClassName",
    }
    sources = [key for key in spec if key not in meta]
    if len(sources) > 1:
        raise ValueError("PV spec has more than one volume source; backing storage is ambiguous")
    if len(sources) == 1:
        return {"kind": sources[0], "handle": spec.get(sources[0])}
    return None


def worker_mounts(pod, container_name):
    """Mounts and devices for the named app container only. Init and ephemeral containers are not evidence."""
    if not container_name:
        raise ValueError("Worker container name is required; refusing to scan other containers")
    volumes = {volume["name"]: volume for volume in pod.get("spec", {}).get("volumes", [])}
    matches = [item for item in pod.get("spec", {}).get("containers", []) or [] if item.get("name") == container_name]
    if len(matches) != 1:
        raise ValueError(f"Container {container_name!r} is not exactly one app container on this pod")
    container = matches[0]
    entries, paths = [], []
    for mount in container.get("volumeMounts") or []:
        if mount.get("subPath") or mount.get("subPathExpr"):
            raise ValueError(f"subPath is not supported for {mount.get('mountPath')}")
        path = mount.get("mountPath")
        if not path:
            raise ValueError("volumeMount is missing mountPath")
        volume = volumes.get(mount.get("name"))
        if volume is None:
            raise ValueError(f"volumeMount {mount.get('name')} has no pod volume")
        paths.append(str(Path(path)))
        entries.append((str(Path(path)), volume, bool(mount.get("readOnly")), "mount"))
    for device in container.get("volumeDevices") or []:
        path = device.get("devicePath")
        if not path:
            raise ValueError("volumeDevice is missing devicePath")
        volume = volumes.get(device.get("name"))
        if volume is None:
            raise ValueError(f"volumeDevice {device.get('name')} has no pod volume")
        read_only = bool((volume.get("persistentVolumeClaim") or {}).get("readOnly"))
        paths.append(str(Path(path)))
        entries.append((str(Path(path)), volume, read_only, "device"))
    for left in paths:
        for right in paths:
            if left != right and Path(left) in Path(right).parents:
                raise ValueError("Nested mounts are not supported")
    found = {}
    for path, volume, read_only, kind in entries:
        found.setdefault(path, []).append((volume, read_only, kind))
    return found


def parse_mountinfo(text):
    found = {}
    for line in text.splitlines():
        left, sep, _right = line.partition(" - ")
        if not sep:
            continue
        fields = left.split()
        if len(fields) < 6:
            continue
        def unescape(value):
            return value.replace(r"\040", " ").replace(r"\011", "\t").replace(r"\134", "\\")
        found[str(Path(unescape(fields[4])))] = {"root": unescape(fields[3]), "options": fields[5].split(",")}
    return found


def probe_device(path):
    st = os.lstat(path)
    symlink = stat.S_ISLNK(st.st_mode)
    block = (not symlink) and stat.S_ISBLK(st.st_mode)
    writable = False
    if block:
        try:
            fd = os.open(path, os.O_RDWR | _nofollow())
        except OSError:
            writable = False
        else:
            os.close(fd)
            writable = True
    return {"symlink": symlink, "block": block, "writable": writable}


def validate_observed_mount(path, read_only, kind, mounts=None, probe=None):
    """Check the container's actual mount or device, not only the pod spec."""
    path = str(Path(path))
    if kind == "mount":
        if mounts is None:
            try:
                mounts = parse_mountinfo(Path("/proc/self/mountinfo").read_text(encoding="utf-8"))
            except OSError as error:
                raise ValueError("Cannot read mountinfo; refusing to trust the pod spec") from error
        info = mounts.get(path)
        if info is None:
            raise ValueError(f"{path} is not an actual mount in this container")
        if info["root"] != "/":
            raise ValueError(f"{path} is a subpath or nested bind, which is not supported")
        observed = "ro" in info["options"]
        if observed != bool(read_only):
            state = "read-only" if observed else "writable"
            raise ValueError(f"{path} is actually {state}; refusing the pod spec mismatch")
        return
    if probe is None:
        probe = probe_device(path)
    if probe.get("symlink") or not probe.get("block"):
        raise ValueError(f"{path} is not a block device")
    if read_only and probe.get("writable"):
        raise ValueError(f"{path} is a writable device; a read-only volume must not accept writes")
    if not read_only and not probe.get("writable"):
        raise ValueError(f"{path} is not writable")


def kubernetes_identity(path, role, pod, pvc, pv, container_name=None):
    """Durable identity is the PVC UID plus the bound PV UID, checked against the named worker container."""
    container_name = os.environ.get("K8ATOR_CONTAINER_NAME", "") if container_name is None else container_name
    matches = worker_mounts(pod, container_name).get(str(Path(path)), [])
    if len(matches) != 1:
        raise ValueError(f"{role} path {path} is not exactly one mount or device on container {container_name!r}")
    volume, read_only, kind = matches[0]
    claim = volume.get("persistentVolumeClaim")
    if not claim:
        raise ValueError(f"{role} path {path} is not a PVC; OS device numbers are not a durable identity")
    if pvc.get("metadata", {}).get("name") != claim.get("claimName"):
        raise ValueError(f"{role} PVC object does not match the mounted claim")
    if role == "source" and not read_only:
        raise ValueError("Source PVC must be mounted read-only")
    if role in {"staging", "state"} and read_only:
        raise ValueError(f"{role} PVC must be writable")
    meta = pvc.get("metadata", {})
    spec = pvc.get("spec", {})
    if pvc.get("status", {}).get("phase") != "Bound" or not spec.get("volumeName"):
        raise ValueError(f"{role} PVC {meta.get('namespace')}/{meta.get('name')} is not bound")
    ref = pv.get("spec", {}).get("claimRef") or {}
    if ref.get("uid") != meta.get("uid") or ref.get("name") != meta.get("name") or ref.get("namespace") != meta.get("namespace"):
        raise ValueError(f"{role} PV is not bound to PVC {meta.get('namespace')}/{meta.get('name')}")
    if pv.get("metadata", {}).get("name") != spec.get("volumeName"):
        raise ValueError(f"{role} PVC volumeName does not match the PV object")
    ident = {
        "kind": "kubernetes",
        "namespace": meta.get("namespace"),
        "name": meta.get("name"),
        "pvcUID": meta.get("uid"),
        "pv": pv.get("metadata", {}).get("name"),
        "pvUID": pv.get("metadata", {}).get("uid"),
        "volumeMode": spec.get("volumeMode", "Filesystem"),
        "_mountKind": kind,
    }
    backend = backend_identity(pv)
    if backend is not None:
        ident["backend"] = backend
    return ident


def kubernetes_mount_identity(path, role):
    pod = _current_pod()
    if pod is None:
        raise ValueError("Kubernetes identity requires the downward API pod name, namespace, and UID")
    container = os.environ.get("K8ATOR_CONTAINER_NAME", "")
    matches = worker_mounts(pod, container).get(str(Path(path)), [])
    if len(matches) != 1:
        raise ValueError(f"{role} path {path} is not exactly one mount or device on container {container!r}")
    _volume, read_only, kind = matches[0]
    claim = (_volume.get("persistentVolumeClaim") or {}).get("claimName")
    if not claim:
        raise ValueError(f"{role} path {path} is not a PVC; OS device numbers are not a durable identity")
    namespace = pod["metadata"]["namespace"]
    pvc = _api_get(f"/api/v1/namespaces/{namespace}/persistentvolumeclaims/{claim}")
    pv_name = pvc.get("spec", {}).get("volumeName", "")
    if not pv_name:
        raise ValueError(f"{role} PVC {namespace}/{claim} has no bound PV")
    pv = _api_get("/api/v1/persistentvolumes/" + pv_name)
    ident = kubernetes_identity(path, role, pod, pvc, pv, container_name=container)
    validate_observed_mount(path, read_only, kind)
    return ident


def in_pod():
    if os.environ.get("KUBERNETES_SERVICE_HOST"):
        return True
    return (CREDENTIALS / "token").is_file()


def default_identity(path, role):
    present = [key for key in DOWNWARD if os.environ.get(key)]
    if in_pod() or present:
        missing = [key for key in DOWNWARD if not os.environ.get(key)]
        if missing:
            raise ValueError(
                "Kubernetes downward API is incomplete (" + ", ".join(missing) + "). "
                "Refusing local filesystem identity."
            )
        return kubernetes_mount_identity(path, role)
    return local_identity(path)


def persistent_identity(ident):
    """Keep the binding fields that must survive replacement of the worker Pod."""
    if not isinstance(ident, dict):
        return ident
    if ident.get("kind") != "kubernetes":
        return dict(ident)
    return {key: ident[key] for key in _PERSISTENT_K8S if key in ident}


def _same_volume(left, right):
    """Detect aliases for conflict checks. Reusing a stage requires stricter equality."""
    if not isinstance(left, dict) or not isinstance(right, dict) or left.get("kind") != right.get("kind"):
        return False
    if left.get("kind") == "local":
        if left.get("unprovable") or right.get("unprovable"):
            return False
        fields = ("dev", "ino", "generation", "birth")
        return all(left.get(field) == right.get(field) for field in fields)
    if left.get("pvcUID") and left.get("pvcUID") == right.get("pvcUID"):
        return True
    if left.get("pvUID") and left.get("pvUID") == right.get("pvUID"):
        return True
    return bool(left.get("backend") and left.get("backend") == right.get("backend"))


def volume_conflict(labeled):
    missing = [name for name, ident in labeled if isinstance(ident, dict) and ident.get("kind") == "kubernetes" and not ident.get("backend")]
    if missing:
        raise ValueError(
            "No CSI volumeHandle or known backend identity for " + ", ".join(missing)
            + ". Refusing because a PV UID and a disjoint path do not prove distinct backing storage."
        )
    for index, (left_name, left) in enumerate(labeled):
        for right_name, right in labeled[index + 1:]:
            if _same_volume(left, right):
                return (
                    f"{left_name} and {right_name} are the same backing volume. "
                    "Disjoint paths do not prove distinct storage."
                )
    return None


def prepare_plan(plan, staging, state, identity_of=default_identity):
    name = plan["name"]
    claims = plan["claims"]
    workers = plan.get("parallelism", 2)
    if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(claims, list) or not claims:
        raise ValueError("A plan needs a DNS-style name and at least one claim")
    if type(workers) is not int or not 1 <= workers <= 32 or overlap(staging, state):
        raise ValueError("Use disjoint state/staging roots and parallelism between 1 and 32")
    seen = set()
    for claim in claims:
        if not all(isinstance(claim.get(field), str) and NAME.fullmatch(claim[field]) for field in ("namespace", "name")):
            raise ValueError("Invalid namespace or claim name")
        key = (claim["namespace"], claim["name"])
        if key in seen:
            raise ValueError("Duplicate namespace/claim")
        seen.add(key)
        source = absolute_nofollow(claim["source"], must_exist=True)
        if overlap(source, staging) or overlap(source, state):
            raise ValueError("Sources, state and staging must be disjoint")
        st = source.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("Symlinks in source, staging, or state paths are refused")
        if claim["mode"] == "Filesystem" and stat.S_ISDIR(st.st_mode):
            pass
        elif claim["mode"] == "Block" and (stat.S_ISREG(st.st_mode) or stat.S_ISBLK(st.st_mode)):
            pass
        else:
            raise ValueError("Filesystem requires a directory; Block requires an image file or Linux block device")
        identity = identity_of(source, "source")
        if identity.get("kind") == "kubernetes":
            if identity.get("namespace") != claim["namespace"] or identity.get("name") != claim["name"]:
                raise ValueError("Mounted PVC does not match the plan claim")
            if identity.get("volumeMode") != claim["mode"]:
                raise ValueError("Mounted volume mode does not match the plan")
        claim["source"] = str(source)
        claim["identity"] = identity
    return workers


def _recordable(plan):
    claims = plan.get("claims")
    name = plan.get("name")
    if not isinstance(name, str) or not NAME.fullmatch(name) or not isinstance(claims, list) or not claims:
        return False
    return all(isinstance(c, dict) and isinstance(c.get("namespace"), str) and isinstance(c.get("name"), str) and isinstance(c.get("mode"), str) for c in claims)


def _preflight_failed(state, plan, operation, message):
    progress = Pass(state, plan["name"], operation, plan["claims"])
    progress.fail_all(message)
    return progress.run


def _legacy(recorded):
    claims = recorded if isinstance(recorded, list) else recorded.get("claims") if isinstance(recorded, dict) else None
    if not isinstance(claims, list):
        return False
    return any(isinstance(claim, dict) and isinstance(claim.get("identity"), list) for claim in claims)


def _check_recorded(recorded, expected):
    if _legacy(recorded):
        raise ValueError(LEGACY_RESEED)
    if not isinstance(recorded, dict) or recorded.get("version") != 2:
        raise ValueError(UNKNOWN_RESEED)
    if _unprovable_local(recorded.get("staging")) or _unprovable_local(expected.get("staging")):
        raise ValueError(LOCAL_UNPROVABLE)
    if persistent_identity(recorded.get("staging")) != persistent_identity(expected["staging"]):
        raise ValueError("Staging volume identity differs from the initial copy. Refusing to reuse this staging area.")
    # A new Pod may mount the same volumes in a different order. Match claims by
    # namespaced name, then compare their persistent identities and remaining plan fields.
    old = {(c.get("namespace"), c.get("name")): c for c in recorded.get("claims", [])}
    new = {(c.get("namespace"), c.get("name")): c for c in expected["claims"]}
    if set(old) != set(new):
        raise ValueError("Claim set differs from the initial copy")
    for key, claim in new.items():
        previous = dict(old[key])
        current = dict(claim)
        previous["identity"] = persistent_identity(previous.get("identity"))
        current["identity"] = persistent_identity(current.get("identity"))
        if _unprovable_local(previous.get("identity")) or _unprovable_local(current.get("identity")):
            raise ValueError(LOCAL_UNPROVABLE)
        if previous.get("identity") != current.get("identity"):
            raise ValueError("Source identity differs from the initial copy. A replaced PVC or PV cannot reuse this staging; reseed a new staging directory.")
        if previous != current:
            raise ValueError("Source identities or claim set differ from the initial copy")


def _state_proven(state_ident, labeled):
    """True only when state identity was read and positively compared with every source.

    Lexical path disjointness is not proof. A missing, unprovable, or not-yet-read state
    identity must not receive a failure record.
    """
    sources = [ident for name, ident in labeled if str(name).startswith("source")]
    if not isinstance(state_ident, dict) or not sources:
        return False
    if any(_same_volume(state_ident, source) for source in sources):
        return False
    kind = state_ident.get("kind")
    if kind == "local":
        def proven_local(ident):
            return (isinstance(ident, dict) and ident.get("kind") == "local" and not ident.get("unprovable")
                    and ("generation" in ident or "birth" in ident))
        return proven_local(state_ident) and all(proven_local(source) for source in sources)
    if kind == "kubernetes":
        def proven_k8s(ident):
            return (isinstance(ident, dict) and ident.get("kind") == "kubernetes"
                    and ident.get("pvcUID") and ident.get("pvUID") and ident.get("backend"))
        return proven_k8s(state_ident) and all(proven_k8s(source) for source in sources)
    return False


def source_size(path):
    fd = open_file(path, os.O_RDONLY)
    try:
        return _size_fd(fd)
    finally:
        os.close(fd)


def _block_device(path):
    """Branch hint only. The raw worker checks the open descriptors."""
    try:
        return stat.S_ISBLK(Path(path).stat().st_mode)
    except OSError:
        return False


def index_tree(root):
    directory = Directory(root)
    try:
        files, directories, _ident = directory.scan()
        return files, directories
    finally:
        directory.close()


def copy_contents(source, target, length, advance):
    src = open_file(source, os.O_RDONLY)
    try:
        dst = open_file(target, os.O_RDWR | os.O_CREAT)
        try:
            return copy_fds(src, dst, length, advance)
        finally:
            os.close(dst)
    finally:
        os.close(src)


def verify_contents(path, size, expected, advance):
    fd = open_file(path, os.O_RDONLY)
    try:
        st = os.fstat(fd)
        if not stat.S_ISBLK(st.st_mode) and st.st_size != size:
            raise ValueError("Size mismatch on readback")
        verify_fd(fd, size, expected, advance)
    finally:
        os.close(fd)


def _reject_indexed_xattrs(directory, ident, profile):
    for rel in ident:
        fd = directory.open_checked(rel, ident, os.O_RDONLY)
        try:
            reject_unqualified_xattrs(os.listxattr(fd), profile)
        finally:
            os.close(fd)


def _write_json_at(dir_fd, name, value):
    tmp = name + "." + uuid.uuid4().hex + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow(), 0o600, dir_fd=dir_fd)
    try:
        payload = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    finally:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except FileNotFoundError:
            pass


def _read_at(dir_fd, name):
    fd = os.open(name, os.O_RDONLY | _nofollow(), dir_fd=dir_fd)
    try:
        chunks, total = [], 0
        while block := os.read(fd, CHUNK):
            chunks.append(block)
            total += len(block)
            if total > 8 * CHUNK:
                raise ValueError("Binding is unexpectedly large")
        return b"".join(chunks)
    finally:
        os.close(fd)


def transfer(claim, destination, report, identity_of):
    """Stage one bound claim and report the result of the worker's own readback."""
    source = Path(claim["source"])
    if persistent_identity(identity_of(source, "source")) != persistent_identity(claim["identity"]):
        raise ValueError("Source identity changed before copy")
    is_tree = claim["mode"] == "Filesystem"
    report(phase="Scanning")
    profile = claim.get("fidelity")
    security = {}
    if is_tree and profile == "posix":
        from .posix_tree import copy_posix_tree
        check_profile(profile, source, destination.parent)
        copy_posix_tree(source, destination, report)
        return
    if is_tree:
        if profile in {"nfs4", "smb"}:
            gated_profile(profile)
        check_profile(profile, source, destination.parent)
        source_tree = Directory(source)
        try:
            files, dirs, ident = source_tree.scan()
            _reject_indexed_xattrs(source_tree, ident, profile)
            if profile != "fixture-content-only":
                for rel in [Path("."), *sorted(dirs, key=lambda item: len(item.parts)), *files]:
                    fd = source_tree.open_checked(rel, ident, os.O_RDONLY)
                    try:
                        security[rel] = capture(fd, profile)
                    finally:
                        os.close(fd)
            destination.parent.mkdir(exist_ok=True)
            dest_tree = Directory(destination.parent)
            try:
                dest_tree.ensure_dir(Path(destination.name))
            finally:
                dest_tree.close()
            tree = Directory(destination)
            try:
                if security:
                    fd = tree.open_rel(Path("."), os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        capture(fd, profile)
                    finally:
                        os.close(fd)
                old_files, old_dirs = index_tree(destination)
                for rel in old_files.keys() - files.keys():
                    tree.unlink_rel(rel)
                for rel in sorted(old_dirs - dirs, key=lambda item: -len(item.parts)):
                    tree.rmdir_rel(rel)
                for rel in sorted(dirs, key=lambda item: len(item.parts)):
                    tree.ensure_dir(rel)
                # Each byte counts once on the source pass and once on destination
                # readback, even when the destination already held the correct data.
                total = 2 * sum(files.values())
                done = 0

                def advance(count):
                    nonlocal done
                    done += count
                    report(done=done)

                report(phase="Copying", total=total, done=0, consistency="read-compare")
                hashes = {}
                for rel, size in files.items():
                    src_fd = source_tree.open_checked(rel, ident, os.O_RDONLY)
                    dst_fd = tree.open_leaf(rel, create=True)
                    try:
                        hashes[rel] = copy_fds(src_fd, dst_fd, size, advance)
                    finally:
                        os.close(src_fd)
                        os.close(dst_fd)
                    confirm = source_tree.open_checked(rel, ident, os.O_RDONLY)
                    os.close(confirm)
                report(phase="Verifying", consistency="read-compare")
                for rel, size in files.items():
                    fd = tree.open_leaf(rel, create=False)
                    try:
                        verify_fd(fd, size, hashes[rel], advance)
                    finally:
                        os.close(fd)
                if security:
                    report(phase="Applying ACLs")
                    for rel, snapshot in security.items():
                        fd = tree.open_rel(rel, os.O_RDONLY)
                        try:
                            if comparable_capture(fd, profile, snapshot):
                                continue
                            apply_security(fd, profile, snapshot)
                        finally:
                            os.close(fd)
                    report(phase="Verifying ACLs")
                    for rel, snapshot in security.items():
                        expected = _comparable(snapshot, profile)
                        current_source = source_tree.open_checked(rel, ident, os.O_RDONLY)
                        current_dest = tree.open_rel(rel, os.O_RDONLY)
                        try:
                            if _comparable(capture(current_source, profile), profile) != expected or _comparable(capture(current_dest, profile), profile) != expected:
                                raise ValueError("Owner, group, permissions or native ACL differ after readback")
                        finally:
                            os.close(current_source)
                            os.close(current_dest)
                # Per-file checks cannot catch a new sibling created after enumeration.
                # Compare both trees against the original names and lengths.
                if index_tree(destination) != (files, dirs) or index_tree(source) != (files, dirs):
                    raise ValueError("Directory contents changed or did not verify")
            finally:
                tree.close()
        finally:
            source_tree.close()
    else:
        if _block_device(source) and _block_device(destination):
            from .block_cutover import BlockCopyError, transfer_raw_block
            size = source_size(source)
            total = size * 2

            def emit(_name, done, total):
                report(phase="Verifying" if done > size else "Copying", done=done, total=total, consistency="read-compare")

            report(phase="Copying", total=size * 2, done=0, consistency="read-compare")
            try:
                transfer_raw_block(str(source), str(destination), size, progress=emit, claim=claim["name"])
            except BlockCopyError as error:
                raise ValueError(str(error)) from error
        else:
            files = {Path("."): source_size(source)}
            total = 2 * sum(files.values())
            done = 0

            def advance(count):
                nonlocal done
                done += count
                report(done=done)

            report(phase="Copying", total=total, done=0, consistency="read-compare")
            digest = copy_contents(source, destination, files[Path(".")], advance)
            report(phase="Verifying", consistency="read-compare")
            verify_contents(destination, files[Path(".")], digest, advance)
    if security:
        result = f"ACLs matched on {len(security)} objects. {READ_COMPARE}"
    elif is_tree:
        result = f"Fixture content only. {READ_COMPARE}"
    else:
        result = f"On-device bytes verified. {READ_COMPARE}"
    report(phase="Verified", done=total, securityResult=result, consistency="read-compare")


def _comparable(snapshot, profile):
    from .fidelity import comparable
    return comparable(snapshot, profile)


def comparable_capture(fd, profile, snapshot):
    return _comparable(capture(fd, profile), profile) == _comparable(snapshot, profile)


def _identify_present(path, role, identity_of):
    if path.is_symlink():
        raise ValueError("Symlinks in source, staging, or state paths are refused")
    if not path.exists():
        return None
    return identity_of(path, role)


def _parent_aliases_source(path, labeled):
    parent = path.parent
    if parent.is_symlink() or not parent.exists():
        raise ValueError(f"Refusing to create {path}; the parent is missing or a symlink")
    parent_ident = local_identity(parent)
    for name, ident in labeled:
        if name.startswith("source") and _same_volume(ident, parent_ident):
            raise SourceWriteRefusal(f"Refusing to create {path} inside a source directory")


def _raise_conflict(message, state_ident, labeled):
    sources = [ident for name, ident in labeled if name.startswith("source")]
    if state_ident is not None and any(_same_volume(state_ident, source) for source in sources):
        raise SourceWriteRefusal(message)
    raise ValueError(message)


def run_pass(plan, staging, state, operation, *, allow_fixtures=False, identity_of=None):
    """Hold one stage lock across binding validation and all claim workers in this pass."""
    identity_of = identity_of or default_identity
    staging, state = Path(staging), Path(state)
    # Failure records are written only after this becomes true. Path strings alone never set it.
    state_attested = False
    try:
        staging = absolute_nofollow(staging, must_exist=False)
        state = absolute_nofollow(state, must_exist=False)
        workers = prepare_plan(plan, staging, state, identity_of)
        if any(c.get("fidelity") == "fixture-content-only" for c in plan["claims"]) and not allow_fixtures:
            raise ValueError("Content-only staging requires an explicit disposable fixture run")
        labeled = [(f"source {c['namespace']}/{c['name']}", c["identity"]) for c in plan["claims"]]
        stage_ident = _identify_present(staging, "staging", identity_of)
        state_ident = _identify_present(state, "state", identity_of)
        if stage_ident is not None:
            labeled.append(("staging", stage_ident))
        if state_ident is not None:
            labeled.append(("state", state_ident))
        conflict = volume_conflict(labeled)
        if conflict:
            _raise_conflict(conflict, state_ident, labeled)
        if in_pod() and (stage_ident is None or state_ident is None):
            raise ValueError("Staging and state must already be mounted. Refusing to create missing volume paths.")
        if stage_ident is None:
            _parent_aliases_source(staging, labeled)
            staging.mkdir(mode=0o700, exist_ok=True)
            stage_ident = identity_of(staging, "staging")
            labeled.append(("staging", stage_ident))
        if state_ident is None:
            _parent_aliases_source(state, labeled)
            state.mkdir(exist_ok=True)
            state_ident = identity_of(state, "state")
            labeled.append(("state", state_ident))
        # The first comparison covered only paths that existed at entry. Include the
        # identities of any directories just created before opening a journal or lock.
        conflict = volume_conflict(labeled)
        if conflict:
            _raise_conflict(conflict, state_ident, labeled)
        if not _state_proven(state_ident, labeled):
            raise ValueError(
                "State volume is not proven distinct from every source. "
                "Refusing to write a run record or staging files."
            )
        state_attested = True
        for claim in plan["claims"]:
            claim["identity"] = persistent_identity(claim["identity"])
        assert_job_owned_destination(staging)
        for claim in plan["claims"]:
            if claim.get("mode") == "Filesystem":
                inspect_source_lost_found(Path(claim["source"]))
        root = create_verified_job_dir(staging, plan["name"])
        root_dir = Directory(root)
        try:
            if root.is_symlink() or root.resolve().parent != staging:
                raise ValueError("Unexpected staging root")
            expected = sorted(plan["claims"], key=lambda c: (c["namespace"], c["name"]))
            document = {"version": 2, "staging": persistent_identity(stage_ident), "claims": expected}
            try:
                lock = exclusive(root / ".lock")
            except LockBusy:
                raise
            with lock:
                names = set(os.listdir(root_dir.fd))
                binding_name = "binding.json"
                if operation == "copy":
                    if any(name != ".lock" for name in names):
                        raise ValueError("Initial copy requires a new staging area; use sync for an existing plan")
                    _write_json_at(root_dir.fd, binding_name, document)
                elif operation in {"sync", "final"}:
                    # A populated job-owned stage is the normal input. Do not clear it.
                    # Missing binding is not first-use eligibility; copy is the only first pass.
                    if binding_name not in names:
                        raise ValueError("Sync requires the initial copy binding. Reseed with a new staging directory.")
                    before = _read_at(root_dir.fd, binding_name)
                    recorded = json.loads(before.decode())
                    _check_recorded(recorded, document)
                    if _read_at(root_dir.fd, binding_name) != before:
                        raise ValueError("Binding changed while it was being checked")
                else:
                    raise ValueError("Unknown operation")
                progress = Pass.continue_running(state, plan["name"], operation, expected)
                def worker(claim):
                    key = claim["namespace"] + "/" + claim["name"]
                    try:
                        claim_dir = root_dir
                        relative = Path("claims") / claim["namespace"] / claim["name"]
                        root_dir.ensure_dir(Path("claims"))
                        root_dir.ensure_dir(Path("claims") / claim["namespace"])
                        root_dir.ensure_dir(relative)
                        data = root / relative / "data"
                        if (root / relative).is_symlink() or (root / relative / "data").is_symlink():
                            raise ValueError("Unexpected staging link")
                        transfer(claim, data, lambda **kwargs: progress.update(key, **kwargs), identity_of)
                        del claim_dir
                    except (OSError, ValueError) as error:
                        progress.update(key, phase="Failed", error=str(error))
                with progress.heartbeat(), ThreadPoolExecutor(max_workers=workers) as pool:
                    list(pool.map(worker, expected))
                progress.finish()
                return progress.run
        finally:
            root_dir.close()
    except SourceWriteRefusal:
        raise
    except LockBusy as error:
        if state_attested and operation in {"copy", "sync"} and _recordable(plan):
            return _preflight_failed(state, plan, operation, str(error))
        raise
    except ValueError as error:
        if state_attested and operation in {"copy", "sync"} and _recordable(plan):
            try:
                return _preflight_failed(state if isinstance(state, Path) else Path(state), plan, operation, str(error))
            except OSError:
                raise error
        raise
