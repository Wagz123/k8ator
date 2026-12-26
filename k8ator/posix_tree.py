"""POSIX tree copy onto another directory.

Symlinks are copied as links and are not followed. Hard links keep one inode
topology. Directory metadata is applied after descendants so a child create
cannot be the recorded mtime. NFS ACLs and SMB descriptors are not this profile.
"""
from contextvars import ContextVar
import errno
import os
import stat
import struct
import sys
from pathlib import Path

from . import worker_labels
from .fidelity import POSIX_ACLS, mount_type
from . import unix_nfs

USER_PREFIX = "user."
# Only the offline labeled adapter enables this in its own execution context.
persistent_labels = ContextVar("persistent_labels", default=False)
LABEL = "security.selinux"
REFUSED_PREFIXES = ("security.", "trusted.", "system.")
# Positive identification only. NFS, CIFS, FUSE, and unknown types are not this profile.
QUALIFIED_LOCAL_FS = frozenset({"ext4"})
REQUIRED_FAMILIES = (
    "filesystem",
    "posix-mode",
    "posix-acl",
    "user-xattr",
    "trusted-xattr",
    "security-xattr",
    "inode-flags",
    "project-quota",
)
# FS_IOC_GETFLAGS is _IOR('f', 1, long) but the kernel writes an int flag word.
# Layout bits are not fidelity metadata.
_LAYOUT_FLAG_BITS = (
    0x00001000,  # htree index
    0x00040000,  # huge file
    0x00080000,  # extents
    0x00200000,  # xattr inode
    0x00400000,  # eofblocks
    0x10000000,  # inline data
)
_USER_FACING_FLAGS = {
    0x00000008: "sync",
    0x00000010: "immutable",
    0x00000020: "append-only",
    0x00000040: "nodump",
    0x00000080: "noatime",
    0x00000800: "encrypt",
    0x00004000: "journal-data",
    0x00010000: "dirsync",
    0x00100000: "verity",
    0x00800000: "nocow",
    0x02000000: "dax",
    0x20000000: "project-inherit",
    0x40000000: "casefold",
}
_SYMLINK_FLAGS = {
    "assessed": False,
    "flags": [],
    "reason": "symlink inodes are not opened, so FS_IOC_GETFLAGS was not read",
}
_SYMLINK_PROJECT = {
    "assessed": False,
    "projid": None,
    "reason": "symlink inodes are not opened, so FS_IOC_FSGETXATTR was not read",
}


class PosixRefusal(ValueError):
    """Metadata cannot be represented. The claim stops before any cutover."""


def _reason(action, name, error):
    return PosixRefusal(f"{action} {name!r} failed: errno {error.errno} {error.strerror}")


def _list_names(fd, label):
    try:
        return list(os.listxattr(fd))
    except OSError as error:
        raise _reason(f"xattr enumeration of {label}", label, error) from error


def _ior(type_char, number, size):
    """Linux _IOR(type, nr, size). size is the encoded request size, not a hardcoded ABI."""
    if not 0 <= size <= 0x3FFF or not 0 <= number <= 0xFF:
        return None
    return (2 << 30) | (size << 16) | (ord(type_char) << 8) | number


def _supported_abi():
    """Little-endian Linux where C long is 4 or 8 bytes. Anything else stays unassessed."""
    return sys.platform.startswith("linux") and sys.byteorder == "little" and struct.calcsize("l") in (4, 8)


def getflags_request():
    """_IOR('f', 1, long) for this process. None when the ABI is not supported."""
    if not _supported_abi():
        return None
    return _ior("f", 1, struct.calcsize("l"))


def decode_flag_word(buf):
    """The ioctl size is sizeof(long); the flag word itself is an int."""
    if len(buf) not in (4, 8):
        return None
    if len(buf) == 8 and any(buf[4:]):
        return None
    return int.from_bytes(buf[:4], "little")


def project_request():
    """_IOR('X', 31, struct fsxattr). The 28-byte struct does not depend on sizeof(long)."""
    if not _supported_abi():
        return None
    return _ior("X", 31, 28)


def assess_inode_flags(fd):
    """Userspace-relevant ext4 flags. A failed or unsupported ioctl is unassessed, not 'no flags'."""
    import fcntl
    request = getflags_request()
    if request is None:
        return {"assessed": False, "flags": [], "reason": "unsupported ABI for FS_IOC_GETFLAGS"}
    buf = bytearray(struct.calcsize("l"))
    try:
        fcntl.ioctl(fd, request, buf, True)
    except OSError as error:
        return {"assessed": False, "flags": [], "reason": f"errno {error.errno} {error.strerror}"}
    raw = decode_flag_word(buf)
    if raw is None:
        return {"assessed": False, "flags": [], "reason": "FS_IOC_GETFLAGS did not return an int flag word"}
    relevant = raw
    for bit in _LAYOUT_FLAG_BITS:
        relevant &= ~bit
    names = [name for bit, name in sorted(_USER_FACING_FLAGS.items()) if relevant & bit]
    known = relevant
    for bit in _USER_FACING_FLAGS:
        known &= ~bit
    if known:
        names.append(f"unrecognized-0x{known:x}")
    return {"assessed": True, "flags": names, "reason": ""}


def assess_project_id(fd):
    """Project id from FS_IOC_FSGETXATTR. This is not the project-inherit flag."""
    import fcntl
    request = project_request()
    if request is None:
        return {"assessed": False, "projid": None, "reason": "unsupported ABI for FS_IOC_FSGETXATTR"}
    buf = bytearray(28)
    try:
        fcntl.ioctl(fd, request, buf, True)
    except OSError as error:
        return {"assessed": False, "projid": None, "reason": f"errno {error.errno} {error.strerror}"}
    return {"assessed": True, "projid": int.from_bytes(buf[12:16], "little"), "reason": ""}


def require_assessed_flags(assessment, label):
    if not assessment["assessed"]:
        raise PosixRefusal(
            f"{label}: inode flags unassessed ({assessment['reason']}); full-fidelity cutover is blocked"
        )
    if assessment["flags"]:
        raise PosixRefusal(
            f"{label}: unsupported inode flags {', '.join(assessment['flags'])}; "
            "these are ioctl state outside listxattr, so full-fidelity cutover is blocked"
        )


def require_default_project(assessment, label):
    if not assessment["assessed"]:
        raise PosixRefusal(
            f"{label}: project id unassessed ({assessment['reason']}); full-fidelity cutover is blocked"
        )
    if assessment["projid"] != 0:
        raise PosixRefusal(
            f"{label}: project id {assessment['projid']} is FS_IOC_FSGETXATTR state, not the project-inherit flag, "
            "and is not copied"
        )


def filesystem_of_fd(fd):
    """fstype of an opened directory, from its mount, or '' when it cannot be proven."""
    try:
        linked = os.readlink(f"/proc/self/fd/{fd}")
    except OSError as error:
        raise PosixRefusal(f"cannot name opened root: errno {error.errno} {error.strerror}") from error
    kind = mount_type(Path(linked))
    return kind if isinstance(kind, str) else ""


def qualify_opened_roots(source_fd, destination_fd, filesystem_of, *, allowed=QUALIFIED_LOCAL_FS):
    """Both opened roots must be a qualified local filesystem. This does not write."""
    found = {}
    for label, fd in (("source", source_fd), ("destination", destination_fd)):
        try:
            kind = filesystem_of(fd)
        except PosixRefusal:
            raise
        except OSError as error:
            raise PosixRefusal(
                f"{label} filesystem could not be identified: errno {error.errno} {error.strerror}"
            ) from error
        if not isinstance(kind, str) or kind not in allowed:
            shown = kind if isinstance(kind, str) and kind else "unknown"
            raise PosixRefusal(
                f"{label} filesystem {shown} is not a qualified local filesystem; "
                "refusing before any destination write. "
                "NFS, CIFS, FUSE, and unknown types are not dispatched because no protocol adapter is qualified."
            )
        found[label] = kind
    return found


def _open_readonly_dir(path):
    try:
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise PosixRefusal(f"{path} is a symlink or not a directory; refusing to follow it") from error
        raise


def _destination_probe(destination):
    """Open the destination root, or its existing parent, without creating anything."""
    destination = Path(destination)
    try:
        st = os.lstat(destination)
    except FileNotFoundError:
        parent = destination.parent
        try:
            parent_st = os.lstat(parent)
        except FileNotFoundError as error:
            raise PosixRefusal(
                f"destination parent {parent} is missing; refusing to create intermediate directories"
            ) from error
        if stat.S_ISLNK(parent_st.st_mode) or not stat.S_ISDIR(parent_st.st_mode):
            raise PosixRefusal(f"{parent} is a symlink or not a directory; refusing to follow it")
        return _open_readonly_dir(parent), False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PosixRefusal(f"{destination} is a symlink or not a directory; refusing to follow it")
    return _open_readonly_dir(destination), True


def _read_xattr(fd, name, label):
    try:
        return os.getxattr(fd, name)
    except OSError as error:
        raise _reason(f"reading xattr {name} on {label}", label, error) from error


def _classify(names, label):
    user, acl = {}, {}
    if persistent_labels.get() and LABEL not in names:
        raise PosixRefusal(f"Missing persistent SELinux context on {label}")
    for name in names:
        if name.startswith(USER_PREFIX):
            user[name] = None
        elif name in POSIX_ACLS or (name == LABEL and persistent_labels.get()):
            acl[name] = None
        elif name.startswith(REFUSED_PREFIXES) or name not in POSIX_ACLS:
            raise PosixRefusal(
                f"unrepresentable metadata {name} on {label}; "
                "POSIX copy does not claim security.*, trusted.*, NFSv4, or SMB attributes"
            )
    return user, acl


def _scan_names(path, names, label):
    if unix_nfs.active():
        if persistent_labels.get():
            raise PosixRefusal("NFS does not translate security labels")
        info = os.fstat(path) if isinstance(path, int) else os.lstat(path)
        names = unix_nfs.check_attributes(path, names, info)
    # The managed worker verifies an inherited category. Only the separate
    # offline adapter may transfer persistent contexts.
    inherited = worker_labels.check_inode(path, names)
    if inherited is None:
        return _classify(names, label), {}
    if persistent_labels.get():
        raise PosixRefusal("Conflicting SELinux label policies")
    return _classify(set(names) - {LABEL}, label), {LABEL: inherited}


def _stamp_fd(fd, label, kind, link=None):
    st = os.fstat(fd)
    names = _list_names(fd, label)
    (user_names, acl_names), inherited = _scan_names(fd, names, label)
    user = {name: _read_xattr(fd, name, label) for name in user_names}
    acl = inherited | unix_nfs.native_permissions(fd) | {name: _read_xattr(fd, name, label) for name in acl_names}
    if persistent_labels.get():
        from .labeled_tree import check_context
        check_context(acl[LABEL])
    if unix_nfs.network_device(st):
        # Filesystem-specific inode ioctls do not describe remote server policy.
        flags = {"assessed": False, "flags": []}
        project = {"assessed": False, "projid": None}
    else:
        flags = assess_inode_flags(fd)
        project = assess_project_id(fd)
        require_assessed_flags(flags, label)
        require_default_project(project, label)
    return {
        "kind": kind,
        "uid": st.st_uid,
        "gid": st.st_gid,
        "mode": stat.S_IMODE(st.st_mode),
        "mtime_ns": st.st_mtime_ns,
        "atime_ns": st.st_atime_ns,
        "size": st.st_size,
        "dev": st.st_dev,
        "ino": st.st_ino,
        "nlink": st.st_nlink,
        "user": user,
        "acl": acl,
        "link": link,
        "flags": flags,
        "project": project,
    }


def _open_dir(parent_fd, name):
    try:
        return os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOTDIR):
            raise PosixRefusal(f"{name!r} is a symlink or not a directory; refusing to follow it") from error
        raise _reason("opening directory", name, error) from error


def scan_tree(root_fd, *, limits=None):
    """Return relpath -> metadata, including the root inode at '.'."""
    found = {Path("."): _stamp_fd(root_fd, ".", "dir")}
    root_dev = found[Path(".")]["dev"]
    _scan(root_fd, Path("."), root_dev, found, list(limits) if limits else None)
    _mark_hardlinks(found)
    return found


def _disk_names(fd):
    try:
        with os.scandir(fd) as entries:
            for entry in entries:
                yield entry.name
    except OSError as error:
        raise _reason("listing", "inventory", error) from error


def _scan(dir_fd, rel, root_dev, found, budget=None):
    try:
        if hasattr(found, "space"):
            if len(rel.parts) > 128:
                raise PosixRefusal("Link scan exceeded the directory depth limit")
            names = _disk_names(dir_fd)
        elif budget is None:
            names = sorted(os.listdir(dir_fd))
        else:
            if len(rel.parts) > 128:
                raise PosixRefusal("Link scan exceeded the directory depth limit")
            names = []
            with os.scandir(dir_fd) as entries:
                for entry in entries:
                    budget[0] -= 1
                    budget[1] -= len(os.fsencode(rel / entry.name))
                    if min(budget) < 0:
                        raise PosixRefusal("Link scan exceeded its entry or metadata limit")
                    names.append(entry.name)
            names.sort()
    except OSError as error:
        raise _reason("listing", str(rel), error) from error
    for name in names:
        if name in (".", "..") or "/" in name or "\x00" in name:
            raise PosixRefusal(f"refusing unexpected directory entry {name!r}")
        child = rel / name
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError as error:
            raise _reason("statting", str(child), error) from error
        if st.st_dev != root_dev:
            raise PosixRefusal(f"nested mount at {child}; it needs a separate plan")
        if stat.S_ISLNK(st.st_mode):
            try:
                target = os.readlink(name, dir_fd=dir_fd)
            except OSError as error:
                raise _reason("reading symlink", str(child), error) from error
            if st.st_nlink != 1:
                raise PosixRefusal("Hard-linked symlinks are unsupported")
            found[child] = _stamp_link(dir_fd, name, str(child), target, st)
        elif stat.S_ISDIR(st.st_mode):
            fd = _open_dir(dir_fd, name)
            try:
                opened = os.fstat(fd)
                if (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
                    raise PosixRefusal(f"directory identity changed during the scan at {child}")
                found[child] = _stamp_fd(fd, str(child), "dir")
                _scan(fd, child, root_dev, found, budget)
            finally:
                os.close(fd)
        elif stat.S_ISREG(st.st_mode):
            fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=dir_fd)
            try:
                opened = os.fstat(fd)
                if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (st.st_dev, st.st_ino):
                    raise PosixRefusal(f"file identity changed during the scan at {child}")
                found[child] = _stamp_fd(fd, str(child), "file")
            finally:
                os.close(fd)
        else:
            raise PosixRefusal(
                f"special file at {child} mode {oct(st.st_mode)}; "
                "POSIX copy stops before cutover rather than inventing a device node"
            )


        if budget is not None:
            item = found[child]
            budget[1] -= len(os.fsencode(item["link"] or "")) + sum(
                len(os.fsencode(k)) + len(v) for field in ("user", "acl") for k, v in item[field].items())
            if budget[1] < 0:
                raise PosixRefusal("Link scan exceeded its metadata limit")


def _mark_hardlinks(found):
    """Require every link to be in scope and choose one stable copy source per inode."""
    groups = {}
    for rel, meta in found.items():
        if meta["kind"] == "file":
            groups.setdefault((meta["dev"], meta["ino"]), []).append(rel)
    for members in groups.values():
        if any(found[name]["nlink"] != len(members) for name in members):
            raise PosixRefusal(f"hard-link family at {members[0]} crosses the selected tree or changed during scan")
        primary = min(members, key=lambda item: item.as_posix())
        for rel in members:
            found[rel]["hardlink_of"] = None if rel == primary else primary


def _parent_fd(root_fd, rel):
    if rel == Path("."):
        return os.dup(root_fd), "."
    current = os.dup(root_fd)
    parts = rel.parts
    try:
        for part in parts[:-1]:
            nxt = _open_dir(current, part)
            os.close(current)
            current = nxt
        return current, parts[-1]
    except Exception:
        os.close(current)
        raise


def _stamp_link(parent_fd, name, label, target, st):
    proc = f"/proc/self/fd/{parent_fd}/{name}"
    try:
        names = list(os.listxattr(proc, follow_symlinks=False))
    except OSError as error:
        raise _reason("xattr enumeration of symlink", label, error) from error
    (user_names, acl_names), inherited = _scan_names(proc, names, label)
    try:
        user = {item: os.getxattr(proc, item, follow_symlinks=False) for item in user_names}
        acl = inherited | {item: os.getxattr(proc, item, follow_symlinks=False) for item in acl_names}
    except OSError as error:
        raise _reason("reading symlink xattr", label, error) from error
    if persistent_labels.get():
        from .labeled_tree import check_context
        check_context(acl[LABEL])
    return {
        "kind": "link", "uid": st.st_uid, "gid": st.st_gid, "mode": stat.S_IMODE(st.st_mode),
        "mtime_ns": st.st_mtime_ns, "atime_ns": st.st_atime_ns, "size": st.st_size,
        "dev": st.st_dev, "ino": st.st_ino, "nlink": st.st_nlink,
        "user": user, "acl": acl, "link": target, "hardlink_of": None,
        "flags": dict(_SYMLINK_FLAGS), "project": dict(_SYMLINK_PROJECT),
    }


def _ensure_dir(root_fd, rel):
    if rel == Path("."):
        return
    parent, name = _parent_fd(root_fd, rel)
    try:
        try:
            os.mkdir(name, dir_fd=parent)
        except FileExistsError:
            pass
        fd = _open_dir(parent, name)
        os.close(fd)
    finally:
        os.close(parent)


def _unlink(root_fd, rel):
    parent, name = _parent_fd(root_fd, rel)
    try:
        try:
            os.unlink(name, dir_fd=parent)
        except IsADirectoryError:
            os.rmdir(name, dir_fd=parent)
    finally:
        os.close(parent)


def _check_inherited_label(path, meta):
    if not worker_labels.active():
        return
    names = os.listxattr(path) if isinstance(path, int) else os.listxattr(path, follow_symlinks=False)
    if persistent_labels.get() or worker_labels.check_inode(path, names) != meta["acl"].get(LABEL):
        raise PosixRefusal("Source and destination SELinux labels do not match")


def _apply_meta(fd, meta, label):
    _check_inherited_label(fd, meta)
    # Changing ownership can clear set-ID bits. Restore the mode next, before ACLs,
    # because chmod can also change the access ACL mask.
    try:
        os.fchown(fd, meta["uid"], meta["gid"])
    except OSError as error:
        raise _reason(f"chown uid {meta['uid']} gid {meta['gid']} on {label}", label, error) from error
    if meta["kind"] != "link":
        try:
            os.fchmod(fd, meta["mode"])
        except OSError as error:
            raise _reason(f"chmod {oct(meta['mode'])} on {label}", label, error) from error
    try:
        present = set(_list_names(fd, label))
    except PosixRefusal:
        raise
    stale = [name for name in present if (name.startswith(USER_PREFIX) and name not in meta["user"])
             or (name in POSIX_ACLS and name not in meta["acl"])]
    for name in stale:
        try:
            os.removexattr(fd, name)
        except OSError as error:
            raise _reason(f"removing stale xattr {name} on {label}", label, error) from error
    for name, value in {**meta["acl"], **meta["user"]}.items():
        if name == LABEL and not persistent_labels.get():
            if not worker_labels.active():
                raise PosixRefusal("SELinux verification is not active")
            continue
        try:
            if name.startswith(USER_PREFIX) and name in present and os.getxattr(fd, name) == value:
                continue
            if name != unix_nfs.NATIVE or unix_nfs.native_permissions(fd).get(name) != value:
                os.setxattr(fd, name, value)
            if name == unix_nfs.NATIVE and unix_nfs.native_permissions(fd).get(name) != value:
                raise PosixRefusal("Ordered NFSv4 ACL changed during readback")
        except OSError as error:
            raise PosixRefusal(
                f"cannot store {name} on {label}: errno {error.errno} {error.strerror}. "
                "The attribute is gated rather than skipped."
            ) from error
    try:
        os.utime(fd, ns=(meta["atime_ns"], meta["mtime_ns"]))
    except OSError as error:
        raise _reason(f"setting mtime_ns on {label}", label, error) from error


def _apply_link_meta(parent_fd, name, meta):
    path = f"/proc/self/fd/{parent_fd}/{name}"
    _check_inherited_label(path, meta)
    if persistent_labels.get():
        if not stat.S_ISLNK(os.lstat(path).st_mode):
            raise PosixRefusal("A symbolic link changed during label transfer")
        os.setxattr(path, LABEL, meta["acl"][LABEL], follow_symlinks=False)
    try:
        os.chown(name, meta["uid"], meta["gid"], dir_fd=parent_fd, follow_symlinks=False)
    except OSError as error:
        raise _reason(f"lchown on symlink {name}", name, error) from error
    try:
        os.utime(name, ns=(meta["atime_ns"], meta["mtime_ns"]), dir_fd=parent_fd, follow_symlinks=False)
    except OSError as error:
        raise _reason(f"setting symlink mtime_ns on {name}", name, error) from error


def copy_posix_tree(source, destination, report, *, filesystem_of=None, guard=None, limits=None, workspace=None):
    """Copy one POSIX tree. Source and destination must not be the same inode."""
    from .transfer import copy_fds, verify_fd

    filesystem_of = filesystem_of or filesystem_of_fd
    source, destination = Path(source), Path(destination)
    src = _open_readonly_dir(source)
    filesystems = None
    try:
        probe, dest_existed = _destination_probe(destination)
        try:
            allowed = {"ext4", "xfs"} if workspace else QUALIFIED_LOCAL_FS
            if unix_nfs.active():
                if not (workspace and guard and dest_existed):
                    raise PosixRefusal("NFS requires the guarded, mounted pair")
                allowed |= unix_nfs.NETWORK | unix_nfs.SHARED
            filesystems = qualify_opened_roots(src, probe, filesystem_of, allowed=allowed)
        except Exception:
            os.close(probe)
            raise
        if not dest_existed:
            os.close(probe)
            parent = _open_readonly_dir(destination.parent)
            try:
                os.mkdir(destination.name, dir_fd=parent)
                dst = os.open(destination.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            finally:
                os.close(parent)
            try:
                filesystems = qualify_opened_roots(src, dst, filesystem_of)
            except Exception:
                os.close(dst)
                try:
                    os.rmdir(destination)
                except OSError:
                    pass
                raise
        else:
            dst = probe
        try:
            report(phase="Scanning", consistency="read-compare", cutoverEligible=False, filesystems=filesystems)
            tree = workspace.scan(src) if workspace else scan_tree(src, limits=limits)
            src_root = os.fstat(src)
            dst_root = os.fstat(dst)
            if (src_root.st_dev, src_root.st_ino) == (dst_root.st_dev, dst_root.st_ino):
                raise PosixRefusal("source and destination are the same inode; refusing the aliased copy")
            dest_tree = workspace.scan(dst) if workspace else scan_tree(dst, limits=limits)
            unchanged = guard(src, tree, dst, dest_tree) if guard else {}
            removals = (dest_tree.rows(reverse=True) if workspace else
                        ((p,dest_tree[p]) for p in sorted(dest_tree, key=lambda item: len(item.parts), reverse=True)))
            for rel, old in removals:
                if rel == Path(".") or (rel in tree and (not guard or old["kind"] == tree[rel]["kind"])):
                    continue
                _unlink(dst, rel)
            for rel, meta in (tree.directories() if workspace else sorted(tree.items(), key=lambda item: len(item[0].parts))):
                if meta["kind"] == "dir":
                    _ensure_dir(dst, rel)
            # Detach obsolete aliases before writing any primary. Otherwise a split
            # family could overwrite a sibling that now has independent contents.
            for rel, observed in (dest_tree.rows("t.family IS NOT NULL") if workspace else dest_tree.items()):
                wanted = tree.get(rel)
                if (wanted and wanted["kind"] == "file" and observed["kind"] == "file"
                        and observed["hardlink_of"] and observed["hardlink_of"] != wanted["hardlink_of"]):
                    _unlink(dst, rel)
            def files():
                if workspace:
                    yield from tree.files()
                else:
                    for rel, meta in tree.items():
                        if meta["kind"] == "file" and not meta["hardlink_of"]:
                            yield rel, meta
            total = 2 * (tree.bytes if workspace else sum(row["size"] for _,row in files()))
            done = 0

            def advance(count):
                nonlocal done
                done += count
                report(done=done)

            report(phase="Copying", total=total, done=0, consistency="read-compare")
            hashes = workspace.hashes() if workspace else {}
            dirty_bytes = dirty_files = 0
            if workspace:
                from .tree_index import flush_volume
            for rel, expected in files():
                src_parent, src_name = _parent_fd(src, rel)
                dst_parent, dst_name = _parent_fd(dst, rel)
                try:
                    src_fd = os.open(src_name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=src_parent)
                    try:
                        src_stat = os.fstat(src_fd)
                        if (src_stat.st_dev, src_stat.st_ino, src_stat.st_nlink) != (expected["dev"], expected["ino"], expected["nlink"]):
                            raise PosixRefusal(f"source file or link family changed before copying {rel}")
                        out = None
                        try:
                            try:
                                out = os.open(dst_name, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=dst_parent)
                            except FileNotFoundError:
                                out = os.open(dst_name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dst_parent)
                            fresh = os.fstat(out)
                            observed = dest_tree.get(rel)
                            if not stat.S_ISREG(fresh.st_mode) or (fresh.st_nlink > 1 and (
                                    not observed or (fresh.st_dev, fresh.st_ino) != (observed["dev"], observed["ino"])
                                    or fresh.st_nlink > observed["nlink"])):
                                raise PosixRefusal(f"destination file or link family changed before copying {rel}")
                            # Reusing the digest saves the data copy only. The
                            # verification pass below still opens every primary and hashes
                            # its destination bytes.
                            same = unchanged.get(rel)
                            if same is not None:
                                hashes[rel] = same
                                advance(expected["size"])
                            else:
                                if workspace:
                                    hashes[rel] = copy_fds(src_fd, out, expected["size"], advance, sync=False)
                                    dirty_bytes += expected["size"]
                                    dirty_files += 1
                                    if dirty_files >= 4096 or dirty_bytes >= 128*1024**2:
                                        flush_volume(dst)
                                        dirty_bytes = dirty_files = 0
                                else:
                                    hashes[rel] = copy_fds(src_fd, out, expected["size"], advance)
                        finally:
                            if out is not None:
                                os.close(out)
                    finally:
                        os.close(src_fd)
                finally:
                    os.close(src_parent)
                    os.close(dst_parent)
            if workspace:
                if dirty_files:
                    flush_volume(dst)
                dest_tree.drop()
            # All primaries must exist before linking aliases. Both sides of link()
            # resolve inside the destination so no alias can retain a source inode.
            for rel, meta in (tree.rows("t.kind='link' OR t.family IS NOT NULL") if workspace else tree.items()):
                if meta["kind"] == "file" and meta["hardlink_of"]:
                    src_parent, src_name = _parent_fd(dst, meta["hardlink_of"])
                    dst_parent, dst_name = _parent_fd(dst, rel)
                    try:
                        try:
                            os.unlink(dst_name, dir_fd=dst_parent)
                        except FileNotFoundError:
                            pass
                        os.link(src_name, dst_name, src_dir_fd=src_parent, dst_dir_fd=dst_parent, follow_symlinks=False)
                    finally:
                        os.close(src_parent)
                        os.close(dst_parent)
                elif meta["kind"] == "link":
                    parent_fd, name = _parent_fd(dst, rel)
                    try:
                        try:
                            os.unlink(name, dir_fd=parent_fd)
                        except FileNotFoundError:
                            pass
                        os.symlink(meta["link"], name, dir_fd=parent_fd)
                    finally:
                        os.close(parent_fd)
            report(phase="Verifying", consistency="read-compare")
            for rel, expected in files():
                parent_fd, name = _parent_fd(dst, rel)
                try:
                    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent_fd)
                finally:
                    os.close(parent_fd)
                try:
                    verify_fd(fd, expected["size"], hashes[rel], advance)
                finally:
                    os.close(fd)
            report(phase="Applying metadata", consistency="read-compare")
            for rel, meta in tree.items():
                if meta["kind"] == "dir":
                    continue
                if meta["kind"] == "link":
                    parent_fd, name = _parent_fd(dst, rel)
                    try:
                        _apply_link_meta(parent_fd, name, meta)
                    finally:
                        os.close(parent_fd)
                    continue
                if meta["hardlink_of"]:
                    continue
                parent_fd, name = _parent_fd(dst, rel)
                try:
                    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent_fd)
                finally:
                    os.close(parent_fd)
                try:
                    _apply_meta(fd, meta, str(rel))
                finally:
                    os.close(fd)
            # Process deepest directories first. Restoring a restrictive parent mode
            # earlier could deny access to its descendants.
            dirs = (tree.directories(reverse=True) if workspace else sorted(
                ((rel, meta) for rel, meta in tree.items() if meta["kind"] == "dir"),
                key=lambda item: len(item[0].parts), reverse=True))
            for rel, meta in dirs:
                if rel == Path("."):
                    fd = os.dup(dst)
                else:
                    parent_fd, name = _parent_fd(dst, rel)
                    try:
                        fd = _open_dir(parent_fd, name)
                    finally:
                        os.close(parent_fd)
                try:
                    _apply_meta(fd, meta, str(rel))
                finally:
                    os.close(fd)
            if workspace:
                flush_volume(dst)
                if not tree.same_shape(src):
                    raise PosixRefusal("source changed during the final pass")
                if not tree.same_shape(dst):
                    raise PosixRefusal("destination metadata does not match the source after readback")
                # The staged controller publishes its own receipt after a separate content readback.
                return
            again = scan_tree(src, limits=limits)
            if _shape(again) != _shape(tree):
                raise PosixRefusal("source changed during the final pass; the copy was not declared complete")
            written = scan_tree(dst, limits=limits)
            if _shape(written) != _shape(tree):
                raise PosixRefusal("destination metadata does not match the source after readback")
        finally:
            os.close(dst)
    finally:
        os.close(src)
    evidence = build_evidence(filesystems, written)
    report(
        phase="Verified",
        done=total,
        cutoverEligible=cutover_eligible(evidence),
        evidence=evidence,
        securityResult=(
            f"POSIX readback matched listed user.* names and POSIX ACL xattrs on {len(tree)} inodes, including the root. "
            "cutoverEligible is false while any required family is unassessed. This is not a cutover."
        ),
        consistency="read-compare",
    )


def shape_entry(meta):
    return (
        meta["kind"], meta["uid"], meta["gid"], meta["mode"], meta["mtime_ns"],
        meta["size"] if meta["kind"] == "file" and not meta["hardlink_of"] else None,
        meta["link"], meta["user"], meta["acl"], meta["hardlink_of"] if meta["kind"] == "file" else None,
        meta["flags"]["assessed"], tuple(meta["flags"]["flags"]),
        meta["project"]["assessed"], meta["project"]["projid"],
    )


def _shape(tree):
    return {rel: shape_entry(meta) for rel, meta in tree.items()}


def build_evidence(filesystems, tree):
    """Per-family readback. An omitted name is unassessed, not an empty attribute."""
    flag_rows = [meta["flags"] for meta in tree.values()]
    flags_assessed = all(item["assessed"] for item in flag_rows)
    flag_names = sorted({name for item in flag_rows for name in item["flags"]})
    projects = [meta["project"] for meta in tree.values()]
    project_assessed = all(item["assessed"] for item in projects)
    projids = sorted({item["projid"] for item in projects if item["assessed"]})
    return {
        "filesystem": {
            "assessed": True,
            "matched": True,
            "source": filesystems["source"],
            "destination": filesystems["destination"],
            "qualifiedLocal": True,
        },
        "posix-mode": {"assessed": True, "matched": True, "fields": ["uid", "gid", "mode", "mtime_ns"]},
        "posix-acl": {
            "assessed": True,
            "matched": True,
            "fields": ["system.posix_acl_access", "system.posix_acl_default", "mask"],
        },
        "user-xattr": {"assessed": True, "matched": True, "scope": "names returned by listxattr"},
        "trusted-xattr": {
            "assessed": False,
            "matched": False,
            "reason": "listxattr(2) may omit trusted.* when the caller lacks credentials; xattr(7) hides them",
        },
        "security-xattr": {
            "assessed": False,
            "matched": False,
            "reason": "listxattr(2) may omit security.* the caller cannot read; a missing name is not an empty label",
        },
        "inode-flags": {
            "assessed": flags_assessed,
            "matched": flags_assessed and not flag_names,
            "flags": flag_names,
            "reason": "" if flags_assessed else "FS_IOC_GETFLAGS was not read for every inode",
        },
        "project-quota": {
            "assessed": project_assessed,
            "matched": project_assessed and projids == [0],
            "copied": False,
            "projids": projids,
            "reason": (
                "FS_IOC_FSGETXATTR projid is separate from the project-inherit flag. "
                "A project id can be set without that flag. This profile does not write project ids."
            ),
        },
    }


def cutover_eligible(evidence):
    if not isinstance(evidence, dict):
        return False
    for name in REQUIRED_FAMILIES:
        row = evidence.get(name)
        if not isinstance(row, dict) or row.get("assessed") is not True or row.get("matched") is not True:
            return False
    return True


def promote_cutover(report):
    """Refuse to turn a staging report into a cutover while any required family is unassessed."""
    if not isinstance(report, dict):
        raise PosixRefusal("cannot promote: cutover report is missing")
    evidence = report.get("evidence")
    if not isinstance(evidence, dict):
        raise PosixRefusal("cannot promote: cutover report has no per-family evidence")
    for name in REQUIRED_FAMILIES:
        row = evidence.get(name)
        if not isinstance(row, dict) or row.get("assessed") is not True:
            raise PosixRefusal(f"cannot promote: {name} is unassessed")
        if row.get("matched") is not True:
            raise PosixRefusal(f"cannot promote: {name} did not match")
    if report.get("cutoverEligible") is not True:
        raise PosixRefusal("cannot promote: cutoverEligible is not true")
    raise PosixRefusal("cannot promote: posix readback has no cutover actuator")
