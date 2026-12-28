"""Check existing kernel labels in an opted-in, single-purpose volume worker.

The worker never writes a security attribute. Verify the container category
or the exact kernel default on both sides, including label presence in digests.
"""
import os
import re
from pathlib import Path

LABEL = "security.selinux"
UNLABELED = b"system_u:object_r:unlabeled_t:s0\0"
_expected = None


def _file_context(process):
    match = re.fullmatch(rb"system_u:system_r:container_t:(s0:c[0-9]+(?:[,.]c[0-9]+)*)", process.rstrip(b"\0\n"))
    if not match:
        raise ValueError("A container process with explicit SELinux categories is required")
    return b"system_u:object_r:container_file_t:" + match[1] + b"\0"


def _check_mount(table, path, read_only):
    matches = []
    for entry in table.splitlines():
        before, _, after = entry.partition(" - ")
        left, right = before.split(), after.split()
        if len(left) >= 6 and len(right) >= 3 and left[4] == path:
            matches.append((left, right))
    if len(matches) != 1:
        raise ValueError("Cannot identify the SELinux data mount")
    left, right = matches[0]
    mount = set(left[5].split(","))
    options = mount | set(right[2].split(","))
    if (left[3] != "/" or right[0] not in {"ext4", "xfs"} or "seclabel" not in options
            or ("ro" if read_only else "rw") not in mount
            or ("rw" if read_only else "ro") in mount
            or any(o.startswith(("context=", "fscontext=", "rootcontext=", "defcontext=")) for o in options)):
        raise ValueError("SELinux verification requires distinct ext4 or XFS mounts with visible inode labels")


def check_restart_root(info, group):
    # A writable volume root must satisfy the kubelet OnRootMismatch test.
    if info.st_gid != group or info.st_mode & 0o2770 != 0o2770:
        raise ValueError("The app would reset file permissions on restart. Check the source root group, "
                         "setgid bit and owner/group read, write and search permissions.")


def start(mounts):
    global _expected
    _expected = None
    if "K8ATOR_RESTART_GROUP" in os.environ:
        check_restart_root(os.stat("/src"), int(os.environ["K8ATOR_RESTART_GROUP"]))
    mode = os.environ.get("K8ATOR_CHECK_FILE_LABELS")
    if mode == "auto":
        # Only full ext4/XFS mounts with observable labeling may use this
        # policy. Unlabeled clusters still reject unknown security xattrs.
        table = Path("/proc/self/mountinfo").read_text()
        if not any(LABEL in os.listxattr(path, follow_symlinks=False) or
                   any(len(cols) > 5 and cols[4] == path and "seclabel" in line
                       for line in table.splitlines() for cols in [line.split()])
                   for path, _ in mounts):
            return
    elif mode != "1":
        return
    process = Path("/proc/self/attr/current").read_bytes().rstrip(b"\0\n")
    # A process without categories cannot attest a categorized volume.
    # Accept only the exact default on every full mount and every inode.
    if re.fullmatch(rb"system_u:system_r:[a-zA-Z0-9_]+_t:s0", process):
        expected = UNLABELED
    else:
        expected = _file_context(process)
    table = Path("/proc/self/mountinfo").read_text()
    for path, read_only in mounts:
        _check_mount(table, path, read_only)
        if os.getxattr(path, LABEL, follow_symlinks=False) != expected:
            raise ValueError("Mounted root SELinux label differs from the worker category")
    _expected = expected


def active():
    return _expected is not None


# A label on the volume root cannot establish every child's label. Inspect the entry itself
# so a symbolic link does not redirect the security check.
def check_inode(path, names):
    if _expected is None:
        return None
    if LABEL not in names and _expected != UNLABELED:
        raise ValueError("Missing SELinux label on a managed volume")
    value = os.getxattr(path, LABEL) if isinstance(path, int) else os.getxattr(path, LABEL, follow_symlinks=False)
    if value != _expected:
        raise ValueError("Unexpected SELinux label on a managed volume")
    # getxattr may synthesize the default for an inode where listxattr
    # reports no stored label. Retain that distinction in every receipt.
    return value if LABEL in names else None
