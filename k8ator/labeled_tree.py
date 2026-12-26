"""Offline copy for labeled application directories on enforcing Linux."""
import argparse
import json
import os
from pathlib import Path
import re

from . import link_stage, posix_tree as trees, tree_index


def check_context(raw):
    label = raw.removesuffix(b"\0")
    if not re.fullmatch(rb"[a-zA-Z0-9_]+:object_r:container_(?:ro_)?file_t:s0(?::c[0-9]+(?:[,.]c[0-9]+)*)?", label):
        raise trees.PosixRefusal("Only explicit container data labels at s0 with optional MCS categories qualify")


# A mount-wide label can make different files look identical. Reject context overrides
# before trusting per-inode label comparisons.
def check_mount(info, read_only):
    before, _, after = info.partition(" - ")
    fields = after.split()
    opts = set(before.split()[5].split(",")) | set(fields[2].split(","))
    if (fields[0] not in ("ext4", "xfs") or "seclabel" not in opts
            or any(o.startswith(("context=", "fscontext=", "rootcontext=", "defcontext=")) for o in opts)
            or ("ro" if read_only else "rw") not in opts or ("rw" if read_only else "ro") in opts):
        raise trees.PosixRefusal("Use a separate read-only source and writable target with persistent SELinux labels")


def qualify(fd, read_only):
    if Path("/sys/fs/selinux/enforce").read_text().strip() != "1":
        raise trees.PosixRefusal("SELinux must be enforcing")
    line = Path(f"/proc/self/fdinfo/{fd}").read_text()
    mid = re.search(r"^mnt_id:\s+(\d+)$", line, re.M)
    mounts = Path("/proc/self/mountinfo").read_text().splitlines()
    entries = [m for m in mounts if mid and m.startswith(mid[1]+" ")]
    if len(entries) != 1:
        raise trees.PosixRefusal("Cannot identify the opened mount")
    check_mount(entries[0], read_only)


def transfer(source, target, *, verify_only):
    source, target = Path(source), Path(target)
    if not source.is_dir() or not target.is_dir():
        raise trees.PosixRefusal("Provide two existing, dedicated application data directories")
    def identity(path, ro):
        if not path.is_absolute() or path.resolve(strict=True) != path:
            raise trees.PosixRefusal("Use absolute directory paths without aliases")
        fd = trees._open_readonly_dir(path)
        try:
            qualify(fd, ro)
            return os.fstat(fd)
        finally:
            os.close(fd)

    original = identity(source, True)
    destination = identity(target, verify_only)
    if original.st_dev == destination.st_dev:
        raise trees.PosixRefusal("Use distinct source and destination devices")

    def guard(src, tree, dst, existing):
        if (not os.path.samestat(original, os.fstat(src)) or not os.path.samestat(destination, os.fstat(dst))
                or len(existing) != 1):
            raise trees.PosixRefusal("A labeled copy requires the exact empty target directory")
        qualify(src, True)
        qualify(dst, False)
        return {}

    token = trees.persistent_labels.set(True)
    try:
        before = link_stage.verify(source)
        if not verify_only:
            with tree_index.workspace() as work:
                trees.copy_posix_tree(source, target, lambda **kw: None, workspace=work, guard=guard)
        after = link_stage.verify(target)
        if (not os.path.samestat(original, identity(source, True))
                or not os.path.samestat(destination, identity(target, verify_only))
                or before != after or before != link_stage.verify(source)):
            raise trees.PosixRefusal("Data, label, timestamp, link or directory identity changed")
        return dict(before, digestFormat="k8ator.container-labels.v1", independentReadOnly=verify_only,
                    persistentSELinux=True, cutoverEligible=False)
    finally:
        trees.persistent_labels.reset(token)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("operation", choices=["stage", "verify"])
    cli.add_argument("source")
    cli.add_argument("target")
    args = cli.parse_args()
    print(json.dumps(transfer(args.source, args.target, verify_only=args.operation == "verify")))


if __name__ == "__main__":
    main()
