"""Proof for a single fenced restart. Never infer ownership from customer files."""
import json
import os
from pathlib import Path
import stat

from . import posix_tree as trees
from .private_state import publish_json


def _record(identity, attempt, links, proof):
    return dict(version=1, identity=identity, attempt=attempt, links=links, source=proof)


def begin(state, identity, attempt, *, proof=None):
    """Called under StageLease after the fresh-target check, before copying."""
    if not attempt:
        return
    path = state / "file-attempt.json"
    if path.exists() or path.is_symlink():
        raise ValueError("An earlier filesystem attempt already owns this state")
    publish_json(path, _record(identity, attempt, proof is not None, proof))


def require(state, identity, args):
    """Match the private attempt record to the stopped pass and its volume identities."""
    from .group_cutover import _read_owned_json
    if not (args.single_phase and args.cutover_pass == "final-quiesced" and args.recover_files):
        raise ValueError("Only an offline filesystem copy can resume after worker loss")
    path = state / "file-attempt.json"
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_size > 16384):
        raise ValueError("Invalid private filesystem attempt record")
    record = _read_owned_json(path)
    proof = record.get("source") if isinstance(record, dict) else None
    if (record != _record(identity, args.recover_files, args.link_aware, proof)
            or args.link_aware != isinstance(proof, dict)):
        raise ValueError("Filesystem attempt does not match this run and its volumes")
    return proof


def _prefix(src, dst, path, wanted, old, advance, *, strict=False):
    """Allow matching bytes and complete zero pages of a proven short file."""
    def opened(root, row):
        parent, name = trees._parent_fd(root, path)
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
        finally:
            os.close(parent)
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode)
                or any(getattr(st, "st_"+k) != row[k] for k in ("dev", "ino", "size", "nlink", "mtime_ns"))):
            os.close(fd)
            raise ValueError("File changed during filesystem recovery")
        return os.fdopen(fd, "rb", buffering=0)

    if old["size"] > wanted["size"]:
        raise ValueError("Partial destination is longer than the original file")
    with opened(src, wanted) as source, opened(dst, old) as target:
        offset = 0
        while offset < old["size"]:
            size = min(1024*1024, old["size"] - offset)
            a = os.pread(source.fileno(), size, offset)
            b = os.pread(target.fileno(), size, offset)
            if len(a) != size or len(b) != size:
                raise ValueError("Short read while checking partial files")
            if a != b:
                # A crash may persist file length before its data. Ext4 can
                # report allocated zeroes here, not only SEEK_HOLE extents.
                # Never authorize a differing full-size file or a torn page
                # containing any conflicting nonzero bytes.
                if strict or old["size"] == wanted["size"]:
                    raise ValueError("Unexpected data in the partial destination")
                for i in range(0, size, 4096):
                    actual = b[i:i+4096]
                    if actual != a[i:i+4096] and actual != bytes(4096):
                        raise ValueError("Unexpected data in the partial destination")
            advance(size)
            offset += size


def check_subset(src, tree, dst, existing, *, links, progress, strict=False):
    """Preflight the entire partial tree before allowing even one mutation."""
    checked = 0

    def advance(size):
        nonlocal checked
        checked += size
        progress("verify", checked)

    if not links and any(row["kind"] == "link" or row.get("hardlink_of") for _, row in tree.items()):
        raise ValueError("Unexpected link outside the link-aware profile")
    for path, old in existing.items():
        wanted = tree.get(path)
        if (not wanted or old["kind"] != wanted["kind"] or old.get("link") != wanted.get("link")
                or old.get("hardlink_of") != wanted.get("hardlink_of")
                or any(wanted[k].get(key) != value for k in ("user", "acl") for key, value in old[k].items())):
            raise ValueError("Unexpected path, link or metadata in the partial destination")
        if old["kind"] == "file" and not old.get("hardlink_of"):
            _prefix(src, dst, path, wanted, old, advance, strict=strict)
    if not tree.same_shape(src) or not existing.same_shape(dst):
        raise ValueError("Tree changed while checking the interrupted copy")
    return checked


def recover_plain(source, destination, profile, state, identity, mountinfo):
    from . import group_cutover as group
    from .link_stage import _progress, indexed_copy
    from .fidelity import check_profile

    source, destination = Path(source), Path(destination)
    errors = group.mount_identity_problems(source, destination, mountinfo)
    if errors:
        raise ValueError("; ".join(errors))
    check_profile(profile, source, destination)
    binding = state / "binding.json"
    if binding.exists() or binding.is_symlink():
        group._require_binding(state, identity)
    else:
        group._write_exact(binding, json.dumps(identity, sort_keys=True))

    compared = 0

    def guard(src, tree, dst, existing):
        nonlocal compared
        compared = check_subset(src, tree, dst, existing, links=False, progress=_progress)
        # A compatible prefix permits replay only. Return no reusable digests so the copy
        # must process each file before the full-tree comparison.
        return {}

    indexed_copy(source, destination, guard)
    delta = group.compare_mounted_trees(source, destination)
    if not delta["exactFullTree"]:
        raise ValueError("Recovered filesystem did not match the full source tree")
    return dict(group.manifest_summary(destination), names=None, exactFullTree=True, treeDelta=delta,
                partialBytesChecked=compared)
