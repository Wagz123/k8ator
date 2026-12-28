"""Bounded ext4 tree with link topology in the frozen and independent proofs."""
import hashlib
import json
import os
import stat
from pathlib import Path

from . import posix_tree as trees
from .fresh_read import DIGEST_FORMAT
from .private_state import publish_json

from . import file_replay, tree_index, unix_nfs

# The per-worker scratch quota bounds storage. Tests may inject a smaller explicit limit.
LIMITS = None


def _content(root, rel, row, write=None, progress=None, offset=0):
    parent, name = trees._parent_fd(root, rel)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode)
                or any(getattr(st, "st_" + key) != row[key] for key in ("dev", "ino", "nlink", "size", "mtime_ns"))):
            raise ValueError("A link family changed during readback")
        digest = hashlib.sha256()
        while block := os.read(fd, 1024 * 1024):
            digest.update(block)
            offset += len(block)
            if progress:
                progress("verify", offset)
            if write:
                write(block)
        if os.fstat(fd).st_ctime_ns != st.st_ctime_ns:
            raise ValueError("File changed during link readback")
        return digest.digest()
    finally:
        os.close(fd)


def _proof(root, tree, *, announce=None, write=None, keep=False):
    digest = hashlib.sha256(b"k8ator.ext4-links.v1\n")
    times = hashlib.sha256()
    hashes = tree.space.hashes() if keep else None
    total = files = 0
    for path, row in tree.items():
        kind = row["kind"]
        primary = row.get("hardlink_of")
        data_hash = None
        if announce:
            announce(path, row)
        if kind == "file" and not primary:
            value = _content(root, path, row, write, None if write or row['size'] < 16777216 else tree.space.progress, total)
            if keep:
                hashes[path] = value
            data_hash = value.hex()
            files += 1
            total += row["size"]
        fields = [str(path), kind, row["mode"], row["uid"], row["gid"], row["link"],
                  str(primary) if primary else None, data_hash,
                  sorted((k, v.hex()) for field in ("acl", "user") for k, v in row[field].items())]
        digest.update(json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
        times.update(json.dumps([str(path), row["mtime_ns"]], ensure_ascii=True).encode("ascii") + b"\n")
    return {"sha256": digest.hexdigest(), "mtimeDigest": times.hexdigest(), "bytes": total,
            "files": files, "complete": True, "metadata": "complete", "digestFormat": DIGEST_FORMAT}, hashes


def _progress(phase, count):
    from .block_cutover import emit_copy_progress
    from .nvme_transfer import CURRENT
    guard = CURRENT.get()
    if guard:
        guard.checkpoint(count if phase == "copy" else None)
    emit_copy_progress(count, phase=phase)


def verify(root, *, progress=None):
    fd = trees._open_readonly_dir(root)
    try:
        from . import unix_nfs
        kind = trees.filesystem_of_fd(fd)
        if kind not in ("ext4", "xfs") and not (kind in unix_nfs.NETWORK | unix_nfs.SHARED and unix_nfs.network_device(os.fstat(fd))):
            raise ValueError("Link verification needs a qualified local filesystem or a verified NFS mount")
        with tree_index.workspace(LIMITS, progress) as workspace:
            tree = workspace.scan(fd)
            result, _ = _proof(fd, tree)
            if not tree.same_shape(fd):
                raise ValueError("Tree changed during link verification")
            return result
    finally:
        os.close(fd)


def copy(args, identity):
    from . import group_cutover as group
    source, dest = Path(args.source), Path(args.destination)
    state = group.assert_separate_state(args.state, source, dest)
    mountinfo = Path("/proc/self/mountinfo").read_text()
    problems = group.mount_identity_problems(source, dest, mountinfo)
    if problems:
        raise ValueError("; ".join(problems))
    with group.StageLease(state, recovery=bool(getattr(args, "recover_files", False)),
                          existing=getattr(args, "prepared_lease", None)):
        return _locked(args, identity, source, dest, state, mountinfo)


def _locked(args, identity, source, dest, state, mountinfo):
    from . import group_cutover as group
    from . import stage_replay
    staged = getattr(args, "durable_stage", False)
    plain = staged and not args.link_aware
    marker = state / ("verified-stage.json" if staged else "links.json")
    prior = None
    recovering = getattr(args, "recover_files", None)
    offline = staged and getattr(args, "single_phase", False)
    if staged and (bool(recovering) == bool(args.file_attempt)
                   or offline and (args.cutover_pass != "final-quiesced" or not getattr(args, "await_mount", False)
                                   or getattr(args, "unix_nfs", None))):
        raise ValueError("A guarded filesystem copy needs a distinct attempt and a supported pass")
    if staged and recovering:
        replay = stage_replay.read(state, identity, args, marker)
        original = replay["source"]
    elif recovering:
        original = file_replay.require(state, identity, args)
        if marker.exists() or marker.is_symlink():
            previous = group._read_owned_json(marker)
            if previous != dict(identity=identity, proof=original):
                raise ValueError("Link ownership changed during worker recovery")
            prior = original
    elif any(entry.name != "lease" for entry in state.iterdir()):
        if offline or (staged and args.cutover_pass == "initial"):
            raise ValueError("The initial stage already owns this run state")
        previous = group._read_owned_json(marker)
        if previous.get("identity") != identity:
            raise ValueError("Link checkpoint belongs to different volumes or a different run")
        prior = previous["proof"]
    elif args.cutover_pass != "initial" and not getattr(args, "single_phase", False):
        raise ValueError("Missing link checkpoint for refresh or final sync")
    else:
        if group._unexpected_destination_names(dest):
            raise ValueError("destination is not an empty target volume" if offline else "Link migration requires an empty staging volume")
        group._prepare_ext4_target(source, dest, mountinfo)

    checked = {}

    def guard(src, tree, dst, existing):
        if plain and any(row["kind"] == "link" or row.get("hardlink_of")
                         for view in (tree, existing) for _, row in view.items()):
            raise ValueError("Link preservation must be enabled for this tree")
        # A provisioner can own root attributes. Never replace these with
        # another subvolume's policy or silently discard a differing value.
        if (getattr(args, "unix_nfs", None) in unix_nfs.SHARED_PAIRS
                and tree[Path(".")]["user"] != existing[Path(".")]["user"]):
            raise ValueError("Shared volume root attributes differ")
        first, source_hashes = _proof(src, tree, keep=prior is not None and not recovering)
        if recovering:
            if first != original:
                raise ValueError("Frozen source changed after the copy worker failed")
            if staged:
                compared = stage_replay.validate(state, replay, src, tree, dst, existing, _progress)
                checked.update(proof=first, partialBytesChecked=compared)
                return {}
            if prior is None:
                compared = file_replay.check_subset(src, tree, dst, existing, links=True, progress=_progress)
                checked.update(proof=first, partialBytesChecked=compared)
                return {}
        if prior is None:
            if len(existing) != 1:
                recovery = existing.get(Path("lost+found")) or {}
                if (len(existing) != 2 or Path("lost+found") not in tree or recovery.get("kind") != "dir"
                        or recovery["ino"] != 11 or recovery["uid"] or recovery["gid"] or recovery["mode"] != 0o700
                        or recovery["user"] or any(key != trees.LABEL or value != tree[Path("lost+found")]["acl"].get(key)
                                                   for key, value in recovery["acl"].items())):
                    raise ValueError("Unexpected file in fresh link destination")
            wanted, actual = tree[Path(".")], existing[Path(".")]
            for field in ("acl", "user"):
                from .unix_nfs import NATIVE
                if any(wanted[field].get(k) != v for k, v in actual[field].items()
                       if not (field == "acl" and k == NATIVE and getattr(args, "native_nfs4_acl", False))):
                    raise ValueError("New destination root contains conflicting attributes")
            if not staged:
                file_replay.begin(state, identity, getattr(args, "file_attempt", None), proof=first)
            target_hashes = {}
        else:
            current, target_hashes = _proof(dst, existing, keep=True)
            if current != prior:
                raise ValueError("Staging data or link topology changed outside this run")
        if staged:
            checked["checkpoint"] = stage_replay.begin(
                state, identity, args, first, prior, dst, existing, tree, target_hashes, source_hashes, _progress)
        same = tree.space.hashes()
        written = 0
        if target_hashes:
            for path, row in tree.files():
                value = source_hashes[path]
                if target_hashes.get(path) == value:
                    same[path] = value
                else:
                    written += row["size"]
        else:
            written = tree.bytes
        checked.update(proof=first, written=written)
        return same

    from . import stage_retry, transfer
    try:
        indexed_copy(source, dest, guard)
    except transfer.FileDataError as exc:
        if (checked.get("checkpoint") and args.cutover_pass == "final-quiesced"
                and getattr(args, "await_mount", False) and not getattr(args, "unix_nfs", None)
                and exc.errno in stage_retry.ERRORS):
            raise stage_retry.Interrupted(exc.errno, args.file_attempt, checked["checkpoint"]) from exc
        raise
    proof = verify(dest, progress=_progress)
    if proof != checked["proof"] or (args.cutover_pass == "final-quiesced" and verify(source, progress=_progress) != proof):
        raise ValueError("Source and destination data, links or metadata differ")
    publish_json(marker, {"proof": proof, "identity": identity})
    body = dict(bytes=proof["bytes"], sha256=proof["sha256"], exactFullTree=True)
    metadata = dict(mode="preserved", uid="preserved", gid="preserved", posixAcl="preserved")
    if getattr(args, "unix_nfs", None):
        metadata.update(posixAcl="preserved" if getattr(args, "unix_posix_acl", False) else "verified absent",
                        selinux="transport defaults only", serverPolicy="not transferred")
    if getattr(args, "native_nfs4_acl", False):
        metadata.update(nativeNfs4Acl="ordered and verified", symlinks="unsupported", hardLinks="verified")
    elif not plain:
        metadata.update(symlinks="literal", hardLinks="verified")
    if "partialBytesChecked" in checked:
        metadata["partialBytesChecked"] = checked["partialBytesChecked"]
        if getattr(args, "stage_proof", None):
            metadata["stageProof"] = args.stage_proof
    else:
        metadata["writtenBytes"] = checked["written"]
    result = group.eligibility_receipt(args, body, "posix", metadata)
    if plain and args.cutover_pass == "final-quiesced":
        # Independent readers use the ordinary filesystem digest for this profile.
        from .fresh_read import verify_tree
        proof = verify_tree(source)
        readback = verify_tree(dest)
        if (not proof.get("complete") or not readback.get("complete") or not proof.get("mtimeDigest")
                or any(proof[k] != readback[k] for k in ("sha256", "mtimeDigest"))):
            raise ValueError("Independent filesystem content or metadata digest disagrees")
    result.update(readbackDigest=proof["sha256"], digestFormat=DIGEST_FORMAT, mtimeDigest=proof["mtimeDigest"])
    return result


# Keep topology in the disk-backed index across directory boundaries. Two names can refer
# to one inode even when the walk encounters them far apart.
def indexed_copy(source, dest, guard):
    with tree_index.workspace(LIMITS, _progress) as space:
        verifying = False
        def report(**event):
            nonlocal verifying
            if event.get("phase") == "Verifying":
                verifying = True
            if "done" in event:
                _progress("verify" if verifying else "copy", event["done"])
        trees.copy_posix_tree(source, dest, report, guard=guard, workspace=space)
