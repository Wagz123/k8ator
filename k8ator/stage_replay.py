"""Crash proof for a stopped final pass or a private, immutable staging clone.

Only the run-state volume holds this stream. Unchanged entries need no space.
For a changed regular file, store old page hashes, never the customer's data.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from . import file_replay, posix_tree as trees, tree_index
from .private_state import publish_json
from .scan_walk import scratch_limit

PAGE = 4096
CHUNK = 1024 * 1024


def _stamp(row):
    if row is None:
        return None
    fields = {k: row[k] for k in ("kind", "mode", "uid", "gid", "link")}
    fields["primary"] = str(row["hardlink_of"]) if row.get("hardlink_of") else None
    fields["attributes"] = {k: hashlib.sha256(v).hexdigest()
                            for field in ("user", "acl") for k, v in row[field].items()}
    if row["kind"] == "file":
        fields["size"] = row["size"]
    return fields


@contextlib.contextmanager
def _reader(root, path, row):
    parent, name = trees._parent_fd(root, path)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or any(
                getattr(st, "st_" + k) != row[k] for k in ("dev", "ino", "size", "nlink", "mtime_ns")):
            raise ValueError("File changed while checking interrupted stage")
        yield fd
        if os.fstat(fd).st_ctime_ns != st.st_ctime_ns:
            raise ValueError("File changed during stage verification")
    finally:
        os.close(fd)


def _old_pages(root, path, old, expected, emit, progress):
    digest = hashlib.sha256()
    with _reader(root, path, old) as fd:
        for offset in range(0, old["size"], CHUNK):
            data = os.pread(fd, min(CHUNK, old["size"] - offset), offset)
            if len(data) != min(CHUNK, old["size"] - offset):
                raise ValueError("Short read of previously verified stage")
            digest.update(data)
            emit(b"".join(hashlib.sha256(data[i:i+PAGE]).digest() for i in range(0, len(data), PAGE)))
            progress("verify", offset + len(data))
    if digest.digest() != expected:
        raise ValueError("Staged file changed while recording its old pages")


def _baseline(state, dst, existing, tree, old_hashes, hashes, progress):
    """A sorted stream permits a bounded merge even for millions of files."""
    digest = hashlib.sha256()
    limit = scratch_limit(tree_index.DEFAULT_BYTES)
    fd, name = tempfile.mkstemp(dir=state, prefix=".pass-")
    try:
        with os.fdopen(fd, "wb") as out:
            def emit(data):
                if out.tell() + len(data) > limit:
                    raise ValueError("Recovery inventory exceeded the private scratch limit")
                out.write(data)
                digest.update(data)

            for path, row in existing.items():
                wanted = tree.get(path)
                old = _stamp(row)
                value = old_hashes.get(path)
                changed = value is not None and value != hashes.get(path)
                if old == _stamp(wanted) and not changed:
                    continue
                pages = bool(changed and wanted and wanted["kind"] == "file" and not wanted.get("hardlink_of"))
                item = [str(path), old, value.hex() if value else None, pages]
                emit(json.dumps(item, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
                if pages:
                    _old_pages(dst, path, row, value, emit, progress)
            out.flush()
            os.fsync(out.fileno())
        os.replace(name, state / "previous-entries")
    finally:
        Path(name).unlink(missing_ok=True)
    return digest.hexdigest()


def _owner(identity, args):
    owner = dict(identity=identity, stage=args.cutover_pass, links=bool(args.link_aware),
                 attempt=args.recover_files or args.file_attempt)
    if getattr(args, "single_phase", False):
        owner["singlePhase"] = True
    return owner


def fingerprint(record):
    data = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(data).hexdigest()


def begin(state, identity, args, proof, prior, dst, existing, tree, old_hashes, hashes, progress):
    baseline = None
    if prior is not None:
        baseline = _baseline(state, dst, existing, tree, old_hashes, hashes, progress)
    record = dict(owner=_owner(identity, args), source=proof, before=prior, baseline=baseline)
    publish_json(state / "active-pass.json", record)
    return fingerprint(record)


def read(state, identity, args, marker):
    from .group_cutover import _read_owned_json
    record = _read_owned_json(state / "active-pass.json")
    single = getattr(args, "single_phase", False)
    if (not args.recover_files or not isinstance(record, dict) or record.get("owner") != _owner(identity, args)
            or not isinstance(record.get("source"), dict)
            or (record["before"] is None) != (single or args.cutover_pass == "initial")
            or bool(record["baseline"]) != bool(record["before"])):
        raise ValueError("Private stage record belongs to a different attempt")
    expected = getattr(args, "stage_proof", None)
    if expected and (args.cutover_pass != "final-quiesced" or fingerprint(record) != expected):
        raise ValueError("The interrupted final copy checkpoint changed")
    if marker.exists() or marker.is_symlink():
        if single and expected:
            raise ValueError("Interrupted single-stage copy already has a completed checkpoint")
        saved = _read_owned_json(marker)
        if saved not in [dict(identity=identity, proof=v) for v in (record["before"], record["source"]) if v]:
            raise ValueError("Stage checkpoint changed during recovery")
    elif record["before"]:
        raise ValueError("Missing previous stage checkpoint")
    return record


def _previous(stream):
    while line := stream.readline():
        path, stamp, digest, pages = json.loads(line)
        size = ((stamp["size"] + PAGE - 1) // PAGE) * 32 if pages else 0
        pos = stream.tell()
        yield tree_index.key(Path(path)), stamp, digest, stream if pages else None
        stream.seek(pos + size)


def _mixed(stream, src, dst, path, wanted, actual, old, progress):
    if actual["size"] > max(old["size"], wanted["size"]):
        raise ValueError("Unexpected file length during staged recovery")
    with _reader(src, path, wanted) as a, _reader(dst, path, actual) as b:
        for offset in range(0, actual["size"], CHUNK):
            data = os.pread(b, min(CHUNK, actual["size"] - offset), offset)
            fresh = os.pread(a, min(CHUNK, max(0, wanted["size"] - offset)), offset)
            if (len(data) != min(CHUNK, actual["size"] - offset)
                    or len(fresh) != min(CHUNK, max(0, wanted["size"] - offset))):
                raise ValueError("Short stage read during recovery")
            for i in range(0, len(data), PAGE):
                page = data[i:i+PAGE]
                prior = stream.read(32) if offset + i < old["size"] else None
                if page == fresh[i:i+PAGE] or (prior and hashlib.sha256(page).digest() == prior):
                    continue
                # A growth write may end in a whole page of unwritten space.
                if offset + i >= old["size"] and actual["size"] < wanted["size"] and page == bytes(PAGE):
                    continue
                raise ValueError("Staged file contains bytes outside both verified versions")
            progress("verify", offset + len(data))

def _metadata(path, actual, before, after):
    owned = [v for v in (before, after) if v and v["kind"] == actual["kind"]]
    if not owned or any(actual[key] not in [row[key] for row in owned] for key in ("link", "primary")):
        raise ValueError(f"Unexpected path or changed link in interrupted stage: {path}")
    if any(not any(row["attributes"].get(k) == v for row in owned)
           for k, v in actual["attributes"].items()):
        raise ValueError(f"Unexpected application or access attribute in interrupted stage: {path}")
    if before and before["kind"] == actual["kind"]:
        if any(actual[key] not in [row[key] for row in owned] for key in ("uid", "gid", "mode")):
            raise ValueError(f"Unexpected ownership or permissions in interrupted stage: {path}")


# A fresh destination can contain a subset left by an interrupted copy. A refreshed stage
# also has an earlier baseline, so its untouched entries require different evidence.
def validate(state, record, src, tree, dst, existing, progress):
    from .link_stage import _content
    links = record["owner"]["links"]
    if not record["baseline"]:
        return file_replay.check_subset(src, tree, dst, existing, links=links, progress=progress,
                                        strict=record["owner"].get("singlePhase", False))
    fd = os.open(state / "previous-entries", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or st.st_mode & 0o077):
            raise ValueError("Invalid previous stage inventory")
        digest = hashlib.sha256()
        while data := stream.read(CHUNK):
            digest.update(data)
        if digest.hexdigest() != record["baseline"]:
            raise ValueError("Interrupted stage inventory changed")
        stream.seek(0)
        previous = _previous(stream)
        entry = next(previous, None)
        checked = 0
        for path, actual in existing.items():
            key = tree_index.key(path)
            while entry and entry[0] < key:
                entry = next(previous, None)
            old, original, pages = entry[1:] if entry and entry[0] == key else (None, None, None)
            wanted = tree.get(path)
            _metadata(path, _stamp(actual), old, _stamp(wanted))
            if actual["kind"] != "file" or actual.get("hardlink_of"):
                continue
            if not wanted or wanted["kind"] != "file" or wanted.get("hardlink_of"):
                if _content(dst, path, actual, progress=progress).hex() != original:
                    raise ValueError("Obsolete staged file no longer matches its verified contents")
            elif pages:
                _mixed(pages, src, dst, path, wanted, actual, old, progress)
            else:
                file_replay._prefix(src, dst, path, wanted, actual, lambda i: None)
            checked += actual["size"]
            progress("verify", checked)
        if not tree.same_shape(src) or not existing.same_shape(dst) or os.fstat(fd).st_ctime_ns != st.st_ctime_ns:
            raise ValueError("Inventory changed during staged recovery")
        return checked
