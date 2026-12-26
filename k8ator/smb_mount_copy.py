"""Mounted SMB copy that does not treat a claim selection as delete permission.

Without a complete volume identity and an exclusive lease, this module only
looks. A foreign file stays, including one this process is allowed to write.
First use requires an empty target. A later pass prunes only a path this run
recorded, and only when its live digest still matches that record. Names are
opened from a directory descriptor and are not followed.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import stat
import sqlite3

from .private_state import publish_json
from .smb_mount_index import Sample, inventories, open_owned
from pathlib import Path
import time

READ_SIZE = 1024 * 1024
TEMP_SUFFIX = ".k8ator-new"
PROOF_KEYS = (
    "clusterUid", "namespaceUid", "namespace", "runId",
    "sourceClaimUid", "sourcePvUid", "destinationClaimUid", "destinationPvUid",
)
# A later run may refresh the same volumes. The run id is not part of the binding.
MATCH_KEYS = tuple(key for key in PROOF_KEYS if key != "runId")


def _nofollow() -> int:
    return getattr(os, "O_NOFOLLOW", 0)


def parse_mountinfo(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if "-" not in parts:
            continue
        sep = parts.index("-")
        if sep < 6 or sep + 2 >= len(parts):
            continue
        rows.append({
            "id": parts[0],
            "mountpoint": parts[4].replace("\\040", " "),
            "options": parts[5].split(","),
            "fstype": parts[sep + 1],
            "source": parts[sep + 2],
        })
    return rows


def _exact(rows: list[dict], path: str) -> dict | None:
    wanted = path.rstrip("/") or "/"
    for row in rows:
        if (row["mountpoint"].rstrip("/") or "/") == wanted:
            return row
    return None


def prove_mounts(text: str, source: str, target: str) -> dict:
    """Prove two distinct mounts. Do not return the mount source or its options."""
    rows = parse_mountinfo(text)
    src = _exact(rows, source)
    dst = _exact(rows, target)
    if src is None or dst is None:
        return {"proven": False, "reason": "mount-missing"}
    if src["id"] == dst["id"]:
        return {"proven": False, "reason": "same-mount"}
    if "ro" not in src["options"]:
        return {"proven": False, "reason": "source-not-readonly"}
    if "ro" in dst["options"]:
        return {"proven": False, "reason": "target-not-writable"}
    return {
        "proven": True,
        "source": {"fstype": src["fstype"], "readOnly": True},
        "target": {"fstype": dst["fstype"], "readOnly": False},
    }


def _refused(reason: str, **extra) -> dict:
    body = {
        "performed": False,
        "verified": False,
        "mutated": False,
        "reason": reason,
        "files": 0,
        "removed": [],
        "hashes": [],
        "wholeMount": False,
    }
    body.update(extra)
    return body


def _identity(value) -> dict:
    if not isinstance(value, dict):
        raise ValueError("unproven-identity")
    identity = {"version": 1}
    for key in PROOF_KEYS:
        item = value.get(key)
        if not isinstance(item, str) or item == "" or "/" in item or "\\" in item or "\x00" in item:
            raise ValueError("unproven-identity")
        identity[key] = item
    return identity


def _state_dir(root: Path, source: Path, target: Path) -> Path:
    info = root.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("unproven-identity")
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError("unproven-identity")
    state_real = root.resolve()
    for customer in (source, target):
        try:
            other = customer.resolve()
        except OSError:
            continue
        if state_real == other or state_real.is_relative_to(other):
            raise ValueError("unproven-identity")
    return root


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _hash_at(dir_fd: int, name: str, observed=None) -> tuple[str, int]:
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | _nofollow(), dir_fd=dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (observed is not None and _stamp(info) != _stamp(observed)):
            raise ValueError("intervening-writer")
        digest = hashlib.sha256()
        count = 0
        while block := os.read(fd, READ_SIZE):
            digest.update(block)
            count += len(block)
        named = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if count != info.st_size or _stamp(info) != _stamp(os.fstat(fd)) or _stamp(info) != _stamp(named):
            raise ValueError("intervening-writer")
        return digest.hexdigest(), count
    finally:
        os.close(fd)


def fresh_sha256(path: Path) -> str:
    """Hash a new no-follow open. Callers must not reuse a write buffer."""
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | _nofollow())
    try:
        digest, _size = _hash_at(parent, path.name)
    finally:
        os.close(parent)
    return digest


def _walk(root, visit, *, hash_files):
    """Stream directory entries with one descriptor per level and no width-sized list."""
    flags = os.O_RDONLY | os.O_DIRECTORY | _nofollow()
    root_fd = os.open(root, flags)
    root_info = os.fstat(root_fd)
    stack = []
    def enter(fd, prefix, initial):
        try:
            entries = os.scandir(fd)
        except BaseException:
            os.close(fd)
            raise
        stack.append((fd, prefix, initial, entries))
    enter(root_fd, "", root_info)
    try:
        while stack:
            fd, prefix, opened, entries = stack[-1]
            entry = next(entries, None)
            if entry is None:
                if _stamp(os.fstat(fd)) != _stamp(opened):
                    raise ValueError("intervening-writer")
                if len(stack) > 1:
                    parent = stack[-2][0]
                    live = os.stat(prefix.rsplit("/", 1)[-1], dir_fd=parent, follow_symlinks=False)
                    if _stamp(live) != _stamp(opened):
                        raise ValueError("intervening-writer")
                entries.close()
                os.close(fd)
                stack.pop()
                continue
            name = entry.name
            relative = prefix + "/" + name if prefix else name
            info = entry.stat(follow_symlinks=False)
            if info.st_dev != root_info.st_dev:
                raise ValueError("incomplete-source")
            if stat.S_ISDIR(info.st_mode):
                visit(relative, prefix, "d", None, None)
                if len(stack) >= 128:
                    raise ValueError("directory-depth")
                child = os.open(name, flags, dir_fd=fd)
                if _stamp(os.fstat(child)) != _stamp(info):
                    os.close(child)
                    raise ValueError("intervening-writer")
                enter(child, relative, info)
            elif stat.S_ISREG(info.st_mode):
                digest, size = _hash_at(fd, name, info) if hash_files else (None, info.st_size)
                visit(relative, prefix, "f", size, digest)
            else:
                visit(relative, prefix, "l" if stat.S_ISLNK(info.st_mode) else "x", None, None)
    finally:
        for fd, _, _, entries in reversed(stack):
            entries.close()
            os.close(fd)


def read_only_target(target: Path) -> dict:
    """Count readable names without opening customer files or writing scratch."""
    counts = dict(files=0, directories=0, symlinks=0, temps=0, foreignEntries=0)
    incomplete = False
    def count(path, parent, kind, size, digest):
        nonlocal incomplete
        counts["foreignEntries"] += 1
        key = {"d":"directories", "f":"files", "l":"symlinks"}.get(kind)
        if key:
            counts[key] += 1
        else:
            incomplete = True
        if path.endswith(TEMP_SUFFIX):
            counts["temps"] += 1
    try:
        _walk(target, count, hash_files=False)
    except (OSError, ValueError):
        return {"readable": False, "foreignEntries": None, "incomplete": True}
    return {"readable": True, "incomplete": incomplete, **counts}


class _Lease:
    def __init__(self, root: Path):
        self.fd = os.open(root / "lease", os.O_RDWR | os.O_CREAT | _nofollow(), 0o600)

    def __enter__(self):
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            os.close(self.fd)
            self.fd = None
            raise ValueError("lease-held") from error
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None
        return False


def _read_json(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        raise ValueError("binding-missing")
    fd = os.open(path, os.O_RDONLY | _nofollow())
    try:
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(65537)
        if len(data) > 65536:
            raise ValueError("binding-missing")
    finally:
        os.close(fd)
    body = json.loads(data)
    if not isinstance(body, dict):
        raise ValueError("binding-missing")
    return body


def _write_new(path: Path, body: dict) -> None:
    if path.exists() or path.is_symlink():
        raise ValueError("state-exists")
    payload = json.dumps(body, separators=(",", ":"), sort_keys=True).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow(), 0o600)
    try:
        if os.write(fd, payload) != len(payload):
            raise OSError("short owned-stage write")
        os.fsync(fd)
    finally:
        os.close(fd)


def _binding_matches(recorded: dict, identity: dict) -> bool:
    return all(recorded.get(key) == identity.get(key) for key in MATCH_KEYS)


def _parent_fd(root_fd: int, relative: str) -> tuple[int, str]:
    parts = relative.split("/")
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ValueError("path-escapes")
    current = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=current)
            os.close(current)
            current = nxt
        return current, parts[-1]
    except Exception:
        os.close(current)
        raise


def _copy_verified(src_root: int, src_rel: str, dst_root: int, dst_rel: str) -> dict:
    """Create a new file in place. Never truncate or rename over an existing name."""
    src_parent, src_name = _parent_fd(src_root, src_rel)
    dst_parent, dst_name = _parent_fd(dst_root, dst_rel)
    try:
        try:
            os.stat(dst_name, dir_fd=dst_parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("replace-denied")
        src = os.open(src_name, os.O_RDONLY | os.O_NONBLOCK | _nofollow(), dir_fd=src_parent)
        try:
            info = os.fstat(src)
            if not stat.S_ISREG(info.st_mode):
                raise OSError(errno.EINVAL, "not a regular file", src_rel)
            # A new entry may appear after the existence check. Exclusive creation is the
            # operation that protects it from replacement.
            dst = os.open(dst_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow(), 0o644, dir_fd=dst_parent)
            try:
                remaining = info.st_size
                while remaining:
                    block = os.read(src, min(READ_SIZE, remaining))
                    if not block:
                        break
                    written = os.write(dst, block)
                    if written != len(block):
                        raise OSError("short destination write")
                    remaining -= written
                os.fsync(dst)
            finally:
                os.close(dst)
        finally:
            os.close(src)
        src_digest, src_size = _hash_at(src_parent, src_name)
        final_digest, final_size = _hash_at(dst_parent, dst_name)
        if final_digest != src_digest or final_size != src_size:
            raise ValueError("hash-mismatch")
        return {"path": dst_rel, "bytes": final_size, "sourceSha256": src_digest, "targetSha256": final_digest, "equal": True}
    finally:
        os.close(src_parent)
        os.close(dst_parent)


def stage_mounted(source: Path, target: Path, *, identity=None, state_root: Path | None = None, resume: bool = False) -> dict:
    """Copy only under a proven owned stage. Otherwise leave every byte alone."""
    source = Path(source)
    target = Path(target)
    if identity is None or state_root is None:
        return _refused("unproven-identity")
    try:
        proven = _identity(identity)
        state = _state_dir(Path(state_root), source, target)
    except (OSError, ValueError):
        return _refused("unproven-identity")
    try:
        lease = _Lease(state)
    except FileNotFoundError:
        return _refused("unproven-identity")
    try:
        with lease:
            return _under_lease(source, target, proven, state, resume)
    except sqlite3.DatabaseError as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            return _refused("scratch-full", mutated=None)
        return _refused("checkpoint-error", mutated=None)
    except (OSError, ValueError) as exc:
        if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
            return _refused("scratch-full", mutated=None)
        reasons = {"lease-held", "foreign-entries", "incomplete-source", "intervening-writer",
                   "interrupted-temp", "binding-mismatch", "binding-missing", "hash-mismatch",
                   "directory-depth", "scratch-full"}
        return _refused(str(exc) if str(exc) in reasons else "unproven-identity")


def _survey(db, side, root):
    def record(path, parent, kind, size, digest):
        if kind == "l":
            raise ValueError("foreign-entries")
        if kind not in ("f", "d"):
            raise ValueError("incomplete-source")
        db.execute("INSERT INTO inventory VALUES(?,?,?,?,?,?)",
                   (side, os.fsencode(path), os.fsencode(parent), kind, size, digest))
    _walk(root, record, hash_files=True)
    db.commit()


def _under_lease(source, target, identity, state, resume):
    binding_path = state / "binding.json"
    checkpoint_path = state / "checkpoint.json"
    if binding_path.exists() and not _binding_matches(_read_json(binding_path), identity):
        raise ValueError("binding-mismatch")
    with inventories(state) as db:
        _survey(db, "source", source)
        _survey(db, "target", target)
        if not binding_path.exists():
            if db.execute("SELECT 1 FROM inventory WHERE side='target' LIMIT 1").fetchone():
                raise ValueError("foreign-entries")
            if checkpoint_path.exists() or (state / "owned.sqlite").exists():
                raise ValueError("binding-missing")
            _write_new(binding_path, identity)
            _write_new(checkpoint_path, {"version": 1, "files": {}, "directories": []})
        binding = {key: identity[key] for key in MATCH_KEYS}
        open_owned(db, state, binding, publish_json)
        # Check every current target entry against the ownership ledger before making even
        # the first change. A match on the source alone grants no ownership.
        for path, kind, size, sha, owned_kind, owned_size, owned_sha in db.execute("""
            SELECT i.path,i.kind,i.size,i.sha,o.kind,o.size,o.sha FROM inventory i
            LEFT JOIN owned o ON i.path=o.path WHERE i.side='target'"""):
            if not owned_kind:
                if os.fsdecode(path).endswith(TEMP_SUFFIX):
                    # A matching temporary name alone does not prove ownership on resume.
                    raise ValueError("interrupted-temp")
                raise ValueError("foreign-entries")
            if (kind, size, sha) != (owned_kind, owned_size, owned_sha):
                raise ValueError("intervening-writer")
        try:
            return _mutate(source, target, state, identity, db)
        except (ValueError, OSError, sqlite3.Error) as error:
            # Some durable operations may have completed before the terminal failure.
            if isinstance(error, sqlite3.Error):
                reason = "scratch-full" if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL else "checkpoint-error"
            elif isinstance(error, OSError):
                reason = "scratch-full" if error.errno == errno.ENOSPC else "stage-io-error"
            else:
                reason = str(error)
            return _refused(reason, mutated=None)


def _open_root(path):
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | _nofollow())


def _mutate(source, target, state, identity, db):
    removed, removal_denied, replace_denied, hashes, empty = (Sample() for _ in range(5))
    total_bytes = 0
    src_root = _open_root(source)
    try:
        dst_root = _open_root(target)
    except BaseException:
        os.close(src_root)
        raise
    try:
        for path, present in db.execute("""SELECT s.path,t.kind FROM inventory s
                LEFT JOIN inventory t ON t.side='target' AND t.path=s.path
                WHERE s.side='source' AND s.kind='d' ORDER BY s.path"""):
            if present == "d":
                continue
            if present:
                raise ValueError("replace-denied")
            parent, name = _parent_fd(dst_root, os.fsdecode(path))
            try:
                os.mkdir(name, 0o755, dir_fd=parent)
            finally:
                os.close(parent)
            with db:
                db.execute("INSERT OR REPLACE INTO owned VALUES(?,'d',NULL,NULL)", (path,))
        for path, kind, size, sha in db.execute("""SELECT t.path,t.kind,t.size,t.sha FROM inventory t
                WHERE t.side='target' AND NOT EXISTS (SELECT 1 FROM inventory s WHERE
                s.side='source' AND s.path=t.path) ORDER BY t.path"""):
            relative = os.fsdecode(path)
            if kind == "d":
                removal_denied.add(relative)
                continue
            parent, name = _parent_fd(dst_root, relative)
            try:
                # The survey may be old by the time pruning reaches this file. Rehash
                # through its opened parent and reject intervening content changes.
                if _hash_at(parent, name) != (sha, size):
                    raise ValueError("intervening-writer")
                try:
                    os.unlink(name, dir_fd=parent)
                except OSError:
                    removal_denied.add(relative)
                    continue
            finally:
                os.close(parent)
            with db:
                db.execute("DELETE FROM owned WHERE path=?", (path,))
            removed.add(relative)
        for path, size, sha, prior_kind, prior_size, prior_sha in db.execute("""
                SELECT s.path,s.size,s.sha,t.kind,t.size,t.sha FROM inventory s
                LEFT JOIN inventory t ON t.side='target' AND t.path=s.path
                WHERE s.side='source' AND s.kind='f' ORDER BY s.path"""):
            relative = os.fsdecode(path)
            # A matching file may be reused, but permission to prune a stale name does not
            # authorize overwriting a changed file at a retained name.
            if prior_kind:
                if (prior_kind, prior_size, prior_sha) != ("f", size, sha):
                    replace_denied.add(relative)
                    continue
                item = {"path": relative, "bytes": size, "sourceSha256": sha, "targetSha256": sha, "equal": True}
            else:
                item = _copy_verified(src_root, relative, dst_root, relative)
                if (item["targetSha256"], item["bytes"]) != (sha, size):
                    raise ValueError("intervening-writer")
                with db:
                    db.execute("INSERT OR REPLACE INTO owned VALUES(?,'f',?,?)", (path, size, sha))
            hashes.add(item)
            total_bytes += size
    finally:
        os.close(src_root)
        os.close(dst_root)
    if not _binding_matches(_read_json(state / "binding.json"), identity):
        raise ValueError("binding-mismatch")
    # Compare both directions under fresh target opens, including the directories.
    # CIFS can publish the server's final timestamps after the writer's close.
    # Reopen and rehash the complete target. A changing last attempt still refuses.
    for delay in (0, 0.5, 2):
        if delay:
            time.sleep(delay)
        db.execute("DELETE FROM inventory WHERE side='target'")
        try:
            _survey(db, "target", target)
            break
        except ValueError as error:
            if str(error) != "intervening-writer" or delay == 2:
                raise
    mismatch = db.execute("""SELECT 1 FROM inventory i WHERE NOT EXISTS
             (SELECT 1 FROM inventory j WHERE j.side=(CASE i.side WHEN 'source' THEN 'target' ELSE 'source' END) AND j.path=i.path
              AND j.kind=i.kind AND j.size IS i.size AND j.sha IS i.sha) LIMIT 1""").fetchone()
    for (path,) in db.execute("""SELECT i.path FROM inventory i WHERE i.side='source' AND i.kind='d'
              AND NOT EXISTS (SELECT 1 FROM inventory j WHERE j.side='source' AND j.parent=i.path)
              ORDER BY i.path"""):
        empty.add(os.fsdecode(path))
    dirs = db.execute("SELECT COUNT(*) FROM inventory WHERE side='source' AND kind='d'").fetchone()[0]
    complete = not (mismatch or removal_denied.count or replace_denied.count)
    samples = {"removed": removed, "removalDenied": removal_denied, "replaceDenied": replace_denied,
               "hashes": hashes, "emptyDirectories": empty}
    return {"performed": True, "verified": complete, "mutated": True, "reason": "owned-stage",
            "files": hashes.count, "directories": dirs, "bytes": total_bytes, "wholeMount": complete,
            **{key: value.items for key, value in samples.items()},
            "counts": {key: value.count for key, value in samples.items()},
            "truncated": any(value.count > len(value.items) for value in samples.values())}
