"""One stopped, dedicated ext4 or XFS tree over the authenticated transfer channel."""
import contextlib
import json
import os
import socket
import time
from pathlib import Path

from . import link_stage, tree_index, posix_tree as trees
from .nfs4_binding import receipt_digest
from .remote_block import CHUNK, demand, exact, header_in, header_out, tls_context


MAX_ENTRY = 512 * 1024


def check_mount(spec, name, readonly):
    security = spec.get("securityContext") or {}
    demand(len(spec["containers"]) == 1 and not spec.get("initContainers") and not spec.get("ephemeralContainers")
           and "fsGroup" not in security and "seLinuxOptions" not in security, "Unexpected file worker security or sidecars")
    worker = spec["containers"][0]
    mounts = [m for m in worker.get("volumeMounts", []) if m["name"] == name or m["mountPath"].startswith("/data")]
    demand(len(mounts) == 1 and mounts[0]["name"] == name and mounts[0]["mountPath"] == "/data"
           and bool(mounts[0].get("readOnly")) == readonly and not worker.get("volumeDevices")
           and not (set(mounts[0]) - {"name", "mountPath", "readOnly"})
           and "seLinuxOptions" not in worker.get("securityContext", {}), "Unexpected filesystem mount")


@contextlib.contextmanager
def opened(root):
    fd = trees._open_readonly_dir(root)
    try:
        demand(trees.filesystem_of_fd(fd) in ("ext4","xfs"), "Remote files require ext4 or XFS")
        yield fd
    finally:
        os.close(fd)


def _qualify(row, owners=False):
    allowed = (row["uid"] == os.geteuid() and row["gid"] == os.getegid())
    if owners:
        allowed = os.geteuid() == 0 and all(type(row[k]) is int and 0 <= row[k] < 2**32 - 1 for k in ("uid","gid"))
    demand(allowed and type(row["mode"]) is int and 0 <= row["mode"] <= 0o777,
           "Remote files require approved ownership and ordinary permissions")
    demand(row["kind"] in ("file", "dir", "link") and (row["kind"] != "link" or not (row["acl"] or row["user"])),
           "Unsupported entry type or symlink attributes")
    demand(all(key.startswith("user.") for key in row["user"]) and set(row["acl"]) <= set(trees.POSIX_ACLS),
           "Unsupported attribute namespace")


def _entry(path, row, owners=False):
    _qualify(row, owners)
    result = {key: row[key] for key in ("kind", "uid", "gid", "mode", "mtime_ns", "link", "size")}
    result.update(path=str(path), primary=str(row["hardlink_of"]) if row.get("hardlink_of") else None)
    for field in ("user", "acl"):
        result[field] = {key: v.hex() for key, v in row[field].items()}
    return result


def report(proof):
    return {"geometry": {"bytes": proof["bytes"], "files": proof["files"]}, "sha256": receipt_digest(proof)}


def next_frame(stream, tick, limit=8192):
    # An authenticated peer may still be scanning. Bound the wait even if it never sends a result.
    deadline = time.monotonic() + 6*3600
    while True:
        frame = header_in(stream, limit=limit)
        if frame != {"scanning": True}:
            return frame
        demand(time.monotonic() < deadline, "Remote file scan exceeded six hours")
        tick()


def send_tree(stream, plan, validate, root="/data"):
    mode = header_in(stream)["mode"]
    demand(mode in ("copy", "verify"), "Unknown file operation")
    owners = plan.get("fileOwners") is True
    last = time.monotonic()
    def heartbeat(phase, count):
        nonlocal last
        if time.monotonic() - last > 45:
            validate()
            header_out(stream, {"scanning": True})
            last = time.monotonic()
    with opened(root) as fd, tree_index.workspace(progress=heartbeat) as space:
        tree = space.scan(fd)
        size = tree.bytes
        demand(size <= plan["source"]["bytes"], "Tree exceeds declared capacity")
        for path, row in tree.items():
            demand(len(path.parts) <= 128 and len(json.dumps(_entry(path, row, owners)).encode()) <= MAX_ENTRY,
                   "File depth or metadata exceeds frame limit")
        validate()
        if mode == "copy":
            header_out(stream, {"entries": len(tree), "bytes": size})
            proof, _ = link_stage._proof(fd, tree, announce=lambda p, m: header_out(stream, _entry(p, m, owners), limit=MAX_ENTRY), write=stream.write)
        else:
            proof, _ = link_stage._proof(fd, tree)
        demand(tree.same_shape(fd),
               "Remote source changed during transfer")
        validate()
        header_out(stream, report(proof))


def _path(text):
    """Reject path aliases before using wire names as unique inventory keys."""
    path = Path(text)
    demand(not path.is_absolute() and str(path) == text and ".." not in path.parts
           and "\x00" not in text and len(path.parts) <= 128, "Unsafe remote file path")
    return path


def _create_file(stream, parent, name, row, tick):
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    try:
        left = row["size"]
        while left:
            tick()
            data = exact(stream, min(left, CHUNK))
            demand(os.write(fd, data) == len(data), "Short remote file write")
            left -= len(data)
        trees._apply_meta(fd, row, name)
    finally:
        os.close(fd)


def _populate(stream, fd, capacity, tick, owners=False):
    with tree_index.workspace() as space:
        return _receive(stream, fd, capacity, tick, space.db, owners)


def _receive(stream, fd, capacity, tick, db, owners=False):
    info = next_frame(stream, tick)
    total = info["bytes"]
    count = info["entries"]
    demand(type(count) is int and count > 0 and type(total) is int and 0 <= total <= capacity, "Invalid tree size")
    db.execute("CREATE TABLE received(path BLOB PRIMARY KEY,kind TEXT,extra TEXT) WITHOUT ROWID")
    remaining = total

    def received(path):
        return db.execute("SELECT kind FROM received WHERE path=?", (os.fsencode(path),)).fetchone()

    def entries(kind):
        for raw, extra in db.execute("SELECT path,extra FROM received WHERE kind=? ORDER BY path DESC", (kind,)):
            yield Path(os.fsdecode(raw)), json.loads(extra)

    def decode(row):
        for field in ("acl", "user"):
            row[field] = {key: bytes.fromhex(v) for key,v in row[field].items()}
        return row

    pending = 0
    for index in range(count):
        row = next_frame(stream, tick, limit=MAX_ENTRY)
        path = _path(row["path"])
        # Build only beneath previously accepted directories. An earlier symlink or file
        # must never become the parent of a later record.
        demand(not received(path) and (received(path.parent) == ("dir",) if index else path == Path(".") and row["kind"] == "dir"),
               "Missing parent or repeated path")
        _qualify(row, owners)
        row["atime_ns"] = row["mtime_ns"]
        kind = row["kind"]
        extra = json.dumps(row) if kind == "dir" else None
        if row["primary"] is not None:
            demand(kind == "file", "Only regular files may be hard-linked")
            kind, extra = "alias", json.dumps(str(_path(row["primary"])))
        db.execute("INSERT INTO received VALUES(?,?,?)", (os.fsencode(path),kind,extra))
        decode(row)
        tick()
        parent, name = trees._parent_fd(fd, path)
        try:
            if row["kind"] == "dir":
                if index:
                    os.mkdir(name, mode=0o700, dir_fd=parent)
            elif row["kind"] == "link":
                os.symlink(row["link"], name, dir_fd=parent)
                trees._apply_link_meta(parent, name, row)
            elif kind == "file":
                demand(0 <= row["size"] <= remaining, "File exceeds declared size")
                remaining -= row["size"]
                _create_file(stream, parent, name, row, tick)
                pending += row["size"]
            if pending >= 128*1024**2 or (index+1) % 4096 == 0:
                tree_index.flush_volume(fd)
                pending = 0
        finally:
            os.close(parent)
    demand(remaining == 0, "Tree byte count differs from preflight")
    remote = next_frame(stream, tick)
    # An alias can precede its primary on the wire. Resolve it against the completed
    # inventory and permit only regular files created by this transfer.
    for path, primary in entries("alias"):
        primary = _path(primary)
        demand(received(primary) == ("file",), "Hard link outside the received files")
        tick()
        with contextlib.ExitStack() as stack:
            src, old = trees._parent_fd(fd, primary)
            stack.callback(os.close, src)
            dst, new = trees._parent_fd(fd, path)
            stack.callback(os.close, dst)
            os.link(old, new, src_dir_fd=src, dst_dir_fd=dst, follow_symlinks=False)
    # Finish creating all children and aliases before restoring directory metadata.
    # Later creates would change parent timestamps and could encounter a locked mode.
    for path, row in entries("dir"):
        tick()
        parent, name = trees._parent_fd(fd, path)
        try:
            child = trees._open_dir(parent, name)
            try:
                trees._apply_meta(child, decode(row), str(path))
            finally:
                os.close(child)
        finally:
            os.close(parent)
    tree_index.flush_volume(fd)
    return remote, total


def receive_tree(stream, plan, mode, validate, root="/data"):
    last = None

    def tick():
        nonlocal last
        if last is None or time.monotonic() - last >= 2:
            validate()
            last = time.monotonic()

    demand(mode in ("copy", "verify"), "Unknown file operation")
    if mode == "copy":
        with opened(root) as fd:
            base = trees._stamp_fd(fd, ".", "dir")
            _qualify(base, plan.get("fileOwners") is True)
            with os.scandir(fd) as entries:
                demand(next(entries, None) is None and not base["user"] and not base["acl"], "A clean, empty directory is required")
            remote, written = _populate(stream, fd, plan["destination"]["bytes"], tick, plan.get("fileOwners") is True)
    else:
        remote, written = next_frame(stream, tick), 0
    # Copy and verify converge here. Compare a new local scan against the source report,
    # including topology that byte counts alone cannot express.
    local = report(link_stage.verify(root, progress=lambda phase, count: tick()))
    validate()
    matched = remote == local
    return dict(matched=matched, mode=mode, source=remote["geometry"], destination=local["geometry"],
                sourceSha256=remote["sha256"], destinationSha256=local["sha256"],
                bytesCompared=local["geometry"]["bytes"], bytesWritten=written, bytesDifferent=0 if matched else None,
                generation=receipt_digest(plan), cutoverEligible=False)


def pull_tree(plan, directory, host, port, mode, guard, validate):
    generation = receipt_digest(plan)
    ctx = tls_context(directory, False)
    with socket.create_connection((host, port), timeout=300) as sock:
        with ctx.wrap_socket(sock, server_hostname="source-"+generation[:24]) as channel, channel.makefile("rwb") as stream:
            header_out(stream, {"generation": generation})
            header_out(stream, {"mode": mode})
            result = receive_tree(stream, plan, mode, validate)
            return dict(result, guardUids=guard)


def disjoint(plan, pv):
    from .static_volume import required_hostname
    spec = pv["spec"]
    path = (spec.get("local") or spec.get("hostPath") or {}).get("path")
    if not path:
        return True
    node, error = required_hostname(pv)
    for key in ("source", "destination"):
        side = plan[key]
        if not error and node and node != side["node"]:
            continue
        target = side["localPath"]
        path = os.path.normpath(path)
        if not os.path.isabs(path) or os.path.commonpath([path, target]) in (path, target):
            return False
    return True
