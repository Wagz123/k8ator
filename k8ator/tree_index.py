"""Private, disposable, disk-backed inventories. No file-count-sized Python collections."""
import contextlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile

from . import posix_tree as trees
from .scan_walk import scratch_limit

DEFAULT_BYTES = 16 * 1024**3


def flush_volume(fd):
    """Linux syncfs reports writeback errors on the target filesystem. No receipt precedes it."""
    import ctypes
    syncfs = ctypes.CDLL(None, use_errno=True).syncfs
    syncfs.argtypes = (ctypes.c_int,)
    syncfs.restype = ctypes.c_int
    if syncfs(fd) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def key(path):
    # Tuple ordering of pathlib components, including surrogate-escaped filenames.
    return b"\0".join(part.encode("utf8", "surrogatepass") for part in path.parts)


def unpack(value, primary):
    kind, uid, gid, mode, mtime, atime, size, dev, ino, nlink, link, user, acl = json.loads(value)
    # Local inodes must pass the flag and project checks before indexing.
    # On the network path neither side claims to reproduce local ioctl state.
    from . import unix_nfs
    local = not unix_nfs.active()
    return dict(kind=kind, uid=uid, gid=gid, mode=mode, mtime_ns=mtime, atime_ns=atime,
                size=size, dev=dev, ino=ino, nlink=nlink, link=link,
                user={k:bytes.fromhex(v) for k,v in user}, acl={k:bytes.fromhex(v) for k,v in acl},
                flags=dict(assessed=local, flags=[]), project=dict(assessed=local, projid=0 if local else None),
                hardlink_of=Path(primary) if primary else None)


class Ledger:
    def __init__(self, db, name):
        self.db, self.name = db, name
        db.execute(f"CREATE TABLE {name}(k BLOB PRIMARY KEY, digest BLOB) WITHOUT ROWID")

    def __setitem__(self, path, value):
        self.db.execute(f"INSERT INTO {self.name} VALUES(?,?)", (key(path), value))

    def get(self, path, default=None):
        row = self.db.execute(f"SELECT digest FROM {self.name} WHERE k=?", (key(path),)).fetchone()
        return row[0] if row else default

    def __contains__(self, path):
        return self.get(path) is not None

    def __getitem__(self, path):
        value = self.get(path)
        if value is None:
            raise KeyError(path)
        return value


class Index:
    def __init__(self, space, name):
        self.space, self.name = space, name
        self.db = space.db
        self.count = self.bytes = self.cost = 0
        self.db.execute(f"CREATE TABLE {name}(k BLOB PRIMARY KEY, path BLOB, stamp TEXT, family BLOB, kind TEXT) WITHOUT ROWID")
        self.db.execute(f"CREATE TABLE {name}_links(inode BLOB PRIMARY KEY, first BLOB, n INT, expected INT) WITHOUT ROWID")

    def __len__(self):
        return self.count

    def __setitem__(self, path, meta):
        self.count += 1
        raw = str(path).encode("utf8", "surrogatepass")
        values = [meta[k] for k in ("kind","uid","gid","mode","mtime_ns","atime_ns","size","dev","ino","nlink","link")]
        for field in ("user", "acl"):
            values.append([(k, v.hex()) for k, v in meta[field].items()])
        stamp = json.dumps(values, separators=(",", ":"))
        self.cost += len(stamp) + len(raw)
        if self.space.limits and (self.count-1 > self.space.limits[0] or self.cost > self.space.limits[1]):
            raise trees.PosixRefusal("Link scan exceeded the configured limit")
        family = None
        if meta["kind"] == "file":
            if meta["nlink"] > 1:
                family = str(meta["ino"]).encode("ascii")
                self.db.execute(f"""INSERT INTO {self.name}_links VALUES(?,?,1,?)
                    ON CONFLICT(inode) DO UPDATE SET n=n+1, first=min(first,excluded.first),
                    expected=CASE WHEN expected=excluded.expected THEN expected ELSE -1 END""",
                                (family, raw, meta["nlink"]))
            else:
                self.bytes += meta["size"]
        self.db.execute(f"INSERT INTO {self.name} VALUES(?,?,?,?,?)", (key(path),raw,stamp,family,meta["kind"]))
        self.space.tick("scan", self.count)

    def populate(self, fd):
        self[Path(".")] = trees._stamp_fd(fd, ".", "dir")
        trees._scan(fd, Path("."), os.fstat(fd).st_dev, self, None)
        if self.db.execute(f"SELECT 1 FROM {self.name}_links WHERE n!=expected LIMIT 1").fetchone():
            raise trees.PosixRefusal("A hard-link family crosses the selected tree or changed during scan")
        for _, row in self.rows("t.family IS NOT NULL AND t.path=l.first"):
            self.bytes += row["size"]
        return self

    def rows(self, condition="1", args=(), reverse=False):
        order = "DESC" if reverse else "ASC"
        query = (f"SELECT t.path,t.stamp,l.first FROM {self.name} t LEFT JOIN {self.name}_links l "
                 f"ON t.family=l.inode WHERE {condition} ORDER BY t.k {order}")
        for i,(path,value,primary) in enumerate(self.db.execute(query,args)):
            if i:
                self.space.tick("inventory", i)
            name = Path(path.decode("utf8","surrogatepass"))
            yield name,unpack(value,primary.decode("utf8","surrogatepass") if primary and primary!=path else None)

    def get(self, path, default=None):
        return next(self.rows("t.k=?", (key(path),)), (None, default))[1]

    def __getitem__(self, path):
        row = self.get(path)
        if row is None:
            raise KeyError(path)
        return row

    def __contains__(self, path):
        return self.db.execute(f"SELECT 1 FROM {self.name} WHERE k=?", (key(path),)).fetchone() is not None

    def items(self):
        return self.rows()

    def directories(self, reverse=False):
        return self.rows("t.kind='dir'", reverse=reverse)

    def files(self):
        return self.rows("t.kind='file' AND (t.family IS NULL OR t.path=l.first)")

    def same_shape(self, fd):
        other = self.space.scan(fd)
        try:
            if len(self)!=len(other):
                return False
            # Rocky 9's system Python predates zip(strict=True). Check both
            # stored counts and the number of pairs the cursors returned.
            count = 0
            for (pa, a), (pb, b) in zip(self.rows(), other.rows()):
                if pa!=pb or trees.shape_entry(a)!=trees.shape_entry(b):
                    return False
                count += 1
            return count == len(self)
        finally:
            other.drop()

    def drop(self):
        self.db.execute(f"DROP TABLE {self.name}")
        self.db.execute(f"DROP TABLE {self.name}_links")


# The scratch database bounds Python memory on large trees. Keep it disposable so an
# interrupted scan cannot become authoritative evidence for a later pass.
class Workspace:
    def __init__(self, db, limits, progress):
        self.db, self.limits, self.progress = db, limits, progress
        self.number = 0

    def tick(self, phase, count):
        if self.progress and count % 512 == 0:
            self.progress(phase, count)

    def name(self):
        self.number += 1
        return "idx"+str(self.number)

    def scan(self, fd):
        return Index(self, self.name()).populate(fd)

    def hashes(self):
        return Ledger(self.db, self.name())


@contextlib.contextmanager
def workspace(limits=None, progress=None):
    budget = scratch_limit(DEFAULT_BYTES)
    with tempfile.TemporaryDirectory(prefix="k8ator-index-") as tmp:
        try:
            with contextlib.closing(sqlite3.connect(os.path.join(tmp,"index.sqlite"))) as db:
                db.execute("PRAGMA journal_mode=OFF")
                db.execute("PRAGMA synchronous=OFF")
                db.execute("PRAGMA cache_size=-16384")
                db.execute("PRAGMA mmap_size=0")
                page = db.execute("PRAGMA page_size").fetchone()[0]
                db.execute("PRAGMA max_page_count="+str(max(1,budget//page)))
                yield Workspace(db,limits,progress)
        except sqlite3.Error as exc:
            raise trees.PosixRefusal("Link inventory scratch unavailable or full. Keep the original volumes isolated.") from exc
