"""Track regular-file aliases inside one native NFS tree."""
import hashlib
import os
import sqlite3
import tempfile
from pathlib import Path
from .scan_walk import scratch_limit

from .fresh_read import open_tree_entry
from .nfs4_qualify import QualificationError


class LinkIndex:
    """Private disposable disk index. Inode values may exceed SQLite's signed integer range."""
    def __init__(self):
        self.directory = None
        self.connection = None

    def db(self):
        if self.connection is None:
            self.directory = tempfile.TemporaryDirectory(prefix="k8ator-links-")
            self.connection = sqlite3.connect(Path(self.directory.name) / "links.db")
            db = self.connection
            db.execute("PRAGMA journal_mode=OFF")
            db.execute("PRAGMA cache_size=-2048")
            db.execute("PRAGMA temp_store=FILE")
            quota = scratch_limit(32 * 1024 * 1024)
            page = db.execute("PRAGMA page_size").fetchone()[0]
            if quota < page:
                raise QualificationError(["hard-link scratch quota is smaller than one database page"])
            db.execute("PRAGMA max_page_count=" + str(min(quota // page, 4294967294)))
            db.executescript("""
                CREATE TABLE names (inode TEXT, path BLOB, PRIMARY KEY(inode,path)) WITHOUT ROWID;
                CREATE TABLE families (inode TEXT PRIMARY KEY, first BLOB, low INTEGER, high INTEGER, seen INTEGER) WITHOUT ROWID;
                CREATE UNIQUE INDEX by_first ON families(first);
                CREATE TABLE staged (inode TEXT PRIMARY KEY, path BLOB, dev TEXT, ino TEXT) WITHOUT ROWID;
            """)
        return self.connection

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self.connection is not None:
            self.connection.close()
        if self.directory is not None:
            self.directory.cleanup()

    def observe(self, inode, path, count):
        db = self.db()
        db.execute("INSERT INTO names VALUES (?,?)", (str(inode),path))
        db.execute("""INSERT INTO families VALUES (?,?,?,?,1) ON CONFLICT(inode) DO UPDATE SET
                   first=min(first,excluded.first), low=min(low,excluded.low), high=max(high,excluded.high), seen=seen+1""",
                   (str(inode),path,count,count))

    def topology(self):
        """Compare link families by path pairs, independent of inode numbers."""
        digest = hashlib.sha256()
        aliases = 0
        if self.connection is not None:
            for inode, first, low, high, seen in self.connection.execute("SELECT * FROM families ORDER BY first"):
                # Every observed link count must equal the number of distinct names in
                # scope. Checking the extrema also detects disagreement during the walk.
                if low != seen or high != seen:
                    raise QualificationError(["some hard links are outside the scanned export or changed during observation"])
                prefix = first.hex().encode() + b"\t"
                for alias, in self.connection.execute("SELECT path FROM names WHERE inode=? AND path>? ORDER BY path",(inode,first)):
                    digest.update(prefix + alias.hex().encode() + b"\n")
                    aliases += 1
        return {"hardlinkDigest":digest.hexdigest(), "hardlinkAliases":aliases}


class StageLinks(LinkIndex):
    def __init__(self, root):
        super().__init__()
        self.root = root

    def remember(self, identity, path, device, inode):
        self.db().execute("INSERT INTO staged VALUES (?,?,?,?)", (str(identity),path,str(device),str(inode)))

    def link_existing(self, identity, target_dir, name):
        """Reuse the staged primary only if both names resolve to its saved target inode."""
        if self.connection is None:
            return False
        row = self.connection.execute("SELECT path,dev,ino FROM staged WHERE inode=?", (str(identity),)).fetchone()
        if row is None:
            return False
        path, dev, ino = row
        expected = (int(dev),int(ino))
        parent_path, _, original = path.rpartition(b"\0")
        fd = open_tree_entry(self.root, parent_path)
        try:
            prior = os.stat(original, dir_fd=fd, follow_symlinks=False)
            if (prior.st_dev, prior.st_ino) != expected:
                raise QualificationError(["a staged hard-link primary changed before its alias was created"])
            os.link(original, name, src_dir_fd=fd, dst_dir_fd=target_dir, follow_symlinks=False)
            linked = os.stat(name, dir_fd=target_dir, follow_symlinks=False)
            if (linked.st_dev, linked.st_ino) != expected:
                raise QualificationError(["the destination hard link did not refer to its staged primary"])
        finally:
            os.close(fd)
        return True
