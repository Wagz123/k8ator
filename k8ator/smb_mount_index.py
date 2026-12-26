"""Disk-backed inventories and ownership records for an exclusively leased SMB stage."""
import json
import os
import re
import sqlite3
import stat
from contextlib import closing, contextmanager

from .scan_walk import scratch_limit

SAMPLE_LIMIT = 64
SCHEMA = """(path BLOB PRIMARY KEY,kind TEXT NOT NULL,size INTEGER,sha TEXT) WITHOUT ROWID"""


class Sample:
    def __init__(self):
        self.items = []
        self.count = 0

    def add(self, item):
        self.count += 1
        if len(self.items) < SAMPLE_LIMIT:
            self.items.append(item)


class LegacyJSON:
    """Consume a v1 checkpoint one key, directory or small file record at a time."""
    def __init__(self, stream):
        self.stream = stream
        self.decoder = json.JSONDecoder()
        self.buf = ""

    def fill(self):
        chunk = self.stream.read(16384)
        if not chunk:
            raise ValueError("binding-missing")
        self.buf += chunk

    def peek(self):
        while not self.buf.lstrip():
            self.buf = ""
            self.fill()
        self.buf = self.buf.lstrip()
        return self.buf[0]

    def expect(self, char):
        if self.peek() != char:
            raise ValueError("binding-missing")
        self.buf = self.buf[1:]

    def value(self):
        self.peek()
        while True:
            try:
                value, end = self.decoder.raw_decode(self.buf)
            except json.JSONDecodeError:
                if len(self.buf) > 65536:
                    raise ValueError("binding-missing")
                self.fill()
            else:
                self.buf = self.buf[end:]
                return value

    def members(self, opening, closing_char):
        self.expect(opening)
        if self.peek() != closing_char:
            while True:
                yield
                if self.peek() == closing_char:
                    break
                self.expect(",")
        self.expect(closing_char)

    def end(self):
        if self.buf.strip():
            raise ValueError("binding-missing")
        while chunk := self.stream.read(16384):
            if chunk.strip():
                raise ValueError("binding-missing")


def _path(value):
    if not isinstance(value, str) or "\x00" in value or any(
        part in ("", ".", "..") for part in value.split("/")
    ):
        raise ValueError("binding-missing")
    return os.fsencode(value)


def migrate(stream, db):
    """Import legacy ownership records incrementally inside the caller's transaction."""
    reader = LegacyJSON(stream)
    seen = set()
    for _ in reader.members("{", "}"):
        key = reader.value()
        reader.expect(":")
        if not isinstance(key, str) or key in seen or key not in ("files", "directories", "version"):
            raise ValueError("binding-missing")
        seen.add(key)
        if key == "version":
            if reader.value() != 1:
                raise ValueError("binding-missing")
        elif key == "files":
            for _ in reader.members("{", "}"):
                path = _path(reader.value())
                reader.expect(":")
                record = reader.value()
                if not isinstance(record, dict):
                    raise ValueError("binding-missing")
                size, digest = record.get("size"), record.get("sha256")
                if type(size) != int or not 0 <= size < 2**63 or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest):
                    raise ValueError("binding-missing")
                db.execute("INSERT INTO owned VALUES(?, 'f', ?, ?)", (path, size, digest))
        else:
            for _ in reader.members("[", "]"):
                db.execute("INSERT INTO owned VALUES(?, 'd', NULL, NULL)", (_path(reader.value()),))
    reader.end()
    if "version" not in seen or "files" not in seen:
        raise ValueError("binding-missing")


def limit_pages(db, schema, budget):
    page_bytes = db.execute(f"PRAGMA {schema}.page_size").fetchone()[0]
    max_pages = budget // page_bytes
    if max_pages < 4:
        raise ValueError("scratch-full")
    actual = db.execute(f"PRAGMA {schema}.max_page_count={max_pages}").fetchone()[0]
    # SQLite may raise the effective limit to the current file size. Refuse an existing
    # index that cannot fit the requested budget.
    if actual > max_pages:
        raise ValueError("scratch-full")
    db.execute(f"PRAGMA {schema}.cache_size=-2048")


@contextmanager
def inventories(state):
    """Independent size limits for the transient surveys and retained ownership data."""
    scratch = state / ".smb-survey-v2"
    scratch.mkdir(mode=0o700, exist_ok=True)
    info = scratch.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("binding-missing")
    # Only this leased worker uses this name. Discard its incomplete survey after a restart.
    path = scratch / "inventory.sqlite"
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError("binding-missing")
    path.unlink(missing_ok=True)
    try:
        with closing(sqlite3.connect(path)) as db:
            db.execute("PRAGMA journal_mode=OFF")
            db.execute("PRAGMA temp_store=FILE")
            allowance = scratch_limit(16 * 1024**2)
            limit_pages(db, "main", allowance)
            db.execute("""CREATE TABLE inventory(side TEXT,path BLOB,parent BLOB,kind TEXT,
                       size INTEGER,sha TEXT,PRIMARY KEY(side,path)) WITHOUT ROWID""")
            db.execute("CREATE INDEX children ON inventory(side,parent)")
            yield db
    finally:
        path.unlink(missing_ok=True)


def open_owned(db, state, binding, replace_json):
    """Publish the v2 marker only after the imported index is durable."""
    index = state / "owned.sqlite"
    for filename in (index, state / "checkpoint.json"):
        if filename.is_symlink() or (filename.exists() and not stat.S_ISREG(filename.stat().st_mode)):
            raise ValueError("binding-missing")
    checkpoint = state / "checkpoint.json"
    marker = {"version": 2, "index": "owned.sqlite"}
    with checkpoint.open(encoding="utf-8") as stream:
        tiny = stream.read(256)
        try:
            parsed = json.loads(tiny) if not stream.read(1) else None
        except ValueError:
            parsed = None
        legacy = parsed != marker
        if not legacy and not index.is_file():
            raise ValueError("binding-missing")
        # The main survey is disposable. Its attached ownership database survives restarts
        # and must journal each mutation independently.
        db.execute("ATTACH DATABASE ? AS saved", (str(index),))
        db.execute("PRAGMA saved.journal_mode=DELETE")
        db.execute("PRAGMA saved.synchronous=FULL")
        limit_pages(db, "saved", scratch_limit(16 * 1024**2))
        signature = json.dumps(binding, sort_keys=True, separators=(",", ":"))
        if legacy:
            stream.seek(0)
            # The old marker remains authoritative until the first v2 mutation.
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS saved.owned " + SCHEMA)
                db.execute("CREATE TABLE IF NOT EXISTS saved.binding(signature TEXT NOT NULL)")
                prior = db.execute("SELECT signature FROM saved.binding LIMIT 1").fetchone()
                if prior and prior != (signature,):
                    raise ValueError("binding-mismatch")
                db.execute("DELETE FROM saved.owned")
                migrate(stream, db)
                if not prior:
                    db.execute("INSERT INTO saved.binding VALUES(?)", (signature,))
            replace_json(checkpoint, marker)
        if db.execute("SELECT signature FROM saved.binding LIMIT 2").fetchall() != [(signature,)]:
            raise ValueError("binding-mismatch")
