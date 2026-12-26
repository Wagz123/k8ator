"""Read an SMB share over a new signed, encrypted session without mutating it."""

import hashlib
import json
import sqlite3
import struct
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path

from .scan_walk import scratch_limit
from .smb_mount_index import limit_pages

from .smb_file_security import MASK, parse_base
from .smb_native import ATTRIBUTE, LABEL, SCOPE, SE_SACL_PRESENT, encode_acl, encode_descriptor, encode_sid
from .smb_pair import ACCESS_SYSTEM_SECURITY, READ_CONTROL
from .smb_streams import MAX_CHUNK, READ, leaf, query, read_at, require, session


@contextmanager
def opened(endpoint, path, directory, access=READ):
    from smbprotocol.open import CreateDisposition

    client, share = endpoint
    fd = client._open(
        share, path, access, directory=directory, disposition=CreateDisposition.FILE_OPEN, reparse=True
    )
    try:
        yield fd
    finally:
        fd.close()


def children(directory):
    """Stream one SMB directory page at a time, preserving the server cursor."""
    from smbprotocol.exceptions import NoMoreFiles, NoSuchFile
    from smbprotocol.file_info import FileInformationClass

    while True:
        try:
            page = directory.query_directory("*", FileInformationClass.FILE_ID_BOTH_DIRECTORY_INFORMATION)
        except (NoMoreFiles, NoSuchFile):
            break
        require(page, "SMB directory enumeration returned an empty continuation")
        for item in page:
            name = item["file_name"].get_value().decode("utf-16-le")
            if name in (".", ".."):
                continue
            leaf(name)
            yield name, item["file_attributes"].get_value()


def reject_local_sids(raw, domains):
    for sid in domains:
        # A local account SID has the domain subauthorities followed by one RID.
        domain = bytearray(encode_sid(sid))
        domain[1] += 1
        require(bytes(domain) not in raw, "Server-local SID is not portable between SMB servers")


# A query for a single extended family can return no matching entries in
# two wire forms. Only these exact empty replies are interchangeable. Never
# normalize the full descriptor, including its DACL and SACL presence bits.
_NO_FILTERED_ACES = encode_descriptor(0, None, None, None, None)
_EMPTY_FILTERED_ACL = encode_descriptor(SE_SACL_PRESENT, None, None, None, encode_acl([]))


def count_inheritance_gaps(descriptor, counts):
    """Report missing object/container inheritance without guessing effective access."""
    audits = (descriptor["sacl"] or {}).get("aces", ())
    if any(ace["flags"] & 3 for ace in audits):
        counts["directoriesWithAuditInheritance"] = counts.get("directoriesWithAuditInheritance", 0) + 1
    aces = (descriptor["dacl"] or {}).get("aces", ()) if descriptor["dacl_present"] else ()
    for flag, name in ((1, "directoriesWithoutFileInheritance"), (2, "directoriesWithoutFolderInheritance")):
        if not any(ace["flags"] & flag for ace in aces):
            counts[name] = counts.get(name, 0) + 1


def security(endpoint, path, directory, local_domains, *, portable=False, counts=None):
    client, share = endpoint
    access = READ_CONTROL | ACCESS_SYSTEM_SECURITY
    row = client.query(share, path, MASK, access, directory=directory)
    require(row["kind"] == "verified", "Could not read owner, group, DACL and SACL: " + row["ntstatus"])
    raw = row["raw"]
    reject_local_sids(raw, local_domains)
    require(len(raw) >= 20 and raw[0] == 1, "Incomplete self-relative security descriptor")
    control, owner, group, sacl, dacl = struct.unpack_from("<HIIII", raw, 2)
    require(control & 0x8000 and owner and group, "Missing owner, group or self-relative descriptor")
    require(
        all(not offset or 20 <= offset < len(raw) for offset in (owner, group, sacl, dacl)),
        "Invalid security descriptor offsets",
    )
    if portable:
        # Preflight all objects before creating anything on the target.
        descriptor = parse_base(raw)
        if directory and counts is not None:
            count_inheritance_gaps(descriptor, counts)
    # Compare the actual ordered bytes, including provider-specific padding.
    evidence = {"baseSha256": hashlib.sha256(raw).hexdigest()}
    for name, mask in (("label", LABEL), ("attribute", ATTRIBUTE), ("scope", SCOPE)):
        response = client.query(share, path, mask, access, directory=directory)
        require(
            response["kind"] == "verified" and len(response["raw"]) >= 20,
            "Unverified extended security field " + name + ": " + response["ntstatus"],
        )
        filtered = response["raw"]
        reject_local_sids(filtered, local_domains)
        if portable and filtered == _EMPTY_FILTERED_ACL:
            filtered = _NO_FILTERED_ACES
        evidence[name] = hashlib.sha256(filtered).hexdigest()
    return evidence


def hash_stream(fd, size):
    digest = hashlib.sha256()
    offset = 0
    while offset < size:
        data = read_at(fd, offset, min(MAX_CHUNK, size - offset))
        require(0 < len(data) <= size - offset, "SMB stream ended before its declared size")
        digest.update(data)
        offset += len(data)
    require(not read_at(fd, size, 1), "SMB stream grew during verification")
    return [size, digest.hexdigest()]


@contextmanager
def survey_index():
    # The index is transient. An interrupted or full index never supplies a receipt.
    with tempfile.TemporaryDirectory(prefix="k8ator-smb-survey-") as directory:
        with closing(sqlite3.connect(Path(directory) / "survey.db")) as db:
            db.execute("PRAGMA journal_mode=OFF")
            limit_pages(db, "main", scratch_limit(128 * 1024**2))
            db.execute("CREATE TABLE pending(key BLOB PRIMARY KEY, directory INTEGER NOT NULL) WITHOUT ROWID")
            db.execute("CREATE TABLE links(id TEXT PRIMARY KEY, first TEXT, seen INTEGER, total INTEGER) WITHOUT ROWID")
            try:
                yield db
            except sqlite3.OperationalError as error:
                if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
                    raise ValueError("Insufficient scratch space for the complete SMB survey") from error
                raise


def add_children(db, parent_key, entries):
    for name, flags in entries:
        require(not flags & 0x400, "A reparse point requires native link-policy qualification")
        key = (parent_key + b"\0" if parent_key else b"") + leaf(name).encode()
        try:
            db.execute("INSERT INTO pending VALUES(?, ?)", (key, bool(flags & 0x10)))
        except sqlite3.IntegrityError as error:
            raise ValueError("Repeated entry during SMB enumeration") from error


def visit_pending(db):
    """Yield a deterministic traversal as callers insert children between iterations."""
    db.execute("INSERT INTO pending VALUES(?, 1)", (b"",))
    while True:
        row = db.execute("SELECT key, directory FROM pending ORDER BY key LIMIT 1").fetchone()
        if row is None:
            return
        key, directory = row
        db.execute("DELETE FROM pending WHERE key=?", (key,))
        yield key, "\\".join(part.decode() for part in key.split(b"\0")), bool(directory)


def link_family(db, inode, path, total):
    """Use the first path as the link family ID so it compares across servers."""
    identity = str(inode)
    previous = db.execute("SELECT first, seen, total FROM links WHERE id=?", (identity,)).fetchone()
    if not previous:
        db.execute("INSERT INTO links VALUES(?, ?, 1, ?)", (identity, path, total))
        return path
    first, seen, expected = previous
    require(expected == total and seen < total, "SMB link count changed")
    db.execute("UPDATE links SET seen=seen+1 WHERE id=?", (identity,))
    return first


def _seed_directory_creation(before, after):
    """Accept only the observed read-side effect, before issuing a receipt."""
    created, accessed, written = before[:3]
    new_created, new_access = after[:2]
    # Some servers synthesize creation from the earlier access/write time.
    # Listing moves access forward. Never round, guess or drop a timestamp.
    access_advanced = created == accessed < written and new_created == written and new_access >= written
    require(before[2:] == after[2:] and (new_created == created or access_advanced),
            "SMB staging directory changed during enumeration")
    return new_created


def scan(credentials, local_domains, *, portable=False, record=None, seed_dirs=False, capture_seed=False):
    require(not capture_seed or (portable and seed_dirs), "Only staging can capture an SMB seed")
    from smbprotocol.file_info import (
        FileBasicInformation,
        FileInternalInformation,
        FileStandardInformation,
        FileStreamInformation,
    )

    digest = hashlib.sha256()
    counts = {"files": 0, "directories": 0, "streams": 0, "bytes": 0}
    with survey_index() as db, session(credentials) as endpoint:
        for key, path, directory in visit_pending(db):
            with opened(endpoint, path, directory, READ | 8 if portable else READ) as fd:
                basic = query(fd, FileBasicInformation, raw=True)
                before = struct.unpack_from("<QQQQI", basic)
                created, accessed, written, _, attrs = before
                require(
                    not attrs & 0x400, "A reparse point requires native target and link-policy qualification"
                )
                standard = query(fd, FileStandardInformation)
                require(
                    bool(standard["directory"].get_value()) == directory
                    and not standard["delete_pending"].get_value(),
                    "SMB entry type or deletion state changed",
                )
                # The survey can describe more than the portable writer can reproduce.
                # Reject unsupported metadata here so staging can preflight the entire
                # share.
                if portable:
                    from smbprotocol.file_info import FileEaInformation
                    from .smb_streams import ATTRIBUTES
                    require(query(fd, FileEaInformation)["ea_size"].get_value() == 0,
                            "SMB extended attributes require native replication")
                    require(not attrs & ~(ATTRIBUTES | (0x10 if directory else 0))
                            and (directory or standard["number_of_links"].get_value() == 1),
                            "Unsupported SMB attributes or multiple hard links")
                item = {
                    "path": path,
                    "directory": directory,
                    "attributes": attrs,
                    "created": created,
                    "written": written,
                    "security": security(endpoint, path, directory, [] if seed_dirs and directory else local_domains,
                                         portable=portable, counts=counts),
                    "streams": {},
                }
                if directory:
                    counts["directories"] += 1
                    add_children(db, key, children(fd))
                    if capture_seed and created == accessed < written:
                        # Requery the same handle only for a potentially synthetic
                        # directory time. All subsequent verifiers use the first read.
                        info = query(fd, FileBasicInformation, raw=True)
                        item["created"] = _seed_directory_creation(before, struct.unpack_from("<QQQQI", info))
                else:
                    counts["files"] += 1
                    nlinks = standard["number_of_links"].get_value()
                    require(nlinks >= 1, "Invalid file link count")
                    if nlinks > 1:
                        ino = query(fd, FileInternalInformation)["index_number"].get_value()
                        item["linkFamily"] = link_family(db, ino, path, nlinks)
                for stream in query(fd, FileStreamInformation):
                    name = stream["stream_name"].get_value()
                    size = stream["stream_size"].get_value()
                    if portable:
                        require(not directory, "Directory streams require native replication")
                    require(name not in item["streams"], "Duplicate stream")
                    if name == "::$DATA":
                        require(
                            not directory and size == standard["end_of_file"].get_value(),
                            "Invalid default stream",
                        )
                        value = hash_stream(fd, size)
                    else:
                        require(
                            name.startswith(":") and name.endswith(":$DATA") and leaf(name[1:-6]),
                            "Unsupported stream type",
                        )
                        with opened(endpoint, path + name[:-6], False) as ads:
                            value = hash_stream(ads, size)
                    item["streams"][name] = value
                    counts["streams"] += 1
                    counts["bytes"] += size
                require(directory or "::$DATA" in item["streams"], "File lacks default stream")
                # Feed the same canonical record to the tree digest and the per-entry
                # index. Sorting also removes any dependency on stream enumeration order.
                encoded = json.dumps(item, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
                digest.update(encoded + b"\n")
                if record is not None:
                    record(key, path, directory, encoded)
        require(not db.execute("SELECT 1 FROM links WHERE seen != total LIMIT 1").fetchone(),
                "Hard link leaves the selected share")
    return {**counts, "sha256": digest.hexdigest()}


def application_read(credentials, path):
    parts = path.replace("\\", "/").split("/")
    for part in parts:
        leaf(part)
    from smbprotocol.file_info import FileStandardInformation

    with session(credentials) as endpoint, opened(endpoint, "\\".join(parts), False) as fd:
        size = query(fd, FileStandardInformation)["end_of_file"].get_value()
        return hash_stream(fd, size)
