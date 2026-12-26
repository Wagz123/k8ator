"""Chunked SMB warm transfer.

This never enables cutover. Payloads are not accumulated: each chunk is hashed
and released. A short read is consumed at its own offset. An early EOF or a
short write stops the stream unfinished and not promotable.
"""
from __future__ import annotations

import hashlib

from .smb_warm import (
    NT_STATUS_OK, CredentialRef, _receipt, _require_path, distinct_identities, gated_profile,
)

MAX_CHUNK = 1024 * 1024
READ_ATTEMPTS = 3
DOS_READONLY = 0x00000001
DOS_HIDDEN = 0x00000002
DOS_ARCHIVE = 0x00000020
DOS_NORMAL = 0x00000080
DOS_MASK = DOS_READONLY | DOS_HIDDEN | DOS_ARCHIVE


class StreamRefused(Exception):
    """Destination rejected this stream. Completion stays blocked."""


def chunk_size(value) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > MAX_CHUNK:
        raise ValueError("chunk_size must be an integer from 1 to 1048576")
    return value


def _counters(outcome, offset, digest, chunks, read_n, write_n, short_reads, max_buffer, finished, reason=None):
    body = {
        "outcome": outcome,
        "finished": finished,
        "offset": offset,
        "sha256": digest.hexdigest() if digest is not None else None,
        "chunks": chunks,
        "bytes_read": read_n,
        "bytes_written": write_n,
        "short_reads": short_reads,
        "max_buffer": max_buffer,
        "promotable": False,
        "cutoverEligible": False,
    }
    if reason:
        body["reason"] = reason
    return body


def transfer_stream(read_at, write_at, finish, abort, size, chunk, fail_after_chunks=None):
    """Copy one stream. finish runs only after every source byte is written."""
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ValueError("stream size must be a non-negative integer")
    digest = hashlib.sha256()
    offset = 0
    chunks = 0
    read_n = 0
    write_n = 0
    short_reads = 0
    max_buffer = 0
    try:
        while offset < size:
            if fail_after_chunks is not None and chunks >= fail_after_chunks:
                abort()
                return _counters("interrupted", offset, digest, chunks, read_n, write_n, short_reads, max_buffer, False, "stopped before finish")
            want = min(chunk, size - offset)
            got = read_at(offset, want)
            if not isinstance(got, (bytes, bytearray)):
                abort()
                return _counters("incomplete", offset, digest, chunks, read_n, write_n, short_reads, max_buffer, False, "read was not bytes")
            got = bytes(got)
            if len(got) > want:
                abort()
                return _counters("incomplete", offset, digest, chunks, read_n, write_n, short_reads, max_buffer, False, "read longer than requested")
            if len(got) == 0:
                empty_tries = 1
                while empty_tries < READ_ATTEMPTS:
                    got = read_at(offset, want)
                    empty_tries += 1
                    if not isinstance(got, (bytes, bytearray)):
                        break
                    got = bytes(got)
                    if len(got) > want:
                        break
                    if len(got) != 0:
                        break
                if not isinstance(got, (bytes, bytearray)):
                    abort()
                    return _counters("incomplete", offset, digest, chunks, read_n, write_n, short_reads, max_buffer, False, "read was not bytes")
                got = bytes(got)
                if len(got) > want:
                    abort()
                    return _counters("incomplete", offset, digest, chunks, read_n, write_n, short_reads, max_buffer, False, "read longer than requested")
                if len(got) == 0:
                    abort()
                    return _counters("incomplete", offset, digest, chunks, read_n, write_n, short_reads, max_buffer, False, "early-eof")
            if len(got) < want:
                short_reads += 1
            max_buffer = max(max_buffer, len(got))
            # This digest covers bytes read. If the destination accepts only a prefix,
            # report the short write separately and never use the digest as a finished
            # receipt.
            digest.update(got)
            read_n += len(got)
            written = write_at(offset, got)
            if isinstance(written, bool) or not isinstance(written, int) or written < 0 or written > len(got):
                abort()
                return _counters("incomplete", offset, digest, chunks, read_n, write_n, short_reads, max_buffer, False, "write result was not a byte count")
            write_n += written
            if written < len(got):
                abort()
                return _counters("incomplete", offset + written, digest, chunks, read_n, write_n, short_reads, max_buffer, False, "short-write")
            offset += len(got)
            chunks += 1
        # Even an empty stream needs a successful finish. The caller may have created a
        # named stream whose existence must survive close.
        try:
            flushed = finish(size)
        except Exception:
            abort()
            return _counters("incomplete", offset, digest, chunks, read_n, write_n, short_reads, max_buffer, False, "flush-failed")
        if flushed is not True:
            abort()
            return _counters("incomplete", offset, digest, chunks, read_n, write_n, short_reads, max_buffer, False, "flush-rejected")
        done = _counters("copied", offset, digest, chunks, read_n, write_n, short_reads, max_buffer, True)
        done["flush"] = True
        return done
    except Exception:
        try:
            abort()
        except Exception:
            pass
        raise


def _read_window(read_at, offset, need):
    """Assemble exactly need bytes. Short fragments are not a data mismatch."""
    if need < 1:
        raise ValueError("window must be positive")
    parts = []
    got = 0
    while got < need:
        piece = read_at(offset + got, need - got)
        if not isinstance(piece, (bytes, bytearray)):
            return None, "bad-read", 0
        piece = bytes(piece)
        if len(piece) > need - got:
            return None, "long-read", len(piece)
        if len(piece) == 0:
            return None, "early-eof", got
        parts.append(piece)
        got += len(piece)
    return b"".join(parts), None, got


def _probe_eof(read_at, offset, chunk):
    """One-byte read past the verified size. Empty means end of stream."""
    piece = read_at(offset, 1)
    if not isinstance(piece, (bytes, bytearray)):
        return "bad-read"
    if len(piece) > 1:
        return "long-read"
    if len(piece) != 0:
        return "extra-tail"
    return None


def compare_chunked(read_a, read_b, size, chunk):
    """Compare two reopened streams, then require EOF at that size.

    Zero-length streams are verified only when both handles read empty at
    offset 0. Different fragment sizes are reassembled up to the chunk.
    """
    chunk = chunk_size(chunk)
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ValueError("stream size must be a non-negative integer")
    left = hashlib.sha256()
    right = hashlib.sha256()
    offset = 0
    short_reads = 0
    max_buffer = 0
    while offset < size:
        want = min(chunk, size - offset)
        a, reason_a, got_a = _read_window(read_a, offset, want)
        b, reason_b, got_b = _read_window(read_b, offset, want)
        max_buffer = max(max_buffer, got_a, got_b)
        if reason_a or reason_b:
            return {"equal": False, "reason": reason_a or reason_b, "offset": offset, "promotable": False, "max_buffer": max_buffer, "verified": False}
        if a != b:
            return {"equal": False, "reason": "differ", "offset": offset, "promotable": False, "max_buffer": max_buffer, "verified": False}
        if got_a < want or got_b < want:
            short_reads += 1
        left.update(a)
        right.update(b)
        offset += want
    for read_at in (read_a, read_b):
        reason = _probe_eof(read_at, size, chunk)
        if reason:
            return {"equal": False, "reason": reason, "offset": size, "promotable": False, "max_buffer": max_buffer, "verified": False}
    digest = left.hexdigest()
    return {
        "equal": True,
        "reason": "eof",
        "sha256": digest,
        "short_reads": short_reads,
        "max_buffer": max_buffer,
        "promotable": False,
        "verified": True,
    }


def dos_bits(value) -> int:
    """Hidden, read-only, and archive only. Other attribute bits are not this gate."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("DOS attributes must be a non-negative integer")
    return value & DOS_MASK


def _sacl_record(status, parsed):
    """An unread or unparsed ACL is never a pass, including NT_STATUS_OK."""
    if status is None:
        return {"passed": False, "ntstatus": None, "outcome": "unknown"}
    if status != NT_STATUS_OK:
        return {"passed": False, "ntstatus": status, "outcome": "failed"}
    if not parsed:
        return {"passed": False, "ntstatus": status, "outcome": "unsupported"}
    return {"passed": False, "ntstatus": status, "outcome": "unsupported"}


def bounded_copy(plan: dict, client) -> dict:
    """Seed or resync using bounded chunks. Only a verified readback counts."""
    if plan.get("mode") == "generic-copy":
        gated_profile("smb")
    if plan.get("profile") != "smb-warm":
        raise ValueError("SMB warm copy requires profile smb-warm; generic smb preservation stays gated")
    cred = CredentialRef(**plan["credential"])
    if cred.namespace != plan["endpoint"]["namespace"]:
        raise ValueError("credential namespace must match the fixture endpoint namespace")
    source, target = plan["source"], plan["target"]
    if not distinct_identities(source, target):
        raise ValueError("source and target identities are not distinct")
    if plan.get("stat") is not None:
        raise ValueError("Linux stat is not an SMB security or identity result")
    _require_path(plan["staging_prefix"], "staging root")
    _require_path(source["path"], "source")
    _require_path(target["path"], "target")
    if not str(target["path"]).startswith(str(plan["staging_prefix"]).rstrip("/") + "/"):
        raise ValueError("target path is outside the fresh staging prefix")
    size_of = chunk_size(plan["chunk_size"])
    fail_after = plan.get("fail_after_chunks")
    if fail_after is not None and (isinstance(fail_after, bool) or not isinstance(fail_after, int) or fail_after < 1):
        raise ValueError("fail_after_chunks must be a positive integer")
    endpoint = plan["endpoint"]
    public = cred.public()
    list_status, source_streams = client.list_streams(endpoint, public, source["path"])
    outcomes = []
    transfers = []
    written = []
    verified = []
    partial = list_status != NT_STATUS_OK or source_streams is None
    if partial:
        outcomes.append({"field": "streams", "outcome": "incomplete", "ntstatus": list_status})
        sacl = {"passed": False, "ntstatus": None, "outcome": "unknown"}
        receipt = _receipt(True, outcomes, sacl, {})
        receipt.update({
            "streams_written": [], "streams_verified": [], "verified_count": 0,
            "stale": [], "credential": public, "bounded": True, "transfers": [],
        })
        return receipt
    max_buffer = 0
    blocked = False
    source_dos = None
    if hasattr(client, "read_dos") and hasattr(client, "write_dos"):
        try:
            source_dos = dos_bits(client.read_dos(endpoint, public, source["path"]))
        except Exception:
            blocked = True
            outcomes.append({"field": "dos", "outcome": "refused", "reason": "dos-unreadable", "verified": False})
    for stream in source_streams:
        if blocked:
            break
        name, size = stream["name"], stream["size"]
        interrupt = fail_after if size > size_of else None
        close_read = None
        try:
            read_at, close_read = client.open_reader(endpoint, public, source["path"], name)
        except Exception:
            blocked = True
            outcomes.append({"field": "stream", "name": name, "outcome": "refused", "reason": "source-unreadable", "verified": False})
            break
        try:
            write_at, finish, abort = client.open_writer(endpoint, public, target["path"], name)
        except StreamRefused:
            close_read()
            blocked = True
            outcomes.append({"field": "stream", "name": name, "outcome": "refused", "reason": "destination-refused", "verified": False})
            break
        except Exception:
            close_read()
            raise
        try:
            result = transfer_stream(read_at, write_at, finish, abort, size, size_of, interrupt)
        finally:
            close_read()
        result["name"] = name
        result["size"] = size
        result["verified"] = False
        transfers.append(result)
        max_buffer = max(max_buffer, result["max_buffer"])
        if not result["finished"]:
            partial = True
            outcomes.append({"field": "stream", "name": name, "outcome": result["outcome"], "reason": result.get("reason"), "offset": result["offset"], "verified": False})
            continue
        written.append(name)
        close_back = close_src = None
        try:
            back_at, close_back = client.open_reader(endpoint, public, target["path"], name)
            try:
                src_at, close_src = client.open_reader(endpoint, public, source["path"], name)
            except Exception:
                close_back()
                close_back = None
                raise
            compared = compare_chunked(src_at, back_at, size, size_of)
        finally:
            if close_src is not None:
                close_src()
            if close_back is not None:
                close_back()
        max_buffer = max(max_buffer, compared.get("max_buffer") or 0)
        # Matching fresh handles alone could describe a later version. Also require the
        # digest captured during the original copy.
        if not compared.get("verified") or compared.get("sha256") != result["sha256"]:
            partial = True
            outcomes.append({"field": "stream", "name": name, "outcome": "failed", "reason": "readback", "detail": compared.get("reason"), "verified": False})
            continue
        result["verified"] = True
        verified.append(name)
        outcomes.append({"field": "stream", "name": name, "outcome": "verified", "size": size, "sha256": result["sha256"], "chunks": result["chunks"], "verified": True})
    dos_record = {"checked": False, "verified": False}
    if source_dos is not None and not blocked and len(verified) == len(source_streams):
        try:
            observed = dos_bits(client.write_dos(endpoint, public, target["path"], source_dos))
        except Exception:
            observed = None
        dos_record = {"checked": True, "source": source_dos, "destination": observed, "verified": observed == source_dos}
        if observed != source_dos:
            blocked = True
            outcomes.append({"field": "dos", "outcome": "failed", "reason": "dos-mismatch", "verified": False})
        else:
            outcomes.append({"field": "dos", "outcome": "verified", "mask": observed, "verified": True})
    if hasattr(client, "query_security"):
        sacl_status, parsed = client.query_security(endpoint, public, target["path"], "sacl")
        sacl = _sacl_record(sacl_status, parsed)
    else:
        sacl = _sacl_record(None, None)
    partial = True
    outcomes.append({"field": "sacl", "outcome": sacl["outcome"], "ntstatus": sacl.get("ntstatus"), "verified": False})
    receipt = _receipt(partial, outcomes, sacl, {})
    receipt["streams_written"] = written
    receipt["streams_verified"] = verified
    receipt["verified_count"] = len(verified)
    receipt["stale"] = []
    receipt["credential"] = public
    receipt["bounded"] = True
    receipt["chunk_size"] = size_of
    receipt["transfers"] = transfers
    receipt["max_buffer"] = max_buffer
    receipt["bytes_read"] = sum(item["bytes_read"] for item in transfers)
    receipt["bytes_written"] = sum(item["bytes_written"] for item in transfers)
    receipt["short_reads"] = sum(item["short_reads"] for item in transfers)
    receipt["pruned"] = False
    receipt["complete"] = (not blocked) and bool(source_streams) and len(verified) == len(source_streams)
    receipt["dos"] = dos_record
    receipt["cutoverEligible"] = False
    receipt["promotable"] = False
    return receipt


def verify_readonly(client, endpoint, cred, path, expected, chunk, expected_dos=None):
    """Read-only check of names, sizes, hashes, and the DOS bitmask. No writes."""
    size_of = chunk_size(chunk)
    status, listed = client.list_streams(endpoint, cred, path)
    names = None if listed is None else [item["name"] for item in listed]
    rows = []
    ok = status == NT_STATUS_OK and listed is not None
    by_name = {} if not listed else {item["name"]: item["size"] for item in listed}
    for item in expected:
        name, size, digest = item["name"], item["size"], item["sha256"]
        if name not in by_name or by_name[name] != size:
            ok = False
            rows.append({"name": name, "verified": False, "reason": "missing-or-size"})
            continue
        read_at, close = client.open_reader(endpoint, cred, path, name)
        try:
            compared = compare_chunked(read_at, read_at, size, size_of)
        finally:
            close()
        match = compared.get("verified") is True and compared.get("sha256") == digest
        ok = ok and match
        rows.append({"name": name, "size": size, "sha256": compared.get("sha256"), "verified": match, "reason": compared.get("reason")})
    dos = None
    if expected_dos is not None:
        try:
            dos = dos_bits(client.read_dos(endpoint, cred, path))
        except Exception:
            dos = None
            ok = False
        if dos != dos_bits(expected_dos):
            ok = False
    return {
        "ok": ok, "writes": 0, "list_status": status, "names": names, "streams": rows,
        "dos": dos, "expected_dos": None if expected_dos is None else dos_bits(expected_dos),
        "cutover": False,
    }
