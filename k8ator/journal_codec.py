"""One atomic Kubernetes record per group, including large journals."""
import base64
import json
import zlib

PREFIX = "k8ator-z1:"
MAX_RAW = 16 * 1024 * 1024
MAX_WIRE = 1000 * 1024


def encode(record):
    raw = json.dumps(record, separators=(",", ":"), sort_keys=True).encode("ascii")
    if len(raw) > MAX_RAW:
        raise ValueError("Migration record exceeds the decoded size limit")
    if len(raw) <= 192 * 1024:
        return raw.decode("ascii")
    wire = PREFIX + base64.b64encode(zlib.compress(raw, 1)).decode("ascii")
    if len(wire) > MAX_WIRE:
        raise ValueError("Migration record exceeds the ConfigMap capacity")
    return wire


# Bound decompression independently of the wire size. Reading one extra byte distinguishes
# a record exactly at the decoded limit from a truncated prefix.
def decode(wire):
    if not isinstance(wire, str) or not wire.startswith(PREFIX):
        return json.loads(wire)
    if len(wire) > MAX_WIRE:
        raise ValueError("Oversized compressed migration record")
    stream = zlib.decompressobj()
    try:
        raw = stream.decompress(base64.b64decode(wire[len(PREFIX):], validate=True), MAX_RAW + 1)
    except (ValueError, zlib.error) as exc:
        raise ValueError("Invalid compressed migration record") from exc
    if len(raw) > MAX_RAW or not stream.eof or stream.unused_data or stream.unconsumed_tail:
        raise ValueError("Incomplete, trailing or oversized migration record")
    return json.loads(raw)
