"""Bounded, best-effort elapsed times for one coordinator. Never used for decisions."""
from contextvars import ContextVar
from functools import wraps
from threading import Lock
from time import monotonic_ns

_current = ContextVar("coordinator_timings", default=None)
KEYS = ("queue", "api", "inventory", "journal", "guard", "reserve", "bindWait",
        "release", "releaseBatch", "intentBatch", "binderWake", "create", "switch", "reserveSleep", "grantSleep", "releaseSleep", "queueSleep", "conditionalPut", "writeRequest",
        "slowParallel", "slowDirect", "slowMutation", "limitedRead", "readerPause", "busyResponse", "overlapRead")


def records(journal):
    rows = journal.get("coordinatorTimings")
    if not isinstance(rows, dict):
        return {}
    clean = {}
    for key in KEYS:
        value = rows.get(key)
        if (isinstance(value, list) and len(value) == 3
                and all(type(n) is int and 0 <= n < 2**63 for n in value)
                and value[0] > 0 and value[1] >= value[2]):
            clean[key] = value.copy()
    return clean


# Keep local timing samples out of the ownership protocol. Their clocks and sampling
# intervals may change when another coordinator takes over.
class Measurements:
    def __init__(self, journal):
        self.rows = records(journal)
        self.queued_at = monotonic_ns()
        self.lock = Lock()

    def add(self, key, start):
        self.record(key, max(0, (monotonic_ns() - start) // 1000))

    def record(self, key, elapsed):
        with self.lock:
            row = self.rows.setdefault(key, [0, 0, 0])
            row[0] += 1
            row[1] += elapsed
            row[2] = max(row[2], elapsed)


def session(fn):
    """Always reset at the end of a pass, including cancellation and writer loss."""
    @wraps(fn)
    def scoped(engine, *args, **kwargs):
        token = _current.set(Measurements(engine.journal))
        try:
            return fn(engine, *args, **kwargs)
        finally:
            _current.reset(token)
    return scoped


def measure(key):
    def wrap(fn):
        @wraps(fn)
        def measured(*args, **kwargs):
            current = _current.get()
            if current is None:
                return fn(*args, **kwargs)
            start = monotonic_ns()
            try:
                return fn(*args, **kwargs)
            finally:
                current.add(key, start)
        return measured
    return wrap


def response(method, seconds, code, *, parallel):
    """Count actual slow attempts without retaining paths, arguments or bodies."""
    current = _current.get()
    if current:
        micros = max(0, int(seconds * 1_000_000))
        if seconds >= .1:
            key = "slowMutation" if method != "GET" else ("slowParallel" if parallel else "slowDirect")
            current.record(key, micros)
        if code in (408, 429, 503, 504):
            current.record("busyResponse", micros)


def overlap(seconds):
    """Subset of slow parallel reads. Their elapsed times can overlap."""
    current = _current.get()
    if current:
        current.record("overlapRead", max(0, int(seconds * 1_000_000)))


def binder_wake():
    """Count early polls only. A notification is not a measured time saving."""
    current = _current.get()
    if current:
        current.record("binderWake", 0)


def admitted():
    current = _current.get()
    if current:
        current.add("queue", current.queued_at)


def snapshot(journal):
    current = _current.get()
    if current:
        with current.lock:
            journal["coordinatorTimings"] = {k: v.copy() for k, v in current.rows.items()}


def display(journal):
    return {key: dict(samples=n, seconds=round(total / 1e6, 3),
                      meanMs=round(total / n / 1000, 2), maxMs=round(peak / 1000, 2))
            for key, (n, total, peak) in records(journal).items()}
