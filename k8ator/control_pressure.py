"""Per-coordinator admission feedback from existing Kubernetes API traffic."""
from collections import deque
from contextvars import ContextVar
from functools import wraps
from threading import Lock
from time import monotonic, sleep

_current = ContextVar("coordinator_pressure", default=None)
REASONS = {"throttled": "Kubernetes requested a slowdown", "busy": "Kubernetes temporarily unavailable",
           "latency": "Slow Kubernetes responses"}


class Pressure:
    """Readers report samples. Only the journal writer changes the admission limits."""
    def __init__(self, clock=monotonic):
        self.clock = clock
        self.lock = Lock()
        self.slow = deque(maxlen=4)
        self.clean = 0
        self.reason = None
        self.pending = False
        self.next_cut = self.hold_until = 0

    def holding(self):
        with self.lock:
            return self.reason is not None

    # A slow response is evidence about admission capacity only. Leave request success,
    # conflict handling and retry eligibility to the API caller.
    def observe(self, elapsed, status):
        with self.lock:
            now = self.clock()
            if status == 429:
                cause = "throttled"
            elif status in (503, 504, 408):
                cause = "busy"
            elif elapsed >= .1:
                self.slow.append(now)
                self.clean = 0
                if elapsed < 1 and (len(self.slow) < self.slow.maxlen or now - self.slow[0] > 4):
                    return
                cause = "latency"
            else:
                if status == 200:
                    self.clean = min(8, self.clean + 1)
                return
            self.slow.clear()
            self.clean = 0
            self.reason = cause
            self.pending |= now >= self.next_cut
            self.hold_until = now + 10

    def constrain(self, width, stats, phase):
        """Consume a burst once. Keep the ceiling and every in-flight operation intact."""
        with self.lock:
            now = self.clock()
            key = phase + "Pressure"
            prior = stats.get(key) or {}
            if not self.reason and prior.get("holding") and prior.get("cause") in REASONS:
                # A replacement writer must earn recovery with its own fresh reads.
                self.reason = prior["cause"]
                self.hold_until = now + 10
                self.clean = 0
                width = max(1, min(width, prior.get("low", 1)))
            if not self.reason:
                return width, False
            if now >= self.hold_until and self.clean >= 8:
                self.reason = None
                self.pending = False
                if prior:
                    prior["holding"] = False
                return width, False
            if self.pending or not prior:
                self.pending = False
                self.next_cut = now + 4
                before = width
                width = max(1, width // 2)
                prior = dict(cuts=prior.get("cuts", 0) + int(width < before),
                             low=min(prior.get("low", width), width))
            stats[key] = dict(cause=self.reason, holding=True, low=prior.get("low", width),
                              cuts=prior.get("cuts", 0))
            return width, True


def monitor(fn):
    @wraps(fn)
    def scoped(engine, *args, **kwargs):
        token = _current.set(engine.pressure if engine.plan.get("parallelCopies", 1) != 1 else None)
        try:
            return fn(engine, *args, **kwargs)
        finally:
            _current.reset(token)
    return scoped


def tracked(fn):
    """Time each API attempt. Never resubmit a mutation or measure kubelet log reads."""
    @wraps(fn)
    def send(self, method, path, body=None):
        pressure = _current.get()
        if pressure is None or path.partition("?")[0].endswith("/log"):
            return fn(self, method, path, body)
        for attempt in range(2):
            started = pressure.clock()
            try:
                result = fn(self, method, path, body)
            except Exception as exc:
                code = getattr(exc, "http_code", 408 if isinstance(exc, TimeoutError) else 0)
                pressure.observe(pressure.clock() - started, code)
                if attempt or method != "GET" or code not in (429, 503, 504):
                    raise
                headers = getattr(exc.__cause__, "headers", None) or {}
                delay = headers.get("Retry-After", "1").strip()
                if delay not in ("0", "1", "2"):
                    raise
                sleep(max(1, int(delay)))
            else:
                pressure.observe(pressure.clock() - started, 200)
                return result
    return send
