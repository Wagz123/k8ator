"""Per-coordinator admission feedback from existing Kubernetes API traffic."""
from collections import deque
from contextvars import ContextVar
from functools import wraps
from threading import BoundedSemaphore, Lock
from . import coordinator_timing as timing
from time import monotonic, sleep

_current = ContextVar("coordinator_pressure", default=None)
_gate = ContextVar("inventory_read_gate", default=None)
_parallel = ContextVar("concurrent_api_read", default=False)
REASONS = {"throttled": "Kubernetes requested a slowdown", "busy": "Kubernetes temporarily unavailable",
           "latency": "Slow Kubernetes responses"}


class Pressure:
    """Readers report samples. Only the journal writer changes the admission limits."""
    def __init__(self, clock=monotonic):
        self.clock = clock
        self.lock = Lock()
        self.slow = deque(maxlen=4)
        self.severe = deque(maxlen=4)
        self.successes = 0
        self.clean = 0
        self.reason = None
        self.pending = False
        self.next_cut = self.hold_until = 0
        self.reader_resume = 0
        self.probe_after = None

    def holding(self):
        with self.lock:
            return self.reason is not None

    def reader_delay(self):
        """Return a bounded delay for the next bulk reader, outside its API timer."""
        with self.lock:
            return max(0, min(.1, self.reader_resume - self.clock()))

    # A slow response is evidence about admission capacity only. Leave request success,
    # conflict handling and retry eligibility to the API caller.
    def observe(self, elapsed, status, *, wave=None, started=None):
        with self.lock:
            now = self.clock()
            if status == 429:
                cause = "throttled"
            elif status in (503, 504, 408):
                cause = "busy"
            elif elapsed >= .1:
                # Do not immediately replace a slow bulk reader with another
                # burst. All seats share one deadline. Preserve every sample
                # and the usual cut on a sustained slowdown or API error.
                if status == 200 and _parallel.get() and _gate.get() is not None:
                    self.reader_resume = now + .1
                # Four moderate outliers among hundreds of fast requests
                # are different from four slow calls in a short burst. Only
                # fast successes dilute this signal. Keep a separate time-only
                # window for severe latency, regardless of request volume.
                # Keep every attempt in telemetry and pace the next reader.
                # Moderate successful reads already in flight together when
                # one returns are one latency observation, not independent
                # evidence that the service stayed slow. Never merge severe
                # events, errors, writes, or reads in a later batch.
                self.probe_after = None
                self.clean = 0
                if wave is not None and started is not None and elapsed < .25 and status == 200:
                    finished = started + elapsed
                    if started < wave.completed and finished > wave.started:
                        timing.overlap(elapsed)
                        return
                    if finished > wave.completed:
                        wave.started, wave.completed = started, finished
                self.slow.append((now, self.successes))
                if elapsed >= .25:
                    self.severe.append(now)
                burst = (len(self.slow) == self.slow.maxlen and now - self.slow[0][0] <= 4
                         and self.successes - self.slow[0][1] <= 28)
                severe = len(self.severe) == self.severe.maxlen and now - self.severe[0] <= 4
                if elapsed < 1 and not burst and not severe:
                    return
                cause = "latency"
            else:
                if status == 200:
                    self.successes += 1
                    self.clean = min(128, self.clean + 1)
                elif status != 404:
                    self.probe_after = None
                return
            # Overlapping readers can all observe one moderate outlier.
            # Still cut immediately. Only a first, moderate burst followed
            # by sustained healthy traffic can shorten the serialized phase.
            # The allocator and the per-run limit still have to grow again.
            moderate = (cause == "latency" and not self.reason and not self.severe
                        and self.slow and now - self.slow[0][0] < .25)
            self.probe_after = now + 4 if moderate else None
            self.slow.clear()
            self.severe.clear()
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
                self.probe_after = None
                self.hold_until = now + 10
                self.clean = 0
                width = max(1, min(width, prior.get("low", 1)))
            if not self.reason:
                return width, False
            recovered = (self.probe_after is not None and now >= self.probe_after
                         and self.clean >= 128 and not self.pending)
            if recovered or (now >= self.hold_until and self.clean >= 8):
                self.probe_after = None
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


class _ReadWave:
    # Accessed only under the owning Pressure lock. No Kubernetes objects,
    # permits, resource versions or observations survive a reader batch.
    started = completed = float("-inf")


def bounded_reader(read):
    """Keep bulk inventory and controller reads flowing through three seats.

    A coordinator can otherwise send eight reads together, replicated by
    every competing plan. A seat is held across pagination. Waiting here
    is local queue time, never API response time. Nothing is cached.
    """
    gate = _gate.get()
    if gate is None and _current.get() is None:
        return read

    wave = _ReadWave() if gate is not None else True

    def run(item):
        token = _parallel.set(wave)
        try:
            if gate is None:
                return read(item)
            with gate:
                wait = _current.get().reader_delay()
                if wait:
                    pause(wait)
                return limited(item)
        finally:
            _parallel.reset(token)

    @timing.measure("readerPause")
    def pause(wait):
        sleep(wait)

    @timing.measure("limitedRead")
    def limited(item):
        return read(item)

    return run


def monitor(fn):
    @wraps(fn)
    def scoped(engine, *args, **kwargs):
        parallel = engine.plan.get("parallelCopies", 1) != 1
        bulk = (parallel and engine.plan.get("fidelity") == "posix"
                and engine.plan.get("runVolumeInventory") is True and len(engine.plan["members"]) >= 16)
        token = _current.set(engine.pressure if parallel else None)
        gate = _gate.set(BoundedSemaphore(3) if bulk else None)
        try:
            return fn(engine, *args, **kwargs)
        finally:
            _gate.reset(gate)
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
                elapsed = pressure.clock() - started
                pressure.observe(elapsed, code)
                timing.response(method, elapsed, code, parallel=bool(_parallel.get()))
                if attempt or method != "GET" or code not in (429, 503, 504):
                    raise
                headers = getattr(exc.__cause__, "headers", None) or {}
                delay = headers.get("Retry-After", "1").strip()
                if delay not in ("0", "1", "2"):
                    raise
                sleep(max(1, int(delay)))
            else:
                elapsed = pressure.clock() - started
                wave = _parallel.get()
                if method == "GET" and isinstance(wave, _ReadWave):
                    pressure.observe(elapsed, 200, wave=wave, started=started)
                else:
                    pressure.observe(elapsed, 200)
                timing.response(method, elapsed, 200, parallel=bool(wave))
                return result
    return send
