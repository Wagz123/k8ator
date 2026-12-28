"""Kubernetes request pressure can only restrict admissions inside existing ceilings."""
import io
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from urllib.error import HTTPError

from k8ator import block_cutover as bc, control_pressure as cp, copy_control
from test_swap_replay import world


class Feedback(unittest.TestCase):
    def setUp(self):
        self.t = 0
        self.signal = cp.Pressure(lambda: self.t)
        self.engine = SimpleNamespace(pressure=self.signal, plan={"parallelCopies": "auto"})
        self.stats = {}

    def limit(self, n):
        return self.signal.constrain(n, self.stats, "copy")

    def test_separate_busy_but_healthy_reads_from_sustained_pressure(self):
        for latency in (.15, .3):
            for _ in range(4):
                for _ in range(20):
                    self.signal.observe(.005, 200)
                self.signal.observe(latency, 200)
            self.assertEqual(self.limit(8), (8, False) if latency == .15 else (4, True))

    def test_failures_never_dilute_latency_signal(self):
        for _ in range(4):
            for _ in range(20):
                self.signal.observe(.005, 404)
            self.signal.observe(.15, 200)
        self.assertEqual(self.limit(8), (4, True))

    def test_only_an_isolated_moderate_burst_can_leave_serial_control_early(self):
        for latency, code, repeat in [(.15, 200, False), (.15, 200, True), (.3, 200, False),
                                      (.01, 429, False), (.01, 503, False)]:
            p = cp.Pressure(lambda: self.t)
            s = {}
            for _ in range(4):
                p.observe(latency, code)
            self.assertEqual(p.constrain(8, s, "switch"), (4, True))
            if repeat:
                p.observe(.16, 200)
            self.t += 5
            for _ in range(127):
                p.observe(.01, 200)
            self.assertEqual(p.constrain(4, s, "switch"), (4, True))
            p.observe(.01, 200)
            quick = latency == .15 and code == 200 and not repeat
            self.assertEqual(p.constrain(4, s, "switch"), (4, not quick))
            if quick:
                self.assertEqual(s['switchPressure']['cuts'], 1)
            self.t += 10
            self.assertEqual(p.constrain(4, s, "switch"), (4, False))

    def test_ignore_scattered_latency_and_require_recent_successes(self):
        for n in range(10):
            self.t = n * 2
            self.signal.observe(.2, 200)
            self.assertEqual(self.limit(8), (8, False))
        for _ in range(4):
            self.signal.observe(.12, 200)
        self.assertEqual(self.limit(8), (4, True))
        self.t += 11
        for _ in range(7):
            self.signal.observe(.003, 200)
        self.assertEqual(self.limit(4), (4, True))
        self.signal.observe(.003, 200)
        self.assertEqual(self.limit(4), (4, False))
        self.assertEqual(self.stats["copyPressure"], dict(cuts=1, low=4, cause="latency", holding=False))

    def test_no_repeat_penalty_without_new_evidence_or_below_one(self):
        self.signal.observe(1.1, 200)
        self.assertEqual(self.limit(7), (3, True))
        for _ in range(15):
            self.signal.observe(.002, 429)
            self.assertEqual(self.limit(3), (3, True))
        self.t += 5
        self.assertEqual(self.limit(3), (3, True))
        self.signal.observe(.002, 503)
        self.assertEqual(self.limit(3), (1, True))
        self.t += 5
        self.signal.observe(.002, 504)
        self.assertEqual(self.limit(1), (1, True))
        self.assertEqual(self.stats["copyPressure"]["cuts"], 2)

    def test_previous_writer_hold_and_new_pass(self):
        journal = dict(members={})
        stats = copy_control.start(journal, 6)
        self.signal.observe(.01, 429)
        self.signal.constrain(2, stats, "copy")
        self.assertEqual(cp.Pressure().constrain(2, stats, "copy"), (1, True))
        report = copy_control.display(journal)["copyPressure"]
        self.assertEqual(report["reason"], cp.REASONS["throttled"])
        stats.update(switchPressure=dict(cause="secret", low=1, cuts=1), switchLimit=1)
        self.assertNotIn("switchPressure", copy_control.display(journal))
        journal["passGeneration"] = 3
        copy_control.start(journal, 6)
        self.assertFalse(set(stats) & {"copyPressure", "switchPressure", "switchLimit"})

    def send(self, method, path, status, after="1"):
        self.open = Mock(side_effect=[HTTPError("test", status, "", {"Retry-After":after}, io.BytesIO(b"{}")),
                                      io.BytesIO(b'{"ok": true}')])
        api = bc.Api("https://kubernetes.default.svc", self.open)
        @cp.monitor
        def request(engine):
            return api.request(method, path)
        return request(self.engine)

    @patch.object(cp, "sleep")
    def test_bounded_get_retry_propagates_pressure_and_clears_context(self, pause):
        for code in (429, 503, 504):
            self.t += 5
            self.assertTrue(self.send("GET", "/api/v1/nodes/n", code, "2")["ok"])
            self.assertEqual(self.open.call_count, 2)
            pause.assert_called_with(2)
            self.assertEqual(self.limit(4), (2, True))
        self.assertIsNone(cp._current.get())

    @patch.object(cp, "sleep")
    def test_no_mutation_retry_no_permission_fallback_no_log_or_serial_sampling(self, pause):
        for method, code in [("PUT", 429), ("PATCH", 503), ("POST", 504), ("DELETE", 429),
                             ("GET", 403), ("GET", 404), ("GET", 409)]:
            with self.assertRaises(bc.ApiStatusError) as caught:
                self.send(method, "/api/v1/pods", code)
            self.assertEqual(caught.exception.http_code, code)
            self.assertEqual(self.open.call_count, 1)
            self.assertIsNone(cp._current.get())
        for after in ("30", "invalid"):
            with self.assertRaises(bc.ApiStatusError):
                self.send("GET", "/api/v1/pods", 429, after)
        self.engine.pressure = cp.Pressure()
        with self.assertRaises(bc.ApiStatusError):
            self.send("GET", "/api/v1/pods/helper/log?tailLines=4", 503)
        self.engine.plan["parallelCopies"] = 1
        with self.assertRaises(bc.ApiStatusError):
            self.send("GET", "/api/v1/pods", 429)
        self.assertEqual(self.engine.pressure.constrain(6, {}, "copy"), (6, False))
        pause.assert_not_called()

    @patch("k8ator.control_pressure.sleep")
    def test_slow_bulk_reader_spaces_next_batch_without_replaying_reads(self, pause):
        self.engine.journal = {}
        self.engine.plan.update(fidelity="posix", runVolumeInventory=True, members=[{}]*16)
        samples, calls = [], []

        def wait(seconds):
            self.t += seconds
            # No pressure lock is held. Unrelated foreground decisions
            # can still run while a reader is voluntarily paused.
            self.assertFalse(self.signal.holding())
        pause.side_effect = wait

        @cp.tracked
        def request(self_, method, path, body=None):
            calls.append(path)
            self.t += .11 if path == "slow" else .01

        @cp.monitor
        def run(engine):
            read = cp.bounded_reader(lambda key: request(None, "GET", key))
            read("slow")
            samples.append(self.signal.reader_delay())
            read("next")
            read("last")

        run(self.engine)
        self.assertEqual(calls, ["slow", "next", "last"])
        pause.assert_called_once()
        self.assertAlmostEqual(samples[0], .1)
        self.assertAlmostEqual(pause.call_args.args[0], .1)
        self.assertEqual(len(self.signal.slow), 1)
        self.assertEqual(self.signal.successes, 2)
        self.assertEqual(self.signal.reader_delay(), 0)

    @patch("k8ator.control_pressure.sleep")
    def test_pacing_preserves_backoff_and_excludes_unapproved_inventory(self, pause):
        self.engine.plan.update(fidelity="posix", members=[{}]*16)
        @cp.monitor
        def burst(engine):
            reader = cp.bounded_reader(lambda _: self.signal.observe(.11, 200))
            for i in range(4):
                reader(i)
        burst(self.engine)
        pause.assert_not_called()
        self.assertEqual(self.limit(8), (4, True))
        self.engine.plan["runVolumeInventory"] = True
        self.t += 5
        burst(self.engine)
        self.assertEqual(pause.call_count, 3)
        self.assertEqual(self.limit(4), (2, True))
        self.signal.observe(.01, 429)
        self.assertEqual(self.signal.reason, "throttled")

    def test_concurrent_bulk_successes_preserve_all_samples_but_one_burst(self):
        from k8ator import coordinator_timing as timing
        import threading
        api = bc.Api("", bc.ClusterRequests(None, None))
        self.addCleanup(api.close)
        self.engine.journal = {}
        self.engine.plan.update(fidelity="posix", runVolumeInventory=True, members=[{}]*16)
        crossing = threading.Barrier(3, action=lambda: setattr(self, "t", self.t + .12))

        @cp.tracked
        def request(self_, method, path, body=None):
            crossing.wait(3)
            return path

        @timing.session
        @cp.monitor
        def run(engine):
            for turn in range(4):
                self.t += .3
                self.assertEqual(api._read_batch(lambda p: request(None, "GET", p), "abc"), list("abc"))
                self.assertEqual(self.limit(8), (8, False) if turn < 3 else (4, True))
            timing.snapshot(engine.journal)
        run(self.engine)
        sampled = timing.records(self.engine.journal)
        self.assertEqual(sampled["slowParallel"][0], 12)
        self.assertEqual(sampled["overlapRead"][0], 8)
        self.assertFalse(cp._parallel.get())

    def test_separate_attempts_and_hard_signals_never_share_an_outlier(self):
        for scenario in ("unrelated", "late-report", "severe", "consecutive", "error"):
            with self.subTest(scenario=scenario):
                pressure = cp.Pressure(lambda: 3)
                wave = cp._ReadWave()
                for i in range(4):
                    start = {"consecutive":i*.2, "late-report":2-i*.2}.get(scenario, 1)
                    pressure.observe(.26 if scenario=="severe" else .12,
                                     404 if scenario=="error" else 200,
                                     wave=cp._ReadWave() if scenario=="unrelated" else wave,
                                     started=start)
                self.assertEqual(pressure.constrain(8, {}, "copy"), (4, True))
        for elapsed, status in [(1,200), (.01,429), (.01,408), (.01,503), (.01,504)]:
            pressure = cp.Pressure(lambda: 3)
            wave = cp._ReadWave()
            pressure.observe(.12, 200, wave=wave, started=1.)
            pressure.observe(elapsed, status, wave=wave, started=1.01)
            self.assertEqual(pressure.constrain(8, {}, "switch"), (4, True))

    def test_successful_mutations_and_unapproved_batches_count_individually(self):
        for authorized, method in [(True,"PATCH"),(False,"GET")]:
            self.engine.pressure = cp.Pressure(lambda: 20.)
            self.engine.plan.update(fidelity="posix", runVolumeInventory=authorized, members=[{}]*16)
            @cp.monitor
            def run(engine):
                engine.pressure.clock = lambda: self.t
                @cp.tracked
                def request(self_, verb, path, body=None):
                    self.t += .11
                # Identical elapsed intervals, all distinct calls. Without
                # bulk GET eligibility every response still counts.
                reader = cp.bounded_reader(lambda n: request(None, method, str(n)))
                for i in range(4):
                    self.t = 20.
                    reader(i)
                self.assertTrue(engine.pressure.holding())
            run(self.engine)

    def test_bulk_inventory_bounds_outstanding_reads_and_joins_failures(self):
        import threading
        from k8ator import coordinator_timing as timing
        api = bc.Api("", bc.ClusterRequests(None, None))
        self.addCleanup(api.close)
        self.engine.journal = {}
        self.engine.plan.update(fidelity="posix", runVolumeInventory=True, members=[{}]*16)
        workers = set()
        lock = threading.Lock()
        active = peak = 0
        first_wave = threading.Event()

        def read(i):
            nonlocal active, peak
            with lock:
                workers.add(i)
                active += 1
                peak = max(peak, active)
                if active == 3:
                    first_wave.set()
            try:
                self.assertTrue(first_wave.wait(2))
                if i == 3:
                    raise OSError("retry elsewhere")
                return i
            finally:
                with lock:
                    active -= 1

        @timing.session
        @cp.monitor
        def group(engine):
            with self.assertRaises(OSError):
                api._read_batch(read, range(8), width=8)
            self.assertEqual(active, 0)
            self.assertEqual(workers, set(range(8)))
            self.assertEqual(api._read_batch(read, [9], width=1), [9])
            timing.snapshot(engine.journal)
        group(self.engine)
        self.assertEqual(peak, 3)
        self.assertEqual(active, 0)
        self.assertEqual(timing.records(self.engine.journal)["limitedRead"][0], 9)
        self.assertIsNone(cp._gate.get())
        self.assertFalse(cp._parallel.get())

    def test_no_new_inventory_gate_outside_bulk_filesystem_pass(self):
        @cp.monitor
        def check(engine):
            self.assertIsNone(cp._gate.get())
        for options in (dict(runVolumeInventory=False), dict(fidelity="block"),
                        dict(parallelCopies=1), dict(members=[{}])):
            self.engine.plan = dict(fidelity="posix", runVolumeInventory=True,
                                    parallelCopies="auto", members=[{}]*16)
            self.engine.plan.update(options)
            check(self.engine)

    def test_slow_read_telemetry_preserves_pressure_and_omits_identifiers(self):
        from k8ator import coordinator_timing as timing
        self.engine.journal = {}
        @cp.tracked
        def call(_, method, path, body):
            self.t += .16
        @timing.session
        @cp.monitor
        def check(engine):
            read = cp.bounded_reader(lambda i: call(None, "GET", "/private/volume"))
            for i in range(4):
                read(i)
            self.assertEqual(self.limit(8), (4, True))
            call(None, "GET", "/private/other")
            call(None, "PUT", "/private/changed")
            timing.snapshot(engine.journal)
        check(self.engine)
        rows = timing.records(self.engine.journal)
        self.assertEqual(rows["slowParallel"][0], 4)
        self.assertEqual(rows["slowDirect"][0], 1)
        self.assertEqual(rows["slowMutation"][0], 1)
        self.assertNotIn("private", str(rows))

    def test_reader_threads_report_to_same_coordinator(self):
        class Readers(bc.ClusterRequests):
            def __call__(inner, req):
                self.t += .15
                return io.BytesIO(b"{}")
        api = bc.Api("https://kubernetes.default.svc", Readers(None, None))
        @cp.monitor
        def read(engine):
            return api.read_batch(["/api/v1/pods/%s"%n for n in range(4)])
        try:
            self.assertEqual(read(self.engine), [{}]*4)
            self.assertEqual(self.limit(8), (4, True))
        finally:
            api.close()

    def test_copy_during_fill_does_not_start_next_helper(self):
        _, engine, _ = world("copied")
        engine.plan["parallelCopies"] = 4
        engine.pressure = self.signal
        engine.now = lambda: self.t
        engine.journal["members"] = {s: {} for s in "abc"}
        history = []
        def steps(name):
            history.append("+" + name)
            if name == "a":
                self.signal.observe(.002, 429)
            yield
            history.append("-" + name)
        engine.copy_steps = steps
        engine._copy_pass(checked=True)
        self.assertEqual(history, ["+a", "-a", "+b", "-b", "+c", "-c"])
        self.assertEqual(engine.journal["transferStats"]["limit"], 1)

    def test_switch_shrinks_before_release_then_grows_after_confirmations(self):
        for setting in ("auto", 4):
            _, engine, _ = world("copied")
            engine.plan.update(parallelCopies=setting, members=[{"expected":True}]*18)
            engine._binding_ceiling = 4
            engine.pressure = cp.Pressure(lambda: self.t)
            engine.journal["members"] = {s: {"step":"copied"} for s in "abcdefghijklmnopqr"}
            active, started, done = set(), [], []
            def steps(name, *, overlap, prepared, combine_create):
                self.assertFalse(prepared or combine_create)
                active.add(name)
                started.append((name, len(active)))
                if name == "a":
                    engine.pressure.observe(.001, 429)
                yield
                done.append(name)
                active.remove(name)
                if name == "d":
                    self.t += 11
                for _ in range(8):
                    engine.pressure.observe(.01, 200)
            engine._swap_steps = steps
            engine._switch_bindings()
            self.assertEqual(started[1][1], 1 if setting == "auto" else 2)
            self.assertEqual(sorted(done), list("abcdefghijklmnopqr"))
            self.assertEqual(max(n for _, n in started), 4)
            state = engine.journal["transferStats"]
            self.assertFalse(state["switchPressure"]["holding"])
            self.assertEqual(state["switchLimit"], 4)
