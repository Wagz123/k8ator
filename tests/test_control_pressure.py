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
            def steps(name, *, overlap):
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
