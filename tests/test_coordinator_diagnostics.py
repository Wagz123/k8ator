"""Regression tests for read-only diagnostics and coordinated observations."""
import concurrent.futures
import copy
import json
import unittest
from contextvars import copy_context
from unittest.mock import Mock, patch

from k8ator import controller, coordinator_timing as timing, reader_diagnostics as diag
from k8ator.__main__ import get_route
from k8ator.block_cutover import Api
from k8ator.progress import group_status


class RetryStatus(unittest.TestCase):
    def setUp(self):
        self.state = dict(runId="move", namespace="lab", phase="swapping", writerPodUid="previous",
                          reopenAuthorized=False, scale={}, members={"data": dict(step="rebound",
                          sourceClaim="data", volumeMode="Block", digest="x", bytes=512)},
                          deviceCheck=dict(state="failed", stage="handoff", claim="data", reason="disk"),
                          failedWriter=dict(podUid="previous", jobUid="stable", job="task"))
        self.job = dict(metadata=dict(name="task", namespace="lab", uid="stable", labels={diag.RUN: "move"}),
                        spec=dict(parallelism=1), status=dict(active=1))
        self.pod = dict(metadata=dict(uid="replacement", namespace="lab",
                        labels={diag.RUN: "move", "batch.kubernetes.io/controller-uid": "stable"},
                        ownerReferences=[dict(kind="Job", apiVersion="batch/v1", name="task",
                                              uid="stable", controller=True)]),
                        status=dict(phase="Running", containerStatuses=[
                            dict(name="cutover", state={"running": {"startedAt": "now"}})]))
        self.page = dict(items=[self.pod])
        self.get = lambda path: self.job if "/jobs/" in path else self.page

    def report(self):
        before = copy.deepcopy(self.state)
        out = controller.timed_status(self.state, {}, self.get)
        self.assertEqual(self.state, before)
        self.assertEqual(out["status"], "Failed")
        self.assertFalse(out["cutover"])
        self.assertNotIn("failedWriter", out)
        return out["coordinatorRetry"]

    def test_active_before_and_after_adoption_does_not_authorize(self):
        self.assertEqual(self.report(), "active")
        self.state["writerPodUid"] = self.pod["metadata"]["uid"]
        self.assertEqual(self.report(), "active")
        self.state["writerPodUid"] = "unrelated"
        self.assertEqual(self.report(), "unknown")

    def test_new_or_deleting_job_and_ambiguous_snapshots(self):
        self.job["metadata"]["uid"] = "new-job"
        self.assertEqual(self.report(), "unknown")
        self.job["metadata"].update(uid="stable", deletionTimestamp="now")
        self.assertEqual(self.report(), "unknown")
        self.job["metadata"].pop("deletionTimestamp")
        self.page["items"].append(copy.deepcopy(self.pod))
        self.assertEqual(self.report(), "unknown")
        self.page["items"].pop()
        self.page["metadata"] = {"continue": "next"}
        self.assertEqual(self.report(), "unknown")

    def test_forged_labels_and_unrelated_owners(self):
        self.pod["metadata"]["ownerReferences"][0]["uid"] = "other"
        self.assertEqual(self.report(), "unknown")
        self.pod["metadata"]["ownerReferences"] = []
        self.assertEqual(self.report(), "unknown")

    def test_no_active_retry_from_old_pending_or_finished_pod(self):
        self.pod["metadata"]["uid"] = "previous"
        self.assertEqual(self.report(), "waiting")
        self.pod["metadata"]["uid"] = "replacement"
        self.pod["status"]["phase"] = "Pending"
        self.assertEqual(self.report(), "waiting")
        self.job["status"].update(conditions=[dict(type="Failed", status="True")])
        self.assertEqual(self.report(), "ended")

    def test_caller_credentials_never_fall_back_to_controller(self):
        api = Mock()
        def read(method, path, body, token):
            self.assertEqual((method, body, token), ("GET", None, "user"))
            if "/configmaps/" in path:
                return {"data": {"journal": json.dumps(self.state)}}
            return {"code": 403}
        with patch("k8ator.__main__._caller_kube", side_effect=read) as kube:
            code, result, _ = get_route("/api/group-status", local=False, current=None, state=None,
                                        query="namespace=lab&runId=move", api=api, authorization="Bearer user")
        self.assertEqual(code, 200)
        self.assertEqual(result["coordinatorRetry"], "unknown")
        self.assertEqual(kube.call_count, 2)
        api.get.assert_not_called()

    def test_history_is_bounded_allowlisted_and_advisory(self):
        self.state["deviceCheck"]["readerNode"] = "worker"
        for i in range(10):
            self.state["deviceCheck"]["readerUid"] = f"reader-{i}"
            diag.remember(self.state, "data", "failed")
        self.state["readerHistory"][0]["extra"] = "hidden"
        self.state["deviceCheck"] = dict(state="checking", stage="restart")
        history = group_status(self.state)["readerHistory"]
        self.assertEqual(len(history), 8)
        self.assertEqual(history[0]["readerUid"], "reader-2")
        self.assertNotIn("extra", history[0])
        self.assertNotIn("readerUid", group_status(self.state)["deviceCheck"])
        self.assertNotIn("coordinatorRetry", controller.timed_status(self.state, {}, self.get))

    def test_history_cannot_select_a_job_path(self):
        self.state["failedWriter"]["job"] = "../bad"
        self.get = Mock()
        self.assertEqual(self.report(), "unknown")
        self.get.assert_not_called()


class TimingTests(unittest.TestCase):
    def test_pause_replace_and_resume(self):
        engine = Mock(journal={})
        @timing.session
        def exercise(engine):
            timing.admitted()
            timing.snapshot(engine.journal)
            raise RuntimeError("interrupted")
        with patch.object(timing, "monotonic_ns", side_effect=[10, 2000010, 0, 4000000]):
            for _ in range(2):
                with self.assertRaises(RuntimeError):
                    exercise(engine)
        timing.admitted()
        self.assertEqual(timing.display(engine.journal)["queue"],
                         dict(samples=2, seconds=.006, meanMs=3.0, maxMs=4.0))

    def test_parallel_api_timings_are_scoped_and_complete(self):
        @timing.session
        def one(engine):
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                requests = [pool.submit(copy_context().run, timing.admitted) for _ in range(64)]
                for f in requests:
                    f.result()
            api = Api("https://localhost", Mock(side_effect=OSError("not available")))
            with self.assertRaises(OSError):
                api.get("/api/v1/pods")
            timing.snapshot(engine.journal)
            return timing.display(engine.journal)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            trials = list(pool.map(one, [Mock(journal={}), Mock(journal={})]))
        for stats in trials:
            self.assertEqual(stats["queue"]["samples"], 64)
            self.assertEqual(stats["api"]["samples"], 1)
        self.assertIsNone(timing._current.get())

    def test_bad_observations_never_appear_in_the_report(self):
        rows = dict(api=[True, 5, 3], inventory=[1, 0, 5], queue=[0, 0, 0], secret=[5, 5, 3])
        self.assertFalse(timing.display(dict(coordinatorTimings=rows)))
