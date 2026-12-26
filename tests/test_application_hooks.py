import copy
from types import SimpleNamespace
import unittest

from k8ator import application_hooks as hooks
from k8ator.block_cutover import CutoverError
from k8ator.group_cutover import run_copy_queue


class ApplicationHookTests(unittest.TestCase):
    def setUp(self):
        self.job = {"metadata": {"uid": "pinned", "resourceVersion": "3",
                                 "labels": {"k8ator.example/group-cutover-run": "run",
                                            "k8ator.example/application-hook": "flush"}},
                    "spec": {"activeDeadlineSeconds": 15, "backoffLimit": 0, "suspend": True,
                             "template": {"spec": {"restartPolicy": "Never"}}}}
        self.count = 0
        self.clock = 0
        self.status = {"succeeded": 1, "conditions": [{"type": "Complete", "status": "True"}]}
        plan = {"runId": "run", "applicationHooks": {"flush": {"name": "flush", "uid": "pinned"}}}
        self.engine = SimpleNamespace(plan=plan, journal={}, namespace="test", assert_writer=lambda: None,
                                      assert_locks=lambda: None, now=lambda: self.clock, sleep=self.advance,
                                      api=SimpleNamespace(get=lambda path: copy.deepcopy(self.job), patch=self.patch),
                                      save_journal=copy.deepcopy)

    def advance(self, seconds):
        self.clock += seconds
        self.job["status"] = self.status

    def patch(self, path, body):
        self.assertEqual(body["metadata"]["uid"], "pinned")
        self.assertEqual(body["metadata"]["resourceVersion"], "3")
        self.assertEqual(self.engine.journal["applicationHooks"]["flush"]["state"], "requested")
        self.count += 1
        self.job["metadata"]["annotations"] = body["metadata"]["annotations"]
        self.job["spec"]["suspend"] = False

    def test_replacement_writer_cannot_reuse_undrained_flush(self):
        self.engine.journal.update(writerPodUid="first")
        hooks.run_hook(self.engine, "flush")
        self.engine.journal.update(writerPodUid="second")
        with self.assertRaisesRegex(CutoverError, "new flush"):
            hooks.run_hook(self.engine, "flush")

    def test_lost_response_resumes_same_job_once(self):
        def lost(path, body):
            self.patch(path, body)
            raise ConnectionError()
        self.engine.api.patch = lost
        with self.assertRaises(ConnectionError):
            hooks.run_hook(self.engine, "flush")
        self.assertEqual(hooks.run_hook(self.engine, "flush")["state"], "complete")
        self.assertEqual(hooks.run_hook(self.engine, "flush")["state"], "complete")
        self.assertEqual(self.count, 1)

    def test_unissued_job_replacement_failure_and_deadline(self):
        self.job["spec"]["suspend"] = False
        with self.assertRaisesRegex(CutoverError, "outside"):
            hooks.run_hook(self.engine, "flush")
        self.job["spec"]["suspend"] = True
        self.job["metadata"]["uid"] = "replacement"
        with self.assertRaisesRegex(CutoverError, "original"):
            hooks.run_hook(self.engine, "flush")
        self.job["metadata"]["uid"] = "pinned"
        self.status = {}
        with self.assertRaisesRegex(CutoverError, "deadline"):
            hooks.run_hook(self.engine, "flush")
        self.job["status"] = {"conditions": [{"type": "Failed", "status": "True"}]}
        with self.assertRaisesRegex(CutoverError, "failed"):
            hooks.run_hook(self.engine, "flush")
        self.assertEqual(self.count, 1)

    def test_refuses_inline_command_and_duplicate_uid(self):
        with self.assertRaises(CutoverError):
            hooks.normalize({"health": {"name": "health", "uid": "x", "command": ["sh"]}})
        with self.assertRaises(CutoverError):
            hooks.normalize({p: {"name": p, "uid": "same"} for p in ("flush", "health")})


class CopyQueueTests(unittest.TestCase):
    def test_failure_drains_started_members_before_return(self):
        events = []
        def steps(name):
            events.append(("started", name))
            yield
            if name == "a":
                raise ValueError("disk failed")
            yield
            events.append(("finished", name))
        with self.assertRaisesRegex(ValueError, "disk failed"):
            run_copy_queue(["a", "b", "c"], 2, steps, lambda _: None)
        self.assertEqual(events, [("started", "a"), ("started", "b"), ("finished", "b")])

    def test_first_admission_failure_starts_no_siblings(self):
        starts = []
        def steps(name):
            starts.append(name)
            raise ValueError("identity changed")
            yield
        with self.assertRaises(ValueError):
            run_copy_queue(["a", "b"], 2, steps, lambda _: None)
        self.assertEqual(starts, ["a"])
