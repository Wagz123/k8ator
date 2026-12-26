import hashlib
import json
import unittest
from unittest.mock import Mock
from k8ator import smb_dashboard as dash, smb_delta, smb_replacement as rep, smb_resume, smb_tree


class ReplacementTests(unittest.TestCase):
    def setUp(self):
        self.claim = dict(binding="b"*64, phase="seed", grant="a"*64, worker="copy-uid", challenge="c"*64)
        self.settings = dict(binding=self.claim["binding"])
        self.data = dict(source="d"*64, path=hashlib.sha256(b"file").hexdigest(),
                         seed="e"*64, changes={}, pin="f"*64)

    def test_only_latest_marker_for_same_grant_and_worker(self):
        record = dict(self.claim, record=self.data)
        rep.remember(self.settings, record)
        recent = dict(self.data, path="9"*64)
        rep.remember(self.settings, dict(record, record=recent))
        lookup = dict(self.claim, lookup=True)
        self.assertEqual(rep.recall(self.settings, lookup)["record"], recent)
        for key in ("grant", "binding", "worker"):
            with self.assertRaises(ValueError):
                rep.recall(self.settings, dict(lookup, **{key: "0"*64}))
            with self.assertRaises(ValueError):
                rep.remember(self.settings, dict(record, **{key: "0"*64}))
        with self.assertRaises(ValueError):
            rep.remember(self.settings, dict(record, record=dict(recent, source="1"*64)))
        with self.assertRaises(KeyError):
            rep.recall({"binding": self.claim["binding"]}, lookup)

    def test_no_unrelated_target_or_mismatched_completed_file(self):
        for extra in ("foreign", "changed", "missing", "exact"):
            with smb_tree.survey_index() as db:
                index = smb_delta.Index(db)
                for side in (0, 1):
                    emit = index.collect(side)
                    emit(b"", "", True, b"dir")
                    emit(b"done", "done", False, b"wrong" if side and extra == "changed" else b"ok")
                    if not side or extra != "missing":
                        emit(b"file", "file", False, b"a" if side else b"abc")
                if extra == "foreign":
                    emit(b"new", "new", False, b"extra")
                if extra == "exact":
                    rep.retain(index, self.data)
                    self.assertTrue(index.unchanged(b"done"))
                    self.assertFalse(index.unchanged(b"file"))
                else:
                    with self.assertRaises(ValueError):
                        rep.retain(index, self.data)


    def test_reschedule_excludes_old_node_and_no_ordinary_retry(self):
        p = dict(binding={}, executor="example", automatic=True, moverSecret="move", smbImage="worker",
                 excludeLocalDomains=[])
        def docs():
            return dash.copy_job(p)
        config, pod = rep.copy_pod(docs())
        self.assertEqual(pod["kind"], "Pod")
        self.assertEqual(pod["spec"]["restartPolicy"], "Never")
        self.assertFalse(pod["spec"]["automountServiceAccountToken"])
        config, job = rep.replacement(docs(), self.data, "old")
        spec = job["spec"]["template"]["spec"]
        affinity = spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
        self.assertEqual(affinity["nodeSelectorTerms"][0]["matchFields"][0],
                         dict(key="metadata.name", operator="NotIn", values=["old"]))
        self.assertEqual(job["spec"]["backoffLimit"], 0)
        self.assertEqual(json.loads(config["data"]["checkpoint.json"]), self.data)
        self.assertNotIn("env", spec["containers"][0])

    def test_rebuild_prefix_and_continue_twice(self):
        name = smb_resume.MAIN
        current = (b"src", b"dst", {"streams": {name: 8}}, {}, {})
        sizes = {name: 3}
        marker = dict(pin=rep.file_pin(current), sizes=sizes)
        prefix = rep.restore_file(marker, current, sizes)[name]
        def reader(data):
            return lambda p, n: data[p:p+n]
        source = reader(b"abcdefgh")
        prefix.check(source, reader(b"abc"), 3)
        for length in (5, 7):
            prefix.pending = b"abcdefgh"[prefix.count:8]
            prefix.check(source, reader(b"abcdefgh"[:length]), length)
            self.assertEqual(prefix.count, length)
        fresh = rep.restore_file(marker, current, sizes)[name]
        with self.assertRaises(ValueError):
            fresh.check(source, reader(b"abz"), 3)
        with self.assertRaises(ValueError):
            rep.restore_file(marker, (b"wrong", *current[1:]), sizes)
        with self.assertRaises(ValueError):
            rep.restore_file(marker, current, {name: 4})
