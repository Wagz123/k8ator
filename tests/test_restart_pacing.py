import copy
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from k8ator import restart_pacing as pacing
from k8ator.block_cutover import ApiStatusError, CutoverError


def pod(name, condition="True", phase="Pending"):
    status = {"phase": phase}
    if condition is not None:
        status["conditions"] = [{"type": "PodReadyToStartContainers", "status": condition}]
    return {"metadata": {"uid": "pod-" + name, "ownerReferences":[dict(kind="ReplicaSet",uid=name,controller=True)]}, "status": status,
            "spec": {"volumes": [{"persistentVolumeClaim": {"claimName": name}}]}}


class RestartWindowTests(TestCase):
    def setUp(self):
        self.t = 0
        self.scale = {k: dict(replicas=1, restored=False, rawClaims=[k]) for k in "abcd"}
        self.engine = SimpleNamespace(
            plan={"fidelity": "block"}, namespace="lab", now=lambda: self.t, sleep=self.advance,
            journal=dict(reopenAuthorized=True, scale=self.scale,
                         transferStats=dict(bindingCeiling=2, slotNodeUid="node-uid")),
            api=Mock(), assert_writer=Mock())
        self.engine.api.get.return_value = {"items": []}

    def advance(self, seconds):
        self.t += seconds

    def actions(self):
        return [key for key, record in pacing.steps(self.engine)]

    def report(self):
        return self.engine.journal["transferStats"]["restartPacing"]

    def test_rolls_on_mount_not_readiness_and_survives_journal_replacement(self):
        self.engine.api.get.side_effect = [
            {"items": [pod("a", "False"), pod("elsewhere")]},
            {"items": [pod("a")]}, {"items": [pod("c", None, "Running")]}]
        steps = pacing.steps(self.engine)
        self.assertEqual("a", next(steps)[0])
        self.assertEqual("b", next(steps)[0])
        self.engine.api.get.assert_not_called()
        self.engine.journal = copy.deepcopy(self.engine.journal)
        self.assertEqual("c", next(steps)[0])
        self.assertEqual(2, self.engine.api.get.call_count)
        self.assertEqual("d", next(steps)[0])
        self.assertEqual({"window": 2, "polls": 3}, self.report())
        self.engine.api.get.assert_called_with("/api/v1/namespaces/lab/pods?limit=500")
        self.assertEqual([], list(steps))

    def test_restart_reconstructs_outstanding_without_rescaling(self):
        for k in "ab":
            self.scale[k]["restored"] = True
        self.engine.api.get.return_value = {"items": [pod("a"), pod("b")]}
        self.assertEqual(["c", "d"], self.actions())
        self.assertEqual(1, self.report()["polls"])
        self.assertEqual(0, self.t)

    def test_slow_or_mutually_dependent_workloads_cannot_deadlock(self):
        self.assertEqual(list("abcd"), self.actions())
        self.assertEqual(pacing.NO_PROGRESS_SECONDS, self.t)
        self.assertEqual("no-progress", self.report()["fallback"])

    def test_advisory_read_failure_preserves_original_order_and_counts(self):
        for value in [ApiStatusError("GET", "/pods", 403, "denied"), OSError("lost"),
                      {"metadata": {"continue": "next"}, "items": []}]:
            self.engine.api.get.side_effect = [value]
            self.assertEqual(list("abcd"), self.actions())
            self.assertEqual("observation-unavailable", self.report()["fallback"])
            self.assertTrue(all(r["replicas"] == 1 for r in self.scale.values()))

    def test_lost_writer_always_stops(self):
        self.engine.assert_writer.side_effect = CutoverError(["changed"])
        with self.assertRaises(CutoverError):
            self.actions()
        self.engine.api.get.assert_not_called()

    def test_disk_publications_are_paced_without_copy_placement_statistics(self):
        e = self.engine
        e.plan.update(fidelity="posix")
        e.journal["transferStats"].clear()
        e.journal["members"] = {k: dict(volumeMode="Filesystem", destinationClassification="dynamic-csi",
            rebuiltIntent={"spec":{"accessModes":["ReadWriteOnce"]}}) for k in "ab"}
        from unittest.mock import patch
        with patch.object(pacing, "_file_steps", return_value=[]) as paced:
            self.assertEqual([], list(pacing.steps(e)))
            paced.assert_called_once()
            for row in e.journal["members"].values():
                row["rebuiltIntent"]["spec"]["accessModes"] = ["ReadWriteMany"]
            self.assertEqual(4, len(list(pacing.steps(e))))
            paced.assert_called_once()

    def test_old_small_filesystem_and_unapproved_groups_do_not_poll(self):
        for mutate in [lambda e: e.plan.update(fidelity="posix"),
                       lambda e: e.journal.update(reopenAuthorized=False),
                       lambda e: e.journal["transferStats"].update(bindingCeiling=4),
                       lambda e: e.journal["transferStats"].pop("slotNodeUid"),
                       lambda e: [row.pop("rawClaims") for row in e.journal["scale"].values()]]:
            e = copy.copy(self.engine)
            e.plan = dict(self.engine.plan)
            e.journal = copy.deepcopy(self.engine.journal)
            mutate(e)
            self.assertEqual(list("abcd"), [k for k, _ in pacing.steps(e)])
            e.api.get.assert_not_called()

    def test_controller_larger_than_window_stays_indivisible(self):
        self.scale["a"].update(replicas=3, rawClaims=["a", "x", "y"])
        self.engine.api.get.return_value = {"items": [pod(n) for n in "abcdxy"]}
        result = list(pacing.steps(self.engine))
        self.assertEqual(list("abcd"), [k for k, _ in result])
        self.assertEqual(3, result[0][1]["replicas"])
        self.assertEqual(0, self.t)

    def test_deleting_terminal_or_unmounted_pods_do_not_release_capacity(self):
        deleting = pod("x")
        deleting["metadata"]["deletionTimestamp"] = "now"
        for obj in [deleting, pod("x", phase="Succeeded"), pod("x", None),
                    pod("x", "False", "Running"), pod("x", phase="Failed")]:
            self.assertFalse(pacing._mounted(obj))
        init = pod("x", None)
        init["status"]["initContainerStatuses"] = [{"state": {"running": {"startedAt": "now"}}}]
        self.assertTrue(pacing._mounted(init))

    def automatic(self, count=17):
        self.engine.journal["deviceCheck"] = dict(state="ready", stage="restart",
                                                  mountTiming=dict(batches=3, together=6, readers=12))
        self.engine.journal["scale"] = self.scale
        self.scale.clear()
        for n in range(count):
            self.scale[str(n)] = dict(replicas=1, rawClaims=[str(n)], restored=False)
        self.engine.plan["parallelCopies"] = "auto"
        self.engine.journal["transferStats"].update(bindingCeiling=8, slotNode="home")

    def simulate(self, latency, change=None):
        issued = {}
        outstanding = []

        def observe(_):
            items = []
            for name, start in issued.items():
                if self.t - start >= latency(name):
                    item = pod(name)
                    item["spec"]["nodeName"] = "home"
                    items.append(item)
            if change:
                change(items)
            return {"items": items}

        self.engine.api.get.side_effect = observe
        for key, row in pacing.steps(self.engine):
            self.assertNotIn(key, issued)
            issued[key] = self.t
            outstanding.append(sum(self.t - t < latency(n) for n, t in issued.items()))
            row["restored"] = True
            self.engine.journal = copy.deepcopy(self.engine.journal)
        return issued, outstanding

    def test_prompt_mounts_release_one_spaced_slot(self):
        self.automatic()
        issued, counts = self.simulate(lambda _: 9)
        self.assertEqual(list(self.scale), list(issued))
        self.assertEqual([8, 9], [counts[7], counts[-1]])
        self.assertLess(issued["16"], issued["8"] + 9)
        self.assertGreaterEqual(issued["16"] - issued["8"], 9 / 8)
        self.assertTrue(self.report()["expanded"])
        self.assertNotIn("fallback", self.report())

    def test_probe_never_opens_a_burst_of_nine_or_keeps_growing(self):
        self.automatic(72)
        issued, counts = self.simulate(lambda n: 6 + int(n) % 3)
        self.assertEqual(9, max(counts))
        self.assertLessEqual(max(list(issued.values()).count(t) for t in issued.values()), 8)
        self.assertNotIn("fallback", self.report())

    def test_slow_outstanding_mount_reduces_window_even_as_others_finish(self):
        self.automatic(32)
        _, counts = self.simulate(lambda n: 17 if n == "0" else 11)
        self.assertEqual("slow-mount", self.report()["backoff"])
        self.assertEqual(6, self.report()["window"])
        self.assertLessEqual(max(counts[-12:]), 6)
        self.assertNotIn("fallback", self.report())

    def test_slow_second_cohort_revokes_probe(self):
        self.automatic(34)
        _, counts = self.simulate(lambda n: 6 if int(n) < 8 else 18)
        self.assertEqual(9, max(counts))
        self.assertTrue(self.report()["expanded"])
        self.assertEqual(6, self.report()["window"])
        self.assertLessEqual(max(counts[-10:]), 6)

    def test_ambiguous_placement_or_old_kubelet_only_releases_normal_slots(self):
        def old(items):
            for item in items:
                item["status"] = {"phase": "Running"}

        for change in (old, lambda items: items.extend(list(items)),
                       lambda items: [p["spec"].update(nodeName="other") for p in items]):
            with self.subTest(change=change):
                self.automatic()
                _, counts = self.simulate(lambda _: 7, change)
                self.assertEqual(8, max(counts))
                self.assertLessEqual(max(counts[-6:]), 6)
                self.assertEqual("uncertain", self.report()["backoff"])
                self.assertNotIn("expanded", self.report())

    def test_manual_limit_or_complex_controller_never_expands(self):
        for field in ("replicas", "copyLimit", "bindingCeiling"):
            with self.subTest(field=field):
                self.automatic()
                self.engine.plan.pop("copyLimit", None)
                if field == "replicas":
                    self.scale["16"]["replicas"] = 2
                elif field == "copyLimit":
                    self.engine.plan["copyLimit"] = 8
                else:
                    self.engine.journal["transferStats"]["bindingCeiling"] = 6
                _, counts = self.simulate(lambda _: 7)
                self.assertEqual(6 if field == "bindingCeiling" else 8, max(counts))
                self.assertNotIn("probe", self.report())

    def test_recovery_does_not_inherit_optimism(self):
        self.automatic(26)
        self.scale["0"]["restored"] = True
        self.engine.journal["transferStats"]["restartPacing"] = dict(window=9, expanded=True)
        self.engine.api.get.return_value = {"items": [pod(n) for n in self.scale]}
        self.assertEqual(list(self.scale)[1:], self.actions())
        self.assertEqual(8, self.report()["window"])
        self.assertNotIn("probe", self.report())

    def test_first_requests_are_spread_and_rate_tracks_mount_latency(self):
        for latency in (4, 10):
            with self.subTest(latency=latency):
                self.automatic(27)
                issued, counts = self.simulate(lambda _: latency)
                self.assertAlmostEqual(7 * pacing.NO_PROGRESS_SECONDS / 32, issued["7"] - issued["0"])
                self.assertTrue(all(a < b for a, b in zip(issued.values(), list(issued.values())[1:])))
                self.assertLessEqual(max(counts), 9)
                spacing = self.report()["spacingMillis"]
                if latency == 4:
                    fast = spacing
                else:
                    self.assertGreater(spacing, fast)

    def test_slow_scale_calls_consume_the_interval(self):
        self.automatic()
        steps = pacing.steps(self.engine)
        for i in range(8):
            self.assertEqual(str(i), next(steps)[0])
            self.assertEqual(i, self.t)
            self.advance(1)

    def test_lost_mount_feed_still_limits_request_rate(self):
        self.automatic()
        self.engine.api.get.side_effect = OSError("unavailable")
        self.assertEqual(list(self.scale), self.actions())
        self.assertEqual("observation-unavailable", self.report()["fallback"])
        self.assertEqual(16 * pacing.NO_PROGRESS_SECONDS / 32, self.t)
        self.assertNotIn("expanded", self.report())

    def test_reader_cohorts_choose_initial_window_before_first_mount(self):
        for stamps, expected in [(["a", "a", "a", "b"], "grouped"),
                                 (["a", "a", "b", "b"], "spread"),
                                 (["a", "b", "c", None], "unknown")]:
            with self.subTest(stamps=stamps):
                self.automatic()
                check = self.engine.journal["deviceCheck"] = dict(state="ready", stage="restart")
                pacing.record_batch(check, stamps)
                self.assertEqual(pacing._profile(check), "unknown")
                pacing.record_batch(check, stamps)
                _, counts = self.simulate(lambda _: 8)
                self.assertEqual(expected, self.report()["readerStarts"])
                self.assertEqual(9 if expected == "spread" else 4, max(counts))

    def test_handoff_retry_or_incomplete_evidence_never_justifies_growth(self):
        for updates in [dict(stage="handoff"), dict(state="checking"), dict(retries=1),
                        dict(mountTiming={"readers": 0}), dict(mountTiming={"batches": False})]:
            self.automatic()
            check = self.engine.journal["deviceCheck"]
            check.update(updates)
            self.assertEqual("unknown", pacing._profile(check))

class FilesystemRestartTests(TestCase):
    def setUp(self):
        self.t = 0
        self.scale = {k: dict(name=k, kind="ReplicaSet", uid=k, replicas=1, restored=False) for k in "abc"}
        self.engine = SimpleNamespace(
            plan={"fidelity":"posix"}, namespace="lab", now=lambda:self.t, sleep=self.advance, idle_wait=2,
            journal=dict(reopenAuthorized=True, scale=self.scale, members={k:dict(destinationPv="new-"+k) for k in "abc"},
                         transferStats=dict(selection="released", slotNodeUid="uid")),
            api=Mock(), assert_writer=Mock(), workload=self.workload)

    def advance(self, n):
        self.t += n

    def workload(self, kind, name):
        volume = dict(persistentVolumeClaim=dict(claimName=name))
        return dict(kind=kind, metadata=dict(uid=name),spec=dict(template=dict(spec=dict(volumes=[volume]))))

    def shared(self):
        e = self.engine
        e.plan.update(parallelCopies="auto", members=[{}]*3, unixNfs="both", quiesce="selected")
        e.journal["transferStats"].update(peak=3, ceiling=4, slotNode="node")
        for name, member in e.journal["members"].items():
            self.scale[name]["kind"] = "Deployment"
            member.update(volumeMode="Filesystem", sourceClassification="dynamic-csi",
                          destinationClassification="dynamic-csi",
                          sourceSnapshot=dict(spec=dict(accessModes=["ReadWriteMany"])),
                          rebuiltIntent=dict(spec=dict(accessModes=["ReadWriteMany"])))
        def live(kind, name):
            obj = self.workload(kind, name)
            obj["spec"]["replicas"] = 0
            return obj
        e.workload = live
        e.api.get.return_value = dict(items=[])
        e.restart_audit = Mock(return_value={"ok": True})
        return e

    def test_shared_waves_check_each_claim_and_only_scale(self):
        from k8ator.group_cutover import GroupEngine
        e = self.shared()
        mounted = dict(a=dict(pods=1, mounted=1, claims={"a"}))
        with patch("k8ator.app_mounts.observe", return_value=mounted) as observe:
            steps = pacing.steps(e)
            key, row = next(steps)
            self.assertEqual(key, "a")
            observe.assert_not_called()
            self.assertNotIn("_restartTemplate", self.scale["a"])
            self.assertEqual([k for k,_ in steps], ["b","c"])
            observe.assert_called_once()
            self.assertEqual(e.restart_audit.call_count, 3)
            self.assertEqual(e.journal["transferStats"]["restartPacing"]["window"], 2)
        e._plural = lambda kind: "deployments"
        row["apiVersion"] = "apps/v1"
        e.workload = Mock(return_value=dict(metadata=dict(uid="a"), spec=dict(template={"changed": True})))
        with patch("k8ator.group_cutover.ownership.check_hold"), self.assertRaisesRegex(CutoverError, "template changed"):
            GroupEngine._put_scale(e, row, 1, "a", expected=0)
        e.api.replace.assert_not_called()

    def test_shared_backoff_and_revalidation(self):
        a = dict(a=dict(pods=1, mounted=1, claims={"a"}))
        b = dict(b=dict(pods=1, mounted=1, claims={"b"}))
        for fault in [dict(a=dict(pods=1, mounted=0, claims=set(), warning=True)), OSError()]:
            e = self.shared()
            with patch("k8ator.app_mounts.observe", side_effect=[fault, a, b]) as observe:
                self.assertEqual([k for k,_ in pacing.steps(e)], list("abc"))
                self.assertEqual(observe.call_count, 3)
                self.assertEqual(e.journal["transferStats"]["restartPacing"]["window"], 1)
        e = self.shared()
        e.restart_audit.side_effect = [{"ok":True}, {"ok":False}]
        with patch("k8ator.app_mounts.observe", return_value=a), self.assertRaisesRegex(CutoverError, "binding changed"):
            list(pacing.steps(e))

    def test_shared_restart_requires_independent_stopped_deployments(self):
        e = self.shared()
        rows = [(k, r, {k}) for k,r in self.scale.items()]
        templates = {k: {} for k in self.scale}
        self.assertEqual(pacing._file_limit(e, rows, templates), 3)
        for obj, changes in [(self.scale["b"], dict(replicas=2)), (self.scale["b"], dict(kind="StatefulSet")),
                            (e.journal, dict(coordinatorRestarts=1)), (e.plan, dict(parallelCopies=2)),
                            (e.journal["transferStats"], dict(peak=1))]:
            with patch.dict(obj, changes):
                self.assertEqual(pacing._file_limit(e, rows, templates), 1)
        rows[-1] = ("c", self.scale["c"], {"a"})
        self.assertEqual(pacing._file_limit(e, rows, templates), 1)

    def rwo(self):
        e = self.shared()
        e.plan.pop("unixNfs")
        for name, m in e.journal["members"].items():
            for key in ("sourceSnapshot","rebuiltIntent"):
                m[key]["spec"]["accessModes"] = ["ReadWriteOnce"]
            m.update(step="rebound", digest="digest-"+name)
        e.journal["freshClient"] = dict(matched=True, metadata="complete",
            claims={k:m["digest"] for k,m in e.journal["members"].items()})
        return e

    def test_rwo_first_mount_then_bounded_restart_with_live_audits(self):
        e = self.rwo()
        first = dict(a=dict(mounted=1, pods=1, claims={"a"}, worker="node"))
        with patch("k8ator.app_mounts.observe", return_value=first) as obs:
            self.assertEqual([k for k,_ in pacing.steps(e)], list("abc"))
            obs.assert_called_once()
        self.assertEqual(e.restart_audit.call_count, 3)
        self.assertEqual(e.journal["transferStats"]["restartPacing"]["window"], 2)

    def test_rwo_drift_missing_receipt_or_replay_prevents_growth(self):
        for fault in ("worker", "receipt", "mode", "retry", "digest"):
            e = self.rwo()
            row = e.journal["members"]["a"]
            if fault=="receipt":
                e.journal["freshClient"]["claims"].pop("b")
            if fault=="retry":
                row["fileMountRetry"] = {"prior":"failed"}
            if fault=="mode":
                row["rebuiltIntent"]["spec"]["accessModes"] = ["ReadWriteOncePod"]
            if fault=="digest":
                e.journal["freshClient"]["claims"]["a"] = "wrong"
            a = dict(a=dict(mounted=1,pods=1,claims={"a"},worker="other" if fault=="worker" else "node"))
            b = dict(b=dict(mounted=1,pods=1,claims={"b"},worker="node"))
            with self.subTest(fault=fault), patch("k8ator.app_mounts.observe", side_effect=[a,b]) as obs:
                self.assertEqual([k for k,_ in pacing.steps(e)], list("abc"))
                self.assertEqual(obs.call_count, 2)
                self.assertEqual(e.journal["transferStats"]["restartPacing"]["window"], 1)
                self.assertEqual(e.restart_audit.call_count, 3)

    def test_waits_for_detach_then_each_sandbox(self):
        attachment = dict(spec=dict(source=dict(persistentVolumeName="new-a")))
        self.engine.api.get.side_effect = [dict(items=[attachment]),dict(items=[]),
            dict(items=[pod("a","False")]), dict(items=[pod("a")]),dict(items=[pod("b")])]
        self.assertEqual([k for k,_ in pacing.steps(self.engine)],list("abc"))
        self.assertEqual(self.engine.journal["transferStats"]["restartPacing"],dict(window=1,polls=3))

    def test_live_scale_was_applied_before_interruption(self):
        e = self.engine
        for member in e.journal["members"].values():
            member.update(volumeMode="Filesystem", destinationClassification="dynamic-csi",
                          rebuiltIntent={"spec":{"accessModes":["ReadWriteOnce"]}})
        def live(kind, name):
            obj = self.workload(kind, name)
            obj["spec"]["replicas"] = int(name == "a")
            return obj
        e.workload = live
        e.save_journal = Mock(side_effect=lambda j:j)
        e.restart_audit = Mock(return_value={"ok":True})
        app = pod("a",phase="Running")
        app["status"]["containerStatuses"] = [dict(restartCount=1)]
        app["status"]["conditions"].append(dict(type="Ready",status="True"))
        attached = dict(spec=dict(source=dict(persistentVolumeName="new-a")))
        e.api.get.side_effect = [dict(items=[app]),dict(items=[attached]),dict(items=[app]),dict(items=[pod("b")])]
        self.assertEqual([k for k,_ in pacing.steps(e)],list("bc"))
        self.assertTrue(self.scale["a"]["restored"])
        e.save_journal.assert_called_once()

    def test_no_burst_or_repeat_after_retry(self):
        self.scale["a"]["restored"]=True
        self.engine.api.get.return_value = {"items":[]}
        with self.assertRaisesRegex(CutoverError,"earlier application"):
            list(pacing.steps(self.engine))
        self.engine.api.get.side_effect = [dict(items=[pod("a")]),dict(items=[pod("b")])]
        self.assertEqual([k for k,_ in pacing.steps(self.engine)],list("bc"))

    def test_reused_controller_or_truncated_observation_stops(self):
        self.scale["a"]["restored"]=True
        self.engine.api.get.return_value=dict(metadata={"continue":"next"},items=[])
        with self.assertRaisesRegex(CutoverError,"Cannot observe"):
            list(pacing.steps(self.engine))
        self.scale["b"]["uid"]="different"
        with self.assertRaisesRegex(CutoverError,"identity"):
            list(pacing.steps(self.engine))
