from copy import deepcopy
import os
import time
import unittest
from unittest.mock import Mock, patch

from k8ator import fresh_read, fs_recovery, mount_gate, verification_mounts as vm, worker_policy


class StaggerTests(unittest.TestCase):
    def setUp(self):
        members = {}
        for n in "abc":
            members[n] = dict(volumeMode="Filesystem", helperUid=n, step="rebound", digest="d" + n,
                              rebuiltUid=n, destinationPv="pv" + n, destinationPvUid="vol" + n,
                              sourceClassification="dynamic-csi", destinationClassification="dynamic-csi",
                              copyPlacement=dict(node="node", nodeUid="uid", podUid=n),
                              sourceSnapshot=dict(spec=dict(accessModes=["ReadWriteOnce"])),
                              rebuiltIntent=dict(spec=dict(accessModes=["ReadWriteOnce"])))
        j = dict(namespace="ns", phase="complete", runId="run", generation=4, members=members,
                 quiesce="selected", filesystemStartupRecovery=True, reopenAuthorized=False,
                 transferStats=dict(selection="released", slotNode="node", slotNodeUid="uid"),
                 scale={"app": dict(name="app", uid="app", kind="Deployment", restored=False)})
        self.assertIsNone(vm.plan(j, "r"))
        members["a"]["fileMountRetry"] = dict(reason="mount-startup", podUid="prior", waiting=False, passGeneration=0)
        self.j = fresh_read.issue_fresh_verifier(j, job_uid="job", pod_uid="r")
        self.j["freshVerifier"]["stagger"] = vm.plan(j, "r")
        self.ids = self.j["freshVerifier"]["members"]
        self.job = fresh_read.verifier_job("ns", "run", 1, self.ids, "image")
        self.job["metadata"]["uid"] = "job"
        with patch.dict(os.environ, dict(K8ATOR_CONTROLLER="scoped", K8ATOR_RECONCILE="1",
                                        K8ATOR_POD_PREFLIGHT="1"), clear=True):
            worker_policy.configure_reader("ns", self.job, startup=True)
        self.reader = deepcopy(self.job["spec"]["template"])
        self.reader["metadata"].update(uid="r", name="reader", namespace="ns", resourceVersion="1",
                                       ownerReferences=[dict(kind="Job", name=self.job["metadata"]["name"],
                                                             uid="job", controller=True)])
        self.reader["status"] = dict(phase="Pending")
        self.pods = {"reader": self.reader}
        self.node = dict(metadata=dict(uid="uid"), spec={}, status=dict(conditions=[dict(type="Ready", status="True")]))
        self.app = dict(metadata=dict(name="app", uid="app"), spec=dict(replicas=0))
        self.va = []
        self.warn = []
        self.actions = []
        self.serial = 0

    def read(self, path):
        if "/nodes/" in path:
            return self.node
        if "/csinodes/" in path:
            return self.csi
        if "/events?" in path:
            return dict(items=self.warn)
        key = path.split("/")[-1]
        return dict(items=dict(deployments=[self.app], volumeattachments=self.va, pods=list(self.pods.values()))[key])

    def kube(self, verb, path, body, token):
        name = path.split("/")[-1]
        if verb == "GET":
            return deepcopy(self.pods[name])
        self.actions.append(verb)
        if verb == "POST":
            self.serial += 1
            p = deepcopy(body)
            p["metadata"].update(uid=str(self.serial), resourceVersion="1")
            p["status"] = dict(phase="Pending")
            self.assertIn({"name": mount_gate.GATE}, p["spec"]["schedulingGates"])
            self.assertTrue(p["spec"]["volumes"][0]["persistentVolumeClaim"]["readOnly"])
            self.assertTrue(p["spec"]["containers"][0]["volumeMounts"][0]["readOnly"])
            self.assertFalse(p["spec"]["automountServiceAccountToken"])
            state = self.j["freshVerifier"]["stagger"]
            width = (state.get("batches") or [state.get("batchSize", 1)])[-1]
            self.assertEqual(len(p["spec"]["volumes"]), width)
            self.assertTrue(all(v["persistentVolumeClaim"]["readOnly"] for v in p["spec"]["volumes"]))
            self.assertTrue(all(m["readOnly"] for m in p["spec"]["containers"][0]["volumeMounts"]))
            self.assertNotIn("nodeName", p["spec"])
            self.pods[p["metadata"]["name"]] = p
            return deepcopy(p)
        p = self.pods[name]
        if verb == "DELETE":
            for key, value in body["preconditions"].items():
                self.assertEqual(value, p["metadata"][key])
            del self.pods[name]
            return {}
        self.assertEqual("PATCH", verb)
        self.assertEqual(body["metadata"]["resourceVersion"], p["metadata"]["resourceVersion"])
        p["spec"].update(body["spec"])
        return deepcopy(p)

    def save(self, j):
        self.j = deepcopy(j)

    def step(self):
        fs_recovery.replace_reader(self.j, self.job, [deepcopy(self.reader)], self.reader["metadata"]["uid"], deepcopy(self.job), self.read,
                                   lambda name, strict: self.ids[name] if strict else None, self.save, self.kube, "token")

    def ready(self, index):
        pod = self.pods["k8ator-vm-r-" + str(index)]
        self.assertFalse(pod["spec"].get("schedulingGates"))
        pod["spec"]["nodeName"] = "node"
        pod["status"] = dict(phase="Running", conditions=[dict(type="Ready", status="True")],
                             containerStatuses=[dict(ready=True, restartCount=0, state=dict(running={}))])

    def wide(self, count=8):
        source = self.j["members"]["b"]
        members = {}
        for i in range(count):
            name = chr(ord("a") + i)
            row = dict(deepcopy(source), helperUid=name, digest="d" + name, rebuiltUid=name,
                       destinationPv="pv" + name, destinationPvUid="vol" + name)
            row["copyPlacement"].update(podUid=name, durableSingle=True, scratchAttachmentUid="scratch")
            state = dict(helper=name, node="node", nodeUid="uid", pins={}, retries={})
            state["mounted" if i < 2 else "shared"] = True
            row["copyMounts"] = state
            members[name] = row
        self.j["members"] = members
        self.j["transferStats"].update(peak=3, ceiling=3)
        self.node["metadata"].update(name="node", labels={"kubernetes.io/hostname": "node"})
        self.node["status"]["allocatable"] = {"pods": "110"}
        self.node["status"]["conditions"].extend(dict(type=k, status="False")
            for k in ("DiskPressure", "MemoryPressure", "PIDPressure"))
        self.quotas = {"items": []}
        self.api = Mock()
        self.api.get.side_effect = lambda path: self.quotas if path.endswith("/resourcequotas") else self.node
        self.ids = fresh_read.verifier_members(self.j)
        self.j["freshVerifier"].update(members=self.ids, stagger=vm.plan(self.j, "r", api=self.api))
        self.job = fresh_read.verifier_job("ns", "run", 1, self.ids, "image")
        self.job["metadata"]["uid"] = "job"
        fresh_read.prefer_copy_worker(self.job, self.j)
        with patch.dict(os.environ, dict(K8ATOR_CONTROLLER="scoped", K8ATOR_RECONCILE="1",
                                        K8ATOR_POD_PREFLIGHT="1"), clear=True):
            worker_policy.configure_reader("ns", self.job, startup=True)
        self.reader["spec"] = deepcopy(self.job["spec"]["template"]["spec"])

    def test_first_reader_prepares_pairs_then_reads_every_claim(self):
        for n in (7, 8):
            with self.subTest(n=n):
                self.wide(n)
                self.assertEqual(self.j["freshVerifier"]["stagger"]["batchSize"], 2)
                self.step()
                for i, pair in enumerate(("ab", "cd", "ef")):
                    if i == 1:
                        self.step()  # Missing attachment evidence locks the remaining batches to pairs.
                    self.step()
                    pod = self.pods["k8ator-vm-r-" + str(i)]
                    self.assertEqual([v["persistentVolumeClaim"]["claimName"] for v in pod["spec"]["volumes"]], list(pair))
                    self.step()
                    self.j = deepcopy(self.j)
                    self.step()
                    self.assertEqual(len(self.pods), i+2)
                    self.assertTrue(self.reader["spec"]["schedulingGates"])
                    self.ready(i)
                self.step()
                self.assertFalse(self.reader["spec"]["schedulingGates"])
                self.assertEqual(len(self.reader["spec"]["volumes"]), n+1)
                self.assertNotIn("freshClient", self.j)
                self.reader["spec"]["nodeName"] = "node"
                for pending in (True, False):
                    self.assertEqual(pending, vm.draining(self.j["freshVerifier"], self.reader, self.job,
                                                          self.read, self.kube, "token"))
                self.assertEqual(list(self.pods), ["reader"])

    def probe(self, count=8, seconds=9, peak=3):
        self.wide(count)
        self.j["transferStats"]["peak"] = peak
        self.step()
        self.step()
        self.step()
        self.fast(0, seconds)

    def fast(self, i, seconds=9):
        self.ready(i)
        pod = self.pods[f"k8ator-vm-r-{i}"]
        pod["status"]["conditions"] = [
            dict(type="Ready", status="True", lastTransitionTime=f"2026-01-01T00:00:{seconds:02d}Z"),
            dict(type="PodScheduled", status="True", lastTransitionTime="2026-01-01T00:00:00Z")]
        for vol in pod["spec"]["volumes"]:
            pv = self.ids[vol["persistentVolumeClaim"]["claimName"]]["pv"]
            self.va.append(dict(metadata=dict(uid="va-" + pv), status=dict(attached=True),
                                spec=dict(nodeName="node", source=dict(persistentVolumeName=pv))))

    def test_fast_probe_uses_bounded_tail_and_replays_committed_decision(self):
        self.probe()
        self.kube = Mock(wraps=self.kube, side_effect=OSError("lost before release"))
        with self.assertRaises(OSError):
            self.step()
        self.assertEqual(self.j["freshVerifier"]["stagger"]["batches"], [2, 6])
        self.assertTrue(self.reader["spec"]["schedulingGates"])
        self.kube.side_effect = None
        self.j = deepcopy(self.j)
        self.step()
        self.assertFalse(self.reader["spec"]["schedulingGates"])
        self.assertEqual(len(self.pods), 2)
        self.assertNotIn("freshClient", self.j)
        self.reader["spec"]["nodeName"] = "node"
        for pending in (True, False):
            self.assertEqual(vm.draining(self.j["freshVerifier"], self.reader, self.job,
                                         self.read, self.kube, "token"), pending)

    def test_width_conflict_never_releases_or_creates(self):
        for count in (8, 12):
            self.setUp()
            self.probe(count)
            before = list(self.actions)
            self.save = Mock(side_effect=fresh_read.FreshReadError("conflict"))
            with self.assertRaises(fresh_read.FreshReadError):
                self.step()
            self.assertEqual(before, self.actions)
            self.assertTrue(self.reader["spec"]["schedulingGates"])
            del self.save

    def test_graduated_batch_and_exact_order_for_lower_peak(self):
        self.probe(8, peak=2)
        self.step()
        self.assertEqual(self.j["freshVerifier"]["stagger"]["batches"], [2, 4])
        self.j = deepcopy(self.j)
        self.step()
        second = self.pods["k8ator-vm-r-1"]
        self.assertEqual([v["persistentVolumeClaim"]["claimName"] for v in second["spec"]["volumes"]], list("cdef"))
        self.step()
        self.fast(1)
        self.step()
        self.assertFalse(self.reader["spec"]["schedulingGates"])
        self.assertEqual(self.actions.count("POST"), 2)
        self.reader["spec"]["nodeName"] = "node"
        self.assertTrue(vm.draining(self.j["freshVerifier"], self.reader, self.job,
                                    self.read, self.kube, "token"))

    def test_slow_warning_pressure_or_incomplete_sample_stays_small(self):
        for reason in ("slow", "warning", "pressure", "missing", "duplicate", "error", "forbidden",
                       "node", "stale", "partial", "time"):
            with self.subTest(reason=reason):
                self.setUp()
                self.probe(seconds=20 if reason == "slow" else 8)
                if reason == "warning":
                    self.warn = [dict(type="Warning", reason="FailedMount", count=1)]
                if reason == "pressure":
                    self.j["transferStats"]["copyPressure"] = {"holding": True}
                if reason == "missing":
                    self.va.pop()
                if reason == "duplicate":
                    self.va.append(self.va[0])
                if reason == "error":
                    self.va[0]["status"]["attachError"] = {"message": "problem"}
                if reason == "node":
                    self.node["status"]["conditions"][1]["status"] = "True"
                if reason == "stale":
                    self.j["freshVerifier"]["stagger"]["retried"] = 1
                if reason == "time":
                    self.pods["k8ator-vm-r-0"]["status"]["conditions"][0]["lastTransitionTime"] = "unknown"
                def review(path):
                    if "/events?" in path:
                        if reason == "forbidden":
                            raise ValueError("forbidden")
                        if reason == "partial":
                            return {"items": [], "metadata": {"continue": "more"}}
                    return type(self).read(self, path)
                with patch.object(self, "read", review):
                    self.step()
                self.assertTrue(self.reader["spec"]["schedulingGates"])
                self.assertEqual(self.j["freshVerifier"]["stagger"]["batches"], [2, 2])

    def test_wide_unstarted_retry_requires_every_detach_then_shrinks(self):
        self.probe(11)
        self.step()
        self.step()
        self.step()
        pod = self.pods["k8ator-vm-r-1"]
        self.assertEqual(len(pod["spec"]["volumes"]), 6)
        self.pending(pod, "hold")
        self.step()
        self.step()
        self.assertEqual(self.j["freshVerifier"]["stagger"]["batches"], [2, 2])
        for suffix in "cdefgh":
            self.va[2:] = [dict(spec=dict(nodeName="node", source=dict(persistentVolumeName="pv" + suffix)))]
            self.step()
            self.assertEqual(self.actions[-1], "DELETE")
        self.va[2:] = []
        self.step()
        self.assertEqual(len(self.pods["k8ator-vm-r-1"]["spec"]["volumes"]), 2)
        self.step()
        self.fast(1)
        self.step()
        self.assertEqual(len(self.pods["k8ator-vm-r-2"]["spec"]["volumes"]), 2)

    def test_wide_tail_still_checks_every_binding(self):
        for name in "ah":
            self.setUp()
            self.probe()
            self.ids = dict(self.ids, **{name: dict(self.ids[name], pvUid="changed")})
            with self.assertRaises(fresh_read.FreshReadError):
                self.step()
            self.assertTrue(self.reader["spec"]["schedulingGates"])

    def test_invalid_widths_and_legacy_pairs(self):
        for sizes in ([], ["2"], [4], [2, True], [2, 3], [2, 8], [2, 4, 2]):
            with self.assertRaises(fresh_read.FreshReadError):
                vm.batches(dict(batchSize=2, batches=sizes, pins=["p"]), 8)
        self.probe()
        del self.j["freshVerifier"]["stagger"]["batches"]
        self.step()
        self.assertEqual(len(self.pods["k8ator-vm-r-1"]["spec"]["volumes"]), 2)

    def clean_path(self, n=8):
        self.wide(n)
        self.j["transferStats"]["copyShare"] = {"plans": 1, "reason": "growth"}
        self.csi = dict(metadata=dict(name="node"), spec=dict(drivers=[{"name": "disk"}]))
        for v in self.j["members"].values():
            v.update(targetStorageClass="destination", sourceDriver="disk", destinationDriver="disk")
            v["copyPlacement"]["mountReadyAt"] = time.time() - 30
            self.warn.append(dict(type="Normal", involvedObject=dict(kind="Pod", namespace="ns", uid=v["helperUid"])))
        journal = dict(self.j, freshVerifier=None)
        self.j["freshVerifier"]["stagger"] = vm.plan(journal, "r", api=self.api)
        self.step()  # Require the same node while gated.

    def test_direct_reader_is_bound_and_cannot_approve_restart(self):
        self.clean_path()
        self.step()
        self.assertEqual(self.actions, ["PATCH", "PATCH"])
        self.assertFalse(self.reader["spec"]["schedulingGates"])
        self.assertTrue(vm.direct(self.j["freshVerifier"]["stagger"], 8))
        self.assertFalse(fresh_read.check_restart_receipt(self.j))
        self.assertFalse(self.j["reopenAuthorized"])
        with self.assertRaises(fresh_read.FreshReadError):
            vm.draining(self.j["freshVerifier"], self.reader, self.job, self.read, self.kube, "token")
        self.reader["spec"]["nodeName"] = "node"
        self.assertFalse(vm.draining(self.j["freshVerifier"], self.reader, self.job, self.read, self.kube, "token"))

    def test_direct_requires_recent_clean_copies_events_and_capacity(self):
        for condition in ("missing", "warning", "holder", "expired", "future", "plans", "busy", "cap",
                          "driver", "class", "unregistered", "slow", "pressure", "wait", "node", "forbidden", "page"):
            with self.subTest(condition=condition):
                self.setUp()
                self.clean_path()
                m = self.j["members"]["h"]
                if condition == "missing":
                    self.warn.pop()
                if condition == "warning":
                    self.warn.append(dict(self.warn[0], type="Warning"))
                if condition == "holder":
                    from k8ator.copy_mounts import names
                    self.warn.append(dict(type="Warning", involvedObject=dict(kind="Pod", namespace="ns",
                                           uid="other", name=names("ns", "run", "c")["source"])))
                if condition in ("expired", "future"):
                    m["copyPlacement"]["mountReadyAt"] += -300 if condition == "expired" else 600
                if condition == "plans":
                    self.j["transferStats"]["copyShare"]["plans"] = 2
                if condition in ("cap", "busy"):
                    self.csi["spec"]["drivers"][0]["allocatable"] = {"count": 8 if condition == "cap" else 9}
                    self.va.append(dict(metadata=dict(uid="va"), status=dict(attached=condition=="cap"),
                                        spec=dict(attacher="disk", source=dict(persistentVolumeName="other"), nodeName="node")))
                if condition == "driver":
                    m["destinationDriver"] = "other"
                if condition == "class":
                    m["targetStorageClass"] = "different"
                if condition == "unregistered":
                    self.csi["spec"]["drivers"].clear()
                if condition == "slow":
                    m["copyMounts"]["slow"] = True
                if condition == "wait":
                    m["mountWait"] = {"state": "resumed"}
                if condition == "pressure":
                    self.j["transferStats"]["copyPressure"] = {"holding": True}
                if condition == "node":
                    self.node["status"]["conditions"][1]["status"] = "True"
                def read(path):
                    if "/events?" in path:
                        if condition == "forbidden":
                            raise ValueError("event read denied")
                        if condition == "page":
                            return dict(metadata={"continue": "more"}, items=self.warn)
                    return type(self).read(self, path)
                with patch.object(self, "read", read):
                    self.step()
                self.assertTrue(self.reader["spec"]["schedulingGates"])
                self.assertNotIn("direct", self.j["freshVerifier"]["stagger"])
                self.step()
                self.assertEqual(len(self.pods["k8ator-vm-r-0"]["spec"]["volumes"]), 2)

    def test_direct_rechecks_every_claim_and_never_bypasses_consumers(self):
        self.clean_path()
        with patch.dict(self.app["spec"], replicas=1):
            self.step()
        with patch.dict(self.pods, other=deepcopy(self.reader)):
            self.pods["other"]["metadata"]["uid"] = "other"
            self.step()
        self.va.append(dict(spec=dict(source=dict(persistentVolumeName="pvh"), nodeName="node")))
        self.step()
        self.assertNotIn("direct", self.j["freshVerifier"]["stagger"])
        self.va.clear()
        self.ids = dict(self.ids, h=dict(self.ids["h"], claimUid="changed"))
        with self.assertRaises(fresh_read.FreshReadError):
            self.step()
        self.assertEqual(self.actions, ["PATCH"])

    def test_direct_conflict_and_restart(self):
        self.clean_path()
        with patch.object(self, "save", side_effect=fresh_read.FreshReadError("conflict")):
            with self.assertRaises(fresh_read.FreshReadError):
                self.step()
        self.assertEqual(self.actions, ["PATCH"])
        with patch.object(worker_policy, "release_reader", side_effect=OSError()):
            with self.assertRaises(OSError):
                self.step()
        self.j = deepcopy(self.j)
        self.step()
        self.assertEqual(self.actions, ["PATCH", "PATCH"])
        with self.assertRaises(fresh_read.FreshReadError):
            vm.direct(dict(self.j["freshVerifier"]["stagger"], pins=["x"]), 8)

    def test_replay_committed_direct_blocks_any_destination_attachment(self):
        self.clean_path()
        with patch.object(worker_policy, "release_reader", side_effect=OSError("lost before patch")):
            with self.assertRaises(OSError):
                self.step()
        self.j = deepcopy(self.j)
        self.assertTrue(vm.direct(self.j["freshVerifier"]["stagger"], 8))
        for identity in self.ids.values():
            for status in ({"attached": True}, {"attached": False, "attachError": {"message": "waiting"}}):
                self.va = [dict(metadata=dict(uid="va"), status=status,
                                spec=dict(nodeName="node", source=dict(persistentVolumeName=identity["pv"])))]
                self.step()
                self.assertTrue(self.reader["spec"]["schedulingGates"])
                self.assertEqual(self.actions, ["PATCH"])
        self.va.clear()
        self.step()
        self.assertFalse(self.reader["spec"]["schedulingGates"])
        self.assertFalse(self.j["reopenAuthorized"])

    def test_unacknowledged_holder_never_adopted_and_expires_with_gated_reader(self):
        self.wide()
        self.step()
        original = self.kube

        def lose_response(verb, *args):
            response = original(verb, *args)
            if verb == "POST":
                raise OSError("lost creation response")
            return response

        with patch.object(self, "kube", side_effect=lose_response):
            with self.assertRaises(OSError):
                self.step()
        self.j = deepcopy(self.j)
        holder = self.pods["k8ator-vm-r-0"]
        self.assertEqual(holder["metadata"]["ownerReferences"][0]["uid"], "r")
        for _ in range(3):
            self.step()
        self.assertEqual(self.actions, ["PATCH", "POST"])
        self.assertEqual(self.j["freshVerifier"]["stagger"]["pins"], [])
        self.assertTrue(holder["spec"]["schedulingGates"])
        self.assertTrue(self.reader["spec"]["schedulingGates"])
        self.job["metadata"]["resourceVersion"] = "9"
        with patch.object(fs_recovery, "expired", return_value=True), patch.object(
                self, "kube", return_value={}) as api:
            self.step()
        self.assertEqual([c.args[0] for c in api.call_args_list], ["DELETE", "DELETE"])
        self.assertEqual([c.args[2]["preconditions"] for c in api.call_args_list],
                         [dict(uid="r", resourceVersion="1"), dict(uid="job", resourceVersion="9")])
        self.assertFalse(self.j["reopenAuthorized"])

    def test_direct_stall_falls_back_to_one_without_reusing_a_live_attachment(self):
        self.clean_path()
        self.step()
        self.pending(self.reader, "read")
        self.warn = [dict(type="Warning", reason="FailedMount", count=3,
                          involvedObject=dict(kind="Pod", name="reader", namespace="ns", uid="r"))]
        with patch.object(fs_recovery, "stalled_reader", return_value=False):
            self.step()
        self.assertEqual(self.actions[-1], "DELETE")
        self.reader["spec"] = deepcopy(self.job["spec"]["template"]["spec"])
        self.reader["metadata"]["uid"] = "replacement"
        self.reader["status"] = dict(phase="Pending")
        self.pods["reader"] = self.reader
        self.va = [dict(spec=dict(source=dict(persistentVolumeName="pvh"), nodeName="node"))]
        self.step()
        self.assertEqual(self.j["freshVerifier"]["podUid"], "r")
        self.va.clear()
        self.step()
        verifier = self.j["freshVerifier"]
        self.assertEqual(verifier["podUid"], "replacement")
        self.assertFalse(vm.direct(verifier["stagger"], 8))
        self.assertEqual(vm.batch_size(verifier["stagger"]), 1)
        self.assertTrue(self.reader["spec"]["schedulingGates"])

    def test_direct_rejects_oversized_group_and_old_or_stalled_reader(self):
        self.clean_path(9)
        self.assertNotIn("checkDirect", self.j["freshVerifier"]["stagger"])
        self.setUp()
        self.clean_path()
        self.assertNotIn("checkDirect", vm.plan(self.j, "r", api=self.api))
        self.assertNotIn("checkDirect", vm.plan(dict(self.j, freshVerifier=None), "r", stalled=True, api=self.api))

    def test_copy_ready_evidence_requires_complete_ready_and_three_clean_attachments(self):
        row = dict(copyMounts=dict(node="n"), helperUid="u", sourceDriver="d", destinationDriver="d")
        time0 = "2026-12-26T00:00:00Z"
        pod = dict(metadata=dict(uid="u"), spec=dict(nodeName="n"),
                   status=dict(phase="Running", containerStatuses=[
                       dict(name="copy", ready=True, restartCount=0, state={"running": {}})],
                       conditions=[dict(type=k, status="True", lastTransitionTime=time0) for k in ("PodScheduled", "Ready")]))
        vas = [dict(metadata=dict(uid=k), spec=dict(attacher="d"), status=dict(attached=True)) for k in "abc"]
        self.assertTrue(vm.copy_ready_at(pod, row, vas))
        for obj, update in [(pod["metadata"], dict(uid="old")), (vas[0]["metadata"], dict(uid="b")),
                            (vas[2]["status"], dict(attachError={"message": "busy"})),
                            (pod["status"]["containerStatuses"][0], dict(restartCount=1)),
                            (pod["status"]["conditions"][1], dict(lastTransitionTime="2026-12-26T00:00:20Z"))]:
            with patch.dict(obj, update):
                self.assertFalse(vm.copy_ready_at(pod, row, vas))

    def test_batch_requires_evidence_and_capacity(self):
        self.wide()
        row = self.j["members"]["a"]
        for obj, change in [(row["copyMounts"], dict(helper="old")), (row, dict(copyMounts={})),
                            (row["copyPlacement"], dict(scratchAttachmentUid="")),
                            (self.node["spec"], dict(unschedulable=True)),
                            (self.j["transferStats"], dict(peak=4)), (self.j["transferStats"], dict(copyLimit=1)),
                            (self.node["metadata"], dict(uid="new")),
                            (self.node["status"]["allocatable"], dict(pods="3")),
                            (self.quotas, dict(metadata={"continue":"next"})),
                            (self.quotas, dict(items=[{"spec":{"hard":{"pods":"8"}},
                                                      "status":{"hard":{"pods":"8"},"used":{"pods":"5"}}}]))]:
            with patch.dict(obj, change):
                self.assertIsNone(vm.plan(self.j, "r", api=self.api))
        self.api.get.side_effect = OSError()
        self.assertIsNone(vm.plan(self.j, "r", api=self.api))
        self.assertNotIn("batchSize", vm.plan(self.j, "r", stalled=True, api=self.api))

    def test_slow_mount_prepares_one_at_a_time(self):
        self.wide()
        self.j["members"]["b"]["copyMounts"]["slow"] = True
        self.assertEqual(vm.plan(self.j, "r", api=self.api)["batchSize"], 1)

    def test_batch_checks_second_binding_and_final_group(self):
        self.wide()
        self.step()
        self.step()
        saved = self.ids
        self.ids = dict(saved, b=dict(saved["b"], pvUid="other"))
        with self.assertRaises(fresh_read.FreshReadError):
            self.step()
        self.ids = saved
        self.step()
        self.ready(0)
        self.step()
        for i in (1, 2):
            self.step()
            self.step()
            self.ready(i)
        self.ids = dict(saved, a=dict(saved["a"], pvUid="other"))
        with self.assertRaises(fresh_read.FreshReadError):
            self.step()
        self.assertTrue(self.reader["spec"]["schedulingGates"])

    def test_batch_rejects_writable_second_claim_and_malformed_width(self):
        self.wide()
        spec = deepcopy(self.job["spec"]["template"]["spec"])
        spec["volumes"][1]["persistentVolumeClaim"]["readOnly"] = False
        with self.assertRaises(fresh_read.FreshReadError):
            vm.helper(self.reader, spec, 0, "node", 2)
        for bad in (True, 0, -1, 3, "2"):
            with self.assertRaises(fresh_read.FreshReadError):
                vm.batch_size(dict(batchSize=bad))
        self.step()
        self.step()
        self.pods["k8ator-vm-r-0"]["spec"]["volumes"][1]["persistentVolumeClaim"]["readOnly"] = False
        with self.assertRaises(mount_gate.MountGateRefusal):
            self.step()
        self.assertTrue(self.reader["spec"]["schedulingGates"])

    def test_batch_retry_waits_for_both_detaches(self):
        self.wide()
        self.step()
        self.step()
        self.step()
        self.pending(self.pods["k8ator-vm-r-0"], "hold")
        self.step()
        self.step()
        for pv in ("pva", "pvb"):
            self.va = [dict(spec=dict(source=dict(persistentVolumeName=pv), nodeName="node"))]
            self.step()
            self.assertEqual(self.actions[-1], "DELETE")
        self.va.clear()
        self.step()
        self.assertEqual(self.actions[-1], "POST")
        self.assertTrue(self.reader["spec"]["schedulingGates"])

    def test_order_restart_and_cleanup(self):
        self.step()
        for i in range(2):
            self.step()
            self.assertEqual(len(self.pods), i+2)
            self.assertEqual(i+1, len(self.j["freshVerifier"]["stagger"]["pins"]))
            self.j = deepcopy(self.j)
            self.step()
            self.step()
            self.assertEqual(len(self.pods), i+2)
            self.assertTrue(self.reader["spec"]["schedulingGates"])
            self.ready(i)
        self.step()
        self.assertFalse(self.reader["spec"]["schedulingGates"])
        self.assertNotIn("freshClient", self.j)
        self.reader["spec"]["nodeName"] = "node"
        self.reader["status"]["phase"] = "Succeeded"
        for pending in (True, False):
            self.assertEqual(pending, vm.draining(self.j["freshVerifier"], self.reader, self.job,
                                                  self.read, self.kube, "token"))
        self.assertEqual(list(self.pods), ["reader"])
        self.assertFalse(fresh_read.check_restart_receipt(self.j))

    def test_eligibility(self):
        row = self.j["members"]["a"]
        for obj, update in [(self.j, dict(filesystemStartupRecovery=False)), (self.j, dict(reopenAuthorized=True)),
                            (row, dict(destinationClassification="static")), (row["copyPlacement"], dict(nodeUid="bad")),
                            (row["rebuiltIntent"]["spec"], dict(accessModes=["ReadWriteOncePod"])),
                            (row["rebuiltIntent"]["spec"], dict(accessModes=["ReadWriteMany"])),
                            (row, dict(volumeMode="Block")), (row, dict(workerFailover=True))]:
            with patch.dict(obj, update):
                self.assertIsNone(vm.plan(self.j, "r", stalled=True))
        with patch.dict(row, dict(fileMountRetry=None)):
            self.assertIsNone(vm.plan(self.j, "r"))
            self.assertTrue(vm.plan(self.j, "r", stalled=True))

    def test_serial_placement_requires_unanimous_durable_copies(self):
        self.j["transferStats"] = dict(selection="attachments", peak=1, ceiling=1)
        self.assertIsNone(vm.plan(self.j, "r"))
        for key, row in self.j["members"].items():
            row["copyPlacement"].update(durableSingle=True, fileAttempt=key, issuedAttempt=key)
        self.assertEqual(vm.plan(self.j, "r")["nodeUid"], "uid")
        self.assertIsNone(fresh_read.copy_worker(self.j))
        self.step()
        self.step()
        self.assertEqual(self.actions, ["PATCH", "POST"])
        for change in [dict(nodeUid="changed"), dict(node="other"), dict(podUid="old"),
                       dict(fileAttempt=None), dict(issuedAttempt="other"), dict(durableSingle=False)]:
            with patch.dict(self.j["members"]["c"]["copyPlacement"], change):
                self.assertIsNone(vm.plan(self.j, "r"))
        for change in [dict(slotNodeUid="other"), dict(ceiling=2), dict(selection="missing")]:
            with patch.dict(self.j["transferStats"], change):
                self.assertIsNone(vm.plan(self.j, "r"))

    def test_foreign_claim_user_attachment_node_scale_and_uid(self):
        self.step()
        self.va = [dict(spec=dict(source=dict(persistentVolumeName="pva"), nodeName="other"))]
        self.step()
        self.va.clear()
        with patch.dict(self.app["spec"], dict(replicas=1)):
            self.step()
        with patch.dict(self.pods, dict(other=deepcopy(self.reader))):
            self.pods["other"]["metadata"]["uid"] = "other"
            self.step()
        with patch.dict(self.node["metadata"], dict(uid="changed")):
            self.step()
        self.assertEqual(self.actions, ["PATCH"])
        self.step()
        p = self.pods["k8ator-vm-r-0"]
        with patch.dict(p["metadata"], dict(uid="foreign")):
            self.step()
        with patch.dict(p["metadata"], dict(ownerReferences=[])):
            self.step()
        self.assertEqual(self.actions, ["PATCH", "POST"])

    def test_conflict_and_admission(self):
        self.step()
        with patch.object(self, "save", side_effect=ValueError("CAS conflict")):
            with self.assertRaises(ValueError):
                self.step()
        self.step()
        self.assertEqual(self.actions, ["PATCH", "POST"])
        self.j["freshVerifier"]["stagger"]["pins"] = ["1"]
        self.pods["k8ator-vm-r-0"]["spec"]["securityContext"]["fsGroup"] = 1
        with self.assertRaises(mount_gate.MountGateRefusal):
            self.step()
        self.assertEqual(self.actions[-1], "DELETE")
        self.assertTrue(self.reader["spec"]["schedulingGates"])

    def test_binding_change(self):
        self.step()
        self.step()
        self.ids = dict(self.ids, a=dict(self.ids["a"], pvUid="changed"))
        with self.assertRaises(fresh_read.FreshReadError):
            self.step()
        self.assertEqual(self.actions[-1], "POST")

    def pending(self, pod, name):
        pod["spec"].pop("schedulingGates", None)
        pod["spec"]["nodeName"] = "node"
        pod["status"] = dict(phase="Pending", conditions=[
            dict(type=k, status=v, lastTransitionTime="2020-01-01T00:00:00Z")
            for k, v in [("PodScheduled", "True"), ("PodReadyToStartContainers", "False")]],
            containerStatuses=[dict(name=name, restartCount=0, started=False, ready=False,
                                    state=dict(waiting=dict(reason="ContainerCreating")))])

    def test_single_holder_retry_waits_for_detach(self):
        self.step()
        self.step()
        self.step()
        self.pending(self.pods["k8ator-vm-r-0"], "hold")
        self.step()
        self.assertEqual(self.actions[-1], "DELETE")
        self.step()
        self.va = [dict(spec=dict(source=dict(persistentVolumeName="pva"), nodeName="node"))]
        self.step()
        self.assertEqual(self.actions[-1], "DELETE")
        self.va.clear()
        self.step()
        self.step()
        self.pending(self.pods["k8ator-vm-r-0"], "hold")
        self.step()
        self.assertEqual(self.actions.count("DELETE"), 1)
        self.assertEqual(self.j["freshVerifier"]["stagger"]["pins"], ["2"])

    def test_console_reconnect_keeps_pins_and_reports_progress(self):
        from k8ator import __main__ as main, journal_codec
        from k8ator.schedule import ScheduleError

        self.j["freshVerifier"]["stagger"]["pins"] = ["1", "2"]
        def api(verb, path, body, token):
            self.assertEqual(verb, "GET")
            if "configmaps" in path:
                return {"metadata": {"resourceVersion": "5"}, "data": {"journal": journal_codec.encode(self.j)}}
            if "/jobs/" in path:
                return self.job
            if "/pods?" in path:
                return {"items": [self.reader]}
            for n, pin in self.ids.items():
                if path.endswith("/" + n):
                    return dict(metadata=dict(uid=n), spec=dict(volumeName=pin["pv"]))
                if path.endswith("/" + pin["pv"]):
                    return dict(metadata=dict(uid=pin["pvUid"]), spec=dict(claimRef=dict(uid=n)))
            self.fail(path)

        def request(**extra):
            payload = dict(namespace="ns", runId="run", **extra)
            return main._group_readback(payload, "token", "actor", lambda *args: True, "image", None)[1]

        with patch.object(main, "_caller_kube", side_effect=api), patch(
                "k8ator.group_cutover.binding_metadata_problems", return_value=[]):
            result = request()
            self.assertTrue(result["resumed"])
            self.assertEqual(result["jobUid"], "job")
            self.assertEqual(result["podUid"], "r")
            self.assertEqual(request(collect=True, jobName=result["jobName"])["verificationMounts"], dict(ready=1, total=3))
            for change in [dict(uid="different"), dict(deletionTimestamp="terminating")]:
                with patch.dict(self.job["metadata"], change), self.assertRaises(ScheduleError):
                    request()

    def test_warning_requires_exact_pending_pod(self):
        self.pending(self.reader, "read")
        ref = dict(kind="Pod", name="reader", uid="r", namespace="ns")
        self.warn = [dict(type="Warning", reason="FailedMount", count=3, involvedObject=ref)]
        self.assertTrue(fs_recovery.reader_warning(self.reader, "ns", self.read))
        for obj, update in [(ref, dict(uid="different")), (ref, dict(namespace="wrong")),
                            (self.warn[0], dict(count=2)), (self.warn[0], dict(reason="FailedScheduling")),
                            (self.reader["status"]["containerStatuses"][0], dict(started=True))]:
            with patch.dict(obj, update):
                self.assertFalse(fs_recovery.reader_warning(self.reader, "ns", self.read))
