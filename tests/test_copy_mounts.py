import unittest
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import Mock, patch

from k8ator import copy_mounts as cm, mount_gate
from k8ator.block_cutover import CutoverError


class CopyMountTests(unittest.TestCase):
    def setUp(self):
        self.plan = dict(warm=False, stateClaim="scratch", fidelity="posix", runId="run",
                         parallelCopies="auto", quiesce="selected", confirmOverwriteDestination=True,
                         members=[dict(sourceClaim=k, sourcePv=k, destinationPv=k+"-new",
                                       volumeMode="Filesystem", expected=True) for k in ("a", "b")])
        self.row = dict(sourceClaim="a", destinationClaim="b", sourcePv="s", destinationPv="t",
                        sourceDriver="csi", destinationDriver="csi", sourceHandle="one", destinationHandle="two",
                        sourceClassification="dynamic-csi", destinationClassification="dynamic-csi",
                        helperToken="token", volumeMode="Filesystem", step="copying", intent="copy")
        self.j = dict(phase="copying", members={"a": self.row}, fileStartupStage="final",
                      filesystemStartupRecovery=True, reopenAuthorized=False, scale={"app": {}})
        self.node = cm.auto_slots.SourcePlacement("worker", "id", "csi", 2)
        self.disk = dict(spec=dict(volumeName="pv", accessModes=["ReadWriteOnce"], csi=dict(driver="csi")))
        self.pods = {}
        self.engine = SimpleNamespace(journal=self.j, plan=self.plan, namespace="test", api=Mock(),
                                      pod=self.pods.get, _mount_stages={}, _mount_placement=self.node, _source_placement=self.node,
                                      pvc=Mock(return_value=self.disk), pv=Mock(return_value=self.disk),
                                      now=Mock(return_value=0), idle_wait=20, save_journal=deepcopy,
                                      assert_writer=Mock())
        spec = dict(containers=[dict(name="copy", image="image", command=["--await-mount", "--durable-stage"],
                                     volumeMounts=[], env=[{"name": "TMPDIR"}])], volumes=[],
                    initContainers=[dict(name="state-access")], automountServiceAccountToken=False)
        for name, claim in (("source", "a"), ("destination", "b"), ("run-state", "scratch")):
            spec["volumes"].append(dict(name=name, persistentVolumeClaim=dict(claimName=claim, readOnly=name=="source")))
            spec["containers"][0]["volumeMounts"].append(dict(name=name, mountPath="/"+name, readOnly=name=="source"))
        self.issued = mount_gate.arm(dict(metadata=dict(name="helper", namespace="test",
                                         annotations={"k8ator.example/helper-token": "token"}), spec=spec))
        self.pods["helper"] = deepcopy(self.issued)
        self.pods["helper"]["metadata"].update(uid="h", resourceVersion="1")
        self.names = cm.names("test", "run", "a")
        self.engine.api.create.side_effect = self.create
        self.engine.api.patch.side_effect = self.release
        self.engine.api.delete.side_effect = self.delete
        for item, name, value in ((cm.auto_slots, "_quota", 3), (cm.auto_slots, "_healthy", True),
                                  (cm.mount_wait, "pins_on_node", ("worker", "id", {"pvUid":"disk","pv":"pv"}, {}))):
            p = patch.object(item, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)
        self.engine.api.get.side_effect = lambda path: self.pods.get(path.split("/")[-1], {})

    def create(self, path, obj):
        pod = deepcopy(obj)
        name = pod["metadata"]["name"]
        self.assertNotIn(name, self.pods)
        self.pods[name] = pod
        pod["metadata"].update(uid=name+"-uid-"+str(self.engine.api.create.call_count), resourceVersion="1")
        pod["status"] = {"phase":"Pending"}
        return pod

    def release(self, path, body):
        pod = self.engine.api.get(path)
        self.assertTrue(pod["spec"]["schedulingGates"])
        self.assertEqual(body["metadata"]["resourceVersion"], "1")
        pod["spec"].pop("schedulingGates")
        return pod

    def delete(self, path, body):
        name = path.split("/")[-1]
        meta = self.pods[name]["metadata"]
        self.assertEqual(body["preconditions"], dict(uid=meta["uid"], resourceVersion=meta["resourceVersion"]))
        self.pods.pop(name)

    def start(self):
        state = cm.select(self.engine, self.row, self.issued)
        self.row.update(helperUid="h", copyMounts=dict(state, helper="h"))
        steps = cm.start(self.engine, "a", self.issued)
        next(steps)
        return steps

    def ready(self, key):
        pod = self.pods[self.names[key]]
        pod["spec"]["nodeName"] = "worker"
        pod["status"] = dict(phase="Running", conditions=[dict(type="Ready", status="True")],
                             containerStatuses=[dict(state=dict(running={}), restartCount=0, ready=True)])

    def test_sequence_drain_and_no_write_access(self):
        steps = self.start()
        next(steps)
        self.assertNotIn(self.names["run-state"], self.pods)
        self.assertEqual(self.engine._mount_stages, {})
        self.ready("source")
        next(steps)
        self.assertEqual(self.engine._mount_stages, {"h": 1})
        for key, name in self.names.items():
            pod = self.pods[name]
            self.assertEqual(pod["metadata"]["ownerReferences"][0]["uid"], "h")
            spec = pod["spec"]
            self.assertNotIn("initContainers", spec)
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertEqual([v["name"] for v in spec["volumes"]], [key])
            worker, = spec["containers"]
            self.assertNotIn("env", worker)
            self.assertTrue(worker["volumeMounts"][0]["readOnly"])
        self.ready("run-state")
        self.assertEqual(list(steps), [])
        self.assertEqual(self.engine._mount_stages, {"h": 2})
        self.assertTrue(self.pods["helper"]["spec"]["schedulingGates"])
        current = self.pods["helper"]
        current["spec"].pop("schedulingGates")
        current["spec"]["nodeName"] = "worker"
        row = self.engine.journal["members"]["a"]
        self.assertEqual(list(cm.mounted(self.engine, row, self.issued, current)), [])
        self.assertEqual(list(self.pods), ["helper"])
        self.assertEqual(self.engine._mount_stages, {"h": 3})
        self.assertTrue(row["copyMounts"]["mounted"])
        self.assertFalse(row["copyMounts"]["pins"])
        self.assertNotIn("writePermit", row)

    def test_no_replacement_deletion(self):
        steps = self.start()
        self.pods[self.names["source"]]["metadata"]["uid"] = "different"
        with self.assertRaises(CutoverError):
            next(steps)
        with self.assertRaises(CutoverError):
            cm.remove(self.engine, self.row, self.issued)
        self.engine.api.delete.assert_not_called()

    def test_holder_retry_waits_for_detach_and_cannot_repeat(self):
        name = self.names["source"]
        with patch.object(cm.fs_recovery, "unstarted_pod", return_value=True), \
                patch("k8ator.block_release.pending", side_effect=[True, False]):
            steps = self.start()
            self.engine.now.return_value = cm.STARTUP_SECONDS
            next(steps)
            self.assertNotIn(name, self.pods)
            self.assertEqual(self.engine.api.create.call_count, 1)
            next(steps)
            self.assertEqual(self.engine.api.create.call_count, 2)
            self.engine.now.return_value *= 2
            with self.assertRaises(CutoverError):
                next(steps)
        self.assertEqual(self.engine.api.delete.call_count, 1)
        self.assertTrue(self.pods["helper"]["spec"]["schedulingGates"])

    def test_slow_holder_is_recorded_even_if_it_recovers(self):
        steps = self.start()
        self.engine.now.return_value = cm.auto_slots.FILE_PROGRESS_SECONDS
        self.ready("source")
        next(steps)
        self.assertTrue(self.engine.journal["members"]["a"]["copyMounts"]["slow"])

    def test_replaced_scratch_cannot_be_adopted(self):
        steps = self.start()
        self.ready("source")
        cm.mount_wait.pins_on_node.return_value = ("worker", "id", {"pvUid":"other","pv":"pv"}, {})
        resumed = cm.start(self.engine, "a", self.issued)
        with self.assertRaises(CutoverError):
            next(resumed)
        self.assertNotIn(self.names["run-state"], self.pods)
        steps.close()

    def test_stopped_generation_changed(self):
        steps = self.start()
        self.ready("source")
        cm.mount_wait.pins_on_node.return_value = ("worker", "id", {"pvUid":"disk","pv":"pv"}, {"app":2})
        with self.assertRaises(CutoverError):
            next(steps)
        self.assertNotIn(self.names["run-state"], self.pods)

    def test_holder_lost_before_parent(self):
        steps = self.start()
        self.ready("source")
        next(steps)
        self.ready("run-state")
        self.pods[self.names["source"]]["status"]["containerStatuses"][0]["restartCount"] = 1
        with self.assertRaises(CutoverError):
            next(steps)

    def test_denied_admission(self):
        self.pods["helper"]["spec"]["containers"][0]["volumeMounts"][0]["readOnly"] = False
        with self.assertRaises(CutoverError):
            self.start()
        self.engine.api.create.assert_not_called()

    def test_automatic_plan_runs_with_a_numeric_grant(self):
        self.row["sourceSnapshot"] = self.disk
        self.engine._mount_placement = cm.observe(self.engine)
        self.engine.plan = dict(self.plan, parallelCopies=1)
        self.assertIsNotNone(cm.select(self.engine, self.row, self.issued))
        self.engine._mount_placement = cm.observe(self.engine)
        self.assertIsNone(cm.select(self.engine, self.row, self.issued))

    def test_clean_growth_can_relax_but_stalls_or_retries_restore_pacing(self):
        self.row.update(sourceSnapshot=self.disk)
        self.engine.pressure = Mock()
        self.engine.pressure.holding.return_value = False
        first = dict(self.row, sourceClaim="b", step="copied", digest="verified")
        self.j["members"]["b"] = first
        stats = dict(selection="released", slotNodeUid="id", slotNode="worker",
                     copyShare=dict(reason="growth", slots=2), peak=1, limit=2)
        self.j["transferStats"] = stats
        self.engine.plan = dict(self.plan, parallelCopies=3, releasedNode="worker")
        def paced():
            return not cm._progressing(self.engine)
        self.assertFalse(paced())
        for reason in ("stall", "api", "waiting", "manual", "fair"):
            with patch.dict(stats["copyShare"], reason=reason):
                self.assertTrue(paced())
        for change in (dict(limit=1), dict(copyPressure=dict(holding=True)), dict(reason="waiting for progress")):
            with patch.dict(stats, change):
                self.assertTrue(paced())
        for change in (dict(digest=""), dict(step="copying"), dict(fileMountRetry={"attempt":1}),
                       dict(copyMounts={"slow":True}), dict(copyMounts={"retries":{"source":"old"}})):
            with patch.dict(first, change):
                self.assertTrue(paced())
        self.engine.pressure.holding.return_value = True
        self.assertTrue(paced())

    def overlap(self):
        from k8ator.group_cutover import RUN_LABEL, helper_pod_name
        self.engine.pressure = Mock()
        self.engine.pressure.holding.return_value = False
        self.plan.update(releasedNode="worker", parallelCopies=3)
        self.j["transferStats"] = dict(selection="released", slotNodeUid="id", slotNode="worker",
                                       copyShare=dict(reason="growth", slots=3), peak=3, limit=3)
        self.row.update(sourceSnapshot=self.disk, helperUid="h",
                        copyMounts=dict(helper="h", node="worker", nodeUid="id", pins={}, retries={}))
        state = dict(uid="claim", pvUid="scratch-pv", pv="pv", driver="csi", handle="scratch")
        pin = dict(podUid="old", node="worker", nodeUid="id", durableSingle=True, state=state,
                   scratchAttachmentUid="attach")
        self.j["members"]["b"] = dict(self.row, sourceClaim="b", step="copied", helperUid="old",
                                       copyPlacement=pin, digest="verified", copyMounts={})
        self.plan["members"].append(dict(sourceClaim="c"))
        self.j["members"]["c"] = dict(self.row, sourceClaim="c", helperUid="other", copyMounts={})
        name = helper_pod_name("test", "run", "c")
        pod = self.pods[name] = deepcopy(self.issued)
        pod["metadata"].update(name=name, uid="other", labels={RUN_LABEL:"run"})
        pod["spec"].pop("schedulingGates")
        pod["spec"]["nodeName"] = "worker"
        pod["status"] = {"phase":"Running"}
        disk = dict(metadata=dict(uid="attach"), status=dict(attached=True),
                    spec=dict(source=dict(persistentVolumeName="pv"), attacher="csi", nodeName="worker"))
        self.attachments = [disk]
        for item, key, val in ((cm.worker_loss, "_state", deepcopy(state)), (cm, "inventory_items", self.attachments)):
            p = patch.object(item, key, return_value=val)
            p.start()
            self.addCleanup(p.stop)
        self.assertTrue(cm._progressing(self.engine))
        return pod, disk

    def test_growth_with_continuous_scratch_publish(self):
        peer, _ = self.overlap()
        self.assertEqual(list(cm.start(self.engine, "a", self.issued)), [])
        self.assertTrue(self.row["copyMounts"]["shared"])
        self.engine.api.create.assert_not_called()
        self.assertNotIn("writePermit", self.row)
        # Re-enter the gate after the last user drained. Never reuse shared=True.
        peer["metadata"]["deletionTimestamp"] = "now"
        next(cm.start(self.engine, "a", self.issued))
        self.assertIn(self.names["source"], self.pods)
        self.assertNotIn(self.names["run-state"], self.pods)

    def test_full_drain_despite_prior_growth(self):
        self.overlap()
        self.j["members"]["c"].update(step="copied", digest="verified")
        self.attachments.clear()
        next(cm.start(self.engine, "a", self.issued))
        cm.inventory_items.assert_not_called()
        self.assertTrue(self.pods["helper"]["spec"]["schedulingGates"])
        self.assertIn(self.names["source"], self.pods)

    def test_only_same_live_attachment_and_current_consumer_allow_overlap(self):
        peer, disk = self.overlap()
        def shared():
            return cm._shared_scratch(self.engine, self.row)
        self.assertTrue(shared())
        for target, update in (
            (disk["metadata"], dict(uid="new")), (disk["metadata"], dict(deletionTimestamp="now")),
            (disk["spec"], dict(attacher="other")), (disk["spec"], dict(nodeName="other")),
            (disk["status"], dict(attached=False)), (disk["status"], dict(attachError={"message":"failed"})),
            (disk["status"], dict(detachError={"message":"failed"})),
            (peer["metadata"], dict(uid="other-pod")), (peer["metadata"], dict(annotations={})),
            (peer["status"], dict(phase="Succeeded")), (peer["spec"], dict(nodeName="other")),
            (peer["spec"], dict(volumes=[])), (peer["spec"], dict(schedulingGates=[dict(name="hold")])),
            (cm.worker_loss._state.return_value, dict(pvUid="new")),
            (self.j["members"]["b"]["copyPlacement"], dict(nodeUid="replacement")),
        ):
            with self.subTest(change=update), patch.dict(target, update):
                self.assertFalse(shared())
        self.attachments.append(deepcopy(disk))
        self.assertFalse(shared())
        self.attachments.clear()
        self.assertFalse(shared())
        cm.inventory_items.side_effect = CutoverError(["partial inventory"])
        self.assertFalse(shared())

    def test_scope_and_quota(self):
        self.assertTrue(cm.candidate(self.plan))
        for change in (dict(warm=True), dict(fidelity="block"), dict(parallelCopies=2), dict(copyNode="worker"),
                       dict(unixNfs=True), dict(quiesce="external"), dict(cloneSeed=True)):
            self.assertFalse(cm.candidate(dict(self.plan, **change)))
        for change in (dict(stageRetry=True), dict(writePermit=True), dict(written=True), dict(sourceDriver="other")):
            self.assertIsNone(cm.select(self.engine, dict(self.row, **change), self.issued))
        for change in (dict(volumeName=""), dict(accessModes=["ReadWriteMany"]), dict(nodeAffinity={"required":{}})):
            with patch.object(self.engine, "pvc", return_value=dict(spec=dict(self.disk["spec"], **change))), \
                    patch.object(self.engine, "pv", return_value=dict(spec=dict(self.disk["spec"], **change))):
                self.assertIsNone(cm.select(self.engine, self.row, self.issued))
        cm.auto_slots._quota.return_value = 2
        self.assertIsNone(cm.select(self.engine, self.row, self.issued))
