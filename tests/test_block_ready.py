import copy
import errno
import hashlib
import json
import os
import tempfile
import unittest
from unittest.mock import Mock, patch

from k8ator import block_ready as ready
from k8ator.block_cutover import BlockCopyError, CutoverError
from k8ator.group_cutover import GroupEngine, render_bundle
from k8ator.progress import group_status


class DeviceReads(unittest.TestCase):
    def test_direct_reads_and_zero_extension(self):
        sector = 4096
        with tempfile.NamedTemporaryFile() as f:
            f.write(os.urandom(5 * sector))
            f.flush()
            original = ready.reference(f.fileno(), 5 * sector, 8 * sector, sector)
            f.truncate(8 * sector)
            f.flush()
            self.assertEqual(ready.offsets(5 * sector, 8 * sector, sector),
                             [0, 2 * sector, 4 * sector, 5 * sector, 7 * sector])
            with patch.object(ready, "_require_block", return_value=0), \
                 patch.object(ready, "_size_fd", return_value=8 * sector), \
                 patch.object(ready, "_logical_sector", return_value=sector):
                def sample():
                    return ready.read_device(f.name, 5 * sector, 8 * sector, sector)
                self.assertEqual(sample(), original["sampleSha256"])
                os.pwrite(f.fileno(), b"x", 7 * sector)
                self.assertNotEqual(sample(), original["sampleSha256"])

    def test_unaligned_short_changed_geometry_and_wrong_type(self):
        self.assertEqual(ready.offsets(512, 512, 512), [0])
        for sizes in [(512, 256, 512), (512, 513, 512), (8192, 8192, 0)]:
            with self.assertRaises(BlockCopyError):
                ready.offsets(*sizes)
        with self.assertRaisesRegex(BlockCopyError, "short"):
            ready.fingerprint(4096, 4096, 4096, lambda _: b"x")
        with tempfile.NamedTemporaryFile() as f:
            with self.assertRaisesRegex(BlockCopyError, "block device"):
                ready.read_device(f.name, 512, 512, 512)
            with patch.object(ready, "_require_block", return_value=0), \
                 patch.object(ready, "_size_fd", return_value=1024):
                with self.assertRaisesRegex(BlockCopyError, "capacity"):
                    ready.read_device(f.name, 512, 512, 512)

    def test_retries_transient_errors_only_and_returns_immediately(self):
        with patch.object(ready, "read_device") as read, patch.object(ready.time, "sleep") as sleep:
            read.side_effect = ["ok", OSError(errno.EIO, "no path"), "ok", PermissionError(errno.EACCES, "access")]
            self.assertEqual(ready.observe(512, 512, 512, 10), "ok")
            sleep.assert_not_called()
            self.assertEqual(ready.observe(512, 512, 512, 10), "ok")
            sleep.assert_called_once()
            with self.assertRaises(PermissionError):
                ready.observe(512, 512, 512, 10)
            self.assertEqual(sleep.call_count, 1)

    def test_error_deadline(self):
        with patch.object(ready, "read_device", side_effect=OSError(errno.ENXIO, "gone")), \
             patch.object(ready.time, "monotonic", side_effect=[1, 3]):
            with self.assertRaises(OSError):
                ready.observe(512, 512, 512, 2)


class ReboundReader(unittest.TestCase):
    def setUp(self):
        self.digest = hashlib.sha256(b"from frozen disk").hexdigest()
        self.plan = dict(runId="move", namespace="lab", fidelity="block", image="img",
                         quiesce="manual", members=[dict(sourceClaim="data", destinationClaim="next",
                                                         volumeMode="Block", targetStorageClass="new")])
        self.member = dict(sourceClaim="data", step="rebound", volumeMode="Block", bytes=4096,
                           rebuiltUid="rebuilt", destinationPvUid="dest", written=True,
                           blockVerification=dict(fullDeviceDigest=True, sampleSha256=self.digest, logicalSector=512))
        self.e = Mock(spec=GroupEngine, namespace="lab", idle_wait=10, plan=self.plan, api=Mock())
        self.e.journal = dict(members={"data": self.member}, destinationWritten=True, phase="swapping",
                              reopenAuthorized=False, scale={})
        self.e.save_journal.side_effect = copy.deepcopy
        self.e.restart_audit.return_value = {"ok": True}
        self.meta = dict(name=ready.pod_name("lab", "move", "data"), uid="reader", resourceVersion="9")
        self.termination = {"exitCode": 0, "message": json.dumps({"sampleSha256": self.digest})}
        self.pod = {"metadata": self.meta, "status": {"phase": "Succeeded", "containerStatuses": [
            {"name": "probe", "state": {"terminated": self.termination}}]}}
        self.e.api.create.return_value = copy.deepcopy(self.pod)
        self.e.pod.return_value = self.pod
        self.e.now = Mock(return_value=0)
        self.e.sleep = Mock()
        gate = patch.object(ready, "review_and_release")
        self.release = gate.start()
        self.addCleanup(gate.stop)

    def complete(self):
        GroupEngine.mark_complete(self.e)

    def test_failure_records_node_job_and_reader_separately(self):
        self.e.journal.update(writerPodUid="worker-uid")
        self.e.find_pod.return_value = {"metadata": {
            "uid": "worker-uid", "namespace": "lab", "labels": {"k8ator.example/group-cutover-run": "move"},
            "ownerReferences": [dict(apiVersion="batch/v1", kind="Job", controller=True,
                                     name="the-job", uid="job-uid")]}}
        self.pod["spec"] = dict(nodeName="worker-b")
        self.termination["message"] = json.dumps({"sampleSha256": "0" * 64})
        with self.assertRaises(CutoverError):
            self.complete()
        result = self.e.journal
        self.assertEqual(result["failedWriter"]["jobUid"], "job-uid")
        self.assertNotIn("readerUid", result["deviceCheck"])
        self.assertFalse(result["reopenAuthorized"])
        row, = group_status(result)["readerHistory"]
        self.assertEqual((row["readerUid"], row["node"], row["stage"]), ("reader", "worker-b", "handoff"))
        self.e.api.delete.reset_mock()
        ready.cleanup_previous(self.e)
        self.e.api.delete.assert_not_called()
        self.termination["message"] = json.dumps({"sampleSha256": self.digest})
        self.pod["metadata"]["uid"] = "new"
        self.e.api.create.return_value = copy.deepcopy(self.pod)
        self.complete()
        self.assertNotIn("failedWriter", self.e.journal)
        self.assertEqual(group_status(self.e.journal)["readerHistory"], [row])
        self.assertEqual(self.e.journal["deviceCheck"]["state"], "ready")

    def test_handoff_and_restart_follow_the_recorded_worker(self):
        from k8ator.group_cutover import same_node_affinity
        self.member["blockNode"] = "worker-b"
        self.pod["spec"] = dict(nodeName="worker-b")
        self.complete()
        self.assertEqual(self.e.api.create.call_args.args[1]["spec"]["affinity"], same_node_affinity("worker-b"))
        self.pod["spec"] = dict(nodeName="worker-a")
        with self.assertRaisesRegex(CutoverError, "outside the copy worker"):
            ready.inspect(self.e, "data", self.member)

    def test_placement_before_quiesce_and_on_resume(self):
        from k8ator.group_cutover import place_block_pairs, helper_pod, same_node_affinity
        self.e.helper_uids.return_value = {"old"}
        self.member.update(step="pending", destinationClaim="next")
        def live(node, uid):
            return dict(kind="Pod", metadata=dict(uid=uid), spec=dict(nodeName=node, volumes=[
                dict(persistentVolumeClaim=dict(claimName="data"))]))
        with patch.dict(os.environ, K8ATOR_BLOCK_PROBE_NODE="worker-a"):
            place_block_pairs(self.e, [])
            self.assertEqual(self.e.journal["members"]["data"]["blockNode"], "worker-a")
            place_block_pairs(self.e, [live("worker-b", "app"), live("worker-c", "old")])
            place_block_pairs(self.e, [])
        row = self.e.journal["members"]["data"]
        self.assertEqual(row["blockNode"], "worker-b")
        def spec():
            return helper_pod("lab", "move", row, self.plan, "token", raw_recovery=True)["spec"]
        self.assertNotIn("nodeName", spec())
        self.assertEqual(spec()["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"],
                         same_node_affinity("worker-b")["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"])
        self.assertNotIn("preferredDuringSchedulingIgnoredDuringExecution", spec()["affinity"]["nodeAffinity"])
        with self.assertRaises(CutoverError):
            place_block_pairs(self.e, [live("worker-b", "one"), live("worker-c", "two")])
        self.plan["copyNode"] = "manual"
        self.assertEqual(spec()["nodeSelector"], {"kubernetes.io/hostname": "manual"})
        self.assertNotIn("requiredDuringSchedulingIgnoredDuringExecution", spec().get("affinity", {}).get("nodeAffinity", {}))

    def test_handoff_depends_on_fresh_reader_and_drain(self):
        self.complete()
        self.release.assert_called_once()
        self.e.api.delete.assert_called_once()
        self.assertEqual(self.e.api.delete.call_args.args[1]["preconditions"], {"uid": "reader", "resourceVersion": "9"})
        self.assertEqual(self.e.before_write.call_count, 2)
        journal = self.e.journal
        evidence = journal["members"]["data"]["deviceReadiness"]
        self.assertEqual((evidence["claimUid"], evidence["pvUid"]), ("rebuilt", "dest"))
        self.assertTrue(group_status(journal)["cutover"])
        self.assertEqual(journal["deviceCheck"]["state"], "ready")
        self.e.release_all_locks.assert_called_once()

    @patch.dict(os.environ, {"K8ATOR_RAW_MONITOR": "enabled", "K8ATOR_RECOVERY_INTERVAL": "30"})
    def test_pending_attach_keeps_one_reader_until_verified(self):
        # Kubernetes retries the attachment. The reader remains Pending and
        # there is no evidence of a missing device for this particular pod.
        self.member.update(destinationPv="new-disk", blockNode="worker-a")
        self.pod["spec"] = {"nodeName": "worker-a"}
        pending = {"metadata": self.meta, "spec": self.pod["spec"], "status": {"phase": "Pending"}}
        running = dict(pending, status={"phase": "Running"})
        self.e.api.get.return_value = {"data": {"worker-a": json.dumps({"old-reader": {"new-disk": "8:2"}})}}
        self.e.pod.side_effect = [pending, pending, running, self.pod, self.pod]

        def still_closed(_):
            self.assertFalse(self.e.journal["reopenAuthorized"])
            self.assertEqual(self.e.journal["deviceCheck"]["state"], "checking")
            self.assertNotIn("deviceReadiness", self.e.journal["members"]["data"])
            self.e.api.delete.assert_not_called()
            self.e.release_all_locks.assert_not_called()

        self.e.sleep.side_effect = still_closed
        self.complete()
        self.assertEqual(self.e.sleep.call_count, 3)
        self.e.api.create.assert_called_once()
        self.e.api.delete.assert_called_once()
        row = self.e.journal["members"]["data"]
        self.assertEqual(row["deviceReadiness"]["podUid"], "reader")
        self.assertNotIn("deviceRetries", row)
        self.assertFalse(self.e.journal["reopenAuthorized"])

    def restart_engine(self):
        e = self.e
        e.journal.update(phase="complete", generation=3, writerPodUid="w", scale={"app": {"replicas": 1}},
                         deviceCheck={"state": "ready", "count": 1})
        e.writer_uid = "w"
        e.read_config.return_value = {"data": {"journal": json.dumps(e.journal)}}
        e._record_restart_audit.return_value = []
        return e

    @patch.dict(os.environ, {"K8ATOR_RAW_COPY_GATE": "0", "K8ATOR_RAW_MONITOR": ""})
    def test_pending_attach_then_bad_read_cannot_reopen_application(self):
        e = self.restart_engine()
        self.termination["message"] = json.dumps({"sampleSha256": "b" * 64})
        self.pod["spec"] = {"nodeName": "worker-a"}
        pending = {"metadata": self.meta, "spec": self.pod["spec"], "status": {"phase": "Pending"}}
        e.pod.side_effect = [pending, self.pod, self.pod]
        with self.assertRaisesRegex(CutoverError, "expected data"):
            GroupEngine.restore(e)
        e.api.create.assert_called_once()
        e._put_scale.assert_not_called()
        self.assertFalse(e.journal["reopenAuthorized"])
        self.assertEqual(e.journal["deviceCheck"]["state"], "failed")

    def test_wrong_content_denies_handoff_and_retry_probes_again(self):
        self.termination["message"] = json.dumps({"sampleSha256": "b" * 64})
        with self.assertRaisesRegex(CutoverError, "expected data"):
            self.complete()
        report = group_status(self.e.journal)
        self.assertFalse(report["cutover"])
        self.assertEqual(report["status"], "Failed")
        self.assertIn("Keep writers stopped", report["reason"])
        self.e.release_all_locks.assert_not_called()
        self.termination["message"] = json.dumps({"sampleSha256": self.digest})
        self.complete()
        self.assertEqual(self.e.api.create.call_count, 2)
        self.assertTrue(group_status(self.e.journal)["cutover"])

    def test_wrong_pod_never_read_or_deleted(self):
        self.meta.update(uid="replacement")
        with self.assertRaisesRegex(CutoverError, "identity"):
            self.complete()
        self.e.api.delete.assert_not_called()
        self.e.journal["deviceCheck"] = dict(state="checking", claim="data", readerUid="reader")
        with self.assertRaises(CutoverError):
            ready.cleanup_previous(self.e)
        self.e.api.delete.assert_not_called()

    def test_rebound_identity_change_after_read(self):
        self.e.restart_audit.side_effect = [{"ok": True}, {"ok": True}, {"ok": False, "reasons": ["PV changed"]}]
        with self.assertRaisesRegex(CutoverError, "PV changed"):
            self.complete()
        self.e.release_all_locks.assert_not_called()

    def test_reader_timeout_and_missing_evidence(self):
        self.pod["status"] = dict(phase="Pending")
        self.e.now.side_effect = [0, 11]
        with self.assertRaisesRegex(CutoverError, "Timed out"):
            self.complete()
        self.e.api.delete.assert_called_once()
        self.e.journal["members"]["data"].pop("blockVerification")
        with self.assertRaisesRegex(CutoverError, "Missing verified"):
            self.complete()
        self.assertEqual(self.e.api.create.call_count, 1)

    def test_restore_rechecks_and_leaves_scale_at_zero_on_error(self):
        e = self.restart_engine()
        self.termination.update(exitCode=1, message='{"error":"EIO"}')
        with self.assertRaisesRegex(CutoverError, "EIO"):
            GroupEngine.restore(e)
        self.assertFalse(e.journal["reopenAuthorized"])
        self.assertEqual(group_status(e.journal)["deviceCheck"]["stage"], "restart")
        e._put_scale.assert_not_called()

    def missing(self):
        stale = copy.deepcopy(self.pod)
        stale["spec"] = {"nodeName": "worker-a"}
        stale["status"]["phase"] = "Failed"
        stale["status"]["containerStatuses"][0]["state"]["terminated"].update(
            exitCode=1, message=json.dumps({"error": "device gone", "missingDevice": "8:123"}))
        return stale

    @patch.dict(os.environ, {"K8ATOR_RAW_COPY_GATE": "1"})
    def test_missing_device_gets_one_fresh_read_after_detach(self):
        stale, fresh = self.missing(), copy.deepcopy(self.pod)
        fresh["metadata"]["uid"] = "fresh"
        self.e.api.create.side_effect = [stale, fresh]
        self.e.pod.side_effect = [stale, stale, fresh, fresh]
        checks = []
        self.e.before_write.side_effect = lambda **kw: checks.append(self.e.journal.get("deviceCheck", {}).copy())
        self.complete()
        self.assertEqual(checks[1]["recovery"], {"device": "8:123", "node": "worker-a"})
        self.assertNotIn("recovery", checks[2])
        self.assertEqual(self.e.api.delete.call_count, 2)
        member = self.e.journal["members"]["data"]
        self.assertEqual(member["deviceRetries"], {"handoff": "reader"})
        self.assertEqual(member["deviceReadiness"]["podUid"], "fresh")
        row, = group_status(self.e.journal)["readerHistory"]
        self.assertEqual((row["readerUid"], row["result"]), ("reader", "rechecking"))
        self.assertEqual(group_status(self.e.journal)["deviceCheck"]["retries"], 1)

    @patch.dict(os.environ, {"K8ATOR_RAW_COPY_GATE": "1"})
    def test_missing_again_cannot_loop_or_reopen(self):
        self.e.pod.return_value = self.missing()
        with self.assertRaisesRegex(CutoverError, "disappeared"):
            self.complete()
        self.assertEqual(self.e.api.create.call_count, 2)
        self.assertFalse(self.e.journal["reopenAuthorized"])
        self.assertNotIn("recovery", self.e.journal["deviceCheck"])
        self.e.release_all_locks.assert_not_called()

    @patch.dict(os.environ, {"K8ATOR_RAW_COPY_GATE": "1"})
    def test_detach_failure_never_starts_a_replacement(self):
        self.e.pod.return_value = self.missing()
        self.e.before_write.side_effect = [None, CutoverError(["still attached"])]
        with self.assertRaisesRegex(CutoverError, "still attached"):
            self.complete()
        self.e.api.create.assert_called_once()
        self.e.release_all_locks.assert_not_called()

    @patch.dict(os.environ, {"K8ATOR_RAW_COPY_GATE": ""})
    def test_no_recovery_by_default(self):
        self.e.pod.return_value = self.missing()
        with self.assertRaisesRegex(CutoverError, "device gone"):
            self.complete()
        self.e.api.create.assert_called_once()



    @patch.dict(os.environ, {"K8ATOR_RAW_COPY_GATE": "0", "K8ATOR_RAW_MONITOR": "ds:7:hash",
                             "K8ATOR_RECOVERY_INTERVAL": "60"}, clear=True)
    def test_plain_read_error_cannot_trigger_deferred_release(self):
        self.termination.update(exitCode=1, message='{"error":"EIO"}')
        self.pod["status"]["phase"] = "Failed"
        with self.assertRaisesRegex(CutoverError, "EIO"):
            self.complete()
        self.assertNotIn("deviceRetries", self.e.journal["members"]["data"])
        self.e.api.create.assert_called_once()

    def test_role_only_names_its_own_reader(self):
        role = next(obj for obj in render_bundle(self.plan) if obj["kind"] == "Role")
        rules = [r for r in role["rules"] if "pods" in r["resources"] and "delete" in r["verbs"]]
        self.assertEqual(len(rules), 1)
        self.assertIn(self.meta["name"], rules[0]["resourceNames"])
        self.assertNotIn(ready.pod_name("lab", "other", "data"), rules[0]["resourceNames"])

    @staticmethod
    def attachment(pv="pv-data", attached=True):
        return dict(metadata=dict(name="attach-"+pv, uid="uid-"+pv),
                    spec=dict(nodeName="worker", attacher="driver", source=dict(persistentVolumeName=pv)),
                    status=dict(attached=attached))

    def parallel(self, failure=None):
        from types import SimpleNamespace
        self.e.pressure = SimpleNamespace(constrain=lambda width, *_: (width, False))
        self.e.journal["transferStats"] = {}
        self.plan["parallelCopies"] = "auto"
        self.e.now.side_effect = None
        clock = [0]
        self.e.now.side_effect = lambda: clock[0]
        self.e.sleep.side_effect = lambda delay: clock.__setitem__(0, clock[0]+delay)
        live, releases, attempts = {}, [], {}
        self.member["targetStorageClass"] = "first"
        for claim in ("logs", "more"):
            self.e.journal["members"][claim] = dict(self.member, targetStorageClass=claim, sourceClaim=claim, rebuiltUid=claim,
                                                     destinationPvUid="pv-"+claim)
        for name, row in self.e.journal["members"].items():
            row.update(destinationPv="pv-"+name, blockNode="worker", destinationDriver="driver")
        self.e.api.get.return_value = dict(items=[self.attachment("pv-"+n) for n in self.e.journal["members"]])
        gate = patch.object(ready.auto_slots, "raw_window", return_value=2)
        gate.start()
        self.addCleanup(gate.stop)

        def create(_, obj):
            name = obj["metadata"]["name"]
            attempts[name] = attempts.get(name, 0)+1
            pod = copy.deepcopy(self.pod)
            pod["metadata"].update(name=name, uid=name+str(attempts[name]))
            pod["spec"] = {"nodeName": "worker"}
            if failure and name == self.meta["name"] and attempts[name] == 1:
                if failure == "gone":
                    pod["status"] = self.missing()["status"]
                else:
                    pod["status"]["containerStatuses"][0]["state"]["terminated"]["message"] = "{}"
            live[name] = [pod, False]
            return copy.deepcopy(pod)

        def read(name):
            pod, seen = live[name]
            live[name][1] = True
            return pod if seen else dict(pod, status={"phase":"Pending"})

        def delete(path, options):
            pod, _ = live.pop(path.split("/")[-1])
            self.assertEqual(pod["metadata"]["uid"], options["preconditions"]["uid"])
            releases.append(pod["metadata"]["uid"])

        self.e.api.create.side_effect = create
        self.e.pod.side_effect = read
        self.e.api.delete.side_effect = delete
        self.e.before_write.side_effect = lambda **kw: self.assertFalse(live)
        return live, releases

    def test_only_first_reader_waits_for_confirmed_attachment(self):
        live, releases = self.parallel()
        read = self.e.pod.side_effect
        pending = self.attachment(attached=False)
        pending["status"]["attachError"] = {"message": "retry"}
        events = iter([{"items": []}, {"items": [pending]}, pending, self.attachment()])
        paths = []

        def get(path):
            self.assertEqual(len(live), 1)
            paths.append(path)
            return next(events)

        def pod(name):
            if len(paths) < 4:
                return dict(live[name][0], status={"phase": "Pending"})
            return read(name)

        self.e.api.get.side_effect = get
        self.e.pod.side_effect = pod
        self.complete()
        base = ready.auto_slots.STORAGE + "volumeattachments"
        self.assertEqual(paths, [base, base, base+"/attach-pv-data", base+"/attach-pv-data"])
        self.assertEqual(len(releases), 3)
        self.assertEqual(self.e.journal["deviceCheck"]["peak"], 2)
        self.assertFalse(live)

    def test_ambiguous_or_replaced_attachment_cannot_expand_batch(self):
        self.parallel()
        item = self.attachment()
        for update in (dict(metadata={"uid": "changed"}), dict(metadata={"name": "different"}),
                       dict(metadata={"deletionTimestamp": "now"}), dict(spec={"nodeName": "other"}),
                       dict(spec={"attacher": "other"}), dict(spec={"source": {"persistentVolumeName": "other"}}),
                       dict(status={"detachError": {"message": "error"}})):
            changed = copy.deepcopy(item)
            for key, value in update.items():
                changed[key].update(value)
            self.e.api.get.side_effect = [{"items": [self.attachment(attached=False)]}, changed]
            probe = ready.auto_slots.reader_attachment(self.e.api, self.member)
            self.assertEqual(list(probe), [False], update)
        for page in ({"items": [item, item]}, {"metadata": {"continue": "more"}, "items": [item]},
                     {"items": [{}]}, None, TimeoutError()):
            self.e.api.get.side_effect = [page]
            self.assertFalse(list(ready.auto_slots.reader_attachment(self.e.api, self.member)))

    def test_missing_attachment_observation_drains_one_then_rechecks(self):
        live, releases = self.parallel()
        self.e.api.get.return_value = {"items": []}
        self.complete()
        self.assertFalse(live)
        self.assertEqual(len(releases), 3)
        self.assertEqual(self.e.journal["deviceCheck"].get("peak", 1), 1)
        self.assertEqual(self.e.api.get.call_count, 2)
        self.assertEqual(self.e.before_write.call_count, 4)

    def test_failed_lead_attachment_does_not_launch_siblings_or_extend_deadline(self):
        live, releases = self.parallel()
        pending = self.attachment(attached=False)
        self.e.api.get.side_effect = lambda path: {"items": [pending]} if path.endswith("attachments") else pending
        self.e.pod.side_effect = lambda name: dict(live[name][0], status={"phase": "Pending"})
        with self.assertRaisesRegex(CutoverError, "Timed out waiting"):
            self.complete()
        self.assertEqual(self.e.now(), self.e.idle_wait)
        self.assertEqual(len(releases), 1)
        self.assertFalse(live)
        self.assertFalse(self.e.journal["reopenAuthorized"])
        self.e.release_all_locks.assert_not_called()

    def test_late_confirmation_cannot_admit_a_sibling(self):
        live, releases = self.parallel()

        def late(path):
            self.e.sleep(self.e.idle_wait)
            return {"items": [self.attachment()]}

        self.e.api.get.side_effect = late
        with self.assertRaisesRegex(CutoverError, "Timed out waiting"):
            self.complete()
        self.assertEqual(len(releases), 1)
        self.assertFalse(live)
        self.assertFalse(self.e.journal["reopenAuthorized"])

    def test_confirmed_attachment_still_respects_reduced_share(self):
        live, releases = self.parallel()
        share = Mock()
        share.limit.return_value = 1
        self.e.journal["deviceCheck"] = {"stage": "handoff"}
        result = ready._readers(self.e, ["data", "logs"], share=share)
        share.limit.assert_called_once_with(2, 1, 2)
        self.assertEqual(set(result), {"data"})
        self.assertEqual(len(releases), 1)
        self.assertFalse(live)

    def test_parallel_readers_drain_before_next_batch(self):
        live, releases = self.parallel()
        self.complete()
        self.assertFalse(live)
        self.assertEqual(len(set(releases)), 3)
        self.assertEqual(self.e.journal["deviceCheck"]["peak"], 2)
        self.assertEqual(self.e.before_write.call_count, 3)
        for name, row in self.e.journal["members"].items():
            proof = row["deviceReadiness"]
            self.assertEqual(proof["claimUid"], row["rebuiltUid"])
            self.assertEqual(proof["pvUid"], row["destinationPvUid"])
            self.assertIn(proof["podUid"], releases)

    def wide_group(self, failure=None):
        live, releases = self.parallel(failure)
        members = self.e.journal["members"]
        for i in range(len(members), 17):
            name = "volume-%02d" % i
            members[name] = dict(self.member, sourceClaim=name, rebuiltUid=name,
                                 destinationPvUid="pv-"+name, destinationPv="pv-"+name)
        self.e.api.get.return_value = dict(items=[self.attachment("pv-"+n) for n in members])
        for i, row in enumerate(members.values()):
            row["targetStorageClass"] = "pool-%d" % (i % 8)
        return live, releases

    def test_only_verified_parallel_restart_readers_contribute_to_pacing(self):
        self.wide_group()
        self.e.journal.update(phase="complete", transferStats={"slotNode": "worker"})
        self.termination["startedAt"] = "2026-01-01T00:00:01Z"
        with patch.object(ready.auto_slots, "raw_window", return_value=4):
            ready.verify_group(self.e)
        check = self.e.journal["deviceCheck"]
        self.assertEqual(check["state"], "ready")
        # Four deliberately staggered first readers must not bias the estimate.
        self.assertEqual(check["mountTiming"], {"readers": 12, "together": 12, "batches": 4})
        self.assertEqual(check["count"], 17)
        self.assertNotIn("startedAt", str(self.e.journal))

    def test_eight_readers_recheck_capacity_after_draining(self):
        live, releases = self.wide_group()
        with patch.object(ready.auto_slots, "raw_window", side_effect=[8, 4, 4]), \
                patch.object(ready, "_readers", wraps=ready._readers) as readers:
            self.complete()
        self.assertEqual([len(call.args[1]) for call in readers.call_args_list], [8, 4, 4, 1])
        members = self.e.journal["members"]
        for call in readers.call_args_list:
            names = call.args[1]
            self.assertEqual(len({members[n]["targetStorageClass"] for n in names}), len(names))
        self.assertFalse(live)
        self.assertEqual(len(set(releases)), 17)
        self.assertEqual(self.e.journal["deviceCheck"]["peak"], 8)

    def test_eight_readers_drop_all_siblings_on_invalid_proof(self):
        live, releases = self.wide_group("bad")
        with patch.object(ready.auto_slots, "raw_window", return_value=8):
            with self.assertRaises(CutoverError):
                self.complete()
        self.assertEqual(len(set(releases)), 8)
        self.assertFalse(live)
        self.assertFalse(self.e.journal["reopenAuthorized"])
        self.e.release_all_locks.assert_not_called()

    def test_shared_destination_class_drains_between_readers(self):
        live, releases = self.parallel()
        for row in self.e.journal["members"].values():
            row["targetStorageClass"] = "shared"
        self.complete()
        self.assertFalse(live)
        self.assertEqual(len(set(releases)), 3)
        self.assertEqual(self.e.journal["deviceCheck"].get("peak", 1), 1)
        self.assertEqual(self.e.before_write.call_count, 4)

    def test_reader_pressure_survives_the_next_batch(self):
        from k8ator.control_pressure import Pressure
        self.e.journal["transferStats"] = {}
        self.e.pressure = Pressure(clock=lambda: 0)
        self.e.pressure.observe(.01, 429)
        self.assertEqual(ready._reader_width(self.e, 3), 1)
        self.assertEqual(ready._reader_width(self.e, 3), 1)

    def test_reader_batches_mix_classes_and_never_guess_missing_class(self):
        names = list("abcdef")
        rows = {n: dict(targetStorageClass=c) for n,c in zip(names, "xyyzzz")}
        self.assertEqual(ready._reader_batch(rows, names, 2), ["d", "b"])
        self.assertEqual(ready._reader_batch(rows, names, 8), ["d", "b", "a"])
        rows["f"].clear()
        self.assertEqual(ready._reader_batch(rows, names, 2), ["a"])

    def test_bad_parallel_reader_closes_sibling_and_blocks_next(self):
        live, releases = self.parallel("bad")
        with self.assertRaises(CutoverError):
            self.complete()
        self.assertEqual(len(releases), 2)
        self.assertFalse(live)
        self.assertFalse(self.e.journal["reopenAuthorized"])
        self.assertEqual(self.e.journal["deviceCheck"]["claim"], "data")
        self.e.release_all_locks.assert_not_called()

    @patch.dict(os.environ, {"K8ATOR_RAW_COPY_GATE": "1"})
    def test_parallel_missing_device_rechecks_unverified_peers(self):
        live, releases = self.parallel("gone")
        self.member["destinationPv"] = "pv"
        for row in self.e.journal["members"].values():
            row["destinationPv"] = "pv-"+row["sourceClaim"]
        inventory = self.e.api.get.return_value
        self.e.api.get.side_effect = lambda path: inventory if path.endswith("/volumeattachments") else {}
        self.complete()
        self.assertFalse(live)
        self.assertEqual(len(set(releases)), 5)
        self.assertEqual(self.e.journal["deviceCheck"]["retries"], 1)
        self.assertEqual(self.e.journal["members"]["data"]["deviceRetries"]["handoff"], releases[0])

    def test_takeover_checks_every_reader_identity(self):
        self.e.journal["members"]["logs"] = dict(self.member, sourceClaim="logs")
        self.e.journal["deviceCheck"] = dict(state="checking", readers={"data":"reader", "logs":"old"})
        self.e.pod.side_effect = [self.pod, {"metadata":dict(self.meta, uid="new")}]
        with self.assertRaisesRegex(CutoverError, "replacement"):
            ready.cleanup_previous(self.e)
        self.e.api.delete.assert_called_once()
