import errno
import json
import os
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

from k8ator import block_ready, fresh_read, fs_recovery as fs, group_cutover as gc, mount_wait, progress, stage_retry, worker_loss, worker_policy
from k8ator.block_cutover import CutoverError
from k8ator.image_pull import worker_spec
from k8ator.mount_gate import GATE


def failed(name="copy", stage="before-copy"):
    message = json.dumps(dict(lostFilesystem="ESTALE", stage=stage))
    terminated = dict(exitCode=fs.EXIT, message=message)
    return dict(phase="Failed", containerStatuses=[dict(name=name, restartCount=0, state=dict(terminated=terminated))])


def drain(attempt):
    with unittest.TestCase().assertRaises(StopIteration) as done:
        next(attempt)
    return done.exception.value


class FilesystemTests(unittest.TestCase):
    def test_syscall_only(self):
        for number in (errno.EACCES, errno.EIO, errno.EBUSY, errno.EROFS, errno.ENOENT, errno.ETIMEDOUT):
            self.assertIsNone(fs.stale(OSError(number, "ESTALE: Transport endpoint is not connected")))
        wrapped = RuntimeError()
        wrapped.__cause__ = OSError(errno.ENOTCONN, "lost")
        self.assertEqual("ENOTCONN", fs.stale(wrapped))
        wrapped.__cause__ = wrapped
        self.assertIsNone(fs.stale(wrapped))

    def test_real_probe(self):
        with tempfile.TemporaryDirectory() as root:
            fs.probe(root)
            p = Path(root) / "link"
            p.symlink_to(root)
            fs.probe(root)
            with self.assertRaises(OSError) as error:
                fs.probe(p)
            self.assertIsNone(fs.stale(error.exception))

    def test_termination_signal_requires_issued_stage_and_exit(self):
        p = dict(status=failed())
        self.assertEqual("ESTALE", fs.failure(p, "copy", "before-copy"))
        self.assertIsNone(fs.failure(p, "read", "verify"))
        for change in (dict(message="ESTALE"), dict(signal=9), dict(exitCode=1),
                       dict(message='{"stage":"verify","lostFilesystem":"ESTALE"}')):
            s = failed()
            s["containerStatuses"][0]["state"]["terminated"].update(change)
            self.assertIsNone(fs.failure(dict(status=s), "copy", "before-copy"))
        p["status"]["containerStatuses"][0]["restartCount"] = 1
        self.assertIsNone(fs.failure(p, "copy", "before-copy"))

    def test_overlapping_mounts_never_request_a_retry(self):
        args = Mock(mode="Filesystem", source="/src", destination="/dst", profile="posix",
                    state="/state", await_mount=False)
        with patch.object(fs, "probe"), patch.object(gc, "mount_identity_problems", return_value=["same"]), \
                patch("builtins.open", unittest.mock.mock_open()) as opened, patch.object(gc, "initial_owned_copy") as copy:
            self.assertEqual(gc.copy_main(args), fs.UNSAFE_MOUNTS)
            copy.assert_not_called()
        message = "".join(c.args[0] for c in opened.return_value.write.call_args_list)
        p = dict(status=failed())
        end = p["status"]["containerStatuses"][0]["state"]["terminated"]
        end.update(message=message, exitCode=fs.UNSAFE_MOUNTS)
        self.assertTrue(fs.unsafe_mounts(p))
        self.assertIsNone(fs.failure(p, "copy", "before-copy"))
        for bad in ("{}", "same", '{"unsafeMounts":1,"stage":"before-copy"}'):
            end.update(message=bad)
            self.assertFalse(fs.unsafe_mounts(p))

    def test_probe_before_copy_only(self):
        args = Mock(mode="Filesystem", source="/src", destination="/dst", profile="posix", state="/state",
                    await_mount=False, link_aware=False)
        with patch.object(fs, "probe", side_effect=OSError(errno.ESTALE, "lost")), \
                patch.object(fs, "report", return_value=75) as report, patch.object(gc, "initial_owned_copy") as write:
            self.assertEqual(gc.copy_main(args), 75)
            self.assertEqual(report.call_args.args[0], "before-copy")
            write.assert_not_called()
        with patch.object(fs, "probe", side_effect=OSError(errno.EIO, "fault")), self.assertRaises(OSError):
            gc.copy_main(args)

    def test_verification_retry_discards_partial_report(self):
        args = ["--termination-report", "/dev/termination-log", "--mount=a=/a", "--mount=b=/b"]
        with patch.object(fs, "probe"), patch.object(fresh_read, "verify_tree",
                side_effect=[{"complete": True}, OSError(errno.ENOTCONN, "lost")]), \
                patch.object(fs, "report", return_value=75) as report:
            self.assertEqual(75, fresh_read.main(args))
            self.assertEqual("verify", report.call_args.args[0])


class CopyRetryTests(unittest.TestCase):
    def setUp(self):
        self.member = dict(sourceClaim="a", helperToken="secret", helperUid="old", volumeMode="Filesystem",
                           step="copying", receiptBinding={"generation": 1}, writePermit="old")
        self.engine = Mock(assert_writer=Mock(), assert_locks=Mock(), idle_wait=2, journal=dict(passGeneration=7, members={"a": self.member}))
        self.engine.now.return_value = 2
        self.engine.save_journal.side_effect = lambda j: j
        self.engine.pod.return_value = None
        self.meta = dict(name="helper", uid="old", resourceVersion="3",
                         annotations={"k8ator.example/helper-token": "secret"})
        self.issued = dict(metadata=dict(name="helper"), spec=dict(automountServiceAccountToken=False,
                           containers=[dict(name="copy", image="image", command=["copy"])], volumes=[]))
        self.pod = dict(metadata=self.meta, spec=deepcopy(self.issued["spec"]), status=failed())

    def attempt(self, reason="ESTALE"):
        return fs.replace_copy(self.engine, self.member, self.pod, self.issued, "/helper", reason)

    def test_saved_once_per_pass_and_drained(self):
        self.member["copyPlacement"] = {"podUid": "old"}
        self.engine.pod.side_effect = [self.pod, None]
        attempt = self.attempt()
        next(attempt)
        self.engine.check_copy_placement.assert_not_called()
        self.assertTrue(self.member["fileMountRetry"]["waiting"])
        self.assertTrue(drain(attempt))
        self.engine.check_copy_placement.assert_called_once()
        for key in ("writePermit", "helperUid", "helperToken", "receiptBinding", "copyPlacement"):
            self.assertNotIn(key, self.member)
        self.assertFalse(drain(self.attempt()))
        self.engine.api.delete.assert_called_once()
        self.assertEqual(self.engine.api.delete.call_args.args[1]["preconditions"], dict(uid="old", resourceVersion="3"))

    def test_progress_or_changed_worker_never_deleted(self):
        for change in ({"progress": {"writeAttempted": True}}, {"progress": {"targetCleared": True}},
                       {"helperToken": "changed"}, {"digest": "done"}, {"helperUid": "new"}, {"volumeMode": "Block"}):
            with patch.dict(self.member, change), self.assertRaises(CutoverError):
                next(self.attempt())
        self.pod["spec"]["containers"][0]["image"] = "other"
        with self.assertRaises(CutoverError):
            next(self.attempt())
        self.engine.api.delete.assert_not_called()

    def test_writer_and_journal_races(self):
        for check in ("assert_writer", "assert_locks", "_require_expected", "save_journal"):
            with patch.object(self.engine, check, side_effect=RuntimeError), self.assertRaises(RuntimeError):
                next(self.attempt())
        self.engine.api.delete.assert_not_called()

    def test_lost_attachment_drain(self):
        self.engine.pod.return_value = {"metadata": {"uid": "different"}}
        with self.assertRaises(CutoverError):
            next(self.attempt())
        self.engine.check_copy_placement.assert_not_called()
        self.assertTrue(self.member["fileMountRetry"]["waiting"])


    def pending(self):
        self.engine.namespace = "ns"
        self.engine.journal.update(stagePass="final-quiesced",
                                   stateClaimIdentity=dict(name="state", uid="s", token="key"))
        self.engine.plan = dict(stateClaim="state")
        self.engine.pvc.return_value = dict(metadata=dict(uid="s", annotations={"k8ator.example/state-token": "key"}),
                                            spec=dict(volumeName="scratch"))
        self.issued["spec"]["containers"][0].update(command=["copy", "--await-mount"],
                                                  volumeMounts=[block_ready.GATE_MOUNT])
        self.issued["spec"]["volumes"].append(block_ready.GATE_VOLUME)
        self.pod.update(spec=dict(deepcopy(self.issued["spec"]), nodeName="worker"),
                        status=dict(phase="Pending", conditions=[dict(type="PodReadyToStartContainers", status="False")]))
        self.member.pop("writePermit")
        self.member.update(sourcePv="src", destinationPv="dst")
        self.ref = dict(kind="Pod", name="helper", uid="old", namespace="ns")
        self.event = dict(type="Warning", reason="FailedMount", count=3, involvedObject=self.ref)
        self.engine.api.get.return_value = dict(items=[self.event])

    def repeated(self):
        return fs.repeated_mount_failure(self.engine, self.member, self.pod, self.issued)

    def test_repeated_warning_needs_exact_unstarted_final_worker(self):
        self.pending()
        self.assertTrue(self.repeated())
        self.assertIn("involvedObject.uid%3Dold", self.engine.api.get.call_args.args[0])
        for change in (dict(count=2), dict(count="5"), dict(reason="FailedScheduling"), dict(type="Normal")):
            with patch.dict(self.event, change):
                self.assertFalse(self.repeated())
        for key in ("uid", "kind", "name", "namespace"):
            with patch.dict(self.ref, {key: "other"}):
                self.assertFalse(self.repeated())
        self.event.update(series=dict(count=4), count=1)
        self.assertTrue(self.repeated())
        self.engine.api.get.side_effect = CutoverError(["forbidden"])
        self.assertFalse(self.repeated())
        self.engine.api.get.reset_mock()
        with patch.dict(self.member, writePermit="old"):
            self.assertFalse(self.repeated())
        with patch.dict(self.engine.journal, stagePass="initial"):
            self.assertFalse(self.repeated())
        self.engine.api.get.assert_not_called()
        self.engine.api.delete.assert_not_called()

    def offline(self):
        self.pending()
        self.engine.plan.update(warm=False, parallelCopies="auto")
        j = self.engine.journal
        j.pop("stagePass")
        j.pop("passGeneration", None)
        j.update(phase="copying", fileStartupStage="final", filesystemStartupRecovery=True,
                 transferStats=dict(ceiling=1))

    def test_offline_replacement_requires_current_gated_copy(self):
        self.offline()
        self.assertTrue(self.repeated())
        for change in (dict(stagePass="warm"), dict(phase="swapping"), dict(passGeneration=1),
                       dict(fileStartupStage="online"), dict(filesystemStartupRecovery=False)):
            with patch.dict(self.engine.journal, change):
                self.assertFalse(self.repeated())
        for value in (True, None, 0):
            with patch.dict(self.engine.plan, warm=value):
                self.assertFalse(self.repeated())
        self.member["writePermit"] = "issued"
        self.assertFalse(self.repeated())
        self.engine.api.delete.assert_not_called()

    def test_offline_bounded_replacements_and_restart(self):
        self.offline()
        for i, uid in enumerate(("old", "next", "third", "last"), 1):
            self.meta["uid"] = uid
            self.member.update(helperToken="secret", helperUid=uid)
            self.ref["uid"] = uid
            self.engine.api.get.return_value = dict(items=[self.event])
            if i == 3:
                self.assertFalse(self.repeated())
                self.event["count"] = 6
            self.assertEqual(self.repeated(), i <= 3)
            self.engine.api.get.return_value = dict(items=[])
            self.assertEqual(drain(fs.replace_copy(self.engine, self.member, self.pod, self.issued,
                                                   "/helper", "mount-startup", repeated=True)), i <= 3)
            self.assertEqual(self.member["fileMountRetry"]["attempt"], min(3, i))
            self.assertEqual(self.member["fileMountRetry"]["passGeneration"], 0)
        self.assertEqual(3, self.engine.api.delete.call_count)

    def stalled(self, *, warm=False):
        self.offline()
        e, row = self.engine, self.member
        e._copy_failed = False
        e.writer_uid = "writer"
        e.plan.update(confirmOverwriteDestination=True, warm=warm, clusterUid="cluster", namespaceUid="ns",
                      scale=[dict(apiVersion="apps/v1", kind="Deployment", name="app")])
        e.journal.update(writerPodUid=e.writer_uid, scale={"apps/v1/Deployment/app": dict(uid="app", restored=False)})
        if warm:
            e.journal.update(passGeneration=7, stagePass="final-quiesced", finalRequested=True)
        row.update(fileMountRetry=dict(podUid="prior", reason="mount-startup", waiting=False, attempt=3,
                                       passGeneration=7 if warm else 0), intent="copy")
        self.meta.update(namespace="ns")
        self.pod["spec"].update(restartPolicy="Never")
        self.issued["spec"].update(restartPolicy="Never")
        e.claim_names.return_value = {"a", "b"}
        e.helper_uids.return_value = {"old"}
        e.list_objects.return_value = []
        e.workload.return_value = dict(metadata=dict(uid="app", generation=2), spec=dict(replicas=0))
        e.live_binding.return_value = dict(generation=15, source="src", destination="dst")
        row["receiptBinding"].update(source="src", destination="dst")
        self.volumes = {}
        for side, name in (("source", "src"), ("destination", "dst"), ("state", "scratch")):
            row[side+"Driver"] = "any"
            row[side+"Handle"] = name
            row[side+"PvUid"] = name
            self.volumes[name] = dict(metadata=dict(uid=name), spec=dict(csi=dict(driver="any", volumeHandle=name)))
        self.volumes["scratch"].update(status=dict(phase="Bound"))
        self.volumes["scratch"]["spec"].update(accessModes=["ReadWriteOnce"],
                                              claimRef=dict(name="state", namespace="ns", uid="s"))
        e.pvc.return_value.update(status=dict(phase="Bound"))
        e.pvc.return_value["spec"].update(accessModes=["ReadWriteOnce"])
        e.pv.side_effect = self.volumes.get
        self.node = dict(metadata=dict(name="worker", uid="origin"), status=dict(conditions=[dict(type="Ready",status="True")]))
        e.api.get.side_effect = lambda path: {"/api/v1/nodes/worker":self.node,
            "/api/v1/namespaces/kube-system":dict(metadata=dict(uid="cluster")),
            "/api/v1/namespaces/ns":dict(metadata=dict(uid="ns"))}[path]
        e.pod.return_value = self.pod
        e.save_journal.side_effect = deepcopy
        wait = mount_wait.observe(e, row, self.pod, self.issued)
        next(wait)
        self.member = e.journal["members"]["a"]
        return wait

    def final_error(self, *, single=False):
        self.stalled(warm=not single).close()
        row, e = self.member, self.engine
        row.pop("mountWait")
        row.pop("fileMountRetry")
        e.plan.update(fidelity="posix", cloneSeed=not single)
        e.journal["reopenAuthorized"] = False
        e._stopped_stage = None
        token = worker_loss.attempt_id(row)
        row.update(copyPass="final-quiesced", written=False, writePermit="old", copyPlacement=dict(
            state=worker_loss._state(e), podUid="old", node="worker", nodeUid="origin",
            fileAttempt=token, issuedAttempt=token, passGeneration=7))
        if single:
            row.pop("copyPass")
            row["copyPlacement"].pop("passGeneration")
            row["copyPlacement"]["durableSingle"] = True
        self.meta["annotations"][block_ready.PERMIT] = "old"
        for obj in self.issued, self.pod:
            if single:
                obj["spec"]["containers"][0]["command"].append("--single-phase")
            obj["spec"]["containers"][0]["command"].extend(["--durable-stage", "--file-attempt", token])
        self.running()
        stage_retry.before_permit(e, row, self.pod, self.issued)
        self.pod.update(status=failed())
        worker = self.pod["status"]["containerStatuses"][0]
        worker.update(containerID="ctr")
        end = worker["state"]["terminated"]
        end.update(exitCode=stage_retry.EXIT, reason="Error", finishedAt="t", containerID="ctr",
                   message=json.dumps(dict(finalIO="EIO", attempt=token, proof="f"*64)))
        e.pod.return_value = None
        return stage_retry.replace(e, "a", self.pod, self.issued, "/helper")

    def test_final_retry_requires_drain_new_permit_and_proof(self):
        self.assert_replacement(single=False)

    def test_single_stage_data_retry_needs_a_fresh_permit(self):
        self.assert_replacement(single=True)

    def assert_replacement(self, *, single):
        retry = self.final_error(single=single)
        e = self.engine
        with patch.object(worker_loss, "_pair"), patch.object(worker_loss, "_idle_state"), \
                patch.object(worker_loss, "_attachments", side_effect=[[{}], [], []]):
            next(retry)
            self.assertEqual(progress.group_status(e.journal)["recheckingFinalCopy"], ["a"])
            with self.assertRaises(CutoverError):
                mount_wait.refuse_replay(e.journal)
            self.assertTrue(drain(retry))
            row = e.journal["members"]["a"]
            self.assertNotIn("writePermit", row)
            self.assertNotIn("helperUid", row)
            self.assertEqual(row["stageRetry"]["state"], "rechecking")
            self.assertEqual(e.api.delete.call_args.args[1]["preconditions"], dict(uid="old", resourceVersion="3"))
            self.running()
            self.meta["uid"] = "new"
            self.meta["annotations"] = {"k8ator.example/helper-token":"changed"}
            row.update(helperUid="new", helperToken="changed", receiptBinding=e.live_binding(row), copyPlacement=dict(
                state=worker_loss._state(e), podUid="new", node="worker", nodeUid="origin",
                issuedAttempt=worker_loss.attempt_id(dict(helperToken="changed")), passGeneration=7))
            if single:
                row["copyPlacement"].pop("passGeneration")
                row["copyPlacement"]["durableSingle"] = True
            for obj in self.pod, self.issued:
                obj["spec"]["containers"][0]["command"][-2:] = [
                    "--recover-files", row["stageRetry"]["attempt"], "--stage-proof", "f"*64]
            for obj, changes in ((self.node["metadata"], dict(uid="different")),
                                 (e.workload.return_value["metadata"], dict(generation=5)),
                                 (e.workload.return_value["spec"], dict(replicas=1)),
                                 (e.journal, dict(passGeneration=8)),
                                 (self.volumes["scratch"]["metadata"], dict(uid="different"))):
                with patch.dict(obj, changes), self.assertRaises(CutoverError):
                    block_ready.copy_gate(e, row, self.pod, self.issued, "/helper")
                e.api.patch.assert_not_called()
            block_ready.copy_gate(e, row, self.pod, self.issued, "/helper")
            row = e.journal["members"]["a"]
            self.assertEqual(row["writePermit"], "new")
            with self.assertRaises(CutoverError):
                stage_retry.require_receipt(row, {})
            stage_retry.require_receipt(row, dict(fidelity=dict(metadata=dict(partialBytesChecked=12, stageProof="f"*64))))
            self.assertEqual(row["stageRetry"]["state"], "verified")

    def test_final_retry_rejects_untrusted_or_repeated_failure(self):
        for change in ("container", "permit", "attempt", "repeat", "coordinator", "binding", "failed-peer", "approval"):
            with self.subTest(change=change):
                self.setUp()
                retry = self.final_error()
                e = self.engine
                end = self.pod["status"]["containerStatuses"][0]["state"]["terminated"]
                if change=="container": end.update(containerID="other")
                if change=="permit": self.meta["annotations"][block_ready.PERMIT]="another"
                if change=="attempt": end.update(message=json.dumps(dict(finalIO="EIO",attempt="another",proof="b"*64)))
                if change=="repeat": self.member["stageRetry"]={"state":"checking-data"}
                if change=="coordinator": e.writer_uid="new"
                if change=="failed-peer": e._copy_failed=True
                if change=="binding": self.volumes["dst"]["spec"]["csi"]["volumeHandle"]="different"
                if change=="approval": self.member.pop("writePermit")
                with patch.object(worker_loss, "_pair"), self.assertRaises(CutoverError):
                    next(retry)
                e.api.delete.assert_not_called()
                e.api.patch.assert_not_called()

    def running(self):
        self.pod.update(status=dict(phase="Running", containerStatuses=[
            dict(name="copy", restartCount=0, state=dict(running={}))]))

    def test_blocked_final_mount_resumes_only_the_same_helper(self):
        for warm in (False, True):
            self.setUp()
            wait = self.stalled(warm=warm)
            e = self.engine
            next(wait)
            status = progress.group_status(e.journal)
            self.assertEqual(status["waitingForMount"], ["a"])
            self.assertEqual(status["status"], "Running")
            self.assertFalse(status.get("canCancel"))
            with self.assertRaises(CutoverError):
                mount_wait.refuse_replay(e.journal)
            self.running()
            current = drain(wait)
            self.assertIs(current, self.pod)
            self.assertEqual(self.member["mountWait"]["state"], "resumed")
            self.assertEqual(e.list_objects.call_count, 2)
            self.assertNotIn("writePermit", self.member)
            e.api.patch.assert_not_called()
            e.api.delete.assert_not_called()
            e.api.create.assert_not_called()
            e.api.put.assert_not_called()
            e.quiesce_and_wait.assert_not_called()
            block_ready.copy_gate(e, self.member, current, self.issued, "/helper")
            self.assertEqual(e.api.patch.call_args.args, ("/helper", dict(metadata=dict(
                uid="old", resourceVersion="3", annotations={block_ready.PERMIT:"old"}))))
            self.assertEqual(e.journal["members"]["a"]["writePermit"], "old")

    def test_storage_recovery_refuses_changed_evidence(self):
        for change in ("restarted", "scaled", "replaced", "node", "expiry", "volume", "scratch", "writer",
                       "binding", "lock", "token", "permit", "partial", "consumer", "sibling", "pod", "deleting",
                       "command", "moved", "missing", "pass", "failed", "absent-status", "late-check"):
            with self.subTest(change=change):
                self.setUp()
                wait = self.stalled()
                e = self.engine
                self.running()
                if change == "restarted": self.pod["status"]["containerStatuses"][0]["restartCount"] = 1
                if change == "scaled": e.workload.return_value["spec"]["replicas"] = 1
                if change == "replaced": e.workload.return_value["metadata"]["generation"] = 4
                if change == "node": self.node["metadata"]["uid"] = "new"
                if change == "expiry": e.now.return_value += mount_wait.WAIT_SECONDS
                if change == "late-check": e.now.side_effect = [12, mount_wait.WAIT_SECONDS+3]
                if change == "volume": self.volumes["dst"]["spec"]["csi"]["volumeHandle"] = "src"
                if change == "scratch": self.volumes["scratch"]["metadata"]["uid"] = "new"
                if change == "writer": e.assert_writer.side_effect = CutoverError(["lost writer"])
                if change == "binding": e.live_binding.return_value["source"] = "new"
                if change == "lock": e.assert_locks.side_effect = CutoverError(["lost lock"])
                if change == "token": self.meta["annotations"].clear()
                if change == "permit": self.meta["annotations"][block_ready.PERMIT] = "old"
                if change == "partial": self.member["progress"] = dict(writeAttempted=True)
                if change == "consumer":
                    e.list_objects.return_value = [dict(kind="Pod", metadata=dict(name="other"),
                        spec=dict(volumes=[dict(persistentVolumeClaim=dict(claimName="a"))]))]
                if change == "sibling": e._copy_failed = True
                if change == "pod": self.meta["uid"] = "new"
                if change == "deleting": self.meta["deletionTimestamp"] = "now"
                if change == "command": self.pod["spec"]["containers"][0]["command"] = ["other"]
                if change == "moved": self.pod["spec"]["nodeName"] = "other"
                if change == "missing": e.pod.return_value = None
                if change == "pass": e.journal["stagePass"] = "initial"
                if change == "failed": self.pod["status"]["phase"] = "Failed"
                if change == "absent-status": self.pod["status"]["containerStatuses"] = []
                with self.assertRaises(CutoverError):
                    next(wait)
                e.api.patch.assert_not_called()
                e.api.delete.assert_not_called()
                e.quiesce_and_wait.assert_not_called()
                self.assertEqual(self.member["mountWait"]["state"], "blocked")
                e.journal["phase"] = "copy-blocked"
                self.assertNotIn("waitingForMount", progress.group_status(e.journal))

    def test_auto_serial_scratch_identity_checked_before_reuse(self):
        self.offline()
        self.engine.api.get.return_value = dict(items=[])
        self.engine.journal["stateClaimIdentity"]["uid"] = "different"
        with self.assertRaises(CutoverError):
            drain(self.attempt("mount-startup"))
        self.assertTrue(self.member["fileMountRetry"]["waiting"])
        self.engine.check_copy_placement.assert_not_called()
        self.engine.journal["transferStats"].update(ceiling=4, grant=1)
        fs.drain_final_mounts(self.engine, self.member)

    def test_last_retry_requires_stronger_evidence_and_no_permit(self):
        self.pending()
        self.member["fileMountRetry"] = dict(podUid="earlier", reason="mount-startup", waiting=False,
            attempt=2, passGeneration=self.engine.journal.get("passGeneration", 0))
        self.assertFalse(self.repeated())
        self.event["count"] = 6
        self.assertTrue(self.repeated())
        with patch.dict(self.member, writePermit="issued"):
            self.assertFalse(self.repeated())
        self.member["fileMountRetry"]["attempt"] = 3
        self.assertFalse(self.repeated())

    def test_final_mount_budget_per_member_survives_replacement(self):
        self.pending()
        self.engine.api.get.return_value = dict(items=[])
        for i, uid in enumerate(("old", "next", "third"), 1):
            self.meta["uid"] = uid
            self.member.update(helperToken="secret", helperUid=uid)
            if i == 2:
                self.assertFalse(drain(self.attempt("mount-startup")))
            self.assertTrue(drain(fs.replace_copy(self.engine, self.member, self.pod, self.issued,
                                                  "/helper", "mount-startup", repeated=True)))
            self.assertEqual(self.member["fileMountRetry"]["attempt"], i)
        self.member.update(helperToken="secret", helperUid="fourth")
        self.meta["uid"] = "fourth"
        self.assertFalse(drain(fs.replace_copy(self.engine, self.member, self.pod, self.issued,
                                              "/helper", "mount-startup", repeated=True)))
        self.assertEqual(3, self.engine.api.delete.call_count)

    def test_serial_waits_for_run_state_and_checks_identity(self):
        self.pending()
        va = dict(metadata=dict(name="old", uid="u"), spec=dict(source=dict(persistentVolumeName="scratch")),
                  status=dict(attached=False))
        self.engine.api.get.side_effect = [dict(items=[va]), dict(code=404), dict(items=[])]
        fs.drain_final_mounts(self.engine, self.member)
        self.assertTrue(self.engine.api.get.call_args_list[1].args[0].endswith("/volumeattachments/old"))
        for field in ("token", "uid", "name"):
            with patch.dict(self.engine.journal["stateClaimIdentity"], {field: "other"}), self.assertRaises(CutoverError):
                fs.drain_final_mounts(self.engine, self.member)
        self.engine.plan["parallelCopies"] = 2
        self.engine.api.get.side_effect = [dict(items=[va])]
        fs.drain_final_mounts(self.engine, self.member)

    def test_incomplete_detach_does_not_unlock_replacement(self):
        self.pending()
        self.engine.api.get.return_value = dict(items=[], metadata={"continue": "next"})
        with self.assertRaises(CutoverError):
            drain(self.attempt("mount-startup"))
        self.assertTrue(self.member["fileMountRetry"]["waiting"])
        self.assertEqual(self.member["helperUid"], "old")
        self.engine.check_copy_placement.assert_not_called()

    def test_never_approve_a_cancelling_worker(self):
        self.issued["spec"]["containers"][0].update(command=["copy", "--await-mount"],
                                                  volumeMounts=[block_ready.GATE_MOUNT])
        self.issued["spec"]["volumes"].append(block_ready.GATE_VOLUME)
        self.pod.update(spec=dict(deepcopy(self.issued["spec"]), nodeName="worker"),
                        status=dict(phase="Pending", conditions=[dict(type="PodReadyToStartContainers", status="False")]))
        self.assertFalse(fs.unstarted(self.member, self.pod, self.issued))
        self.member.pop("writePermit")
        self.assertTrue(fs.unstarted(self.member, self.pod, self.issued))
        self.pod["status"]["containerStatuses"] = [dict(state={"running": {}}, restartCount=0)]
        self.assertFalse(fs.unstarted(self.member, self.pod, self.issued))
        self.pod["status"].pop("containerStatuses")
        self.assertTrue(drain(self.attempt("mount-startup")))
        self.member.update(helperUid="old", fileMountRetry={"waiting": True})
        self.pod["status"]["phase"] = "Running"
        with self.assertRaises(CutoverError):
            block_ready.copy_gate(self.engine, self.member, self.pod, self.issued, "/p")
        self.engine.api.patch.assert_not_called()

    def test_interrupted_delete_resumes_once(self):
        self.engine.plan = {"runId": "run"}
        self.engine.namespace = "ns"
        self.engine.pod.return_value = self.pod
        attempt = self.attempt()
        next(attempt)
        attempt.close()
        self.engine.pod.return_value = None
        drain(fs.resume_drain(self.engine, self.member))
        self.engine.api.delete.assert_called_once()
        self.engine.check_copy_placement.assert_called_once()
        self.assertFalse(self.member["fileMountRetry"]["waiting"])
        self.assertNotIn("writePermit", self.member)
        self.assertFalse(drain(self.attempt()))

    def test_interrupted_delete_cannot_assume_old_binding(self):
        self.engine.plan = {"runId": "run"}
        self.engine.namespace = "ns"
        self.engine.pod.return_value = self.pod
        attempt = self.attempt()
        next(attempt)
        attempt.close()
        self.member["progress"]["writeAttempted"] = True
        with self.assertRaises(CutoverError):
            next(fs.resume_drain(self.engine, self.member))
        self.engine.check_copy_placement.assert_not_called()

    def test_opt_in_needs_no_node_agent(self):
        with patch.dict(os.environ, {"K8ATOR_FILE_STARTUP_RECOVERY": "1"}, clear=True):
            spec = worker_spec({"containers": [{}]}, coordinator=True)
            self.assertEqual(spec["containers"][0]["env"], [{"name": "K8ATOR_FILE_STARTUP_RECOVERY", "value": "1"}])
            command = gc.helper_command(self.member, dict(fidelity="posix"))
            self.assertIn("--await-mount", command)
            self.assertNotIn("--detect-missing", command)


class ReaderRetryTests(unittest.TestCase):
    def setUp(self):
        row = dict(step="rebound", rebuiltUid="claim", destinationPv="vol", destinationPvUid="v1")
        journal = dict(namespace="ns", runId="run", generation=4, phase="complete", members={"a": row},
                       scale={"d": {"restored": False}}, reopenAuthorized=False)
        self.j = fresh_read.issue_fresh_verifier(journal, job_uid="job", pod_uid="old")
        self.ids = self.j["freshVerifier"]["members"]
        self.job = fresh_read.verifier_job("ns", "run", 1, self.ids, "image")
        self.job["metadata"]["uid"] = "job"
        with patch.dict(os.environ, dict(K8ATOR_CONTROLLER="scoped", K8ATOR_RECONCILE="1",
                                        K8ATOR_POD_PREFLIGHT="1"), clear=True):
            worker_policy.configure_reader("ns", self.job)
        self.old, self.new = (deepcopy(self.job["spec"]["template"]) for _ in range(2))
        for p, uid in [(self.old, "old"), (self.new, "new")]:
            p["metadata"].update(uid=uid, name="reader-" + uid, ownerReferences=[
                dict(kind="Job", controller=True, uid="job", name=self.job["metadata"]["name"])])
        self.old["status"] = failed("read", "verify")
        self.old["spec"].pop("schedulingGates")
        self.new["status"] = dict(phase="Pending")
        self.read = Mock(return_value=dict(items=[]))
        self.live = Mock(return_value=self.ids["a"])
        self.save = Mock()
        self.kube = Mock()
        self.release = self.enterContext(patch.object(worker_policy, "release_reader"))

    def attempt(self):
        return fs.replace_reader(self.j, self.job, [self.old, self.new], "new", deepcopy(self.job),
                                 self.read, self.live, self.save, self.kube, "token")

    def stall(self):
        self.j["filesystemStartupRecovery"] = True
        self.job["spec"]["podFailurePolicy"]["rules"][0]["onExitCodes"]["values"] = [75, 137]
        self.old["metadata"].update(generation=2, resourceVersion="81")
        self.old["spec"]["nodeName"] = "worker"
        self.old["status"] = dict(phase="Pending", conditions=[
            dict(type=kind, status=value, observedGeneration=2, lastTransitionTime="2000-01-01T00:00:00Z")
            for kind, value in (("PodScheduled", "True"), ("PodReadyToStartContainers", "False"))],
            containerStatuses=[dict(name="read", started=False, ready=False, restartCount=0,
                                    state=dict(waiting=dict(reason="ContainerCreating")))])

    def review(self, pod):
        fs.replace_reader(self.j, self.job, [pod], pod["metadata"]["uid"], deepcopy(self.job),
                          self.read, self.live, self.save, self.kube, "token")

    def test_exit_137_alone_cannot_release_a_replacement(self):
        env = dict(K8ATOR_CONTROLLER="scoped", K8ATOR_RECONCILE="1", K8ATOR_POD_PREFLIGHT="1")
        with patch.dict(os.environ, env, clear=True):
            job = fresh_read.verifier_job("ns", "run", 1, self.ids, "image")
            worker_policy.configure_reader("ns", job, startup=True)
        self.assertTrue(fs.has_retry(job, True))
        self.assertFalse(fs.has_retry(job, False))
        self.assertTrue(fs.has_retry(self.job, False))
        self.assertFalse(fs.has_retry(self.job, True))
        self.stall()
        self.old["status"] = failed("read", "verify")
        self.old["status"]["containerStatuses"][0]["state"]["terminated"]["exitCode"] = 137
        self.attempt()
        self.review(self.new)
        self.release.assert_not_called()
        self.save.assert_not_called()
        self.kube.assert_not_called()

    def test_stalled_reader_restart_and_gated_replacement(self):
        self.stall()
        api, resume = Mock(), Mock()
        api.get.return_value = dict(items=[self.old])
        fs.reconcile(api, "ns", resume)
        self.assertEqual(resume.call_args.args[1], "old")
        self.kube.side_effect = lambda *a: self.save.assert_called_once()
        self.review(self.old)
        self.assertEqual(("DELETE", "/api/v1/namespaces/ns/pods/reader-old"), self.kube.call_args.args[:2])
        self.assertEqual({"resourceVersion": "81", "uid": "old"}, self.kube.call_args.args[2]["preconditions"])
        self.j = self.save.call_args.args[0]
        self.assertEqual("old", self.j["freshVerifier"]["startupRetry"])
        self.review(self.old)  # lost response
        self.assertEqual(2, self.kube.call_count)
        self.attempt()  # deletion still pending
        self.release.assert_not_called()
        self.review(self.new)
        self.release.assert_called_once()
        self.j = self.save.call_args.args[0]
        self.assertEqual("old", self.j["freshVerifier"]["retryOf"])
        self.assertEqual("new", self.j["freshVerifier"]["podUid"])
        self.review(self.new)  # controller restart before release
        self.assertEqual(2, self.release.call_count)
        self.new["spec"] = deepcopy(self.old["spec"])
        self.new["status"] = self.old["status"]
        self.review(self.new)
        self.assertEqual(2, self.kube.call_count)

    def second_startup(self):
        self.stall()
        other = dict(step="rebound", rebuiltUid="claim2", destinationPv="vol2", destinationPvUid="v2")
        self.j["members"]["b"] = other
        self.ids.update(fresh_read.verifier_members(self.j))
        v = self.j["freshVerifier"]
        v.update(startupRetry="initial", retryOf="initial")
        env = dict(K8ATOR_CONTROLLER="scoped", K8ATOR_RECONCILE="1", K8ATOR_POD_PREFLIGHT="1")
        with patch.dict(os.environ, env, clear=True):
            self.job = fresh_read.verifier_job("ns", "run", 1, self.ids, "image")
            self.job["metadata"]["uid"] = "job"
            worker_policy.configure_reader("ns", self.job, startup=True)
        self.assertEqual(2, self.job["spec"]["backoffLimit"])
        template = self.job["spec"]["template"]["spec"]
        self.new["spec"] = deepcopy(template)
        self.old["spec"] = dict(deepcopy(template), nodeName="worker")
        self.old["spec"].pop("schedulingGates")
        self.live.side_effect = lambda name, strict: self.ids[name]

    def test_second_reader_waits_for_detach_and_never_issues_a_fourth(self):
        self.second_startup()
        self.review(self.old)
        self.kube.assert_called_once()
        self.j = self.save.call_args.args[0]
        v = self.j["freshVerifier"]
        self.assertEqual(v["firstStartupUid"], "initial")
        self.assertEqual(v["startupRetry"], "old")
        self.assertNotIn("retryOf", v)
        self.review(self.old)
        self.save.assert_called_once()
        self.assertEqual(self.kube.call_count, 2)
        self.read.return_value = dict(items=[dict(spec=dict(source=dict(persistentVolumeName="vol2")))])
        self.review(self.new)
        self.release.assert_not_called()
        self.read.return_value = dict(items=[])
        self.review(self.new)
        self.release.assert_called_once()
        self.j = self.save.call_args.args[0]
        self.assertEqual(self.j["freshVerifier"]["podUid"], "new")
        self.assertEqual(self.j["freshVerifier"]["retryOf"], "old")
        self.new["spec"] = deepcopy(self.old["spec"])
        self.new["status"] = deepcopy(self.old["status"])
        self.review(self.new)
        self.assertEqual(self.kube.call_count, 2)
        self.assertEqual(self.save.call_count, 2)

    def test_no_extra_reader_after_start_or_other_failure(self):
        self.second_startup()
        v = self.j["freshVerifier"]
        for obj, change in [(v, {"startupRetry": None}), (v, {"startupRetry": "changed"}),
                            (self.job["spec"], {"backoffLimit": 1}),
                            (self.old["status"], {"phase": "Running"}),
                            (self.old["status"]["containerStatuses"][0], {"containerID": "started"}),
                            (self.j, {"reopenAuthorized": True})]:
            with patch.dict(obj, change):
                self.review(self.old)
        self.live.side_effect = lambda name, strict: self.ids["a"]
        with self.assertRaises(fresh_read.FreshReadError):
            self.review(self.old)
        self.release.assert_not_called()
        self.kube.assert_not_called()
        self.save.assert_not_called()

    def test_reader_startup_rejects_ambiguous_or_running(self):
        self.stall()
        status = self.old["status"]
        c, s = status["conditions"][1], status["containerStatuses"][0]
        for obj, change in [(status, dict(phase="Running")), (s, dict(started=True)),
                            (s, dict(state=dict(waiting=dict(reason="ImagePullBackOff")))),
                            (s, dict(containerID="active")), (s, dict(restartCount=1)), (s, dict(lastState={"x": 1})),
                            (c, dict(status="True")), (c, dict(lastTransitionTime="2999-01-01T00:00:00Z")),
                            (c, dict(observedGeneration=1)), (c, dict(lastTransitionTime="invalid")),
                            (self.old["spec"], dict(nodeName="")), (self.old["spec"], dict(volumes=[])),
                            (self.old["metadata"], dict(deletionTimestamp="now")),
                            (self.old["metadata"], dict(ownerReferences=[])), (self.j, dict(reopenAuthorized=True)),
                            (self.j, dict(filesystemStartupRecovery=False))]:
            with self.subTest(change=change), patch.dict(obj, change):
                self.review(self.old)
        self.kube.assert_not_called()
        self.save.assert_not_called()
        self.review(self.new)
        self.release.assert_not_called()

    def test_startup_requires_binding_cas_and_complete_drain(self):
        self.stall()
        self.live.return_value = {}
        with self.assertRaises(fresh_read.FreshReadError):
            self.review(self.old)
        self.live.return_value = self.ids["a"]
        self.save.side_effect = RuntimeError("conflict")
        with self.assertRaises(RuntimeError):
            self.review(self.old)
        self.kube.assert_not_called()
        self.j["freshVerifier"]["startupRetry"] = "old"
        self.read.side_effect = [dict(items=[]), dict(items=[self.old])]
        self.review(self.new)
        self.release.assert_not_called()
        self.read.side_effect = None
        self.read.return_value = {"items": [{"spec": {"source": {"persistentVolumeName": "vol"}}}]}
        self.review(self.new)
        self.release.assert_not_called()

    def test_replacement_journaled_before_release(self):
        self.release.side_effect = lambda *args: self.save.assert_called_once()
        self.attempt()
        self.live.assert_called_once_with("a", strict=True)
        self.release.assert_called_once()
        self.j = self.save.call_args.args[0]
        self.assertEqual("new", self.j["freshVerifier"]["podUid"])
        self.assertEqual("old", self.j["freshVerifier"]["retryOf"])
        self.attempt()
        self.assertEqual(2, self.release.call_count)
        self.save.assert_called_once()
        self.new["metadata"]["uid"] = "different"
        self.attempt()
        self.assertEqual(2, self.release.call_count)
        result = fresh_read.observe_fresh_read(self.j, dict(runId="run", seq=1, generation=4, jobUid="job", podUid="old"))
        self.assertFalse((result.get("freshClient") or {}).get("matched"))

    def test_readers_behind_gate_only(self):
        for target, change in [(self.new["spec"], {"nodeName": "bound"}), (self.new["spec"], {"schedulingGates": []}),
                               (self.old["spec"], {"automountServiceAccountToken": True}),
                               (self.new["spec"]["containers"][0], {"image": "different"}),
                               (self.j["scale"]["d"], {"restored": True}), (self.j, {"reopenAuthorized": True}),
                               (self.old, {"status": failed()}), (self.job["metadata"], {"uid": "wrong"})]:
            with patch.dict(target, change):
                self.attempt()
        self.release.assert_not_called()
        self.save.assert_not_called()

    def test_attachment_consumer_and_pagination(self):
        self.read.return_value = {"items": [{"spec": {"source": {"persistentVolumeName": "vol"}}}]}
        self.attempt()
        self.read.return_value = {"metadata": {"continue": "cursor"}, "items": []}
        with self.assertRaises(fresh_read.FreshReadError):
            self.attempt()
        consumer = dict(metadata=dict(uid="other"), status=dict(phase="Pending"),
                        spec=dict(volumes=[dict(persistentVolumeClaim=dict(claimName="a"))]))
        self.read.side_effect = [dict(items=[]), dict(items=[consumer])]
        self.attempt()
        self.release.assert_not_called()
        self.save.assert_not_called()

    def test_claim_swap_and_cas(self):
        self.live.return_value = dict(self.ids["a"], pvUid="new")
        with self.assertRaises(fresh_read.FreshReadError):
            self.attempt()
        self.save.assert_not_called()
        self.live.return_value = self.ids["a"]
        self.save.side_effect = RuntimeError("CAS conflict")
        with self.assertRaises(RuntimeError):
            self.attempt()
        self.release.assert_not_called()

    def test_expiry_limited_to_gated_replacement(self):
        self.new["metadata"].update(creationTimestamp="2000-01-01T00:00:00Z", resourceVersion="42")
        self.kube.return_value = {"code": 200}
        self.job["metadata"]["resourceVersion"] = "81"
        with patch.dict(self.new["spec"], {"nodeName": "worker"}):
            self.attempt()
        self.kube.assert_not_called()
        self.attempt()
        args = self.kube.call_args.args
        self.assertEqual("DELETE", args[0])
        self.assertEqual({"uid": "new", "resourceVersion": "42"}, self.kube.call_args_list[0].args[2]["preconditions"])
        self.assertEqual({"uid": "job", "resourceVersion": "81"}, args[2]["preconditions"])
        self.release.assert_not_called()
        self.save.assert_not_called()

    def test_ambiguous_job_never_released(self):
        self.job["spec"]["podFailurePolicy"]["rules"][0]["onExitCodes"]["values"] = [1]
        self.attempt()
        self.release.assert_not_called()

    def test_managed_only(self):
        for missing in ("K8ATOR_CONTROLLER", "K8ATOR_RECONCILE", "K8ATOR_POD_PREFLIGHT"):
            env = dict(K8ATOR_CONTROLLER="scoped", K8ATOR_RECONCILE="1", K8ATOR_POD_PREFLIGHT="1")
            del env[missing]
            with patch.dict(os.environ, env, clear=True):
                job = fresh_read.verifier_job("ns", "run", 1, self.ids, "image")
                worker_policy.configure_reader("ns", job)
                self.assertFalse(fs.has_retry(job))
                self.assertEqual(0, job["spec"]["backoffLimit"])

    def test_reconcile_only_owned_gated(self):
        api, resume = Mock(), Mock()
        api.get.return_value = dict(items=[self.old, self.new])
        fs.reconcile(api, "ns", resume)
        resume.assert_called_once_with(dict(namespace="ns", jobName=self.job["metadata"]["name"],
                                            runId="run", collect=True), "new")
        self.assertEqual(self.new["spec"]["schedulingGates"], [{"name": GATE}])
