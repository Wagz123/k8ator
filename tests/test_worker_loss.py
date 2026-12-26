"""An absent copy Pod is never enough to authorize a second writer."""
import copy
import unittest
from unittest.mock import Mock

from k8ator import worker_loss as loss
from k8ator.block_cutover import CutoverError


class WorkerLoss(unittest.TestCase):
    def setUp(self):
        self.engine = e = Mock(namespace="app", idle_wait=2, assert_writer=Mock(), assert_locks=Mock())
        e.plan = dict(confirmOverwriteDestination=True)
        self.row = m = dict(volumeMode="Block", step="copying", intent="copy", helperUid="pod",
                            helperToken="old", writePermit="pod", written=False,
                            copySample=dict(bytes=8192), receiptBinding=dict(generation=3,runId="test"))
        e.journal = dict(members=dict(data=m), reopenAuthorized=False)
        e.save_journal.side_effect = lambda value: value
        e.live_binding.return_value = dict(generation=8, runId="test")
        e.pod.return_value = None
        self.node = dict(metadata=dict(name="n",uid="id"), spec=dict(taints=[]),
                         status=dict(conditions=[dict(type="Ready",status="True")]))
        self.attachments = dict(items=[])
        self.pods = dict(metadata=dict(uid="pod"),spec=dict(nodeName="n"))
        e.api.get.side_effect = lambda url: {"/api/v1/nodes/n":self.node,loss.ATTACHMENTS:self.attachments}[url]
        self.pvs, self.pvcs = {}, {}
        for side,claim in [("source","data"),("destination","new")]:
            vol=claim+"-pv"
            for field,value in dict(Claim=claim,Pv=vol,Uid=claim,PvUid=vol,Driver="test.csi",Handle=vol).items():
                m[side+field] = value
            self.pvcs[claim] = dict(metadata=dict(uid=claim),status=dict(phase="Bound"),
                                    spec=dict(volumeMode="Block",volumeName=vol))
            self.pvs[vol] = dict(metadata=dict(uid=vol),status=dict(phase="Bound"),spec=dict(volumeMode="Block",
                claimRef=dict(uid=claim,name=claim,namespace="app"),csi=dict(driver="test.csi",volumeHandle=vol)))
            self.attachments["items"].append(dict(spec=dict(nodeName="n",source=dict(persistentVolumeName=vol)),
                                                  status=dict(attached=True)))
        e.pvc.side_effect=self.pvcs.get
        e.pv.side_effect=self.pvs.get
        e.now.return_value=0

    def remember(self):
        loss.remember(self.engine, self.row, self.pods)

    def fence(self):
        self.remember()
        self.node["status"]["conditions"][0]["status"]="Unknown"
        self.node["spec"]["taints"]=[dict(key=loss.OUT_OF_SERVICE,effect="NoExecute")]
        self.attachments["items"].clear()

    def attempt(self):
        return loss.replace(self.engine,"data","copy")

    def finish(self):
        with self.assertRaises(StopIteration) as result:
            next(self.attempt())
        return result.exception.value

    def filesystem(self):
        e = self.engine
        e.plan.update(stateClaim="scratch", fidelity="posix")
        self.row["volumeMode"] = "Filesystem"
        for o in (*self.pvs.values(), *self.pvcs.values()):
            o["spec"].update(volumeMode="Filesystem", accessModes=["ReadWriteOnce"])
        e.journal["stateClaimIdentity"] = dict(name="scratch", uid="sc", token="token")
        pvc = self.pvcs["scratch"] = copy.deepcopy(self.pvcs["data"])
        pvc["metadata"].update(uid="sc", annotations={"k8ator.example/state-token": "token"})
        pvc["spec"]["volumeName"] = "scratch-pv"
        pv = self.pvs["scratch-pv"] = copy.deepcopy(self.pvs["data-pv"])
        pv["metadata"]["uid"] = "sp"
        pv["spec"]["claimRef"].update(uid="sc", name="scratch")
        pv["spec"]["csi"]["volumeHandle"] = "private"
        self.attachments["items"].append(dict(spec=dict(nodeName="n",
            source=dict(persistentVolumeName="scratch-pv")), status=dict(attached=True)))
        self.consumers = dict(items=[])
        e.api.get.side_effect = lambda url: {"/api/v1/nodes/n": self.node, loss.ATTACHMENTS: self.attachments,
            "/api/v1/namespaces/app/pods": self.consumers}[url]

    def network(self):
        self.filesystem()
        self.engine.plan.update(unixNfs="source", fileOwners=True, unixModeOnly=True,
                                externalWriterExclusion="operator-asserted")
        self.pvs["data-pv"]["spec"]["csi"]["fsType"] = "nfs4"
        self.pvs["new-pv"]["spec"]["csi"]["fsType"] = "xfs"
        self.attachments["items"].pop(0)

    def test_network_share_can_lack_attachment_but_scratch_and_disk_cannot(self):
        self.network()
        for i in range(2):
            removed = self.attachments["items"].pop(i)
            self.remember()
            self.assertNotIn("copyPlacement", self.row)
            self.attachments["items"].insert(i, removed)
        self.fence()
        self.assertTrue(self.finish())

    def test_network_replay_needs_frozen_source_and_unchanged_type(self):
        self.network()
        self.engine.plan.update(warm=True)
        self.engine.journal.update(passGeneration=42)
        for step in ("initial", "warm"):
            self.row.update(copyPass=step)
            self.assertTrue(loss.network_stage(self.engine.plan))
            self.assertFalse(loss.eligible(self.engine.plan, self.row))
        self.row.update(copyPass="final-quiesced")
        self.fence()
        self.pvs["data-pv"]["spec"]["csi"]["fsType"] = "ext4"
        with self.assertRaisesRegex(CutoverError, "filesystem type"):
            self.finish()

    def test_network_without_writer_exclusion_never_replays(self):
        self.network()
        del self.engine.plan["externalWriterExclusion"]
        self.assertFalse(loss.eligible(self.engine.plan, self.row))

    def test_durable_copy_only_records_healthy_scratch_attachment(self):
        self.filesystem()
        self.engine.plan.update(warm=False)
        self.pods["spec"]["containers"] = [dict(command=["--durable-stage"])]
        disk = self.attachments["items"][-1]
        disk["metadata"] = dict(uid="attachment")
        disk["spec"]["attacher"] = "test.csi"
        self.remember()
        self.assertEqual(self.row.pop("copyPlacement")["scratchAttachmentUid"], "attachment")
        disk["status"]["detachError"] = {"message":"failure"}
        self.remember()
        self.assertNotIn("scratchAttachmentUid", self.row["copyPlacement"])

    def test_file_copy_needs_three_attached_volumes_and_matching_state(self):
        self.filesystem()
        va = self.attachments["items"].pop()
        self.remember()
        self.assertNotIn("copyPlacement", self.row)
        self.attachments["items"].append(va)
        self.fence()
        self.assertEqual(self.row["copyPlacement"]["state"]["pvUid"], "sp")
        self.attachments["items"].append(va)
        va["metadata"] = dict(deletionTimestamp="now")
        pending = self.attempt()
        next(pending)
        self.assertNotIn("workerFailover", self.row)
        self.attachments["items"].clear()
        with self.assertRaises(StopIteration) as result:
            next(pending)
        self.assertTrue(result.exception.value)
        self.assertNotIn("helperToken", self.row)
        self.assertNotIn("writePermit", self.row)
        self.row["receiptBinding"] = self.engine.live_binding()
        loss.check_replacement(self.engine, self.row)
        self.pvs["scratch-pv"]["metadata"]["uid"] = "different"
        with self.assertRaises(CutoverError):
            loss.check_replacement(self.engine, self.row)

    def test_file_state_change_or_other_consumer_refused(self):
        self.filesystem()
        self.fence()
        state = self.pvs["scratch-pv"]["spec"]["csi"]
        state["volumeHandle"] = "changed"
        with self.assertRaises(CutoverError):
            self.finish()
        state["volumeHandle"] = "private"
        self.consumers["items"].append(dict(spec=dict(volumes=[dict(persistentVolumeClaim=dict(claimName="scratch"))])))
        with self.assertRaises(CutoverError):
            self.finish()
        self.consumers["items"].clear()
        self.pvcs["scratch"]["metadata"]["annotations"].clear()
        with self.assertRaises(CutoverError):
            self.finish()

    def test_file_recovery_refuses_shared_access_or_wrong_attempt(self):
        self.filesystem()
        self.fence()
        self.pvcs["data"]["spec"]["accessModes"] = ["ReadWriteMany"]
        with self.assertRaises(CutoverError):
            self.finish()
        self.row["helperToken"] = "other"
        self.assertFalse(self.finish())

    def test_fence_requires_same_node_uid_and_noexecute_and_not_ready(self):
        self.fence()
        for node,ready,effect in [("new","Unknown","NoExecute"),("id","True","NoExecute"),
                                  ("id","Unknown","NoSchedule"),("id","False","PreferNoSchedule")]:
            self.node["metadata"]["uid"]=node
            self.node["status"]["conditions"][0]["status"]=ready
            self.node["spec"]["taints"][0]["effect"]=effect
            self.assertFalse(self.finish())
        self.node["spec"]["taints"]=[]
        self.assertFalse(self.finish())
        self.assertEqual(self.row["helperUid"],"pod")

    def test_missing_node_or_changed_pod_does_not_authorize_replacement(self):
        self.fence()
        self.engine.pod.return_value={"metadata":{"uid":"other"}}
        with self.assertRaises(CutoverError):
            self.finish()
        self.node["metadata"].pop("uid")
        with self.assertRaises(CutoverError):
            self.finish()
        self.engine.api.delete.assert_not_called()

    def test_incomplete_inventory_never_arms_recovery(self):
        self.attachments["metadata"]={"continue":"next"}
        self.remember()
        self.assertNotIn("copyPlacement",self.row)
        self.attachments.pop("metadata")
        self.attachments["items"].pop()
        self.remember()
        self.assertNotIn("copyPlacement",self.row)
        self.engine.api.get.side_effect=CutoverError(["forbidden"])
        self.remember()
        self.assertNotIn("copyPlacement",self.row)

    def test_missing_stage_pass_after_copy_started_cannot_infer_a_safe_restart(self):
        from k8ator.group_cutover import GroupEngine
        self.filesystem()
        self.engine.plan.update(warm=True, members=[self.row])
        with self.assertRaisesRegex(CutoverError, "legacy staged journal"):
            GroupEngine.run_staged_group(self.engine)
        self.engine.start_stage_pass.assert_not_called()
        self.engine.quiesce_and_wait.assert_not_called()
        self.engine.api.create.assert_not_called()
        self.assertNotIn("stagePass", self.engine.journal)

    def test_block_crash_before_progress_cannot_authorize_an_unfenced_writer(self):
        self._lost_progress("Block")

    def test_file_crash_before_progress_cannot_authorize_an_unfenced_writer(self):
        self._lost_progress("Filesystem")

    def _lost_progress(self, mode):
        import sys
        import subprocess
        from tempfile import TemporaryDirectory
        from pathlib import Path
        from unittest.mock import patch
        from k8ator.group_cutover import GroupEngine
        with TemporaryDirectory() as directory:
            if mode == "Filesystem":
                self.filesystem()
            e = self.engine
            e.plan["runId"] = "test"
            self.remember()
            self.assertIn("copyPlacement", self.row)
            saved = copy.deepcopy(e.journal)
            path = Path(directory) / "staging"
            # Exercise the actual copy loops using regular-file descriptors.
            # Kill the child immediately after the first write, before reporting
            # progress. No simulated Kubernetes event is needed for the write.
            child = """
import os, sys
from k8ator.block_cutover import _copy_differences
from k8ator.group_cutover import _copy_new_contents

def crash(count):
    os.fsync(dst.fileno())
    os._exit(75)

size = 5 << 20
with open(sys.argv[1], "w+b") as dst, open(sys.argv[2], "w+b") as src:
    src.write(b"x" * size)
    src.seek(0)
    if sys.argv[3] == "Block":
        dst.truncate(size)
        _copy_differences(src.fileno(), dst.fileno(), size, size, crash)
    else:
        _copy_new_contents(src.fileno(), dst.fileno(), crash)
"""
            result = subprocess.run([sys.executable, "-c", child, path, path.with_name("source"), mode],
                                    cwd=Path(__file__).resolve().parents[1], timeout=20)
            self.assertEqual(result.returncode, 75)
            partial = path.read_bytes()
            self.assertTrue(partial.startswith(b"x"))
            self.assertLess(partial.count(b"x"), 5 << 20)
            # Restore only the durable state. The helper and its log are gone.
            e.journal = saved
            self.node["status"]["conditions"][0]["status"] = "Unknown"
            self.attachments["items"].clear()
            e._adopt_helper = GroupEngine._adopt_helper.__get__(e)
            e.mark_missing_helper = GroupEngine.mark_missing_helper.__get__(e)
            row = saved["members"]["data"]
            self.assertNotIn("progress", row)
            with patch("k8ator.group_cutover.helper_pod", return_value={"metadata": {"name": "copy"}}):
                with self.assertRaisesRegex(CutoverError, "disappeared"):
                    list(GroupEngine._helper_steps(e, row))
            self.assertTrue(row["progress"]["writeAttempted"])
            self.assertFalse(row["progress"]["verified"])
            self.assertFalse(e.journal["reopenAuthorized"])
            self.assertEqual(e.journal["phase"], "copy-blocked")
            with self.assertRaises(CutoverError):
                list(GroupEngine.copy_steps(e, "data"))
            e.api.create.assert_not_called()
            e.api.delete.assert_not_called()
            self.assertEqual(path.read_bytes(), partial)

    def test_unfenced_or_unrecorded_pod_disappearance(self):
        self.assertFalse(self.finish())
        self.remember()
        self.attachments["items"].clear()
        self.assertFalse(self.finish())
        self.node["status"]["conditions"][0]["status"]="Unknown"
        self.assertFalse(self.finish())

    def test_waits_for_pod_and_attachment_removal_then_retires_old_proof(self):
        self.row["blockNode"] = "n"
        attachment=copy.deepcopy(self.attachments["items"][0])
        self.fence()
        self.engine.pod.return_value=self.pods
        action=self.attempt()
        next(action)
        self.engine.pod.return_value=None
        attachment["status"]["attached"]=False
        self.attachments["items"].append(attachment)
        next(action)
        self.assertEqual(self.row["writePermit"],"pod")
        self.assertEqual(self.row["blockNode"], "n")
        self.attachments["items"].clear()
        with self.assertRaises(StopIteration) as result:
            next(action)
        self.assertTrue(result.exception.value)
        for key in ("blockNode","copyPlacement","helperToken","helperUid","writePermit","receiptBinding","copySample"):
            self.assertNotIn(key,self.row)
        self.assertEqual(self.row["workerFailover"]["previousBytes"],8192)
        self.engine.assert_locks.assert_called()
        self.engine.check_copy_placement.assert_called()
        self.engine.api.delete.assert_not_called()
        self.assertFalse(self.finish())

    def test_no_unbounded_wait_for_stuck_attachment(self):
        self.fence()
        self.engine.pod.return_value=self.pods
        self.engine.now.side_effect=[0,3]
        with self.assertRaisesRegex(CutoverError,"attachments"):
            self.finish()
        self.assertNotIn("workerFailover",self.row)

    def test_reject_binding_or_driver_change_after_detach(self):
        self.fence()
        for obj,key in [(self.pvcs["data"]["metadata"],"uid"),(self.pvs["new-pv"]["metadata"],"uid"),
                        (self.pvs["new-pv"]["spec"]["csi"],"volumeHandle"),
                        (self.pvs["data-pv"]["spec"]["csi"],"driver"),
                        (self.pvs["new-pv"]["spec"]["claimRef"],"namespace")]:
            old=obj[key]
            obj[key]="changed"
            with self.assertRaises(CutoverError):
                self.finish()
            obj[key]=old
        self.assertNotIn("workerFailover",self.row)

    def test_fence_must_survive_fresh_placement_and_lock_checks(self):
        self.fence()
        self.engine.check_copy_placement.side_effect=lambda _:self.node["spec"]["taints"].clear()
        with self.assertRaisesRegex(CutoverError,"fencing"):
            self.finish()
        self.assertEqual(self.row["helperUid"],"pod")

    def test_no_replay_of_pinned_live_or_other_copy_modes(self):
        self.fence()
        for key,v in [("copyNode","n"),("warm",True),("confirmOverwriteDestination",False)]:
            self.engine.plan[key]=v
            self.assertFalse(self.finish())
            del self.engine.plan[key]
        for update in [dict(volumeMode="Filesystem"),dict(written=True),dict(digest="done"),
                       dict(progress=dict(writeAttempted=True)),dict(workerFailover=dict(node="x")),
                       dict(copyRecovery=dict(waiting=True))]:
            self.assertFalse(loss.eligible(self.engine.plan,dict(self.row,**update)))

    def test_replacements_keep_original_owner_and_exclude_all_failed_workers(self):
        self.filesystem()
        self.fence()
        self.assertTrue(self.finish())
        origin = self.row["workerFailover"]["fileAttempt"]
        for i in (2, 3, 4):
            self.node.update(metadata=dict(name=f"node-{i}", uid=f"id-{i}"),
                             status=dict(conditions=[dict(type="Ready", status="True")]), spec=dict(taints=[]))
            self.row.update(helperToken=f"tok-{i}", helperUid=f"pod-{i}", receiptBinding=self.engine.live_binding())
            self.pods = dict(metadata=dict(uid=self.row["helperUid"]), spec=dict(nodeName=f"node-{i}"))
            for pv in self.pvs:
                self.attachments["items"].append(dict(spec=dict(nodeName=f"node-{i}",source=dict(persistentVolumeName=pv)),
                                                      status=dict(attached=True)))
            self.engine.api.get.side_effect=lambda url: {"/api/v1/nodes/node-"+str(i): self.node,loss.ATTACHMENTS:self.attachments,
                                                       "/api/v1/namespaces/app/pods": self.consumers}[url]
            self.fence()
            self.assertEqual(self.finish(), i <= loss.MAX_REPLACEMENTS)
            self.assertEqual(self.row["workerFailover"]["fileAttempt"], origin)
        self.assertEqual(self.row["replacementCount"],3)
        self.assertEqual(loss.excluded(self.row), ["n","node-2","node-3"])

    def test_online_only_observes_the_separate_copy_and_rechecks_pass(self):
        from unittest.mock import patch
        self.filesystem()
        self.engine.plan.update(warm=True,cloneSeed=True)
        self.row.update(copyPass="initial")
        stage = dict(passGeneration=6,stagePass="initial",onlineSeeds={"data":{
            "pass":6,"uid":"seed","pv":"seed-pv","pvUid":"seed-id","handleDigest":"handle"}})
        self.engine.journal.update(stage)
        with patch("k8ator.clone_seed.check"):
            self.remember()
            self.assertNotIn("copyPlacement", self.row)
            self.attachments["items"][0]["spec"]["source"]["persistentVolumeName"]="seed-pv"
            self.fence()
            self.assertEqual(self.row["copyPlacement"]["seed"]["uid"],"seed")
            self.engine.journal["passGeneration"] = 7
            with self.assertRaises(CutoverError):
                self.finish()
            self.engine.journal["passGeneration"] = 6
            self.engine.journal["onlineSeeds"]["data"]["pvUid"]="wrong"
            with self.assertRaises(CutoverError):
                self.finish()
            self.engine.journal["onlineSeeds"]["data"]["pvUid"]="seed-id"
            self.assertTrue(self.finish())
            self.assertTrue(loss.staging_released(self.engine))

    def test_live_unisolated_or_mutable_seed_never_arms(self):
        self.filesystem()
        self.engine.plan.update(warm=True)
        self.row.update(copyPass="initial")
        self.remember()
        self.assertNotIn("copyPlacement",self.row)
        self.engine.plan.update(cloneSeed=True)
        self.row.update(copyPass="final-quiesced")
        self.engine.journal["passGeneration"]=9
        self.fence()
        self.assertTrue(self.finish())
        self.assertEqual(self.row["workerFailover"]["passGeneration"],9)

    def test_exclude_old_node_in_every_affinity_term(self):
        terms=[{},dict(matchExpressions=[dict(key="k",operator="Exists")])]
        spec=dict(affinity=dict(nodeAffinity=dict(requiredDuringSchedulingIgnoredDuringExecution=dict(nodeSelectorTerms=terms))))
        loss.exclude_previous(spec,dict(workerFailover=dict(node="n")))
        for term in terms:
            self.assertEqual(term["matchFields"],[dict(key="metadata.name",operator="NotIn",values=["n"])])
        self.assertIn("matchExpressions",terms[1])

    def test_repeated_losses_use_single_value_fields_in_every_alternative(self):
        original = dict(key="metadata.name", operator="NotIn", values=["maintenance"])
        terms = [{"matchFields": [original]}, {"matchExpressions": [{"key": "storage", "operator": "Exists"}]}]
        spec = dict(affinity=dict(nodeAffinity=dict(requiredDuringSchedulingIgnoredDuringExecution=dict(nodeSelectorTerms=terms))))
        loss.exclude_previous(spec, dict(workerFailover=dict(node="c", earlierNodes=["a", "b"])))
        excluded = [dict(key="metadata.name", operator="NotIn", values=[n]) for n in ("a", "b", "c")]
        self.assertEqual(terms[0]["matchFields"], [original, *excluded])
        self.assertEqual(terms[1]["matchFields"], excluded)
        self.assertEqual(terms[1]["matchExpressions"], [{"key": "storage", "operator": "Exists"}])

    def test_dead_worker_log_timeout_does_not_break_control_reads(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from k8ator import block_cutover as bc, group_cutover as group
        with patch.object(bc.http.client, "HTTPSConnection") as tls:
            transport = bc.ClusterRequests(None, SimpleNamespace(read_text=lambda: "test"))
            connection, fresh = Mock(), Mock()
            tls.side_effect = [connection, fresh]
            connection.getresponse.side_effect = TimeoutError("unreachable kubelet")
            api = bc.Api("https://kubernetes.default.svc", transport)
            self.assertEqual(group.optional_helper_log(api, "/api/v1/namespaces/ns/pods/copy"), "")
            connection.close.assert_called_once()
            self.assertEqual(tls.call_count, 1)
            fresh.getresponse.return_value = SimpleNamespace(status=200)
            self.assertIs(transport(bc.Request(api.host + "/api/v1/nodes/n")), fresh.getresponse.return_value)
            self.assertEqual(tls.call_count, 2)
            fresh.getresponse.side_effect = TimeoutError("missing proof")
            with self.assertRaises(TimeoutError):
                api.get("/api/v1/namespaces/ns/pods/copy/log")

    def test_admission_must_keep_the_fenced_node_exclusion(self):
        from k8ator.mount_gate import admission_mount_reasons
        spec = {}
        loss.exclude_previous(spec, {"workerFailover": {"node":"n"}})
        reasons = admission_mount_reasons({"spec":spec}, {"spec":{}})
        self.assertIn("Required worker placement changed before volume review",reasons)
