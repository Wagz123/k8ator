"""Kubernetes-only SMB never treats reachability as proof of isolation."""
import hashlib
import json
import unittest
from unittest.mock import Mock, patch

from k8ator import smb_auto, smb_dashboard, smb_reboot as reboot, smb_replacement as rep, smb_verify
from k8ator.nfs4_binding import receipt_digest

OLD = "11111111-1111-4111-8111-111111111111"
NEW = "22222222-2222-4222-8222-222222222222"


class RebootTests(unittest.TestCase):
    def setUp(self):
        self.worker = dict(node="worker", nodeUid="a", uid="pod", boot=OLD)
        self.settings = dict(kubernetesOnly=True, checkpointToken="checkpoint", binding="a"*64)
        self.scope = dict(binding="a"*64, phase="freeze", grant="b"*64, challenge="c"*64)
        self.record = dict(source="a"*64, pin="d"*64, seed=receipt_digest(None), changes={},
                           targetId="0102030405060708", targetSession=["1"*32, "2"*32, 12],
                           path=hashlib.sha256(b"file").hexdigest())

    def node(self, boot=OLD, ready="True"):
        return dict(metadata=dict(name="worker", uid="a"), status=dict(nodeInfo=dict(bootID=boot),
                    conditions=[dict(type="Ready", status=ready)]))

    def test_same_boot_missing_or_still_unavailable_never_fence(self):
        for boot in (None, "", OLD, "new", "0"*36):
            self.assertFalse(reboot.rebooted(self.worker, self.node(boot)))
        for condition in ("False", "Unknown"):
            self.assertFalse(reboot.rebooted(self.worker, self.node(NEW, condition)))
        self.assertRaises(ValueError, reboot.wait_isolation, self.worker, self.node, 0)
        self.assertRaises(ValueError, reboot.rebooted, dict(self.worker, boot=""), self.node(NEW))
        for k in ("uid", "name", "deletionTimestamp"):
            obj = self.node(NEW)
            obj["metadata"][k] = "other"
            self.assertRaises(ValueError, reboot.rebooted, self.worker, obj)

    @patch("k8ator.smb_reboot.time.sleep")
    def test_wait_for_same_ready_node_with_fresh_boot(self, sleep):
        get = Mock(side_effect=[self.node(OLD,"Unknown"), self.node(), self.node(NEW,"False"), self.node(NEW)])
        self.assertEqual(reboot.wait_isolation(self.worker, get), {"boot": NEW})
        self.assertEqual(sleep.call_count, 3)

    def offline(self, ready="Unknown", effect="NoExecute", boot=OLD):
        taint = dict(key=reboot.OUT_OF_SERVICE, effect=effect, value="nodeshutdown")
        return dict(self.node(boot, ready), spec=dict(taints=[taint]))

    def test_only_explicit_trust_and_exact_unavailable_shutdown(self):
        for ready in ("Unknown", "False"):
            node = self.offline(ready)
            self.assertEqual(reboot.wait_isolation(self.worker, lambda: node, 0, trust_shutdown=True),
                             dict(outOfService=receipt_digest(node["spec"]["taints"][0])))
            for trust in (False, 1, "true", None):
                self.assertIsNone(reboot.isolation(self.worker, node, trust))
        for node in (self.node(ready="Unknown"), self.offline("True"), self.offline(boot=NEW),
                     self.offline(boot=""), self.offline(effect="NoSchedule"), self.offline(effect="PreferNoSchedule")):
            self.assertRaises(ValueError, reboot.wait_isolation, self.worker, lambda: node, 0, trust_shutdown=True)
        for field in ("name", "uid", "deletionTimestamp"):
            node = self.offline()
            node["metadata"][field] = "other"
            self.assertRaises(ValueError, reboot.isolation, self.worker, node, True)
        node = self.offline()
        node["spec"]["taints"].append(dict(key=reboot.OUT_OF_SERVICE, effect="NoSchedule"))
        self.assertIsNone(reboot.isolation(self.worker, node, True))
        node = self.offline()
        node["status"]["conditions"].clear()
        self.assertIsNone(reboot.isolation(self.worker, node, True))

    @patch("k8ator.private_executor.kubectl")
    def test_original_pod_cannot_start_on_previously_marked_node(self, kubectl):
        runner = Mock(ops="namespace", resources={"key": "pod"})
        runner.create.return_value = "key"
        pod = dict(metadata=dict(name="copy", uid="pod"), spec=dict(nodeName="worker"), status=dict(phase="Running"))
        kubectl.side_effect = [json.dumps(pod), self.offline("True")]
        with patch.object(rep, "copy_pod", return_value=({}, pod)):
            self.assertRaisesRegex(ValueError, "out-of-service", rep.monitor, runner, [], reboot=True)

    @patch("k8ator.smb_reboot.time.sleep")
    @patch("k8ator.private_executor.kubectl")
    def test_out_of_service_waits_for_eviction_without_forcing_delete(self, kubectl, sleep):
        pod = json.dumps(dict(metadata=dict(uid="pod"), spec=dict(nodeName="worker")))
        kubectl.side_effect = [pod, pod, ""]
        reboot.retire(Mock(ops="namespace"), "copy", self.worker, wait_only=True)
        self.assertEqual(kubectl.call_count, 3)
        self.assertTrue(all(call.args[2] == "get" for call in kubectl.call_args_list))
        kubectl.side_effect = [pod.replace("worker", "other")]
        self.assertRaises(ValueError, reboot.retire, Mock(ops="namespace"), "copy", self.worker, wait_only=True)

    def test_withdrawn_shutdown_prevents_replacement(self):
        from pathlib import Path
        p = Mock(folder=Path("/unused"), p={}, b={}, trust_shutdown=True)
        p.credentials.return_value = {}
        p.workload.return_value = dict(uid="app")
        p.observer.post.side_effect = lambda q, **kwargs: (dict(q, armed=True) if q.get("arm") else
                                                          dict(q, record=self.record, boot=OLD))
        with (patch("k8ator.smb_dashboard.copy_job", return_value=[{}, dict(metadata=dict(name="copy"))]),
              patch("k8ator.smb_dashboard.read", side_effect=[dict(keys={}), dict(uid="app")]),
              patch("k8ator.smb_handoff.kubectl_read", side_effect=[self.offline(), self.node(ready="Unknown")]),
              patch("k8ator.smb_handoff.check_bindings"), patch.object(reboot, "retire"),
              patch.object(rep, "replacement"), patch.object(rep, "monitor", return_value=(None, self.worker)) as run):
            self.assertRaisesRegex(ValueError, "isolation changed", reboot.run, p, False, None)
            run.assert_called_once()

    def arm(self):
        self.begin = dict(self.scope, worker="one", boot=OLD)
        self.store = dict(self.scope, worker="one", record=self.record)
        self.lookup = dict(self.scope, worker="one", lookup=True)
        self.take = dict(self.scope, worker="two", take=receipt_digest(self.record))
        smb_verify.verify(self.settings, dict(self.scope, arm=True))
        reboot.attempt(self.settings, self.begin)

    def test_checkpoint_is_single_use_and_bound_to_both_pods(self):
        self.arm()
        self.assertRaises(ValueError, reboot.attempt, self.settings, self.begin)
        self.assertRaises(ValueError, reboot.attempt, self.settings, self.take)
        reboot.attempt(self.settings, self.store)
        for key in ('worker', 'grant', 'binding'):
            self.assertRaises(ValueError, smb_verify.verify, self.settings, dict(self.lookup, **{key:"f"*64}))
        reply = smb_verify.verify(self.settings,self.lookup)
        self.assertEqual((reply['boot'], reply['record']), (OLD,self.record))
        self.assertRaises(ValueError, reboot.attempt, self.settings, self.store)
        self.assertRaises(ValueError, smb_verify.verify, self.settings,self.lookup)
        for bad in (dict(worker="one"),dict(take="f"*64)):
            self.assertRaises(ValueError, reboot.attempt, self.settings, dict(self.take,**bad))
        self.assertTrue(reboot.attempt(self.settings,self.take)["accepted"])
        self.assertRaises(ValueError,reboot.attempt,self.settings,dict(self.take, worker="three"))

    def test_bad_session_identity_or_replaced_server_is_rejected(self):
        for bad in ([], ["0"*32, "a"*32, 2], ["a"*32, "b"*32, True],
                    ["a"*32, "b"*32, 0], ["a"*32, "b"*32, 2**64-1]):
            self.assertRaises(ValueError, reboot.session_identity, bad)
        self.arm()
        for bad in (None, ["a"*32, "b"*32, -1]):
            self.assertRaises(ValueError, reboot.attempt, self.settings,
                              dict(self.store, record=dict(self.record, targetSession=bad)))

    def test_previous_session_scoped_to_one_server_and_setup_only(self):
        from k8ator.smbprotocol_adapter import _reestablish
        class Setup(dict):
            pass
        class Transport:
            def send(self, message, **kwargs):
                return message, kwargs
        server, client, previous = reboot.session_identity(self.record["targetSession"])
        connection = _reestablish(Transport, server, previous)()
        with patch.dict("sys.modules", {"smbprotocol.session": Mock(SMB2SessionSetupRequest=Setup)}):
            connection.server_guid = client
            self.assertRaises(ValueError, connection.send, Setup())
            connection.server_guid = server
            self.assertEqual(connection.send(Setup(), sid=0), ({"previous_session_id":12}, {"sid":0}))
            self.assertEqual(connection.send({}), ({}, {}))
            self.assertEqual(Transport().send(Setup()), ({}, {}))

    def test_lost_verifier_or_missing_marker_never_authorizes(self):
        self.arm()
        self.assertRaises(KeyError, smb_verify.verify, self.settings, self.lookup)
        reboot.attempt(self.settings, self.store)
        del self.settings["_attempts"]
        for req in (self.take, self.store, self.begin):
            self.assertRaises(KeyError, reboot.attempt, self.settings, req)
        self.assertRaises(ValueError,reboot.Checkpoint.authorize,None)

    def test_private_checkpoint_cannot_use_storage_resume(self):
        route = dict(executor="private",moverSecret="mover",secret="observer",smbImage="smb",
                     automatic=True,kubernetesOnly=True,rebootRecovery=True,excludeLocalDomains=[],binding={})
        with patch('k8ator.smb_auto.scope',return_value={side:dict(host=side) for side in ("source","destination")}):
            worker,_,private,_,pod=smb_auto.manifests(route,{}, {},dict(kubernetesOnly=True,servers={}),
                                                     {},{}, "cert","key","private")
        login=json.loads(worker["stringData"]["checkpoint.json"])
        self.assertTrue(login["url"].endswith('/checkpoint'))
        settings=json.loads(private["stringData"]["settings.json"])
        self.assertNotIn("resumeToken",settings)
        self.assertNotEqual(login["token"],settings["token"])
        self.assertRaises(TypeError,smb_dashboard.copy_job,route,grant="b"*64)
        docs=smb_dashboard.copy_job(route,checkpoint="b"*64)
        cfg,copy=rep.copy_pod(rep.replacement(docs,self.record,"worker"))
        self.assertEqual(copy["spec"]["restartPolicy"],"Never")
        self.assertFalse(copy["spec"]["automountServiceAccountToken"])
        self.assertIn("nodeAffinity",copy["spec"]["affinity"])
        self.assertEqual(copy["spec"]["containers"][0]["env"][0]["name"],"K8ATOR_SMB_WORKER_UID")
        self.assertNotIn("grant.json",cfg["data"])
