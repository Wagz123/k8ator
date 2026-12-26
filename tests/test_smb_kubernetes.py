"""Kubernetes writer protection is distinct from an external storage fence."""
import json
import os
import unittest
from unittest.mock import Mock, patch

from k8ator import handoff_queue as queue, replica_handoff as handoff
from k8ator import smb_auto, smb_binding, smb_dashboard, smb_kubernetes as cluster, smb_verify
from k8ator.block_cutover import CutoverError
from k8ator.nfs4_binding import receipt_digest


class CoordinatorTests(unittest.TestCase):
    def test_client_preserves_in_cluster_defaults_and_process_timeout(self):
        from k8ator import private_executor
        with patch("k8ator.block_cutover.in_cluster_execution", return_value=True), \
                patch("subprocess.run", return_value=Mock(stdout=b"{}")) as run:
            private_executor.kubectl("create", "-f", "-", body={})
        self.assertEqual(run.call_args.args[0], ["kubectl", "create", "-f", "-"])
        self.assertGreater(run.call_args.kwargs["timeout"], 0)

    def test_service_account_admission_probe_uses_local_timeout(self):
        runner = Mock(ops="test", p={"account": "switch"})
        runner.read.return_value = {"metadata": {"name":"probe"}}
        policy = {"metadata":{"name":"hold"}}
        refusal = "ValidatingAdmissionPolicy 'hold' with binding 'hold' denied request: k8ator-enforced-hold"
        with patch.object(cluster, "guards", return_value=[policy]), \
                patch.object(cluster.guard_probe, "config_map", return_value={"metadata":{"name":"probe"}}), \
                patch.object(cluster, "check_hold", return_value="verified"), \
                patch("subprocess.run", return_value=Mock(returncode=1, stderr=refusal)) as run:
            self.assertEqual(cluster.install(runner, Mock(), seed=True), "verified")
        self.assertEqual(run.call_args.args[0][:3], ["kubectl", "replace", "--raw"])
        self.assertIn("?dryRun=All", run.call_args.args[0][3])
        self.assertGreater(run.call_args.kwargs["timeout"], 0)

    def test_error_receipt_is_pinned_to_latest_owned_attempt(self):
        for path in ("Pod/ns/copy", "Job/ns/copy", "Pod/ns/copy-retry"):
            subject = Mock(issue="copy")
            runner = subject.runner
            runner.ops = "ns"
            runner.resources = {path: "uid"}
            if path.endswith("-retry"):
                runner.resources["Pod/ns/copy"] = "former"
            runner.read.return_value = {"status": {"phase": "Failed"}}
            with patch("k8ator.private_executor.kubectl", return_value={"issue": "audit"}) as logs:
                smb_dashboard.Portable.copy_issue(subject, "copy")
            self.assertEqual(subject.issue, "audit")
            kind, namespace, name = path.split("/")
            logs.assert_called_once_with("-n", namespace, "logs", kind.lower()+"/"+name)
            self.assertEqual([args.args[0] for args in runner.read.call_args_list], [path, path])

    def test_no_untrusted_or_replaced_worker_issue(self):
        for report, changed in (({"issue":"audit"}, True), ({"issue":"other-error"}, False),
                                ({"issue":"audit","data":"unexpected"}, False), ([], False)):
            subject = Mock(issue="copy")
            subject.runner.ops = "ns"
            subject.runner.resources = {"Pod/ns/copy":"uid"}
            subject.runner.read.side_effect = [{"status":{"phase":"Failed"}}, ValueError("replaced") if changed else {}]
            with patch("k8ator.private_executor.kubectl", return_value=report):
                smb_dashboard.Portable.copy_issue(subject, "copy")
            self.assertEqual(subject.issue, "copy")


class KubernetesSMB(unittest.TestCase):
    def setUp(self):
        self.b = dict(contract=smb_binding.CONTRACT, runId="run", namespaceUid="tenant-id", namespace="tenant")
        self.pvs, self.pods = [], []
        for i, side in enumerate(handoff.SIDES):
            ep = dict(host=f"192.0.2.{i+1}", share="books", handle="handle-"+side)
            self.b[side] = dict(pvUid="id-"+side, pv=side, claimUid="uid-"+side, claim=side, endpoint=ep)
            self.pvs.append(dict(metadata=dict(name=side, uid="id-"+side), spec={}))
        self.profile = dict(automatic=True, portable=True, siteDigest="pinned", kubernetesOnly=True,
                            binding=self.b, executor="private", deployment="catalog", secret="reader",
                            moverSecret="transport", twoStage=True, smbImage="smb", excludeLocalDomains=[])
        self.stage = dict(contract=cluster.CONTRACT, kubernetesBinding=self.b, sha256="a"*64,
                          guardUids={str(n):str(n) for n in range(6)},
                          replicas={k:dict(v, mountDigest="c"*64) for k,v in cluster.pins(self.b).items()})
        self.read = {"/api/v1/persistentvolumes":dict(items=self.pvs), "/api/v1/pods":dict(items=self.pods)}
        self.ready = dict(metadata=dict(uid="old"),status=dict(conditions=[dict(type="Ready",status="True")]))
        self.read["/api/v1/nodes/worker"] = self.ready

    def inventory(self, stopped=True):
        return cluster.check_inventory(self.b, self.read.__getitem__, stopped=stopped)

    def test_opt_in_and_no_implicit_downgrade(self):
        self.assertRaises(ValueError, cluster.enabled, {})
        self.assertTrue(cluster.enabled(dict(servers={},kubernetesOnly=True)))
        for extra in (dict(control="config"),dict(status={}),dict(nativeAccess={}),
                      dict(servers={"a":{"cluster":{}}}),dict(kubernetesOnly="true")):
            with self.assertRaises(ValueError):
                cluster.enabled(dict({"kubernetesOnly":True,"servers":{}}, **extra))
        with self.assertRaises(ValueError):
            queue.approval(dict(self.profile,control="config"))

    def test_cluster_inventory_fail_closed(self):
        self.assertEqual(self.inventory(), {})
        for obj in self.read.values():
            obj["metadata"] = {"continue":"next"}
            if "items" in obj:
                with self.assertRaises(ValueError):
                    self.inventory()
            del obj["metadata"]
        self.pvs[0]["metadata"]["uid"]="replacement"
        with self.assertRaises(ValueError):
            self.inventory()

    def test_alias_and_direct_mount_in_other_namespace(self):
        for extra in [dict(volumeHandle="handle-source"),dict(volumeAttributes=dict(source="//192.0.2.2/BOOKS/sub")),
                      dict(volumeAttributes=dict(source=r"\\192.0.2.1\books"))]:
            csi=dict(driver="files.example.org", **extra)
            self.pvs.append(dict(metadata=dict(name="alias"),spec=dict(csi=csi)))
            with self.assertRaisesRegex(ValueError, "Another PV"):
                self.inventory()
            self.pvs.pop()
            self.pods.append(dict(metadata=dict(namespace="other"),spec=dict(volumes=[dict(csi=csi)])))
            with self.assertRaisesRegex(ValueError, "Direct SMB"):
                self.inventory()
            self.pods.clear()

    def test_writer_and_node_checks(self):
        ref=dict(claimName="source")
        self.pods.append(dict(metadata=dict(namespace="tenant"),spec=dict(nodeName="worker",
                          volumes=[dict(persistentVolumeClaim=ref)])))
        self.assertEqual(self.inventory(False), {"worker":"old"})
        with self.assertRaisesRegex(ValueError,"Source Pod"):
            self.inventory()
        self.ready["status"]["conditions"][0]["status"]="Unknown"
        with self.assertRaisesRegex(ValueError,"unavailable"):
            self.inventory(False)
        ref["claimName"]="destination"
        with self.assertRaisesRegex(ValueError,"destination"):
            self.inventory(False)

    def test_hold_covers_inline_mounts_and_second_pv(self):
        a,b=[cluster.guards(self.b, "private", "switcher", seed=seed) for seed in [True,False]]
        self.assertNotEqual(a[0]["metadata"]["name"], b[0]["metadata"]["name"])
        for docs in (a,b):
            self.assertEqual(len(docs),6)
            for policy in docs[2::2]:
                self.assertIn("//192.0.2.1/books",json.dumps(policy))
                self.assertIn("//192.0.2.2/books",json.dumps(policy))
        self.assertNotIn('claimName in ["source"',a[-2]["spec"]["matchConditions"][0]["expression"])
        self.assertIn('claimName in ["source"',b[-2]["spec"]["matchConditions"][0]["expression"])

    def test_two_stage_and_verifier_without_control(self):
        row=queue.stamp(queue.approval(self.profile),"Ready")
        self.assertTrue(row["kubernetesOnly"] and row["canCoordinate"] and row["twoStage"])
        self.assertTrue(queue.visible_row(row))
        worker,_,private,_,pod=smb_auto.manifests(self.profile,self.b,cluster.pins(self.b),
            dict(servers={},kubernetesOnly=True),{},{}, "cert","key","private")
        self.assertEqual(set(worker["stringData"]),{"credentials.json"})
        cfg=json.loads(private["stringData"]["settings.json"])
        self.assertTrue(cfg["kubernetesOnly"])
        self.assertFalse({"status","resumeToken","control"}.intersection(cfg))
        self.assertFalse(pod["spec"]["automountServiceAccountToken"])
        smb_dashboard.copy_job(self.profile,live=True)
        with self.assertRaises(TypeError):
            smb_dashboard.copy_job(self.profile,live=True,grant="bad")

    def test_coordinator_pull_settings_reach_executor_workers(self):
        from k8ator import nfs4_executor, smb_replacement

        # The coordinator launches two different images. A replacement uses
        # the copy Job template directly as a Pod, bypassing the Job controller.
        profile = dict(self.profile, smbImage="registry.example/smb:v1")
        site = dict(servers={}, kubernetesOnly=True)
        for policy, names in (("Never", ""), ("IfNotPresent", ""), ("Always", ""), ("Always", "robot,mirror")):
            settings = dict(K8ATOR_IMAGE_PULL_POLICY=policy, K8ATOR_IMAGE_PULL_SECRETS=names)
            with self.subTest(policy=policy, names=names), patch.dict(os.environ, settings, clear=True):
                observer = smb_auto.manifests(profile, self.b, cluster.pins(self.b), site, {}, {},
                                              "cert", "key", "token")[-1]
                copy = smb_dashboard.copy_job(profile, live=True)[1]
                replacement = smb_replacement.copy_pod(smb_dashboard.copy_job(profile))[1]
                workers = [observer, copy, replacement]
                for part in ("rebind", "finish"):
                    workers.extend(nfs4_executor.render(self.stage, namespace=profile["executor"], account="switcher",
                                   secret="reader", image="registry.example/core:v1", node=None,
                                   uid=65532, gid=65532, part=part))
                for obj in workers:
                    self.assertEqual(obj["metadata"]["namespace"], profile["executor"])
                    pod = obj["spec"]["template"] if obj["kind"] == "Job" else obj
                    spec = pod["spec"]
                    worker, = spec["containers"]
                    self.assertEqual(worker["imagePullPolicy"], policy)
                    if names:
                        self.assertEqual(spec["imagePullSecrets"], [dict(name=n) for n in names.split(",")])
                    else:
                        self.assertNotIn("imagePullSecrets", spec)

    def test_approval_requires_explicit_cluster_confirmation(self):
        row=queue.stamp(queue.approval(self.profile),"Ready")
        key="a"*64
        cm=dict(metadata=dict(uid="id",resourceVersion="one"),data={key:json.dumps(row)})
        def kube(method,path,body,token):
            return cm if method=="GET" else body
        req=dict(namespace="tenant",id=key,step="seed",confirm=True)
        with patch.dict(os.environ,K8ATOR_HANDOFF_QUEUE="enabled",K8ATOR_CONSOLE_NAMESPACE="dashboard"):
            with self.assertRaisesRegex(ValueError,"Confirm only"):
                queue.enqueue(kube,"",req)
            item=queue.enqueue(kube,"",dict(req,confirmClusterOnly=True))
            self.assertEqual(item["status"],"Queued")
            self.assertTrue(item["kubernetesOnly"])

    def test_readback_can_never_substitute_for_storage_fence(self):
        accounts={s:dict(auditor=s) for s in handoff.SIDES}
        settings=dict(kubernetesOnly=True,accounts=accounts,domains=[],pins=cluster.pins(self.b),
                      binding=receipt_digest(self.b))
        request=dict(challenge="b"*64,stage=receipt_digest(self.stage),full=True)
        with patch.object(smb_verify,"sample"), \
             patch.object(smb_verify,"check_access") as access, patch.object(smb_verify.smb_tree,"scan",return_value={"sha256":"a"*64}):
            proof=smb_verify.verify(settings,request)
        self.assertEqual([call.kwargs["writable"] for call in access.call_args_list],[None,True])
        self.assertEqual(handoff.verify_proof(self.stage,proof,request["challenge"]),"a"*64)
        self.assertNotIn("state", proof["source"])
        external=dict(self.stage, contract="retired-external")
        with self.assertRaises(CutoverError):
            handoff.verify_proof(external,dict(proof,stage=receipt_digest(external)),request["challenge"])
        for damaged in (dict(kubernetesOnly=False),dict(binding="b"*64),dict(full=False)):
            with self.assertRaises(CutoverError):
                handoff.verify_proof(self.stage,dict(proof,**damaged),request["challenge"])
        with self.assertRaises(CutoverError):
            handoff.validate_stage(dict(self.stage,guardUids={}))
