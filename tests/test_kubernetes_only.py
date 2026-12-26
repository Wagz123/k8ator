"""Regression tests for the Kubernetes-only execution boundary."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from k8ator import block_ready, handoff_queue, ownership, raw_policy, smb_binding, smb_coordinator, static_volume
from k8ator.block_cutover import CutoverError, _pv_fields


class Boundary(TestCase):
    def test_no_node_or_array_runtime(self):
        runtime = Path(block_ready.__file__).parent
        absent = {"mount_recovery", "recovery_monitor", "recovery_nodes", "smb_access", "smb_rpc",
                  "smb_shared", "smb_clone", "smb_publish", "native_stage", "git_source"}
        self.assertFalse(absent & {p.stem for p in runtime.glob("*.py")})
        for p in runtime.glob("*.py"):
            for action in ("rescan_controller", "rescan_namespace", "/var/lib/kubelet", "umount2(",
                           "setns(", "nsenter", "CAP_SYS_ADMIN", "mountPropagation"):
                self.assertNotIn(action, p.read_text(), p.name)

    def test_gate_never_uses_node_placement_or_duplicate_env(self):
        pod = dict(containers=[dict(env=[])])
        job = dict(spec=dict(template=dict(spec=pod)))
        for enabled in (True, False, True):
            raw_policy.configure(job, enabled)
            self.assertEqual(pod["containers"][0]["env"],[dict(name=raw_policy.MODE,value=str(int(enabled)))])
        self.assertEqual(set(pod),{"containers"})

    def test_old_approvals_and_git_are_rejected(self):
        for b in ("legacy-share", smb_binding.CONTRACT):
            with self.assertRaises(ValueError):
                handoff_queue.approval(dict(binding=dict(contract=b),operatorConfig="private"))
        for profile in ("Active Directory SMB","Native NFS","Portable SMB"):
            self.assertFalse(handoff_queue.visible_row(dict.fromkeys(handoff_queue.FIELDS,profile)))
        with self.assertRaises(CutoverError):
            ownership.validate(dict(kind="Deployment",namespace="app",name="web",git={}))
        with self.assertRaises(CutoverError):
            ownership.pod_access({},{"git":{"secret":"forbidden"}})

    def test_no_management_endpoints_or_cross_scope(self):
        site = dict(console="system",namespaces={"team":"uid"},servers={},kubernetesOnly=True)
        def check(body):
            smb_coordinator.check_site(body,"system",["team"])
        check(site)
        for extension in (dict(control="endpoint"),dict(nativeAccess=True),dict(operatorConfig={}),
                          dict(namespaces={"another":"uid"}),dict(servers={"a":dict(admin={})})):
            with self.assertRaises(ValueError):
                check(dict(site,**extension))

    def test_current_uid_events_only_and_no_driver_text_in_diagnostics(self):
        api = Mock()
        engine = SimpleNamespace(namespace="tenant",api=api)
        pod = dict(metadata=dict(uid="one"))
        event = dict(involvedObject=dict(kind="Pod",uid="another"),reason="FailedMount",type="Warning",message="sensitive")
        api.get.return_value = dict(items=[event])
        self.assertNotIn("reported",block_ready.startup_diagnostic(engine,pod))
        event["involvedObject"]["uid"] = "one"
        note = block_ready.startup_diagnostic(engine,pod)
        self.assertIn("reported",note)
        self.assertNotIn("sensitive",note)
        self.assertIn("involvedObject.uid%3Done",api.get.call_args.args[0])
        api.get.side_effect = OSError()
        self.assertIn("Pod events",block_ready.startup_diagnostic(engine,pod))
        self.assertEqual([c[0] for c in api.mock_calls],["get"]*3)

    def test_unknown_source_and_metadata(self):
        pv = dict(metadata=dict(labels={"any.example/control":"customer"}), spec=dict(local=dict(path="/data")))
        self.assertEqual(_pv_fields(pv),(pv["metadata"],{}))
        pv["metadata"]["annotations"]={static_volume.PROVISIONED_BY:"external"}
        self.assertFalse(static_volume.classify(pv)["ok"])
        pv["spec"]["futureDriver"] = {}
        self.assertEqual(len(static_volume.present_sources(pv)),2)
