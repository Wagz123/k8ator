import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from k8ator import handoff_queue as queue, private_executor as executor, smb_binding, smb_dashboard as dash
from k8ator.run_state import save


class PortableDashboard(unittest.TestCase):
    def setUp(self):
        check = patch("k8ator.block_cutover.in_cluster_execution", return_value=True)
        check.start()
        self.addCleanup(check.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.b = dict(namespace="tenant", runId="trial", contract=smb_binding.CONTRACT,
                      source=dict(claim="old", claimUid="a"), destination=dict(claim="new", claimUid="b"))
        self.profile = dict(console="control", executor="private", deployment="app", binding=self.b, portable=True, automatic=True, kubernetesOnly=True, siteDigest='approved',
                            smbImage="worker", moverSecret="copy", excludeLocalDomains=["local"])
        self.runner = executor.Runner(self.profile, self.folder)
        self.handler = self.runner.portable


    def test_public_receipt_is_bounded(self):
        row = queue.stamp(self.runner.identity, "Ready")
        self.assertEqual(row["profile"], "Portable SMB")
        self.assertTrue(queue.visible_row(dict(row, summary=dict(bytes=5))))
        for extra in [dict(token="private"), dict(issue="internal path"), dict(summary=dict(secret=2)),
                      dict(summary=dict(files=-1)), dict(summary=dict(bytes=True))]:
            self.assertFalse(queue.visible_row(dict(row, **extra)))

    def test_worker_separation(self):
        config, job = dash.copy_job(self.profile)
        self.assertTrue(config["immutable"])
        self.assertEqual(set(config["data"]), {"domains.json", "binding.json"})
        spec = job["spec"]["template"]["spec"]
        self.assertEqual(job["spec"]["backoffLimit"], 0)
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual([v["secret"]["secretName"] for v in spec["volumes"] if "secret" in v], ["copy"])
        self.assertTrue(spec["securityContext"]["runAsNonRoot"])
        self.assertTrue(spec["containers"][0]["securityContext"]["readOnlyRootFilesystem"])

    def test_no_exception_output(self):
        output = io.StringIO()
        with patch.object(dash, "read", return_value={}), patch.object(
                dash.smb_portable, "stage", side_effect=ValueError("audit rule, private path")), redirect_stdout(output):
            self.assertEqual(dash.copy_worker(), 1)
        self.assertEqual(json.loads(output.getvalue()), {"issue": "audit"})


    def test_other_writers_and_autoscaler(self):
        pod = dict(spec=dict(volumes=[dict(persistentVolumeClaim=dict(claimName="old"))]),
                   metadata=dict(ownerReferences=[dict(uid="rs", controller=True)]))
        rs = dict(metadata=dict(uid="rs", ownerReferences=[dict(controller=True, uid="app")]))
        hpa = dict(spec=dict(scaleTargetRef=dict(kind="Deployment", name="app")))
        with patch.object(dash, "kubectl_read") as read:
            read.side_effect = [dict(items=[]), dict(items=[rs]), dict(items=[pod])]
            self.handler.check_consumers("app")
            for responses in [[dict(items=[hpa])], [dict(items=[], metadata={"continue": "more"})],
                              [dict(items=[]), dict(items=[]), dict(items=[pod])]]:
                read.side_effect = responses
                with self.assertRaises(ValueError):
                    self.handler.check_consumers("app")

    def test_replaced_credentials_prevent_stop(self):
        save(self.folder/"storage.json", dict(keys=dict(secret="old")))
        with patch.object(self.handler, "credentials", return_value=dict(secret="new")), \
                patch.object(self.runner, "stage") as stop, self.assertRaises(ValueError):
            self.runner.execute("stage")
        stop.assert_not_called()

    def test_failure_seals_and_never_switches(self):
        save(self.folder/"approved-deployment.json", {"uid": "a"})
        self.handler.pins = {}
        with patch.object(dash, "check_bindings"), patch.object(self.handler, "check_cluster") as action, \
                patch.object(self.handler, "workload", return_value={"uid": "a"}), \
                patch.object(self.handler, "run_copy", side_effect=RuntimeError), patch.object(self.handler, "copy_issue"), \
                self.assertRaises(RuntimeError):
            self.handler.copy()
        self.assertEqual(action.call_count, 2)
        self.assertFalse((self.folder/"stage.json").exists())

    def test_interrupted_cannot_replay(self):
        rr = self.runner
        row = queue.stamp(rr.identity, "Working")
        save(rr.state, dict(key=rr.key, row=row))
        with patch.object(rr, "send") as publish, patch.object(rr, "execute") as execute:
            self.assertFalse(rr.once())
            self.assertFalse(rr.once())
            execute.assert_not_called()
            published = publish.call_args.args[1]
            self.assertEqual((published["status"], published["issue"]), ("Blocked", "interrupted"))

    def test_replaced_route(self):
        save(self.folder/"selection.json", dict(route="different"))
        save(self.folder/"route.json", self.profile)
        with self.assertRaises(ValueError):
            dash.serve(self.folder/"route.json", self.folder, once=True)
