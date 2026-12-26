import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from k8ator import controller, handoff_queue as queue, private_executor as worker, remote_block
from k8ator.run_state import save


class PrivateHandoffs(unittest.TestCase):
    def setUp(self):
        check = patch("k8ator.block_cutover.in_cluster_execution",return_value=True)
        check.start()
        self.addCleanup(check.stop)
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder=Path(self.tmp.name)
        self.options=dict(binding=dict(namespace="tenant",contract=remote_block.FILE_CONTRACT,runId="run",
                          source=dict(claim="data",claimUid="src"),destination=dict(claim="other",claimUid="dst")),
                          console="ctrl",executor="ops",exclusive=True)
        self.runner=worker.Runner(self.options,self.folder)
        self.entry=queue.stamp(self.runner.identity,"Ready")
        self.body=dict(namespace="tenant",id=self.runner.key,step="stage",confirm=True)
        self.cm=dict(metadata=dict(uid="queue",resourceVersion="2"),data={self.runner.key:json.dumps(self.entry)})
        env=patch.dict(os.environ,K8ATOR_HANDOFF_QUEUE="enabled",K8ATOR_CONSOLE_NAMESPACE="ctrl")
        env.start()
        self.addCleanup(env.stop)

    def api(self,verb,path,obj,token):
        self.assertEqual(path,"/api/v1/namespaces/ctrl/configmaps/k8ator-handoff-queue")
        if verb=="PATCH":
            self.assertEqual(obj["metadata"],self.cm["metadata"])
            self.cm["data"].update(obj["data"])
        return self.cm

    def test_scope_and_intent(self):
        self.assertTrue(controller.in_scope("/api/handoff",["tenant"],self.body))
        self.assertFalse(controller.in_scope("/api/handoff",["other"],self.body))
        self.assertFalse(queue.enqueue(self.api,"",dict(namespace="other"))["items"])
        for extra in [dict(confirm=False),dict(step="release"),dict(operatorConfig="/tmp/inject"),dict(id=[])]:
            with self.assertRaises(ValueError):
                queue.enqueue(self.api,"",dict(self.body,**extra))
        self.assertEqual("Queued",queue.enqueue(self.api,"",self.body)["status"])
        with self.assertRaises(ValueError):
            queue.enqueue(self.api,"",self.body)

    def test_queue_conflict(self):
        with self.assertRaises(ValueError):
            queue.enqueue(lambda verb,*a:self.cm if verb=="GET" else {"code":409},"",self.body)
        with patch.dict(os.environ,K8ATOR_HANDOFF_QUEUE="disabled"), self.assertRaises(ValueError):
            queue.enqueue(self.api,"",self.body)

    def test_exact_next_step(self):
        rr=self.runner
        save(rr.state,dict(key=rr.key,row=self.entry,opsUid="trusted",mailbox="queue"))
        queue.enqueue(self.api,"",self.body)
        with patch.object(rr,"mailbox",return_value=self.cm),patch.object(rr,"execute") as apply, \
             patch.object(worker,"kubectl_read",return_value=dict(metadata=dict(uid="trusted"))),patch.object(rr,"send"):
            self.assertTrue(rr.once())
            apply.assert_called_once_with("stage")
            self.assertEqual(worker.load(rr.state)["row"]["step"],"switch")
            with self.assertRaises(ValueError):
                rr.once()
            apply.assert_called_once()

    def test_replaced_approval_or_host(self):
        rr=self.runner
        save(rr.state,dict(key=rr.key,row=self.entry,opsUid="trusted",mailbox="queue"))
        self.cm["metadata"]["uid"]="replacement"
        with patch.object(rr,"mailbox",return_value=self.cm), self.assertRaises(ValueError):
            rr.once()
        rr.key="new"
        with self.assertRaises(ValueError):
            rr.once()

    def test_operator_does_not_restart_partial_copy(self):
        rr=self.runner
        rr.resources={"Pod/tenant/copy":"uid"}
        save(rr.state,dict(key=rr.key,row=dict(self.entry,status="Blocked"),opsUid="trusted",mailbox="queue"))
        with patch.object(worker,"kubectl_read",return_value=dict(metadata=dict(uid="trusted"))), self.assertRaises(ValueError):
            rr.recover()


    def test_declines_implicit_exclusive_access(self):
        with worker.exclusive(self.folder):
            with self.assertRaises(BlockingIOError):
                with worker.exclusive(self.folder):
                    self.fail()
        with self.assertRaises(ValueError):
            queue.approval(dict(self.options,executor="tenant"))
