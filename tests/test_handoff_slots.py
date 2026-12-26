import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from k8ator import copy_pool as pool, handoff_slots as slots
from k8ator import group_cutover as gc


class Sharing(unittest.TestCase):
    def setUp(self):
        self.cm = {"metadata":{"annotations":{slots.ENABLED:"v1"}, "uid":"original", "resourceVersion":"5"}}
        self.runner = SimpleNamespace(pool_queue="original", namespace="console",
            binding={s:dict(endpoint=dict(host=s)) for s in ("source","destination")})

    def submit(self, *args, body):
        self.assertEqual(body["metadata"]["uid"], "original")
        self.cm["metadata"]["annotations"].update(body["metadata"]["annotations"])
        return self.cm

    def test_private_and_standard_share_budget_and_release(self):
        ticket = slots.Ticket(self.runner,"copy",False)
        allocator = pool.Allocator()
        other = dict(id=pool.key("background"),phase="copy",manual=False,node="",capacity=2,
                     path=pool.key("path"),active=0,want=2,maximum=2,done=0,bytes=0,at=111,slow="",urgent=False)
        name = gc.plan_config_name("tenant","billing")
        meta = dict(uid="plan",name=name,namespace="tenant",resourceVersion="7",
                    labels={pool.LABEL:"p",gc.RUN_LABEL:"billing"},
                    annotations={pool.REQUEST:json.dumps(other)})
        def patch_data(url, body):
            if url == "queue":
                self.assertEqual(body["metadata"]["resourceVersion"],"5")
                self.submit(body=body)
            else:
                meta["annotations"].update(body["metadata"]["annotations"])
        def decide(now):
            pool.reconcile(allocator,["tenant"],"p",dict(maxCopies=1),
                           lambda _:dict(items=[dict(metadata=meta)]),patch_data,now,("queue",lambda _:self.cm))
        with patch("k8ator.private_executor.kubectl",side_effect=self.submit), patch("time.time",return_value=111):
            self.assertFalse(ticket.report(False))
            decide(111)
            self.assertTrue(ticket.report(True))
            self.assertEqual(json.loads(meta["annotations"][pool.GRANT])["count"],0)
            self.cm["metadata"]["annotations"]={slots.ENABLED:"v1"}
            decide(112)
            self.assertEqual(json.loads(meta["annotations"][pool.GRANT])["count"],1)

    def test_replacement_expiry_and_malformed_requests(self):
        t=slots.Ticket(self.runner,"switch",False)
        with patch("k8ator.private_executor.kubectl",side_effect=self.submit), patch("time.time",return_value=111):
            self.assertFalse(t.report(False))
            pending={}
            slots.requests(self.cm["metadata"],111,pending)
            self.assertEqual(pending[t.ident]["path"],pool.key("switch"))
            for malformed in (False, True):
                if malformed:
                    self.cm["metadata"]["annotations"][slots.DEMAND+t.ident]='[]'
                active={}
                prior,changes=slots.requests(self.cm["metadata"],144,active)
                self.assertEqual(active,{})
                self.assertEqual(changes,{slots.DEMAND+t.ident:None,slots.SHARE+t.ident:None})
            self.cm["metadata"]["uid"]="new"
            with self.assertRaises(ValueError):
                t.report(False)

    def test_release_after_error_and_legacy(self):
        with slots.admission(SimpleNamespace(),"copy"):
            pass
        with patch.object(slots.Ticket, "report", return_value=True), patch.object(slots.Ticket,"patch") as drop:
            with self.assertRaisesRegex(RuntimeError,"lost"):
                with slots.admission(self.runner,"copy"):
                    raise RuntimeError("lost")
            self.assertEqual(list(drop.call_args.args[0].values()),[None,None])
