import json
import os
import unittest
from types import SimpleNamespace
from datetime import datetime, timezone
from unittest.mock import patch

from k8ator import auto_slots, copy_control, copy_pool as cp, group_cutover as gc
import test_auto_slots
from test_large_cutover import plan


def row(name, **kw):
    return dict(dict(id=cp.key(name), path=cp.key("files"), phase="copy", maximum=20, want=20,
                     node="", capacity=20, active=0, done=0, reserved=0, manual=False, urgent=False,
                     slow="", at=100, bytes=0), **kw)


def grant(a, rows, now=100, **budget):
    result = a.divide({r["id"]:r for r in rows}, budget, now)
    return [result[r["id"]]["count"] for r in rows]


class Pool(unittest.TestCase):
    def test_growth_above_eight_and_local_backoff(self):
        a = cp.Allocator()
        x, y = row("x"), row("y", path=cp.key("network"))
        for n in range(12):
            x["active"], y["active"] = grant(a,[x,y],100+7*n)
            for r in (x,y):
                r["bytes"] += 100*(n+1)
        self.assertGreater(x["active"],8)
        prev = x["active"]
        x["slow"] = "stall"
        ca,cb = grant(a,[x,y],184)
        self.assertLess(ca,prev)
        self.assertEqual(cb, y["active"])

    def test_regression_and_stalled_feedback(self):
        a = cp.Allocator()
        x = row("x",active=9,manual=True,want=9)
        self.assertEqual(grant(a,[x]),[9])
        x["bytes"]=500
        grant(a,[x],107)
        x["bytes"]=510
        self.assertLess(grant(a,[x],114)[0],9)
        self.assertEqual(a.paths[x["path"]].reason,"slower")

    def test_across_plans_weighting_and_independent_claim_budget(self):
        a = cp.Allocator()
        x, y = row("x", manual=True), row("y", urgent=True)
        z = row("z", phase="switch", path=cp.key("switch"), want=8, maximum=8)
        self.assertEqual(grant(a,[x,y,z], maxCopies=5,maxSwitches=1),[2,3,1])
        self.assertEqual(grant(a,[x,y,z],101, maxCopies=1),[0,1,2])
        self.assertEqual(grant(a,[x,y,z],132, maxCopies=1),[1,0,2])

    def test_explicit_switch_budget_starts_short_passes_without_boosting_copies(self):
        a = cp.Allocator()
        s = row("switch", phase="switch", path=cp.key("switch"), want=3, maximum=3)
        x = row("copy")
        self.assertEqual(grant(cp.Allocator(), [s]), [2])
        self.assertEqual(grant(a, [s,x], maxSwitches=3), [3,2])
        s["slow"] = "api"
        self.assertEqual(grant(a, [s,x], 101, maxSwitches=3), [1,2])
        fresh = dict(s, id=cp.key("readers"), slow="")
        self.assertEqual(grant(a, [fresh], 102, maxSwitches=3), [1])
        self.assertEqual(grant(a, [dict(s, slow="")], 115, maxSwitches=3), [3])

    def test_switches_keep_the_shared_budget_and_reservations(self):
        a = cp.Allocator()
        s = row("switch", phase="switch", path=cp.key("switch"), want=4, maximum=4)
        other = dict(s, id=cp.key("other"))
        self.assertEqual(grant(a,[s,other],maxSwitches=4),[2,2])
        self.assertEqual(grant(a,[dict(s,reserved=4),other],101,maxSwitches=3)[1],0)
        self.assertEqual(sum(grant(cp.Allocator(),[s,other],maxSwitches=3)),3)

    def test_contraction_never_double_spends_pending_or_draining_slots(self):
        x,y = row("x",manual=True,reserved=5), row("y",manual=True,urgent=True)
        a = cp.Allocator()
        self.assertEqual(grant(a,[x,y],maxCopies=5),[2,0])
        x["reserved"]=4
        self.assertEqual(grant(a,[x,y],102,maxCopies=5),[2,1])
        x["reserved"]=2
        self.assertEqual(grant(a,[x,y],104,maxCopies=5),[2,3])

    def test_business_hours_and_cross_midnight(self):
        cfg=dict(maxCopies=13,businessHours=dict(days=[1],startUTC="21:30",endUTC="02:00",maxCopies=3))
        for day,h,m,cap in [(21,21,29,13),(21,21,30,3),(22,1,59,3),(22,2,0,13),(23,1,0,13)]:
            self.assertEqual(cp.policy(cfg, datetime(2026,12,day,h,m,tzinfo=timezone.utc))[0],cap)
        for bad in (dict(maxCopies=True),dict(maxSwitches=0),dict(businessHours={}),dict(limit=0)):
            with self.assertRaises(ValueError):
                cp.policy(bad, datetime.now(timezone.utc))

    def test_plan_signal_validated_namespaced_and_cas(self):
        rows = {s:row(s) for s in ["a","b"]}
        objs = {s:dict(metadata=dict(name=gc.plan_config_name(s,"my-run"),namespace=s,uid=s,
                    resourceVersion="33",labels={cp.LABEL:"lab",gc.RUN_LABEL:"my-run"},
                    annotations={cp.REQUEST:json.dumps(r)})) for s,r in rows.items()}
        writes=[]
        cp.reconcile(cp.Allocator(),["a","unused","b"],"lab",{}, lambda url:dict(items=None if "unused" in url else [objs[url.split("/")[4]]]),
                     lambda path,patch:writes.append((path,patch)),105)
        self.assertEqual(len(writes),2)
        for url, patch in writes:
            self.assertEqual(set(patch),{"metadata"})
            meta=patch["metadata"]
            self.assertEqual(meta["resourceVersion"],"33")
            self.assertEqual(meta["uid"],url.split("/")[4])
            self.assertEqual(json.loads(meta["annotations"][cp.GRANT])["count"],1)
        with self.assertRaises(ValueError):
            cp._decode(objs["a"]["metadata"],100+cp.LIFETIME+1)

    def test_waiting_for_slots_cannot_drop_work(self):
        widths=iter((0,0,1,1))
        done=[]
        def steps(name):
            done.append(name)
            yield
        gc.run_copy_queue(["one","two"],1,steps,lambda _:None,gate=lambda:next(widths))
        self.assertEqual(done, ["one","two"])

    def test_large_manual_setting_keeps_thread_and_switch_guards(self):
        p=plan(20,copyLimit=12)
        with patch.dict(os.environ,dict(K8ATOR_CONTROLLER="scoped",K8ATOR_RECONCILE="1",K8ATOR_EXECUTOR="test")):
            docs = gc.render_bundle(p)
            frozen=json.loads(next(o for o in docs if o["kind"]=="ConfigMap")["data"]["plan.json"])
            self.assertEqual(frozen["copyPool"],cp.pool_id())
            self.assertEqual(frozen["copyLimit"],12)
            self.assertEqual(gc.normalize_plan(frozen),frozen)
        for value in [0,1.5,False,"1",201]:
            with self.assertRaises(gc.CutoverError):
                gc.normalize_plan(dict(p,copyLimit=value))
        gc.render_bundle(plan(15,parallelCopies=12,copyNode="worker"))
        explicit = gc.normalize_plan(plan(15,parallelCopies=12,copyNode="worker"))
        self.assertEqual((explicit["parallelCopies"],explicit["copyLimit"],explicit["autoNode"]),("auto",12,"worker"))
        self.assertEqual(explicit,gc.normalize_plan(explicit))
        cmd=gc.helper_command(dict(sourceClaim="src"),dict(fidelity="posix",parallelCopies=20))
        self.assertEqual(cmd[cmd.index("--file-workers")+1],"1")
        stats=copy_control.display(dict(members={},transferStats=dict(ceiling=20,limit=16,peak=14,
                switchLimit=20,started=100,copyShare=dict(plans=2,slots=13,reason="fair"))),101)
        self.assertEqual((stats["peak"],stats["limit"],stats["switchLimit"],stats["copyShare"]["slots"]),(14,16,8,13))

    def test_capacity_and_prior_pass_are_not_throughput(self):
        rows = [dict(bytes=104857600), dict(bytes=5000, copySample=dict(bytes=2)), dict(bytes=128,digest="verified")]
        self.assertEqual(cp.moved_bytes(rows),130)

    def test_unacknowledged_reduction_keeps_old_reservation(self):
        r = row("sample", active=3, ack="old")
        previous = dict(id=r["id"],ticket="new",reserved=7,count=1)
        def decode():
            ann={cp.REQUEST:json.dumps(r),cp.GRANT:json.dumps(previous)}
            return cp._decode(dict(annotations=ann),100)[0]["reserved"]
        self.assertEqual(decode(),7)
        r.update(ack="new")
        self.assertEqual(decode(),3)
        r.update(active=0)
        self.assertEqual(decode(),1)

    def test_blocked_writer_retains_reservation_but_cannot_renew_its_grant(self):
        for phase in ("copy", "switch"):
            engine=SimpleNamespace(namespace="lab", writer_uid="coordinator", assert_writer=lambda:None,
                                   plan={"runId":"one", "copyPool":"pool"})
            share=cp.Share(engine, phase, 1)
            demand=row(phase, phase=phase, active=0, want=1, maximum=1, id=share.id, ack="before")
            revoked=dict(id=share.id, ticket="after", count=0, reserved=1)
            ann={cp.REQUEST:json.dumps(demand), cp.GRANT:json.dumps(revoked)}
            meta=dict(uid="one", resourceVersion="7", annotations=ann, labels={cp.LABEL:"pool"})
            calls=[]
            engine.api=SimpleNamespace(get=lambda path:{"metadata":meta},
                                       patch=lambda path,body:calls.append(body["metadata"]))
            for at in (108,116,124,132,140):
                with patch.object(cp.time,"time",return_value=at):
                    share._refresh()
                update=calls.pop()
                self.assertEqual(update,dict(uid="one",resourceVersion="7",
                    annotations={cp.REQUEST:json.dumps(dict(demand,at=at))}))
                ann.update(update["annotations"])
                request,_=cp._decode(meta,at)
                self.assertEqual(request["reserved"],1)
                self.assertEqual((share.count,share.expiry,share.ticket),(0,0,""))
                other=row("other",phase=phase,want=1,maximum=1,urgent=True)
                self.assertEqual(grant(cp.Allocator(),[request,other],at,maxCopies=1,maxSwitches=1),[0,0])
            ann[cp.REQUEST]=json.dumps(dict(demand,id=cp.key("new writer")))
            share._refresh()
            share.close()
            self.assertFalse(calls)

    def test_node_capacity_above_eight(self):
        fixture=test_auto_slots.Slots()
        fixture.setUp()
        fixture.node["status"]["allocatable"].update(cpu="6",memory="16Gi")
        self.assertEqual(fixture.choose(),auto_slots.Selection(9,8,"capacity","worker"))
