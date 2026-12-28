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
    def recent(self):
        a = cp.Allocator()
        seed = row("seed", plan_uid="p")
        for i in range(5):
            seed["active"], = grant(a, [seed], 100+7*i)
            seed["done"] += seed["active"]
        self.assertIn(seed["path"], a.recent_seeds)
        grant(a, [], 134)
        return a

    def test_verified_seed_can_hint_a_new_window_but_never_grants(self):
        final = row("new", urgent=True, plan_uid="p")
        a = self.recent()
        self.assertEqual(grant(a, [final], 220), [5])
        self.assertFalse(a.recent_seeds)
        grant(a, [], 225)
        self.assertEqual(grant(a, [final], 230), [2])
        self.assertEqual(grant(self.recent(), [final], 220, maxCopies=1), [1])
        self.assertEqual(grant(self.recent(), [dict(final, node=cp.key("host"), capacity=1)], 220), [1])

    def test_peer_poll_order_does_not_discard_verified_seed(self):
        peer = row("peer", plan_uid="q", urgent=True, at=220, finalFiles=True)
        main = row("main", plan_uid="p", urgent=True, at=222, finalFiles=True)
        first = self.recent()
        direct = grant(first, [main, peer], 222)
        joined = self.recent()
        self.assertEqual(grant(joined, [peer], 220), [2])
        self.assertEqual(grant(joined, [main, peer], 222), direct)
        self.assertEqual(sum(direct), 5)
        self.assertFalse(joined.recent_seeds or joined.join_until)
        self.assertEqual(sum(grant(joined, [main, peer], 223, maxCopies=1)), 1)
        self.assertEqual(grant(joined, [main, dict(peer, reserved=3)], 224, maxCopies=3)[0], 0)

    def test_late_seed_hint_has_one_short_fresh_start_only(self):
        for variant in ("stale", "delay", "noBulk", "different", "manual", "stall",
                        "api", "early", "active", "ended", "gap", "oldHint"):
            with self.subTest(variant=variant):
                a = self.recent()
                t = 307 if variant == "oldHint" else 220
                peer = row("peer", plan_uid="q", urgent=True, at=t, finalFiles=True)
                main = row("main", plan_uid="p", urgent=True, at=t+2, finalFiles=True)
                grant(a, [peer], t)
                now = t+2
                if variant == "stale":
                    peer["progressAt"] = t-6
                elif variant == "delay":
                    now = t+6
                    main["at"] = peer["at"] = now
                elif variant == "noBulk":
                    del main["finalFiles"]
                elif variant == "different":
                    main["plan_uid"] = "r"
                elif variant == "manual":
                    peer["manual"] = True
                    peer["want"] = 1
                elif variant in ("stall", "api"):
                    peer["slow"] = variant
                elif variant == "early":
                    main["urgent"] = False
                elif variant == "active":
                    peer["done"] = 1
                elif variant == "ended":
                    peer["id"] = cp.key("new-peer")
                elif variant == "gap":
                    grant(a, [], t+1)
                self.assertLessEqual(sum(grant(a, [main, peer], now)), 2)
                grant(a, [], now+1)
                self.assertFalse(a.join_until)
                self.assertEqual(grant(a, [dict(main, urgent=True)], now+2), [2])

    def test_seed_hint_needs_same_plan_path_freshness_and_current_health(self):
        final = row("new", urgent=True, plan_uid="p")
        for override, when in [({"plan_uid": "new"}, 220), ({"plan_uid": None}, 220),
                               ({"path": cp.key("other")}, 220), ({}, 309), ({}, 127),
                               ({"urgent": False}, 220), ({"slow":"api"}, 220),
                               ({"slow":"stall"}, 220), ({"manual":True,"want":1}, 220)]:
            with self.subTest(override=override, when=when):
                self.assertLessEqual(grant(self.recent(), [dict(final, **override)], when)[0], 2)

    def test_old_pressure_and_new_controller_discard_seed_hints(self):
        late = row("seed2", plan_uid="p", slow="api")
        a = self.recent()
        grant(a, [late], 142)
        grant(a, [], 143)
        final = row("new", urgent=True, plan_uid="p")
        self.assertEqual(grant(a, [final], 160), [2])
        self.assertEqual(grant(cp.Allocator(), [final], 160), [2])


    def test_local_hold_and_recent_progress_avoid_a_second_full_backoff(self):
        for signal in ("api", "stall"):
            for variant in ("ok", "old", "unchanged", "manual", "new-peer", "still-slow", "other-pass"):
                with self.subTest(signal=signal, variant=variant):
                    f = cp.Feedback()
                    rows = [row(k, active=1, finalFiles=True, urgent=True) for k in ("a","b")]
                    self.assertEqual(f.update(rows, 100), 2)
                    for t in (102, 105, 108):
                        rows[0].update(slow=signal, at=t, done=t-100)
                        rows[1].update(at=t, done=t-100, bytes=(t-100)*12000000)
                        self.assertEqual(f.update(rows, t), 1)
                    for r in rows:
                        r.update(at=110, slow="", done=9)
                    self.assertEqual(f.update(rows, 110), 1)
                    if variant == "old":
                        rows[0]["at"] = 105
                    if variant == "unchanged":
                        rows[0]["done"] = 8
                    if variant == "manual":
                        rows[1]["manual"] = True
                    if variant == "new-peer":
                        rows[1]["id"] = cp.key("replacement")
                    if variant == "still-slow":
                        rows[1]["slow"] = signal
                    if variant == "other-pass":
                        rows[1].pop("finalFiles")
                    self.assertEqual(f.update(rows, 112), 2 if variant == "ok" else 1)
                    # No repeated increase from a duplicate report.
                    self.assertEqual(f.update(rows, 113), 2 if variant == "ok" else 1)

    def test_switch_progress_after_backoff_requires_fresh_confirmed_rebindings(self):
        for case in ("healthy", "heartbeat", "unchanged", "other", "manual", "busy", "stale"):
            with self.subTest(case=case):
                report = row("run", urgent=True, active=2, phase="switch",
                             bulkSwitch=True, want=8, maximum=8, progressAt=100)
                feedback = cp.Feedback()
                self.assertEqual(feedback.update([report], 100), 2)
                for t in (102, 106, 108):
                    report.update(at=t, progressAt=t, slow="api", done=t-100)
                    self.assertEqual(feedback.update([report], t), 1)
                report.update(at=114, progressAt=114, slow="", done=9)
                report.update({"healthy": {}, "heartbeat": dict(progressAt=108),
                               "unchanged": dict(done=8), "other": dict(bulkSwitch=False),
                               "manual": dict(manual=True), "busy": dict(slow="api"),
                               "stale": dict(at=108)}[case])
                expected = 2 if case == "healthy" else 1
                self.assertEqual(feedback.update([report], 114), expected)
                self.assertEqual(feedback.update([report], 115), expected)

    def test_two_windows_must_be_real_fresh_exits_in_one_automatic_phase(self):
        for phase in ("copy", "switch"):
            for count, change, expected in [
                (4, {}, 4), (3, {}, 3), (1, {}, 2), (4, dict(progressAt=98), 2),
                (4, dict(progressAt=True), 2), (4, dict(at=110), 2),
                (4, dict(urgent=False), 2), (4, dict(slow="stall"), 1),
                (4, dict(id=cp.key("adopted")), 2)
            ]:
                with self.subTest(phase=phase, count=count, change=change):
                    f = cp.Feedback()
                    r = row("grant", urgent=True, phase=phase, finalFiles=phase=="copy",
                            bulkSwitch=phase=="switch", active=2)
                    self.assertEqual(f.update([r], 100), 2)
                    r.update(done=count, at=104, progressAt=104)
                    r.update(change)
                    self.assertEqual(f.update([r], 104), expected)
                    self.assertEqual(f.update([r], 105), expected)

    def test_fast_switch_recovery_never_spends_draining_or_reserved_seats(self):
        a = cp.Allocator()
        plans = [row(str(i), phase="switch", path=cp.key("switch"), want=8,
                     maximum=8, active=1, urgent=True, bulkSwitch=True) for i in (1, 2)]
        self.assertEqual(grant(a, plans, 100), [1, 1])
        for r in plans:
            r.update(at=104, done=2)
        plans[0]["reserved"] = 3
        first, other = grant(a, plans, 104, maxSwitches=3)
        self.assertEqual(other, 0)
        self.assertLessEqual(first, 3)
        plans[0]["reserved"] = 1
        now = grant(a, plans, 105, maxSwitches=3)
        self.assertEqual(sum(now), 3)
        self.assertGreater(min(now), 0)

    def test_early_turnover_needs_full_fresh_final_window(self):
        for extra in ({},dict(manual=True),dict(finalFiles=False),dict(at=95),
                      dict(urgent=False),dict(phase="switch"),dict(done=1),dict(slow="api")):
            with self.subTest(extra=extra):
                f = cp.Feedback()
                r = row("a", urgent=True, active=2, finalFiles=True)
                f.update([r],100)
                r.update(at=103,done=2)
                r.update(extra)
                self.assertLessEqual(f.update([r],103),2)
                if extra:
                    self.assertLessEqual(f.update([r],104),2)
                else:
                    self.assertEqual(f.update([r],104),3)
                    self.assertEqual(f.update([r],105),3)

    def test_faster_probe_respects_outstanding_grants_and_hourly_limit(self):
        a = cp.Allocator()
        plans = [row(k, active=1, finalFiles=True, urgent=True) for k in ("a", "b")]
        self.assertEqual(sum(grant(a,plans,maxCopies=2)),2)
        for t in range(103,140,3):
            for r in plans:
                r.update(at=t,done=t-100,slow="api" if t<112 else "")
            plans[0]["reserved"] = 2
            plans[1]["reserved"] = 0
            plans[1]["active"] = 0
            self.assertEqual(grant(a,plans,t,maxCopies=2)[1],0)
            self.assertLessEqual(sum(grant(a,plans,t,maxCopies=1)),1)

    def test_aged_peers_make_progress_with_one_slot_during_delayed_startup(self):
        a = self.recent()
        rows = [row("final", urgent=True, plan_uid="p"), row("peer"), row("peer2")]
        ran = [0, 0, 0]
        for tick in range(100):
            rows[0]["slow"] = "stall" if 6 <= tick < 15 else ""
            counts = grant(a, rows, 200 + 3*tick, maxCopies=1)
            self.assertLessEqual(sum(counts), 1)
            for i, (r, allowed) in enumerate(zip(rows, counts)):
                # A requested reduction cannot spend the old slot until
                # the foreground report has acknowledged the new budget.
                if r["active"]:
                    r["active"] = 0
                    ran[i] += 1
                    r["done"] += 1
                elif allowed:
                    r["active"] = 1
                r["reserved"] = max(allowed, r["active"])
        self.assertTrue(all(n > 0 for n in ran), ran)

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

    def test_urgent_growth_requires_a_full_window_and_obeys_pressure(self):
        for urgent, count, expected in [(True, 4, 6), (True, 3, 5), (False, 4, 5)]:
            f = cp.Feedback()
            f.width = 4
            r = row("main", urgent=urgent, active=4)
            f.update([r], 100)
            r["done"] = count
            self.assertEqual(f.update([r], 107), expected)
            r.update(slow="api", done=15)
            self.assertLess(f.update([r], 114), expected)

    def test_mixed_final_claim_sizes_recover_after_peer_pressure(self):
        # A short receipt can replace an entire large receipt in a six
        # second sample. The count of completed claims did not fall.
        f = cp.Feedback()
        rows = [row(name, urgent=True, active=1) for name in ("main","peer1","peer2")]
        large, small = 12*1024*1024, 11*1024
        self.assertEqual(f.update(rows, 100), 2)
        rows[1]["slow"] = "api"
        self.assertEqual(f.update(rows, 101), 1)
        rows[1]["slow"] = ""
        rows[1].update(done=1, bytes=large)
        self.assertEqual(f.update(rows, 110), 1)
        self.assertEqual(f.update(rows, 112), 2)
        for i, index in enumerate([0,2,0,1]):
            x = rows[index]
            x["done"] += 2
            x["bytes"] += 2*(large if index else small)
            prior = f.width
            for r in rows:
                r["active"] = (prior + 2)//3
            self.assertGreaterEqual(f.update(rows,119+7*i), prior)
        self.assertGreaterEqual(f.width, 5)
        # Actual storage regressions with no completed copies still cut.
        for r in rows:
            r["active"] = f.width
        rows[0]["bytes"] += 1
        prior = f.width
        self.assertLess(f.update(rows, 150), prior)
        self.assertEqual(f.reason, "slower")

    def test_recovered_small_final_window_needs_both_fresh_rates(self):
        for case in ("recovered", "stale", "mixed", "noBytes", "slow", "api", "stall", "peer", "manual"):
            with self.subTest(case=case):
                f = cp.Feedback()
                r = row("bulk", urgent=True, active=5, finalFiles=True)
                f.update([r], 100)
                r.update(done=5, bytes=60000, at=107)
                prior = f.update([r], 107)
                r.update(done=6, bytes=61000, at=114)
                cut = f.update([r], 114)
                self.assertLess(cut, prior)
                self.assertEqual(f.reason, "slower")
                rows = [r]
                r.update(done=10, bytes=110000, at=120)
                if case == "stale":
                    r["progressAt"] = 114
                elif case == "mixed":
                    r.pop("finalFiles")
                elif case == "noBytes":
                    r["bytes"] = 61000
                elif case == "slow":
                    r["done"] = 7
                elif case in ("api", "stall"):
                    r["slow"] = case
                elif case == "peer":
                    rows.append(row("peer", at=120, active=1, urgent=True, finalFiles=True))
                elif case == "manual":
                    r["manual"] = True
                self.assertEqual(f.update(rows, 120), cut + (case == "recovered"))
                self.assertEqual(f.update(rows, 121), cut + (case == "recovered"))
                if case == "recovered":
                    self.assertEqual(f.width, cut + 1)
                    self.assertEqual(f.reason, "growth")
                if case in ("api", "stall"):
                    self.assertEqual(f.reason, case)
                    self.assertGreaterEqual(f.hold, 130)

    def test_declining_byte_and_completion_rates_still_reduce_urgent_grants(self):
        f = cp.Feedback()
        r = row("stream", urgent=True, active=8)
        f.update([r], 100)
        r.update(done=5, bytes=60000)
        before = f.update([r], 107)
        r.update(done=6, bytes=61000)
        self.assertLess(f.update([r], 114), before)
        self.assertEqual(f.reason, "slower")
        r.update(done=10, bytes=180000)
        self.assertEqual(f.update([r], 121), 2)

    def test_small_samples_do_not_hold_an_urgent_path_for_twelve_seconds(self):
        for outcome in ("recovery", "decline", "stall", "api"):
            f = cp.Feedback()
            r = row("main", urgent=True, active=8)
            f.update([r], 100)
            r.update(done=3, bytes=33000)
            prior = f.update([r], 107)
            r.update(done=5, bytes=55000)
            # A single late completion makes a three-receipt sample
            # appear one third slower. Hold the width for one observation.
            self.assertEqual(f.update([r], 114), prior)
            self.assertEqual(f.reason, "steady")
            if outcome in ("api", "stall"):
                r.update(slow=outcome)
                self.assertLess(f.update([r], 115), prior)
                self.assertEqual(f.reason, outcome)
            else:
                r.update(done=8 if outcome == "recovery" else 7,
                         bytes=88000 if outcome == "recovery" else 77000)
                if outcome == "decline":
                    self.assertLess(f.update([r], 121), prior)
                else:
                    self.assertGreater(f.update([r], 121), prior)

    def test_active_urgent_peers_probe_only_after_confirmed_turnover(self):
        rows = [row(str(n), urgent=True, active=1) for n in range(3)]
        f = cp.Feedback()
        self.assertEqual(f.update(rows, 100), 2)
        self.assertEqual(f.update(rows, 107), 2)
        rows[0].update(done=2, bytes=22000)
        self.assertEqual(f.update(rows, 108), 4)
        rows[1].update(slow="api")
        self.assertLess(f.update(rows, 109), 4)

    def test_membership_resets_urgent_receipt_comparison(self):
        f = cp.Feedback()
        main, peer = row("main", urgent=True), row("peer", urgent=True)
        f.update([main], 100)
        main.update(done=2, bytes=11000)
        f.update([main], 107)
        self.assertGreater(f.completion_rate, 0)
        f.update([main,peer], 108)
        self.assertIsNone(f.completion_rate)

    def test_sustained_explicit_pressure_keeps_mixed_path_closed_to_growth(self):
        f = cp.Feedback()
        rows = [row(name, urgent=True, active=2) for name in ("main","peer")]
        f.width = 6
        for pressure in ("api", "stall"):
            for i in range(8):
                rows[0]["done"] += 3
                rows[0]["bytes"] += 3*11*1024
                rows[1]["done"] += 1
                rows[1]["bytes"] += 12*1024*1024
                rows[1]["slow"] = pressure
                before = f.width
                self.assertLessEqual(f.update(rows,100+7*rows[1]["done"]),before)
                self.assertEqual(f.reason,pressure)
        self.assertEqual(f.width, 2)  # Half of four in-flight helpers.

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
