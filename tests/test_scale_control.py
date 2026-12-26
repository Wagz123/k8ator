import io
import json
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from k8ator import copy_control as cc, recovery, tree_index, remote_files, remote_block
from k8ator import group_cutover as group, inventory
from test_swap_replay import world


class Admission(unittest.TestCase):
    def test_refill_credit_only_on_healthy_turnover_with_a_floor(self):
        def run(allowed, cost):
            clock = [0]
            delays = []
            def copy(name):
                clock[0] += cost
                for _ in range(13 if name == "slow" else 11):
                    yield
                    clock[0] += 1
            with patch.object(group.time, "monotonic", side_effect=lambda: clock[0]):
                group.run_copy_queue(["slow", "first", "replacement"], 2, copy, delays.append,
                                     pace_refill=lambda: allowed)
            self.assertTrue(all(delay == 2 for i, delay in enumerate(delays) if i >= 10 and i != 11))
            return delays[11]
        self.assertEqual(run(True, .75), 1.25)
        self.assertEqual(run(True, 5), 1)
        self.assertEqual(run(False, 5), 2)

    def test_preview_boundary(self):
        self.assertEqual(200,len(inventory._selection(list(map(str,range(200))))))
        with self.assertRaises(ValueError):
            inventory._selection(list(map(str,range(201))))

    def test_pressure(self):
        clock=[0]
        w=cc.Window(4,lambda:clock[0])
        self.assertEqual(w.adjust(2,0,dict(a=None,b=None)),2)
        clock[0]=15
        self.assertEqual(w.adjust(2,0,dict(a=None,b=None)),2)
        clock[0]=31
        self.assertEqual(w.adjust(2,0,dict(a=None,b=None)),1)
        self.assertEqual(w.reason,"waiting for progress")
        clock[0]=32
        self.assertEqual(w.adjust(1,0,dict(a=1)),1)
        for step in range(2,8):
            clock[0]+=13
            self.assertEqual(w.adjust(w.limit,0,dict(a=step)),min(step,4))
        self.assertEqual(w.adjust(4,10,dict(a=9)),2)
        self.assertEqual(w.reason,"slow API responses")

    def test_staggered_mount_progress_is_not_throughput(self):
        # No individual stage stalls, even though the entire sequence exceeds 30s.
        now = 0
        window = cc.Window(4, lambda: now)
        for now, stage in ((0, 0), (24, 1), (34, 2), (49, 3), (53, 3)):
            self.assertEqual(window.adjust(2, 0, {"a": None}, mounts={"a": stage}), 2)
            self.assertEqual(window.reason, "starting")
        now = 54
        self.assertEqual(window.adjust(2, 0, {}, completed=1), 3)

    def test_mount_stage_replay_cannot_hide_a_stall(self):
        now = 0
        window = cc.Window(4, lambda: now)
        for now, stage in ((0, 1), (10, 2), (20, 0), (30, 1), (39, 2), (40, 2)):
            window.adjust(2, 0, {"a": None}, mounts={"a": stage})
        self.assertEqual(window.limit, 1)
        self.assertEqual(window.reason, "waiting for progress")

    def test_mount_progress_does_not_hide_stalled_peers_or_writes(self):
        for sample in (None, 42):
            now = 0
            window = cc.Window(4, lambda: now)
            for now, stage in ((0, 0), (20, 1), (30, 2)):
                mounts = {"b": stage}
                if sample is not None:
                    mounts["a"] = stage
                window.adjust(2, 0, {"a": sample, "b": None}, mounts=mounts)
            self.assertEqual(window.limit, 1)
            self.assertEqual(window.reason, "waiting for progress")

    def test_mount_progress_respects_api_pressure(self):
        now = 0
        window = cc.Window(4, lambda: now)
        window.adjust(2, 0, {"a": None})
        now = 24
        self.assertEqual(window.adjust(2, 5, {"a": None}, mounts={"a": 1}), 1)
        self.assertEqual(window.reason, "slow API responses")

    def test_drain_after_failure(self):
        log=[]
        def copy(k):
            log.append(k)
            yield
            if k=="a":
                raise RuntimeError("lost")
            yield
            log.append(k+" done")
        with self.assertRaisesRegex(RuntimeError,"lost"):
            group.run_copy_queue("abcd",2,copy,lambda _:None,lambda n,t:2)
        self.assertEqual(log,["a","b","b done"])

    def test_identity_rules(self):
        def csi(handle,driver="first",uid=None):
            return dict(metadata=dict(uid=uid or handle,annotations={"pv.kubernetes.io/provisioned-by":driver}),
                        spec=dict(csi=dict(driver=driver,volumeHandle=handle)))
        def local(path):
            rule={"key":"kubernetes.io/hostname","operator":"In","values":["n"]}
            return dict(metadata=dict(uid=path),spec=dict(local=dict(path="/var/lib/k8ator-local/"+path),
                        nodeAffinity=dict(required=dict(nodeSelectorTerms=[dict(matchExpressions=[rule])]))))
        def approved(*vols):
            return cc.independent(vols,"n",["first","second"])
        self.assertTrue(approved(csi("a"),csi("b")))
        self.assertTrue(approved(local("a"),local("b")))
        self.assertFalse(approved(local("a"),local("a/alias")))
        self.assertFalse(approved(local("a/../b"),local("c")))
        self.assertFalse(approved(csi("a"),csi("a",uid="b")))
        self.assertFalse(approved(csi("a"),csi("b",uid="a")))
        self.assertFalse(approved(csi("a"),csi("b","second")))
        self.assertFalse(approved(csi("a","third")))

    def test_completed_pass_uses_frozen_count_after_partial_rebind(self):
        # A legacy retry repopulated untouched filesystem rows from their PVC request.
        members = {str(i): dict(step="rebound", bytes=10752 if i < 40 else 32 << 20)
                   for i in range(200)}
        stats = dict(started=1, finished=11, logicalBytes=200 * 10752)
        journal = dict(members=members, transferStats=stats)
        self.assertEqual(cc.display(journal)["logicalBytes"], 2150400)
        self.assertEqual(cc.display(journal)["bytesPerSecond"], 215040)
        stats.update(logicalBytes=0)
        self.assertEqual(cc.display(journal)["logicalBytes"], 0)
        self.assertNotIn("bytesPerSecond", cc.display(journal))
        for bad in (None, -1, float("nan"), True):
            stats.update(logicalBytes=bad)
            self.assertEqual(cc.display(journal)["logicalBytes"], 40 * 10752 + 160 * (32 << 20))

    def test_measurements(self):
        j=dict(members={"a":dict(total=200)},stagePass="initial")
        e=SimpleNamespace(journal=j,assert_writer=lambda:None,save_journal=lambda j:j)
        with patch.object(cc.time,"time",return_value=100):
            cc.start(j,2)
        cc.observe(e,"a",("scan",2000),105)
        self.assertNotIn("remainingSeconds",cc.display(j,106))
        cc.observe(e,"a",("copy",100),110)
        cc.observe(e,"a",("verify",200),111)
        now=cc.display(j,112)
        self.assertEqual(now["logicalBytes"],100)
        self.assertEqual(now["remainingSeconds"],12)
        self.assertTrue(now["capacityEstimate"])
        j["members"]["a"].update(bytes=100,step="copied")
        with patch.object(cc.time,"time",return_value=120):
            cc.finish(j)
        self.assertEqual(cc.display(j,150)["bytesPerSecond"],5)
        j.update(passGeneration=1,stagePass="final-quiesced")
        with patch.object(cc.time,"time",return_value=155):
            cc.start(j,1)
        j["members"]["a"]["step"]="copying"
        j["transferStats"].update(quiescing=150,ready=195,bound=190)
        self.assertEqual(cc.display(j,161)["remainingSeconds"],14)
        self.assertEqual(cc.display(j,201)["readySeconds"],45)
        self.assertNotIn("remainingSeconds",cc.display(j,201))
        self.assertEqual(cc.display(j,120),{})


class ReadOnlyReview(unittest.TestCase):
    def fixture(self,step,**kwargs):
        api,engine,_=world(step,**kwargs)
        def read(resource,name):
            path=("/api/v1/" if resource=="persistentvolumes" else "/api/v1/namespaces/lab/")+resource+"/"+name
            return api.store.get(path)
        return engine.journal,read

    def test_steps(self):
        for step,expected,kwargs in [
            ("copied","original",{}),("copied","inspect",dict(claim_ref_uid="foreign")),
            ("source-released","released",dict(rebuilt_present=False)),("rebuilt-created","binding",{}),
            ("destination-released","switched",dict(claim_ref_name="data",claim_ref_uid="rebuilt-uid"))]:
            j,read=self.fixture(step,**kwargs)
            with self.subTest(step=step):
                self.assertEqual(recovery.pair(read,"lab",j["members"]["data"])["state"],expected)

    def test_clone_cleanup_needs_journal_and_live_absence(self):
        j, read = self.fixture("copied")
        body = dict(namespace="lab", runId="move")
        seed = dict(uid="copy")
        j.update(body, contract=group.CONTRACT, onlineSeeds={"data": seed})
        def get(verb, path, data, token):
            self.assertEqual(verb, "GET")
            if "/configmaps/" in path:
                return dict(metadata=dict(resourceVersion="1"), data=dict(journal=json.dumps(j)))
            if "/persistentvolumeclaims/k8ator-seed-" in path:
                return live
            return read(*path.split("/")[-2:]) or {"code":404}
        for deleted, live, state, confirmed in [
            (True, {"code":404}, "missing", True),
            (False, {"code":404}, "missing", False),
            (True, {"code":403}, "unreadable", False),
            (True, {"metadata":{"uid":"other"}}, "replaced", False),
            (True, {"metadata":{"uid":"copy"}}, "present", False),
        ]:
            with self.subTest(deleted=deleted, state=state):
                seed["deleted"] = deleted
                row, = (x for x in recovery.review(get, "", body)["resources"] if x["kind"] == "Online clone")
                self.assertEqual(row["state"], state)
                self.assertEqual(row.get("cleanupConfirmed", False), confirmed)

    def test_paging_and_midair_change(self):
        j,read=self.fixture("copied")
        body=dict(namespace="lab",runId="move")
        j.update(body,contract=group.CONTRACT)
        j["members"]={str(n):j["members"]["data"] for n in range(13)}
        current=["1"]
        def get(verb,path,data,token):
            self.assertEqual(verb,"GET")
            if "/configmaps/" in path:
                return dict(metadata=dict(resourceVersion=current.pop(0) if len(current)>1 else current[0]),data=dict(journal=json.dumps(j)))
            return read(*path.split("/")[-2:])
        self.assertTrue(recovery.review(get,"",body)["hasMore"])
        self.assertEqual(len(recovery.review(get,"",dict(body,offset=12))["rows"]),1)
        current[:]=["1","2"]
        with self.assertRaisesRegex(ValueError,"advanced"):
            recovery.review(get,"",body)

    def test_untracked(self):
        record=dict(data={"plan.json":json.dumps(dict(namespace="lab",members=[dict(destinationClaim="saved")]))})
        def page(path):
            return dict(items=[dict(metadata=dict(name=n,annotations={"k8ator.example/staging-source":"id"}))
                               for n in ("saved","other")]+[dict(metadata=dict(name="user"))])
        self.assertEqual([x["name"] for x in recovery.untracked(SimpleNamespace(get=page),"lab",[record])],["other"])


class DataPath(unittest.TestCase):
    def test_scratch_exhaustion_does_not_poison_next_copy(self):
        with patch.dict(os.environ,{"K8ATOR_SCAN_SCRATCH_BYTES":"4096"}):
            with self.assertRaisesRegex(tree_index.trees.PosixRefusal,"scratch"):
                with tree_index.workspace() as w:
                    w.hashes()[Path("test")]=b"x"*8192
        with tree_index.workspace() as w:
            h=w.hashes()
            self.assertNotIn(Path("test"),h)

    def test_scan_heartbeat(self):
        wire=io.BytesIO()
        for packet in [{"scanning":True},{"scanning":True},{"entries":12}]:
            remote_block.header_out(wire,packet)
        wire.seek(0)
        ticks=[]
        self.assertEqual(remote_files.next_frame(wire,lambda:ticks.append(1)),{"entries":12})
        self.assertEqual(len(ticks),2)
        wire.seek(0)
        with patch.object(remote_files.time,"monotonic",side_effect=[0,22000]):
            with self.assertRaisesRegex(ValueError,"exceeded"):
                remote_files.next_frame(wire,lambda:None)

    def test_mixed_owners_require_opt_in(self):
        row=dict(uid=12345,gid=22222,kind="file",mode=0o700,user={},acl={})
        with patch.object(os,"geteuid",return_value=0):
            with self.assertRaises(ValueError):
                remote_files._qualify(row)
            remote_files._qualify(row,True)
            for bad in (dict(uid=-1),dict(mode=0o4700),dict(gid=2**32-1)):
                with self.assertRaises(ValueError):
                    remote_files._qualify(dict(row,**bad),True)


class InterruptedBatch(unittest.TestCase):
    def test_include_exiting_helpers_in_poll_duration(self):
        observed = []
        def task(name):
            yield
            if name == "a":
                yield
        def adjust(n, seconds):
            observed.append(n)
            return 4
        group.run_copy_queue(["a","b","c","d"],4,task,lambda delay:None,adjust)
        self.assertEqual(observed,[0,4,1])

    def test_disappeared_worker_requires_inspection(self):
        from k8ator.progress import group_status
        m = dict(step="copying", intent="copy", helperUid="old", sourceClaim="s", sourceUid="a", sourcePvUid="v",
                 destinationClaim="d", destinationUid="t", destinationPvUid="w", total=4, done=0)
        state = dict(phase="copying", members={"s":m}, fidelity="posix", quiesce="manual")
        e = SimpleNamespace(journal=state, save_journal=lambda j:j)
        with self.assertRaisesRegex(group.CutoverError,"Worker disappeared"):
            group.GroupEngine.mark_missing_helper(e, m)
        self.assertTrue(group_status(state)["partialWrite"])
        self.assertTrue(group_status(state)["canCancel"])
        self.assertFalse(state["reopenAuthorized"])
        for field, value in (("intent","delete-source"),("rebuiltUid","other"),("destinationPvUid",None),
                             ("step","source-released")):
            with patch.dict(m,{field:value}):
                self.assertFalse(group_status(state).get("canCancel"))
        self.assertFalse(group_status(dict(state,fidelity="block")).get("canCancel"))
        self.assertEqual(group_status(dict(state,phase="aborted",cancelled=True))["status"],"Cancelled")


class ClusterReads(unittest.TestCase):
    def test_fresh_tokens_and_thread_local_reads(self):
        from k8ator import block_cutover as bc
        import tempfile
        with tempfile.TemporaryDirectory() as tmp, patch.object(bc.http.client, "HTTPSConnection") as tls:
            path = Path(tmp)/"token"
            path.write_text("one")
            opener = bc.ClusterRequests(None, path)
            api = bc.Api("https://kubernetes.default.svc", opener)
            connection = tls.return_value
            connection.getresponse.side_effect = [SimpleNamespace(status=200) for _ in range(2)]
            request = bc.Request(api.host+"/api/v1/namespaces/ns/pods?limit=4")
            opener(request)
            path.write_text("two")
            opener(request)
            self.assertEqual(tls.call_count, 1)
            self.assertEqual([c.kwargs["headers"]["Authorization"] for c in connection.request.call_args_list],
                             ["Bearer one","Bearer two"])
            self.assertEqual(connection.request.call_args.args[1], "/api/v1/namespaces/ns/pods?limit=4")
            with self.assertRaises(ValueError):
                opener(bc.Request("https://example.org/"))

    def test_stale_read_reconnects_but_mutation_is_issued_once(self):
        from k8ator import block_cutover as bc
        with patch.object(bc.http.client, "HTTPSConnection") as tls, patch.object(bc, "urlopen") as send:
            opener = bc.ClusterRequests(None, SimpleNamespace(read_text=lambda:"token"))
            api = bc.Api("https://kubernetes.default.svc", opener)
            tls.return_value.getresponse.side_effect = [ConnectionResetError(), SimpleNamespace(status=200)]
            self.assertEqual(opener(bc.Request(api.host+"/api")).status,200)
            self.assertEqual(tls.call_count,2)
            send.side_effect = ConnectionResetError()
            with self.assertRaises(ConnectionResetError):
                api.create("/api",{})
            send.assert_called_once()

    def test_missing_resource_stays_typed(self):
        from k8ator import block_cutover as bc
        with patch.object(bc.http.client, "HTTPSConnection") as tls:
            response = io.BytesIO(b'{"message":"gone"}')
            response.status, response.reason, response.headers = 404, "missing", {}
            tls.return_value.getresponse.return_value = response
            api = bc.Api("https://kubernetes.default.svc",
                         bc.ClusterRequests(None, SimpleNamespace(read_text=lambda:"token")))
            with self.assertRaises(bc.ApiStatusError) as error:
                api.get("/api")
            self.assertEqual(error.exception.http_code,404)
            self.assertEqual(error.exception.status_body["message"],"gone")
