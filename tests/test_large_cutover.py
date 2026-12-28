import base64
import json
import os
import threading
from contextvars import ContextVar
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zlib

from k8ator import block_cutover as block, copy_control, group_cutover as group
from k8ator import group_snapshot as point, journal_codec as codec, labeled_tree, pod_shutdown, posix_tree


def member(i):
    return dict(sourceClaim=f"source-{i}", destinationClaim=f"target-{i}", sourcePv=f"old-{i}",
                destinationPv=f"new-{i}", targetStorageClass="standard", volumeMode="Filesystem",
                expected={s: dict(claimUid=f"{s}-uid-{i}", pvUid=f"{s}-pv-{i}") for s in ("source","destination")})


def plan(count=2, **kw):
    return dict(namespace="shop", runId="r1", members=[member(i) for i in range(count)],
                fidelity="posix", allowSetRetain=True, confirmOverwriteDestination=True,
                quiesce="selected", evictPods=[dict(name="app", uid="a-1")], **kw)


class LargeGroup(unittest.TestCase):
    def test_new_plan_limit_is_per_source_and_checked_before_api_access(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as folder, patch.object(group, "kubernetes_client") as client:
            path = Path(folder) / "plan.json"
            for count in (1, 199, 200):
                docs = group.render_bundle(plan(count))
                config = next(o for o in docs if o["kind"] == "ConfigMap")
                self.assertEqual(json.loads(config["data"]["plan.json"])["members"],
                                 group.normalize_plan(plan(count))["members"])
            for payload in (plan(201), plan(201, warm=True, saved=True, recovery_only=True)):
                path.write_text(json.dumps(payload))
                for operation in (group.normalize_plan, group.render_bundle,
                                  lambda p: group.GroupEngine(Mock(), p, "writer")):
                    with self.assertRaisesRegex(block.CutoverError, "at most 200 source PVCs"):
                        operation(payload)
                for command in ("preview", "render", "execute", "reserve"):
                    with self.assertRaisesRegex(block.CutoverError, "at most 200 source PVCs"):
                        group.main([command, "--plan", str(path)])
            client.assert_not_called()
            path.write_text(json.dumps(plan(200)))
            with redirect_stdout(StringIO()):
                self.assertEqual(group.main(["render", "--plan", str(path)]), 0)
                client.assert_not_called()
                with patch.object(group.GroupEngine, "read_only_preflight", return_value=[]) as preview:
                    with patch.object(group.GroupEngine, "observed_families", [], create=True):
                        self.assertEqual(group.main(["preview", "--plan", str(path)]), 0)
                preview.assert_called_once()
            client.assert_called_once()
        with self.assertRaisesRegex(block.CutoverError, "JSON object"):
            group.normalize_plan(dict(plan(1), members=[None]))

    def test_oversized_saved_plan_cannot_open_a_new_run_or_adopt_changed_bindings(self):
        api = Mock()
        saved = plan(201)
        docs = group.render_bundle(saved, saved=True)
        config = next(o for o in docs if o["kind"] == "ConfigMap")
        original = json.loads(config["data"]["plan.json"])
        self.assertEqual(len(original["members"]), 201)
        engine = group.GroupEngine(api, original, "writer", recovery_only=True)
        for entry in (engine.run, engine.preview, engine.reserve_staging):
            with self.assertRaisesRegex(block.CutoverError, "oversized"):
                entry()
        self.assertFalse(api.mock_calls)
        api.get.return_value = None
        for entry in (engine.adopt_writer, engine.rollback, engine.restore):
            with self.assertRaises(block.CutoverError):
                entry()
        record = dict(group.blank_journal(engine.plan, "writer"), generation=3)
        def publish():
            api.get.return_value = dict(metadata=dict(uid="journal", resourceVersion="3"),
                                        data={"journal": codec.encode(record)})
        publish()
        engine.adopt_writer()
        self.assertEqual(engine.journal, record)
        with self.assertRaisesRegex(block.CutoverError, "not complete"):
            engine.restore()
        with self.assertRaisesRegex(block.CutoverError, "unchanged original bindings"):
            engine.rollback(cancel=True)
        for owner, key, value in [(record, "runId", "other"), (record, "namespace", "other"),
                                  (record["members"]["source-200"], "destinationClaim", "unrelated"),
                                  (record["members"]["source-200"], "sourcePvUid", "recreated"),
                                  (record["members"]["source-200"], "destinationUid", "recreated")]:
            with patch.dict(owner, {key: value}):
                publish()
                for entry in (engine.adopt_writer, engine.restore, engine.rollback,
                              lambda: engine.rollback(cancel=True)):
                    with self.assertRaisesRegex(block.CutoverError, "does not match"):
                        entry()
        self.assertTrue(all(call[0] == "get" for call in api.mock_calls))

    def test_legacy_cancel_checks_all_201_original_pairs(self):
        from test_group_cutover import MemoryApi, claim, volume

        api = MemoryApi()
        old = dict(plan(201, warm=True), namespace="lab", quiesce="manual", evictPods=[])
        engine = group.GroupEngine(api, old, "writer", recovery_only=True)
        journal = dict(group.blank_journal(engine.plan, "writer"), phase="copy-blocked",
                       generation=3, destinationWritten=True)
        for item in old["members"]:
            row = journal["members"][item["sourceClaim"]]
            row.update(step="copied", written=True)
            for side, pin in item["expected"].items():
                name, pv = item[side + "Claim"], item[side + "Pv"]
                row.update({side + "Uid": pin["claimUid"], side + "Pv": pv, side + "PvUid": pin["pvUid"]})
                api.add("/api/v1/namespaces/lab/persistentvolumeclaims/" + name, claim(name, pin["claimUid"], pv))
                api.add("/api/v1/persistentvolumes/" + pv, volume(pv, pin["pvUid"], name, pin["claimUid"]))
        api.add(engine.config_path(), engine._journal_body(journal, resource_version="2", uid="legacy"))
        last = api.store["/api/v1/persistentvolumes/new-200"]["metadata"]
        with patch.dict(last, uid="replaced"):
            with self.assertRaises(block.CutoverError):
                engine.rollback(cancel=True)
        self.assertFalse(api.writes)
        engine.rollback(cancel=True)
        self.assertTrue(engine.read_journal()["cancelled"])
        self.assertTrue(all(path == engine.config_path() for _, path, *_ in api.writes))

    def test_offline_worker_discovery_cannot_modify_node_or_run_state_pv(self):
        from k8ator.cutover_api import _require_named_pv_rules
        docs = group.render_bundle(plan(1))
        rules = next(o for o in docs if o["kind"] == "ClusterRole")["rules"]
        self.assertEqual([r["verbs"] for r in rules if r["resources"] == ["nodes"]], [["get"]])
        self.assertEqual([r["verbs"] for r in rules if r["resources"] == ["persistentvolumes"]
                          and "resourceNames" not in r], [["get"]])
        _require_named_pv_rules(docs, ["old-0", "new-0"])
        for params in (dict(copyNode="fixed", parallelCopies=2), dict(warm=True, parallelCopies=1)):
            docs = group.render_bundle(plan(2, **params))
            rules = next(o for o in docs if o["kind"] == "ClusterRole")["rules"]
            self.assertFalse(any(r["resources"] in (["nodes"], ["persistentvolumes"])
                                 and "resourceNames" not in r for r in rules))

    def test_cached_identity_requires_a_fresh_read_and_identical_bytes(self):
        api = Mock()
        engine = group.GroupEngine(api, plan(1), "writer")
        original = dict(writerPodUid="writer", generation=4, members={"a": {"step": "copying"}})
        live = dict(metadata=dict(uid="object", resourceVersion="2"),
                    data={"journal": codec.encode(original), "control": "refresh"})
        api.get.return_value = live
        api.replace.side_effect = lambda path, body: body
        engine.save_journal(original)
        saved = api.replace.call_args.args[1]
        self.assertEqual("refresh", saved["data"]["control"])
        self.assertEqual(4, original["generation"])
        original["members"]["a"]["step"] = "different"
        self.assertEqual("copying", engine.journal["members"]["a"]["step"])
        api.get.return_value = saved
        engine.journal["writerPodUid"] = "mutated-in-memory"
        with patch.object(codec, "decode", side_effect=AssertionError("redundant parse")):
            self.assertEqual(engine.assert_writer(), dict(writerPodUid="writer", generation=5))
            engine.assert_writer()
        self.assertEqual(api.get.call_count, 3)
        for patch_data in (dict(generation=6), dict(writerPodUid="another")):
            changed = dict(codec.decode(saved["data"]["journal"]), **patch_data)
            api.get.return_value = dict(saved, data={"journal": codec.encode(changed)})
            with self.assertRaises(block.CutoverError):
                engine.assert_writer()
            with self.assertRaises(block.CutoverError):
                engine.save_journal(engine.journal)
        api.get.return_value = dict(saved, metadata=dict(uid="replaced", resourceVersion="10"))
        with self.assertRaises(block.CutoverError):
            engine.save_journal(engine.journal)
        api.replace.assert_called_once()

    def test_atomic_journal(self):
        record = dict(members={i["sourceClaim"]:dict(i, extra="ß"*2000) for i in plan(200)["members"]})
        wire = codec.encode(record)
        self.assertTrue(wire.startswith(codec.PREFIX))
        self.assertLess(len(wire),1024*1024)
        self.assertEqual(codec.decode(wire),record)
        self.assertEqual(codec.decode(json.dumps(record)),record)
        self.assertEqual(codec.encode({"x":1}),'{"x":1}')

    def test_corrupt_journal(self):
        for blob in [b"", b"bad", zlib.compress(b"{}")[:-1], zlib.compress(b"{}")+b"junk"]:
            with self.assertRaises(ValueError):
                codec.decode(codec.PREFIX + base64.b64encode(blob).decode())
        with patch.object(codec, "MAX_RAW", 20):
            with self.assertRaises(ValueError):
                codec.decode(codec.PREFIX + base64.b64encode(zlib.compress(b" " * 3000)).decode())
            with self.assertRaises(ValueError):
                codec.encode({"tooBig":"*"*32})

    def test_consistent_pages_only(self):
        api=block.Api("",None)
        def page(value, version="one", next_page=""):
            return {"metadata":{"resourceVersion":version,"continue":next_page},
                    "items":[{"metadata":{"name":value}}]}
        a = page("a", next_page="+//=")
        api.get = Mock(side_effect=[a, page("b")])
        self.assertEqual(set(api.validation_list("/pv", {"a","b"})), {"a","b"})
        self.assertIn("continue=%2B%2F%2F%3D",api.get.call_args.args[0])
        for second in [page("b","two"),page("a"),page("b",next_page="+//="),{}]:
            api.get = Mock(side_effect=[a,second])
            with self.assertRaises(block.CutoverError):
                api.validation_list("/pv",{"a","b"})

    def test_only_explicit_separate_bulk_listing_can_resume(self):
        from copy import deepcopy
        from k8ator.cutover_api import CutoverAdmissionError, _require_named_pv_rules
        with patch.dict(os.environ, K8ATOR_BULK_PV_INVENTORY="1"):
            self.assertFalse(group.bulk_inventory_enabled(plan(15)))
            docs = group.render_bundle(plan(16))
        role = next(o for o in docs if o["kind"] == "ClusterRole")
        selected = [r for r in role["rules"] if "persistentvolumes" in r["resources"]]
        names = selected[0]["resourceNames"]
        self.assertEqual(len(names), 32)
        self.assertEqual(_require_named_pv_rules(docs, names, inventory=True), names)
        with self.assertRaises(CutoverAdmissionError):
            _require_named_pv_rules(docs, names)
        for invalid in (["list","patch"], ["list","watch"], ["*"], ["list","get"], ["delete"]):
            bad = deepcopy(role)
            next(r for r in bad["rules"] if r == selected[1])["verbs"] = invalid
            with self.subTest(verbs=invalid), self.assertRaises(CutoverAdmissionError):
                _require_named_pv_rules([bad], names, inventory=True)
        for altered in (dict(resources=["persistentvolumes","secrets"]), dict(apiGroups=["*"]),
                        dict(verbs=["get","update","patch","list"]), dict(resourceNames=names[:-1])):
            bad = deepcopy(role)
            next(r for r in bad["rules"] if r == selected[0]).update(altered)
            with self.subTest(rule=altered), self.assertRaises(CutoverAdmissionError):
                _require_named_pv_rules([bad], names, inventory=True)
        with patch.dict(os.environ, K8ATOR_BULK_PV_INVENTORY="0"):
            self.assertFalse(group.bulk_inventory_enabled(plan(200)))
            with self.assertRaises(CutoverAdmissionError):
                _require_named_pv_rules(group.render_bundle(plan(16)), names, inventory=True)

    @patch.dict(os.environ, K8ATOR_BULK_PV_INVENTORY="1")
    def test_parallel_guard_joins_both_fresh_inventories_and_discards_failures(self):
        api = block.Api("", block.ClusterRequests(None, None))
        self.addCleanup(api.close)
        engine = group.GroupEngine(api, plan(16, parallelCopies=2, copyNode="node"), "writer")
        barrier = threading.Barrier(2, timeout=5)
        completed = threading.Event()
        sequence = ContextVar("guard")
        def get(path):
            rev = sequence.get()
            claim = "persistentvolumeclaims" in path
            if "continue=" not in path:
                barrier.wait()
                if claim and rev == "2":
                    raise block.ApiStatusError("GET", path, 404, "inventory missing")
                return dict(items=[], metadata=dict(resourceVersion=rev, **{"continue": "more"}))
            if not claim:
                completed.set()
            return dict(items=[dict(metadata=dict(name="source-0" if claim else "old-0", uid=rev))],
                        metadata=dict(resourceVersion=rev))
        api.get = get
        for rev in ("1", "2", "3"):
            completed.clear()
            sequence.set(rev)
            if rev == "2":
                with self.assertRaises(block.ApiStatusError):
                    with engine._validation_view(claims=True):
                        self.fail("a partial guard was exposed")
            else:
                with engine._validation_view(claims=True):
                    self.assertEqual(engine.pvc("source-0")["metadata"]["uid"], rev)
                    self.assertEqual(engine.pv("old-0")["metadata"]["uid"], rev)
            self.assertTrue(completed.is_set())
            self.assertIsNone(engine._view)

    @patch.dict(os.environ, K8ATOR_BULK_PV_INVENTORY="1")
    def test_inventory_overlap_respects_pressure_permission_and_serial_plans(self):
        api = block.Api("", block.ClusterRequests(None, None))
        self.addCleanup(api.close)
        api.validation_list = Mock(return_value={})
        engine = group.GroupEngine(api, plan(16, parallelCopies=2, copyNode="node"), "writer")
        serial = group.GroupEngine(api, plan(16, parallelCopies=1), "writer")
        def check(owner, kinds):
            api.validation_list.reset_mock()
            with owner._validation_view(claims=True):
                self.assertEqual(list(owner._view), kinds)
            self.assertEqual(api.validation_list.call_count, len(kinds))
            self.assertIsNone(api._readers)
        check(serial, ["pvc", "pv"])
        with patch.dict(os.environ, K8ATOR_BULK_PV_INVENTORY="0"):
            check(engine, ["pvc"])
        engine.journal = {"transferStats": {"copyPressure": {"holding": True}}}
        check(engine, ["pvc", "pv"])
        engine.journal = None
        engine.pressure.observe(0, 429)
        check(engine, ["pvc", "pv"])

    def test_reset_on_exception_and_no_write_expansion(self):
        with patch.dict(os.environ,K8ATOR_BULK_PV_INVENTORY="1"):
            docs=group.render_bundle(plan(200))
            role=next(o for o in docs if o["kind"]=="ClusterRole")
            rules=[r for r in role["rules"] if "persistentvolumes" in r["resources"]]
            self.assertEqual([r["verbs"] for r in rules if not r.get("resourceNames")], [["get"], ["list"]])
            self.assertEqual(len(rules[0]["resourceNames"]),400)
            api=Mock()
            api.validation_list.return_value={}
            engine=group.GroupEngine(api,plan(200),"writer")
            with self.assertRaises(ValueError):
                with engine._validation_view(claims=True):
                    self.assertIsNone(engine.pvc("source-1"))
                    with engine._validation_view():
                        self.assertIsNone(engine.pv("old-1"))
                    raise ValueError()
            self.assertIsNone(engine._view)
            self.assertEqual(api.validation_list.call_count,2)
            engine.pvc("source-1")
            api.get.assert_called_once()

    @patch.dict(os.environ, K8ATOR_BULK_PV_INVENTORY="1")
    def test_joined_guard_drains_failures_and_never_authorizes_a_second_write(self):
        api = block.Api("", block.ClusterRequests(None, None))
        self.addCleanup(api.close)
        args = plan(16, parallelCopies=2, copyNode="node", namespaceUid="tenant",
                    clusterUid="cluster", runVolumeInventory=True)
        calls = []
        seen = threading.Event()
        failed = threading.Event()
        ready = [False]
        def response(path):
            calls.append(path)
            if path.endswith("/pods"):
                self.assertTrue(ready[0], "Pod snapshot taken before the lock check")
            if path.endswith("/deployments") and not failed.is_set():
                failed.set()
                raise block.ApiStatusError("GET", path, 403, "denied")
            if "persistentvolumes" in path:
                self.assertTrue(failed.wait(2))
                seen.set()
            return {"items": [], "metadata": {"resourceVersion":"1"}}
        api.get = response
        writes = []
        def owner(who):
            e = group.GroupEngine(api, args, who)
            e.journal = {"members":{}}
            e._require_expected = Mock()
            e.assert_writer = Mock()
            e.assert_locks = Mock(side_effect=lambda: ready.__setitem__(0, True))
            e.attachments_present = Mock(return_value=False)
            return e
        def attempt(e):
            ready[0] = False
            e.before_write()
            self.assertIsNone(e._view)
            writes.append(e.writer_uid)
        first = owner("first")
        with self.assertRaises(block.ApiStatusError):
            attempt(first)
        self.assertTrue(seen.is_set())
        self.assertIsNone(getattr(first, "_view", None))
        self.assertFalse(writes)
        first.assert_locks.side_effect = group.CutoverError(["lock changed"])
        with self.assertRaises(group.CutoverError):
            attempt(first)
        self.assertFalse(writes)
        self.assertIsNone(first._view)
        first.assert_locks.side_effect = lambda: ready.__setitem__(0, True)
        first.attachments_present = Mock(side_effect=[True,False,False])
        first.sleep = Mock()
        attempt(first)
        self.assertEqual(first.sleep.call_count, 1)
        attempt(first)
        second = owner("replacement")
        attempt(second)
        second.assert_writer.side_effect = [None, group.CutoverError(["writer changed"])]
        with self.assertRaises(group.CutoverError):
            attempt(second)
        self.assertIsNone(second._view)
        self.assertEqual(writes, ["first","first","replacement"])
        # Every failed read, ownership loss, wait, new write and takeover
        # must start a new inventory. No Pod read precedes lock verification.
        self.assertEqual(sum(p.endswith("/deployments") for p in calls), 7)
        self.assertEqual(sum("persistentvolumes" in p for p in calls), 7)
        self.assertEqual(sum(p.endswith("/pods") for p in calls), 5)

    def test_release_rechecks_all_three_names_and_both_owners(self):
        api = block.Api("", block.ClusterRequests(None, None))
        self.addCleanup(api.close)
        engine = group.GroupEngine(api, plan(16, parallelCopies=2, copyNode="node", runVolumeInventory=True,
                                             namespaceUid="tenant", clusterUid="cluster"), "owner")
        member = dict(engine.plan["members"][0], sourcePvUid="left", destinationPvUid="right")
        claim = member["sourceClaim"]
        rows = [{"metadata": {"name": claim, "uid": "original"}}]
        for side in ("source", "destination"):
            rows.append({"metadata": {"name": member[side+"Pv"], "uid": member[side+"PvUid"],
                                      "annotations": {group.LOCK: engine.lock_token}}})
        api.read_batch = Mock(return_value=rows)
        current, observed = engine._release_observation(member, claim)
        self.assertIs(current, rows[0])
        self.assertEqual(observed, tuple(rows[1:]))
        self.assertEqual([x.rsplit("/", 1)[1] for x in api.read_batch.call_args.args[0]],
                         [claim, member["sourcePv"], member["destinationPv"]])
        self.assertIsNone(getattr(engine, "_view", None))
        for index, changes in [(0, dict(name="wrong")), (1, dict(uid="new")), (2, dict(uid="new")),
                               (1, dict(deletionTimestamp="now")), (2, dict(annotations={}))]:
            with self.subTest(index=index, changes=changes), patch.dict(rows[index]["metadata"], changes):
                with self.assertRaises(group.CutoverError):
                    engine._release_observation(member, claim)
        api.read_batch.reset_mock()
        api.get = Mock(return_value=rows[0])
        with patch.object(engine.pressure, "holding", return_value=True):
            self.assertEqual(engine._release_observation(member, claim), (rows[0], None))
        engine.plan.pop("runVolumeInventory")
        self.assertEqual(engine._release_observation(member, claim), (rows[0], None))
        self.assertEqual(api.get.call_count, 2)
        api.read_batch.assert_not_called()

    def test_pinned_pair_reads_end_before_the_next_mutation_or_poll(self):
        api = block.Api("", block.ClusterRequests(None,None))
        self.addCleanup(api.close)
        engine = group.GroupEngine(api,plan(16,parallelCopies=2,copyNode="node",runVolumeInventory=True,
                                             namespaceUid="tenant",clusterUid="cluster"),"owner")
        member = engine.plan["members"][0]
        names = [member[k] for k in ("sourceClaim","destinationClaim","sourcePv","destinationPv")]
        data = [{"metadata":{"name":n}} for n in names]
        api.read_batch = Mock(return_value=data)
        api.get = Mock(return_value={"metadata":{"name":"current"}})
        with engine._pair_view(member):
            self.assertIs(engine.pvc(names[0]),data[0])
            self.assertIs(engine.pv(names[3]),data[3])
        api.get.assert_not_called()
        self.assertEqual(engine.pvc(names[0])["metadata"]["name"],"current")
        with self.assertRaises(RuntimeError):
            with engine._pair_view(member):
                raise RuntimeError("refusal")
        self.assertIsNone(engine._view)
        api.read_batch.return_value = data[::-1]
        with self.assertRaises(block.CutoverError):
            with engine._pair_view(member):
                self.fail()
        self.assertIsNone(engine._view)
        self.assertEqual(api.read_batch.call_count,3)
        with patch.object(engine.pressure,"holding",return_value=True):
            with engine._pair_view(member):
                self.assertIsNone(engine._view)
        engine.plan.pop("runVolumeInventory")
        with engine._pair_view(member):
            self.assertIsNone(engine._view)
        self.assertEqual(api.read_batch.call_count,3)

    def test_fast_completed_work_is_progress(self):
        clock = [0]
        window = copy_control.Window(8,lambda:clock[0])
        for n in range(6):
            clock[0] += 13
            self.assertEqual(window.adjust(n+2,0,{},completed=n+1),n+3)
        self.assertEqual(window.adjust(8,20,{},completed=7),4)


class Shutdown(unittest.TestCase):
    def setUp(self):
        self.pod = dict(kind="Pod",metadata=dict(name="app",uid="a-1",resourceVersion="99"),
                        spec=dict(volumes=[dict(persistentVolumeClaim=dict(claimName="source-0"))]))

    def test_terminating_pod_is_waited_for(self):
        self.pod["status"]={"phase":"Succeeded"}
        def check():
            return group.workload_blockers(["source-0"],[self.pod],plan(),"write")
        self.assertIn("Exited",check()[0])
        self.pod["metadata"]["deletionTimestamp"]="now"
        self.assertIn("still consumes",check()[0])

    def test_uid_named_eviction(self):
        worker=Mock(spec=group.GroupEngine, plan=plan(),namespace="shop",journal={},api=Mock())
        worker.api.get.return_value=self.pod
        pod_shutdown.stop(worker,dry_run=True)
        path,body=worker.api.create.call_args.args
        self.assertTrue(path.endswith("/pods/app/eviction?dryRun=All"))
        self.assertEqual(body["deleteOptions"]["preconditions"],dict(uid="a-1",resourceVersion="99"))
        worker.save_journal.assert_not_called()
        worker.api.create.side_effect=block.ApiStatusError("POST",path,429,"{}")
        with self.assertRaisesRegex(block.CutoverError,"disruption budget"):
            pod_shutdown.stop(worker,dry_run=False)
        worker.api.delete.assert_not_called()

    def test_denied_pod_identities(self):
        for extra in [dict(uid="new"),dict(ownerReferences=[{"kind":"Job"}]),
                      dict(annotations={"kubernetes.io/config.mirror":"x"})]:
            with self.assertRaises(block.CutoverError):
                pod_shutdown.check(dict(self.pod,metadata={**self.pod["metadata"],**extra}),"a-1",{"source-0"})
        with self.assertRaises(block.CutoverError):
            pod_shutdown.check(self.pod,"a-1",{"foreign"})
        with self.assertRaises(block.CutoverError):
            pod_shutdown.normalize(dict(evictPods=plan()["evictPods"]*2))

    def test_named_permissions(self):
        role=next(x for x in group.render_bundle(plan()) if x["kind"]=="Role")
        grant=next(r for r in role["rules"] if r["resources"]==["pods/eviction"])
        self.assertEqual(grant["resourceNames"],["app"])
        self.assertEqual(grant["verbs"],["create"])

    def test_managed_replica_set(self):
        p=plan(scale=[dict(apiVersion="apps/v1",kind="ReplicaSet",name="app")])
        worker=group.GroupEngine(None,p,"writer")
        rs=dict(kind="ReplicaSet",metadata=dict(name="app"),spec=dict(template=dict(spec=self.pod["spec"])))
        worker._check_replica_set(rs)
        rs["metadata"]["ownerReferences"]=[dict(kind="Deployment",name="parent")]
        with self.assertRaises(block.CutoverError):
            worker._check_replica_set(rs)
        self.assertTrue(group.workload_blockers({"source-0"},[rs],p,"plan"))


class GroupPoint(unittest.TestCase):
    def test_exact_selector(self):
        claims=[dict(metadata=dict(name=n,labels={"group":"db","team":"blue"})) for n in ["a","b"]]
        claims.append(dict(metadata=dict(name="c",labels={"team":"blue"})))
        def choose():
            return point.admission("point",{"a","b"},claims,lambda _:dict(driver="csi",metadata={"uid":"abc"}))
        self.assertEqual(choose()["labels"],{"group":"db"})
        claims[-1]["metadata"]["labels"]["group"]="db"
        with self.assertRaises(block.CutoverError):
            choose()

    def test_complete_snapshot_only(self):
        ref=dict(name="p",uid="one")
        info=[dict(volumeHandle=v,snapshotHandle="snap-"+v,readyToUse=True) for v in ("a","b")]
        obj=dict(spec=dict(driver="csi",source=dict(volumeHandles=["a","b"]),volumeGroupSnapshotRef=dict(ref,namespace="lab")),
                 status=dict(readyToUse=True,volumeGroupSnapshotHandle="pair",volumeSnapshotInfoList=info))
        def verify():
            return point.verified(obj,ref,"lab","csi",{"a","b"})
        self.assertTrue(verify())
        info[0]["snapshotHandle"]="snap-b"
        with self.assertRaises(block.CutoverError):
            verify()
        obj["spec"]["source"]["volumeHandles"]=["a","z"]
        with self.assertRaises(block.CutoverError):
            verify()

    def test_stale_label(self):
        cfg=dict(className="one",driver="csi",classUid="abc",labels={"group":"a"})
        worker=SimpleNamespace(plan=plan(groupSnapshot=cfg),api=Mock(),list_pvcs=lambda:[])
        worker.api.get.return_value=dict(metadata=dict(uid="abc"),driver="csi")
        with self.assertRaisesRegex(block.CutoverError,"different PVCs"):
            point.validate(worker)


class ExtraProfiles(unittest.TestCase):


    def test_restricted_enforcing_label_profile(self):
        labeled_tree.check_context(b"system_u:object_r:container_file_t:s0:c3,c9\0")
        for ctx in [b"", b"system_u:object_r:bin_t:s0", b"unlabeled_t", b"system_u:object_r:container_file_t:s0\0x"]:
            with self.assertRaises(posix_tree.PosixRefusal):
                labeled_tree.check_context(ctx)
        labeled_tree.check_mount("1 0 8:0 / /data ro - xfs /dev/data ro,seclabel", True)
        with self.assertRaises(posix_tree.PosixRefusal):
            labeled_tree.check_mount("1 0 8:0 / /data ro - xfs /dev/data rw,seclabel,context=test", True)
        with self.assertRaises(posix_tree.PosixRefusal):
            posix_tree._classify(["security.selinux"],"source")
