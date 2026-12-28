"""Bulk admission and single-writer wait scheduling."""
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from k8ator import block_cutover as bc, group_cutover as gc
from test_binding_window import group
from test_group_cutover import Clock, claim
from test_named_prebind import PV, PVC
from test_swap_replay import world


class ControlLoad(unittest.TestCase):
    def test_healthy_hpa_api_is_read_only_once(self):
        engine = group()[1]()
        engine.api = Mock()
        engine.api.get.return_value = {"items": []}
        engine.list_objects()
        paths = [c.args[0] for c in engine.api.get.call_args_list if "horizontalpodautoscalers" in c.args[0]]
        self.assertEqual(paths, ["/apis/autoscaling/v2/namespaces/lab/horizontalpodautoscalers"])

    def test_missing_hpa_version_falls_back_but_denial_is_fatal(self):
        for code in (404, 403):
            engine = group()[1]()
            calls = []
            def read(path):
                if "autoscaling/v2" in path:
                    raise bc.ApiStatusError("GET", path, code, "not found" if code == 403 else "missing")
                if "autoscaling/v1" in path:
                    calls.append(path)
                    return {"items": [{"metadata": {"name": "autoscale"}}]}
                return {"items": []}
            engine.api.get = read
            if code == 404:
                self.assertEqual(engine.list_objects()[0]["kind"], "HorizontalPodAutoscaler")
                self.assertEqual(len(calls), 1)
            else:
                with self.assertRaises(bc.ApiStatusError):
                    engine.list_objects()
                self.assertFalse(calls)

    def test_large_inventory_keeps_version_and_filters_unrelated_pvs(self):
        api = bc.Api("https://kubernetes.default.svc", None)
        names = {str(i) for i in range(400)}
        first = dict(metadata={"resourceVersion": "1", "continue": "page2"},
                     items=[dict(metadata={"name": str(i)}) for i in range(1000) if i != 399])
        last = dict(metadata={"resourceVersion": "1"}, items=[dict(metadata={"name": "399"})])
        api.get = Mock(side_effect=[first, last])
        self.assertEqual(set(api.validation_list("/api/v1/persistentvolumes", names)), names)
        self.assertEqual([parse_qs(urlsplit(c.args[0]).query)["limit"]
                          for c in api.get.call_args_list], [["1000"], ["1000"]])
        last["metadata"]["resourceVersion"] = "2"
        api.get.side_effect = [first, last]
        with self.assertRaises(bc.CutoverError):
            api.validation_list("/api/v1/persistentvolumes", names)

    def test_group_copy_checkpoints_keep_durable_writes_without_duplicate_reads(self):
        api, make = group()
        engine = make()
        engine.adopt_writer()
        engine.journal["phase"] = "copying"
        self.assertGreater(len(engine.journal["members"]), 1)
        api.get = Mock(wraps=api.get)
        api.replace = Mock(wraps=api.replace)
        for i in range(4):
            previous = api.store[engine.config_path()]["metadata"].copy()
            engine.journal["members"]["a"]["done"] = i
            engine.journal = engine.save_journal(engine.journal)
            for key in ("uid", "resourceVersion"):
                self.assertEqual(previous[key], api.replace.call_args.args[1]["metadata"][key])
        self.assertEqual(4, api.replace.call_count)
        api.get.assert_not_called()
        engine.assert_writer()
        api.get.assert_called_once_with(engine.config_path())

    def test_copy_conflicts_protect_controls_and_stop_on_ownership_change(self):
        for change in ("control", "writer", "contents", "generation", "uid", "missing"):
            with self.subTest(change=change):
                api, make = group()
                engine = make()
                engine.adopt_writer()
                engine.journal["phase"] = "copying"
                path = engine.config_path()
                current = api.store[path]
                if change == "missing":
                    del api.store[path]
                elif change == "uid":
                    current["metadata"]["uid"] = "replacement"
                elif change == "control":
                    current["data"]["control"] = '{"cancel":true}'
                    current["metadata"]["annotations"] = {"example.org/ticket": "42"}
                else:
                    row = gc.journal_codec.decode(current["data"]["journal"])
                    row["writerPodUid" if change == "writer" else change] = 3 if change == "generation" else "other"
                    current["data"]["journal"] = gc.journal_codec.encode(row)
                api._bump(current)
                api.replace = Mock(wraps=api.replace)
                if change == "control":
                    engine.save_journal(engine.journal)
                    self.assertEqual(api.replace.call_count, 2)
                    self.assertEqual(current["data"]["control"], api.store[path]["data"]["control"])
                    self.assertEqual(current["metadata"]["annotations"], api.store[path]["metadata"]["annotations"])
                else:
                    with self.assertRaises(gc.CutoverError):
                        engine.save_journal(engine.journal)
                    api.replace.assert_called_once()
                    self.assertIs(api.store.get(path), None if change == "missing" else current)

    def test_handoff_uses_the_last_accepted_journal_preconditions(self):
        api, make = group()
        engine = make()
        engine.adopt_writer()
        meta = api.store[engine.config_path()]["metadata"]
        api.get = Mock(wraps=api.get)
        api.replace = Mock(wraps=api.replace)
        engine.save_journal(engine.journal, handoff=True)
        api.get.assert_not_called()
        api.replace.assert_called_once()
        body = api.replace.call_args.args[1]
        for key in ("uid", "resourceVersion"):
            self.assertEqual(meta[key], body["metadata"][key])
        engine.assert_writer()
        api.get.assert_called_once_with(engine.config_path())

    def test_handoff_conflict_preserves_operator_edits(self):
        api, make = group()
        engine = make()
        engine.adopt_writer()
        path = engine.config_path()
        current = api.store[path]
        current["metadata"]["annotations"] = {"example.org/ticket": "42"}
        current["data"]["control"] = '{"n":7}'
        api._bump(current)
        api.get = Mock(wraps=api.get)
        api.replace = Mock(wraps=api.replace)
        engine.save_journal(engine.journal, handoff=True)
        self.assertEqual(2, api.replace.call_count)
        api.get.assert_called_once_with(path)
        self.assertEqual(2, engine.generation)
        self.assertEqual(current["data"]["control"], api.store[path]["data"]["control"])
        self.assertEqual(current["metadata"]["annotations"], api.store[path]["metadata"]["annotations"])

    def test_handoff_cannot_overwrite_a_competing_or_replaced_journal(self):
        for change in ("generation", "writerPodUid", "contents", "uid", "missing"):
            with self.subTest(change=change):
                api, make = group()
                engine = make()
                engine.adopt_writer()
                path = engine.config_path()
                current = api.store[path]
                if change == "missing":
                    del api.store[path]
                elif change == "uid":
                    current["metadata"]["uid"] = "replacement"
                else:
                    row = gc.journal_codec.decode(current["data"]["journal"])
                    row[change] = 2 if change == "generation" else "different"
                    current["data"]["journal"] = gc.journal_codec.encode(row)
                api._bump(current)
                api.replace = Mock(wraps=api.replace)
                with self.assertRaises(gc.CutoverError):
                    engine.save_journal(engine.journal, handoff=True)
                api.replace.assert_called_once()
                self.assertIs(api.store.get(path), None if change == "missing" else current)
                self.assertEqual(1, engine.generation)

    def test_only_an_unchanged_wait_can_skip_the_other_objects(self):
        api, make = group()
        engine = make()
        original = engine._prebind
        polls = []

        def observed(name, deadline, **options):
            with patch.object(api, "get", wraps=api.get) as get:
                ready = original(name, deadline, **options)
            if options.get("submitted"):
                paths = [c.args[0] for c in get.call_args_list]
                required = [engine.config_path(), PV + "target-" + name]
                if ready:
                    required.extend([PV + "original-" + name, PVC + name, PVC + "stage-" + name])
                self.assertCountEqual(paths, required)
                polls.append(ready)
            return ready

        engine._prebind = observed
        engine.run()
        self.assertIn(False, polls)
        self.assertIn(True, polls)

    def test_occupied_staging_name_after_acknowledgement_stops_creation(self):
        api, make = group()
        engine = make()
        sleep = engine.sleep

        def race(seconds):
            pending = bool(api.pending)
            sleep(seconds)
            if pending:
                api.add(PVC + "stage-a", claim("stage-a", "other", "target-a"))

        engine.sleep = race
        with self.assertRaises(gc.CutoverError):
            engine.run()
        self.assertEqual(api.get(PVC + "stage-a")["metadata"]["uid"], "other")
        self.assertFalse(any(op == "create" for op, _ in api.events))

    def test_release_and_next_intent_are_one_durable_transition(self):
        api, make = group()
        engine = make()
        save = engine.save_journal
        transitions = []
        def observed(journal, **options):
            saved = save(journal, **options)
            m = saved["members"]["a"]
            if m.get("step") == "source-released":
                transitions.append((m.get("prebind"), m.get("intent")))
            return saved
        engine.save_journal = observed
        engine.run()
        self.assertEqual(transitions[0], (True, "delete-destination"))
        self.assertEqual(api.events.count(("delete", "stage-a")), 1)

    def test_waiting_pair_keeps_slot_without_blocking_other_pairs(self):
        _, engine, _ = world("copied")
        engine.plan.update(parallelCopies=2, members=[{"expected": {"source": {}}}]*3)
        engine.journal["members"] = {n: {"step": "copied"} for n in "abc"}
        clock = Clock()
        engine.now = clock.now
        engine.sleep = Mock(side_effect=clock.sleep)
        events = []
        def trace(name, *, overlap, prepared, combine_create):
            self.assertFalse(prepared or combine_create)
            events.append(("begin", name, clock.now()))
            yield 2 if name == "a" else 0.25
            events.append(("done", name, clock.now()))
        engine._swap_steps = trace
        engine._switch_bindings()
        self.assertEqual(events, [("begin","a",0), ("begin","b",0), ("done","b",0.25),
                                  ("begin","c",0.25), ("done","c",0.5), ("done","a",2)])
        self.assertEqual(engine.sleep.call_count, 3)

    def test_lost_reservation_during_delay_stops_before_claim_creation(self):
        api, make = group()
        engine = make()
        api.acknowledge = False
        sleep = engine.sleep
        def disturb(seconds):
            sleep(seconds)
            api.store[api.pending[0]]["spec"]["claimRef"]["name"] = "replacement"
        engine.sleep = disturb
        with self.assertRaisesRegex(gc.CutoverError, "exact replacement reservation"):
            engine.run()
        self.assertFalse(any(op == "create" for op, _ in api.events))
        self.assertNotIn(("delete","d"), api.events)
