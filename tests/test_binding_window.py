"""Exercise the actual group journal with several Kubernetes transitions pending."""
import unittest

from k8ator.group_cutover import CutoverError, GroupEngine, LOCK
from test_group_cutover import Clock, MemoryApi, claim, volume
from test_named_prebind import LostResponse, PV, PVC


class DelayedBinder(MemoryApi):
    def __init__(self):
        super().__init__()
        self.events = []
        self.pending = []
        self.hook = lambda event: None
        self.acknowledge = True

    def observe(self, operation, name):
        event = (operation, name)
        self.events.append(event)
        self.hook(event)

    def delete(self, path, body):
        super().delete(path, body)
        if path.startswith(PVC):
            self.observe("delete", path[len(PVC):])

    def replace(self, path, body):
        result = super().replace(path, body)
        if path.startswith(PV) and not body["spec"]["claimRef"].get("uid"):
            name = body["spec"]["claimRef"]["name"]
            assert path == PV + "target-" + name
            assert PVC + name not in self.store and PVC + "stage-" + name not in self.store
            self.pending.append(path)
            self.observe("reserve", name)
        return result

    def acknowledge_all(self):
        for path in self.pending:
            obj = self.store[path]
            obj["status"]["phase"] = "Available"
            self._bump(obj)
        self.pending.clear()

    def create(self, path, body):
        if body["kind"] != "PersistentVolumeClaim":
            return super().create(path, body)
        name = body["metadata"]["name"]
        pv = self.store[PV + "target-" + name]
        assert pv["status"]["phase"] == "Available"
        assert pv["spec"]["claimRef"] == dict(namespace="lab", name=name,
                                               apiVersion="v1", kind="PersistentVolumeClaim")
        super().create(path, body)
        new = self.store[PVC + name]
        pv["spec"]["claimRef"]["uid"] = new["metadata"]["uid"]
        for obj in (new, pv):
            obj["status"] = {"phase": "Bound"}
            self._bump(obj)
        self.observe("create", name)
        return self.get(PVC + name)


def group(count=4, width=3):
    api = DelayedBinder()
    members = []
    for name in "abcdefghijklmnop"[:count]:
        stage, old, new = "stage-" + name, "original-" + name, "target-" + name
        for label, binding, cls in ((name, old, "slow"), (stage, new, "fast")):
            c = claim(label, "first-" + label, binding)
            v = volume(binding, "vol-" + binding, label, "first-" + label)
            v["spec"]["csi"]["driver"] = "example.test"
            v["metadata"]["annotations"]["pv.kubernetes.io/provisioned-by"] = "example.test"
            c["spec"]["storageClassName"] = v["spec"]["storageClassName"] = cls
            api.add(PVC + label, c)
            api.add(PV + binding, v)
        members.append(dict(sourceClaim=name, destinationClaim=stage, sourcePv=old,
                            destinationPv=new, targetStorageClass="fast", volumeMode="Filesystem",
                            expected=dict(source=dict(claimUid="first-" + name, pvUid="vol-" + old),
                                          destination=dict(claimUid="first-" + stage, pvUid="vol-" + new))))
    plan = dict(namespace="lab", runId="binding", fidelity="posix", quiesce="manual",
                confirmOverwriteDestination=True, allowSetRetain=True, members=members,
                parallelCopies=width, copyNode="worker", parallelDrivers=["example.test"])
    clock = Clock()

    def sleep(seconds):
        clock.sleep(seconds)
        if api.pending and api.acknowledge:
            api.acknowledge_all()

    def worker():
        return GroupEngine(api, plan, "writer", sleep=sleep, now=clock.now, idle_wait=5)
    return api, worker


class WindowTests(unittest.TestCase):
    def assert_bound(self, api, names):
        for name in names:
            dest = api.get(PV + "target-" + name)
            self.assertEqual(api.get(PVC + name)["metadata"]["uid"], dest["spec"]["claimRef"]["uid"])
            self.assertEqual(api.get(PV + "original-" + name)["spec"]["claimRef"]["uid"], "first-" + name)
            self.assertEqual(api.events.count(("create", name)), 1)
            self.assertEqual(api.events.count(("reserve", name)), 1)

    def test_full_inventory_saves_intent_and_absence_records_only(self):
        counts = []
        sequences = []
        for approved in (False, True):
            api, worker = group(count=16, width=4)
            engine = worker()
            if approved:
                engine.plan.update(runVolumeInventory=True, namespaceUid="test")
            self.assertEqual(bool(engine._bulk_intents()), approved)
            engine.run()
            self.assert_bound(api, "abcdefghijklmnop")
            sequences.append(api.events)
            counts.append(sum(op == "replace" and kind == "ConfigMap" for op, _, kind in api.writes))
        # Each of four windows saves three ConfigMap writes at four
        # barriers. Physical operations and their ordering stay identical.
        self.assertEqual(counts[0] - counts[1], 4 * 3 * 4)
        self.assertEqual(*sequences)

    def test_batched_release_ack_recovers_both_roles(self):
        from k8ator import journal_codec
        for role in ("source", "destination"):
            for moment in ("before", "after", "lost", "conflict"):
                with self.subTest(role=role, moment=moment):
                    api, worker = group()
                    first = worker()
                    first._bulk_intents = lambda: True
                    barrier = first._record_releases
                    replace = api.replace
                    seen = []

                    def interrupt(checks):
                        if seen or checks[0].role != role:
                            return barrier(checks)
                        self.assertEqual([c.name for c in checks], list("abc"))
                        seen.append(True)
                        if moment == "before":
                            raise LostResponse
                        if moment in ("lost", "conflict"):
                            def put(path, body):
                                api.replace = replace
                                self.assertEqual(path, first.config_path())
                                rows = journal_codec.decode(body["data"]["journal"])["members"]
                                for n in "abc":
                                    self.assertEqual(rows[n]["step"], "source-released")
                                    self.assertEqual(rows[n]["intent"], "delete-destination"
                                                     if role == "source" else "prebind")
                                if moment == "conflict":
                                    api._bump(api.store[path])
                                    return replace(path, body)
                                replace(path, body)
                                raise LostResponse
                            api.replace = put
                        barrier(checks)
                        if moment == "after":
                            raise LostResponse

                    first._record_releases = interrupt
                    if moment == "conflict":
                        first.run()
                    else:
                        with self.assertRaises(LostResponse):
                            first.run()
                        self.assertFalse(any(op == "reserve" for op, _ in api.events))
                        if role == "source":
                            self.assertFalse(any(n.startswith("stage-") for _, n in api.events))
                        second = worker()
                        second.writer_uid = "successor"
                        second._bulk_intents = lambda: True
                        second.run()
                        self.assertEqual(second.journal["writerPodUid"], "successor")
                    self.assertTrue(seen)
                    self.assert_bound(api, "abcd")
                    for n in "abcd":
                        for claim_name in (n, "stage-" + n):
                            self.assertEqual(api.events.count(("delete", claim_name)), 1)

    def test_replaced_claim_rejects_entire_absence_batch(self):
        for role in ("source", "destination"):
            with self.subTest(role=role):
                api, worker = group()
                owner = worker()
                owner._bulk_intents = lambda: True
                barrier = owner._record_releases
                key = PVC + ("c" if role == "source" else "stage-c")
                new = api.get(key)
                new["metadata"]["uid"] = "other-owner"

                def changed(checks):
                    if checks[0].role == role:
                        api.add(key, new)
                    return barrier(checks)

                owner._record_releases = changed
                with self.assertRaisesRegex(CutoverError, "changed UID during release"):
                    owner.run()
                for journal in (owner.journal, owner.read_journal()):
                    self.assertFalse(journal["reopenAuthorized"])
                    for name in "abc":
                        self.assertEqual(journal["members"][name]["intent"], "delete-" + role)
                self.assertEqual(api.get(key)["metadata"]["uid"], "other-owner")
                self.assertFalse(any(op == "reserve" for op, _ in api.events))

    def test_protected_claim_keeps_only_its_own_release_slot(self):
        api, worker = group()
        owner = worker()
        owner._bulk_intents = lambda: True
        original = api.get(PVC + "c")
        original["metadata"]["deletionTimestamp"] = "waiting"
        def protect(event):
            if event == ("delete", "c"):
                api.add(PVC + "c", original)
            if event == ("delete", "stage-a"):
                journal = owner.read_journal()
                for name in "ab":
                    self.assertEqual(journal["members"][name]["intent"], "delete-destination")
                self.assertEqual(journal["members"]["c"]["intent"], "delete-source")
                del api.store[PVC + "c"]
        api.hook = protect
        owner.run()
        self.assert_bound(api, "abcd")
        self.assertEqual(api.events.count(("delete", "c")), 1)

    def test_intent_conflict_with_another_writer_does_not_publish(self):
        from k8ator import journal_codec
        api, worker = group()
        engine = worker()
        engine._bulk_intents = lambda: True
        replace = api.replace
        record = engine._record_intents

        def takeover(path, body):
            api.replace = replace
            config = api.store[path]
            stored = journal_codec.decode(config["data"]["journal"])
            stored.update(writerPodUid="other", generation=stored["generation"] + 1)
            config["data"]["journal"] = journal_codec.encode(stored)
            api._bump(config)
            return replace(path, body)

        def interfere(names, **options):
            api.replace = takeover
            record(names, **options)

        engine._record_intents = interfere
        with self.assertRaises(CutoverError):
            engine.run()
        self.assertFalse(api.events)
        self.assertEqual(engine.read_journal()["writerPodUid"], "other")
        self.assertFalse(engine.journal["reopenAuthorized"])

    def test_combined_intents_survive_coordinator_loss(self):
        # Use a small deterministic binder with the large-plan scheduler.
        # Kill the owner before/after the CAS and on both sides of the first
        # physical operations. Every takeover has a different writer UID.
        from k8ator import journal_codec
        for create in (False, True):
            for moment in ("before", "after", "lost", "conflict", "partial"):
                with self.subTest(create=create, moment=moment):
                    api, worker = group()
                    first = worker()
                    first._bulk_intents = lambda: True
                    barrier = first._record_intents
                    replace = api.replace
                    operation = "create" if create else "delete"
                    kind = "create-rebuilt" if create else "delete-source"
                    seen = []

                    def interrupt(names, **options):
                        if options["create"] != create or seen:
                            return barrier(names, **options)
                        self.assertEqual(list(names), list("abc"))
                        seen.append(True)
                        if moment == "before":
                            raise LostResponse
                        if moment in ("lost", "conflict"):
                            def put(path, body):
                                api.replace = replace
                                self.assertEqual(path, first.config_path())
                                data = journal_codec.decode(body["data"]["journal"])
                                for n in "abc":
                                    self.assertEqual(data["members"][n]["intent"], kind)
                                    self.assertFalse(data["members"][n].get("rebuiltUid"))
                                if moment == "conflict":
                                    api._bump(api.store[path])
                                    return replace(path, body)
                                replace(path, body)
                                raise LostResponse
                            api.replace = put
                        barrier(names, **options)
                        if moment == "after":
                            raise LostResponse

                    def partial(event):
                        if moment == "partial" and event == (operation, "b"):
                            raise LostResponse

                    first._record_intents = interrupt
                    api.hook = partial
                    if moment == "conflict":
                        first.run()
                        final = first
                    else:
                        with self.assertRaises(LostResponse):
                            first.run()
                        self.assertNotIn((operation, "c"), api.events)
                        api.hook = lambda event: None
                        api.acknowledge_all()
                        final = worker()
                        final.writer_uid = "replacement"
                        final._bulk_intents = lambda: True
                        final.run()
                        self.assertEqual(final.journal["writerPodUid"], "replacement")
                    self.assertTrue(seen)
                    self.assert_bound(api, "abcd")
                    for n in "abcd":
                        for claim_name in (n, "stage-" + n):
                            self.assertEqual(api.events.count(("delete", claim_name)), 1)
                    self.assertFalse(final.journal["reopenAuthorized"])

    def test_takeover_waits_for_terminating_uid_without_repeating_delete(self):
        api, worker = group()
        first = worker()
        first._bulk_intents = lambda: True
        original = api.get(PVC + "a")

        def crash(event):
            if event == ("delete", "a"):
                original["metadata"]["deletionTimestamp"] = "pending"
                api.add(PVC + "a", original)
                raise LostResponse

        api.hook = crash
        with self.assertRaises(LostResponse):
            first.run()
        api.hook = lambda event: None
        second = worker()
        second._bulk_intents = lambda: True
        second.writer_uid = "replacement"
        observe = second._released_if_absent

        def release(name, role, step, deadline):
            if name == "a" and role == "source":
                self.assertEqual(api.events, [("delete", "a")])
                del api.store[PVC + name]
            return observe(name, role, step, deadline)

        second._released_if_absent = release
        second.run()
        self.assert_bound(api, "abcd")
        self.assertEqual(api.events.count(("delete", "a")), 1)

    def test_intents_do_not_replace_later_guards(self):
        for op in ("delete", "create"):
            for change in ("lock", "identity", "owner"):
                with self.subTest(op=op, change=change):
                    api, worker = group()
                    engine = worker()
                    engine._bulk_intents = lambda: True

                    def interfere(event):
                        if event != (op, "a"):
                            return
                        meta = api.store[PV + "target-b"]["metadata"]
                        if change == "lock":
                            meta["annotations"][LOCK] = "another-plan"
                        elif change == "identity":
                            meta["uid"] = "different"
                        else:
                            from k8ator import journal_codec
                            config = api.store[engine.config_path()]
                            data = journal_codec.decode(config["data"]["journal"])
                            data["generation"] += 1
                            data["writerPodUid"] = "another"
                            config["data"]["journal"] = journal_codec.encode(data)
                            api._bump(config)
                    api.hook = interfere
                    with self.assertRaises(CutoverError):
                        engine.run()
                    self.assertIn((op, "a"), api.events)
                    self.assertNotIn((op, "b"), api.events)
                    self.assertFalse(engine.journal["reopenAuthorized"])

    def test_partial_refill_is_a_journal_window_not_more_slots(self):
        for mode in ("wake", "withdraw", "crash", "changed", "pressure"):
            with self.subTest(mode=mode):
                api, worker = group(6, 3)
                owner = worker()
                owner._bulk_intents = lambda: True
                original = owner._binding_steps
                save = owner._record_intents
                advanced, windows, waiting = [], [], {}
                def delayed(name):
                    if name in ("b", "c"):
                        waiting[name] = owner.now()
                        yield 2.
                        advanced.append((name, owner.now() - waiting[name]))
                    yield from original(name)
                def observe(names, *, create):
                    save(names, create=create)
                    if create or "d" not in names:
                        return
                    # b and c retain their slots through the sleep.
                    windows.append((list(names), set(waiting)))
                    if mode == "crash":
                        raise LostResponse
                class Grant:
                    def limit(self, width, active, left):
                        if mode == "withdraw" and windows:
                            return 1
                        return 3
                def submitted(event):
                    if event == ("delete", "d"):
                        if mode == "withdraw":
                            self.assertEqual(len(advanced), 2)
                        if mode == "changed":
                            api.store[PV + "target-b"]["metadata"]["uid"] = "other"
                api.hook = submitted
                owner._record_intents = observe
                owner._binding_steps = delayed
                owner._switch_bindings = lambda: owner._bind_claims(Grant())
                if mode == "pressure":
                    owner._bulk_overlap_allowed = lambda **kw: False
                if mode == "changed":
                    with self.assertRaises(CutoverError):
                        owner.run()
                    self.assertNotIn(("delete", "e"), api.events)
                    self.assertFalse(owner.journal["reopenAuthorized"])
                else:
                    if mode == "crash":
                        with self.assertRaises(LostResponse):
                            owner.run()
                        self.assertNotIn(("delete", "d"), api.events)
                        successor = worker()
                        successor.writer_uid = "new"
                        successor._bulk_intents = lambda: True
                        successor.run()
                    else:
                        owner.run()
                        self.assertEqual(len(advanced), 2)
                        for _, duration in advanced:
                            if mode == "wake":
                                self.assertLess(duration, 2.)
                            else:
                                self.assertGreaterEqual(duration, 2.)
                    self.assert_bound(api, "abcdef")
                self.assertIsNone(owner._binder_ready)
                self.assertEqual(windows, [(["d", "e", "f"], {"b","c"})])

    def test_intents_are_not_slot_grants(self):
        for takeover in (False, True, "serial"):
            with self.subTest(takeover=takeover):
                api, worker = group()
                first = worker()
                first._bulk_intents = lambda: True
                record = first._record_intents
                prepared = []

                def withdraw(names, **options):
                    record(names, **options)
                    if not options["create"] and not prepared:
                        prepared.extend(names)
                        if takeover:
                            raise LostResponse

                class Pool:
                    waits = 0

                    def limit(self, width, active, left):
                        if not prepared:
                            return width
                        if self.waits < 2:
                            self.waits += 1
                            return 0
                        return 1

                pool = Pool()
                first._record_intents = withdraw
                first._switch_bindings = lambda: first._bind_claims(pool)
                if takeover:
                    with self.assertRaises(LostResponse):
                        first.run()
                    current = worker()
                    current.writer_uid = "successor"
                    current._bulk_intents = lambda: True
                    def resume():
                        if takeover == "serial":
                            current.plan["parallelCopies"] = "auto"
                            current._binding_ceiling = 1
                        current._bind_claims(pool)
                    current._switch_bindings = resume
                else:
                    current = first

                def check(event):
                    if event == ("delete", "a"):
                        self.assertEqual(pool.waits, 2)
                    if event == ("delete", "b"):
                        self.assertIn(("create", "a"), api.events)
                api.hook = check
                current.run()
                self.assertEqual(prepared, list("abc"))
                self.assert_bound(api, "abcd")

    def test_overlaps_and_bounds_deletes_and_reservations(self):
        api, worker = group()
        engine = worker()
        engine.run()
        self.assertEqual(api.events[:12],
                         [(op, prefix + n) for op, prefix in (("delete", ""), ("delete", "stage-"),
                                                            ("reserve", ""), ("create", "")) for n in "abc"])
        self.assertEqual(api.events[12], ("delete", "d"))
        self.assert_bound(api, "abcd")
        self.assertFalse(engine.journal["reopenAuthorized"])
        self.assertEqual(engine._binding_waits, {})

    def test_resume_after_each_lost_mutation_in_window(self):
        for operation, prefix in (("delete", ""), ("delete", "stage-"), ("reserve", ""), ("create", "")):
            for slot in "abc":
                target = (operation, prefix + slot)
                with self.subTest(target=target):
                    api, worker = group()

                    def crash(event):
                        if event == target:
                            raise LostResponse

                    api.hook = crash
                    first = worker()
                    with self.assertRaises(LostResponse):
                        first.run()
                    self.assertNotIn(("delete", "d"), api.events)
                    self.assertEqual(first._binding_waits, {})
                    api.hook = lambda event: None
                    api.acknowledge_all()
                    resumed = worker()
                    resumed.run()
                    self.assert_bound(api, "abcd")
                    self.assertFalse(resumed.journal["reopenAuthorized"])

    def test_interference_while_waiting_stops_the_group(self):
        for change in ("claim", "staging", "lock", "identity", "tombstone", "reverted"):
            with self.subTest(change=change):
                api, worker = group()

                def interfere(event):
                    if event != ("reserve", "b"):
                        return
                    pv = api.store[PV + "target-a"]
                    if change in ("claim", "staging"):
                        name = "a" if change == "claim" else "stage-a"
                        api.add(PVC + name, claim(name, "intruder", "target-a"))
                    elif change == "lock":
                        del pv["metadata"]["annotations"][LOCK]
                    elif change == "identity":
                        pv["metadata"]["uid"] = "changed"
                    elif change == "reverted":
                        pv["spec"]["claimRef"].update(uid="first-stage-a", name="stage-a")
                    else:
                        api.store[PV + "original-a"]["spec"]["claimRef"]["uid"] = "other"

                api.hook = interfere
                engine = worker()
                with self.assertRaises(CutoverError):
                    engine.run()
                self.assertFalse(engine.journal["reopenAuthorized"])
                self.assertNotIn(("delete", "d"), api.events)
                self.assertFalse(any(op == "create" for op, _ in api.events))
                if change in ("claim", "staging"):
                    name = "a" if change == "claim" else "stage-a"
                    self.assertEqual(api.get(PVC + name)["metadata"]["uid"], "intruder")

    def test_missing_acknowledgement_never_opens_more_slots(self):
        api, worker = group()
        api.acknowledge = False
        engine = worker()
        with self.assertRaisesRegex(CutoverError, "binder did not confirm"):
            engine.run()
        self.assertEqual(api.pending, [PV + "target-" + n for n in "abc"])
        self.assertNotIn(("delete", "d"), api.events)
        self.assertFalse(any(op == "create" for op, _ in api.events))
        self.assertFalse(engine.journal["reopenAuthorized"])

    def test_source_finalizer_clears_during_another_pairs_guard(self):
        for change in ("released", "replacement", "retargeted"):
            with self.subTest(change=change):
                api, worker = group()
                original = api.get(PVC + "a")
                original["metadata"]["deletionTimestamp"] = "pending"
                get = api.get
                pending = False

                def linger(event):
                    nonlocal pending
                    if event == ("delete", "a"):
                        api.add(PVC + "a", original)
                        pending = True

                def finish_delete(path):
                    nonlocal pending
                    claim = get(path)
                    if pending and path == PVC + "a":
                        pending = False
                        del api.store[path]
                        if change == "replacement":
                            api.add(path, replacement)
                        elif change == "retargeted":
                            api.store[PV + "original-a"]["spec"]["claimRef"]["uid"] = "different"
                    return claim

                replacement = claim("a", "unrelated", "original-a")
                api.hook = linger
                api.get = finish_delete
                if change == "released":
                    worker().run()
                    self.assert_bound(api, "abcd")
                else:
                    with self.assertRaises(CutoverError):
                        worker().run()
                    self.assertEqual(api.events, [("delete", "a")])

    def test_replacement_between_absence_and_tombstone_stops_release(self):
        api, worker = group()
        engine = worker()
        confirm = engine._confirmed_tombstone

        def recreate(member):
            confirm(member)
            api.add(PVC + "a", claim("a", "unrelated", "original-a"))

        engine._confirmed_tombstone = recreate
        with self.assertRaisesRegex(CutoverError, "reappeared"):
            engine.run()
        self.assertEqual(api.events, [("delete", "a")])
        self.assertEqual(api.get(PVC + "a")["metadata"]["uid"], "unrelated")

    def test_protected_uid_must_disappear_before_next_release(self):
        api, worker = group()
        original = api.get(PVC + "a")

        def linger(event):
            if event == ("delete", "a"):
                original["metadata"]["deletionTimestamp"] = "pending"
                api.add(PVC + "a", original)

        api.hook = linger
        engine = worker()
        engine.adopt_wait = 0
        with self.assertRaisesRegex(CutoverError, "still present"):
            engine.run()
        self.assertEqual(api.events, [("delete", n) for n in "abc"])
        self.assertEqual(engine.journal["members"]["a"]["step"], "copied")
        self.assertFalse(engine.journal["reopenAuthorized"])

    def test_serial_setting_keeps_the_same_checkpoints(self):
        api, worker = group(width=1)
        worker().run()
        self.assertEqual(api.events[:4], [("delete", "a"), ("delete", "stage-a"),
                                          ("reserve", "a"), ("create", "a")])
        self.assert_bound(api, "abcd")
