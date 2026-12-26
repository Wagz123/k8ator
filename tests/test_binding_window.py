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
    for name in "abcdefghi"[:count]:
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
