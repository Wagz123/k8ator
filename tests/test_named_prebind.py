"""Kubernetes named reservations and replay after lost API responses."""
import unittest
from unittest.mock import patch

from k8ator.block_cutover import ApiStatusError, CutoverError
from k8ator.group_cutover import BINDING_PENDING, GroupEngine, LOCK
from test_group_cutover import Clock, MemoryApi, claim, volume

PV = "/api/v1/persistentvolumes/"
PVC = "/api/v1/namespaces/lab/persistentvolumeclaims/"


class LostResponse(Exception):
    pass


class Binder(MemoryApi):
    """Consume a prebinding before the PVC create response can return."""
    interrupt = ""
    conflict = False
    release = True

    def stop(self, point):
        if self.interrupt == point:
            self.interrupt = ""
            raise LostResponse

    def delete(self, path, body):
        super().delete(path, body)
        if path == PVC + "stage":
            self.stop("delete")

    def replace(self, path, body):
        if path != PV + "target" or body["spec"]["claimRef"].get("uid"):
            return super().replace(path, body)
        if self.conflict:
            self.conflict = False
            self._bump(self.store[path])
            raise ApiStatusError("PUT", path, 409, "race")
        assert body["spec"]["claimRef"] == dict(namespace="lab", name="data", apiVersion="v1",
                                                 kind="PersistentVolumeClaim")
        assert body["status"]["phase"] == "Released" and PVC + "stage" not in self.store
        assert self.store[path]["spec"]["claimRef"]["uid"] == "dst"
        super().replace(path, body)
        if self.release:
            self.store[path]["status"]["phase"] = "Available"
        self.stop("reserve")
        return self.get(path)

    def create(self, path, body):
        if body["kind"] != "PersistentVolumeClaim":
            return super().create(path, body)
        target = self.store[PV + "target"]
        ref = target["spec"]["claimRef"]
        assert target["status"]["phase"] == "Available" and not ref.get("uid")
        assert body["spec"]["volumeName"] == "target"
        assert ref["name"] == body["metadata"]["name"] == "data"
        super().create(path, body)
        made = self.store[PVC + "data"]
        ref["uid"] = made["metadata"]["uid"]
        for obj in (made, target):
            obj["status"] = {"phase": "Bound"}
            self._bump(obj)
        self.stop("create")
        return self.get(PVC + "data")


def scenario(api=None):
    if api is None:
        api = Binder()
    for name, uid, pv, cls in (("data", "src", "old", "slow"), ("stage", "dst", "target", "fast")):
        c, v = claim(name, uid, pv), volume(pv, pv + "-uid", name, uid)
        c["spec"]["storageClassName"] = v["spec"]["storageClassName"] = cls
        api.add(PVC + name, c)
        api.add(PV + pv, v)
    clock = Clock()
    plan = dict(namespace="lab", runId="binding", fidelity="posix", quiesce="manual",
                confirmOverwriteDestination=True, allowSetRetain=True, members=[dict(
                    sourceClaim="data", destinationClaim="stage", targetStorageClass="fast",
                    expected={"source": dict(claimUid="src", pvUid="old-uid"),
                              "destination": dict(claimUid="dst", pvUid="target-uid")})])
    def worker():
        return GroupEngine(api, plan, "writer", sleep=clock.sleep, now=clock.now, idle_wait=5)
    return api, worker


class PrebindTests(unittest.TestCase):
    def test_bound_pair_uses_one_round_of_safety_reads(self):
        # Count requests in the final wait, separate from reservation and journal writes.
        api, worker = scenario()
        group = worker()
        wait = group.wait_member
        reads = []

        def check(name):
            before = group.now(), len(api.writes)
            with patch.object(api, "get", wraps=api.get) as get:
                wait(name)
            self.assertEqual(before, (group.now(), len(api.writes)))
            reads.extend(call.args[0] for call in get.call_args_list)

        group.wait_member = check
        group.run()
        self.assertCountEqual(reads, [
            group.config_path(), PVC + "data", PV + "target", PV + "old", PVC + "stage",
        ])

    def test_conflict_and_lost_responses(self):
        for point in ("delete", "reserve", "create", ""):
            with self.subTest(point=point):
                api, worker = scenario()
                api.conflict = True
                if point:
                    api.interrupt = point
                    with self.assertRaises(LostResponse):
                        worker().run()
                group = worker()
                group.run()
                member = group.journal["members"]["data"]
                self.assertTrue(member["prebind"])
                self.assertEqual(member["step"], "rebound")
                self.assertEqual(api.get(PV + "target")["spec"]["claimRef"]["uid"], member["rebuiltUid"])
                self.assertEqual(api.get(PV + "old")["spec"]["claimRef"]["uid"], "src")
                self.assertEqual(1, sum(w[0] == "create" and w[2] == "PersistentVolumeClaim" for w in api.writes))

    def test_single_durable_staging_intent_and_fresh_guard(self):
        api, worker = scenario()
        engine = worker()
        events = []
        save, guard, delete = engine.save_journal, engine.before_write, api.delete

        def track_save(record, **options):
            result = save(record, **options)
            member = result["members"]["data"]
            if member.get("prebind") and member.get("intent") == "delete-destination":
                events.append("saved")
            return result

        def track_guard(*args, **kwargs):
            guard(*args, **kwargs)
            if events and events[-1] == "saved":
                events.append("checked")

        def track_delete(path, body):
            if path == PVC + "stage":
                events.append("deleted")
            return delete(path, body)

        engine.save_journal = track_save
        engine.before_write = track_guard
        api.delete = track_delete
        engine.run()
        self.assertEqual(events, ["saved", "checked", "deleted"])

    def test_missing_binder_acknowledgement_stops_before_create(self):
        api, worker = scenario()
        api.release = False
        with self.assertRaisesRegex(CutoverError, "binder did not confirm"):
            worker().run()
        self.assertNotIn(PVC + "data", api.store)

    def test_foreign_or_unreserved_target_is_never_adopted(self):
        for change in ("uid", "name", "namespace", "empty", "reclaim", "lock", "source", "replaced", "incumbent"):
            with self.subTest(change=change):
                api, worker = scenario()
                api.interrupt = "reserve"
                with self.assertRaises(LostResponse):
                    worker().run()
                pv = api.store[PV + "target"]
                if change == "empty":
                    del pv["spec"]["claimRef"]
                elif change == "reclaim":
                    pv["spec"]["persistentVolumeReclaimPolicy"] = "Delete"
                elif change == "lock":
                    del pv["metadata"]["annotations"][LOCK]
                elif change == "source":
                    api.store[PV + "old"]["spec"]["claimRef"]["uid"] = "other"
                elif change == "replaced":
                    pv["metadata"]["uid"] = "other"
                elif change == "incumbent":
                    api.add(PVC + "data", claim("data", "other", "target"))
                else:
                    pv["spec"]["claimRef"][change] = "other"
                before = len(api.writes)
                with self.assertRaises(CutoverError):
                    worker().run()
                self.assertEqual(len(api.writes), before)


class SlowBinder(Binder):
    """PV status succeeded. PVC reconciliation waits for an event or periodic sync."""
    reply = 200
    hold = False

    def __init__(self):
        super().__init__()
        self.changes = []

    def create(self, path, body):
        result = super().create(path, body)
        if body["kind"] != "PersistentVolumeClaim":
            return result
        self.store[PVC + "data"]["status"]["phase"] = "Pending"
        return self.get(PVC + "data")

    def patch(self, path, body):
        if path != PVC + "data":
            return super().patch(path, body)
        current = self.store[path]
        meta = current["metadata"]
        value = body["metadata"]["annotations"][BINDING_PENDING]
        assert body == {"metadata": {"uid": meta["uid"], "resourceVersion": meta["resourceVersion"],
                                     "annotations": {BINDING_PENDING: value}}}
        assert (value is None) == (current["status"]["phase"] == "Bound")
        self.changes.append(value)
        if self.reply != 200:
            raise ApiStatusError("PATCH", path, self.reply, "race or admission")
        if value:
            meta["annotations"][BINDING_PENDING] = value
            if not self.hold:
                current["status"]["phase"] = "Bound"
        else:
            del meta["annotations"][BINDING_PENDING]
        self._bump(current)
        self.stop("notify" if value else "unmark")
        return self.get(path)


class BinderEventTests(unittest.TestCase):
    def test_one_event_then_cleanup_even_if_either_response_is_lost(self):
        for point in ("notify", "unmark", ""):
            with self.subTest(point=point):
                api, worker = scenario(SlowBinder())
                if point:
                    api.interrupt = point
                    with self.assertRaises(LostResponse):
                        worker().run()
                group = worker()
                group.run()
                row = group.journal["members"]["data"]
                self.assertEqual("rebound", row["step"])
                annotations = api.get(PVC + "data")["metadata"]["annotations"]
                self.assertNotIn(BINDING_PENDING, annotations)
                self.assertEqual(api.changes, ["recheck-" + annotations["k8ator.example/handoff-creation-id"], None])
                self.assertEqual(row["rebuiltUid"], api.get(PV + "target")["spec"]["claimRef"]["uid"])

    def test_one_failed_hint_falls_back_to_normal_binding(self):
        for status in (403, 409, 422):
            with self.subTest(status=status):
                api, worker = scenario(SlowBinder())
                api.reply = status
                group = worker()
                tick = group.sleep

                def sync(delay):
                    tick(delay)
                    if api.changes and group.now() > 1:
                        api.store[PVC + "data"]["status"]["phase"] = "Bound"

                group.sleep = sync
                group.run()
                self.assertEqual(len(api.changes), 1)
                self.assertTrue(api.changes[0])
                self.assertEqual(group.journal["members"]["data"]["step"], "rebound")

    def test_bound_pv_cannot_substitute_for_a_pending_claim(self):
        api, worker = scenario(SlowBinder())
        api.hold = True
        for _ in range(2):
            with self.assertRaisesRegex(CutoverError, "did not bind back"):
                worker().run()
            self.assertEqual(len(api.changes), 1)
            self.assertEqual(api.get(PVC + "data")["status"]["phase"], "Pending")
            self.assertEqual(api.get(PV + "target")["spec"]["persistentVolumeReclaimPolicy"], "Retain")

    def test_no_notification_for_advancing_or_already_bound_claim(self):
        for change in ("fast", "pvc", "pv", "existing"):
            with self.subTest(change=change):
                api, worker = scenario(SlowBinder())
                if change == "existing":
                    api.store[PVC + "data"]["metadata"]["annotations"][BINDING_PENDING] = "user-value"
                group = worker()
                tick = group.sleep

                def sync(delay):
                    tick(delay)
                    c = api.store.get(PVC + "data")
                    if not c or c["status"]["phase"] != "Pending":
                        return
                    if group.now() > 1 or change == "fast":
                        c["status"]["phase"] = "Bound"
                    elif change != "existing":
                        api._bump(c if change == "pvc" else api.store[PV + "target"])

                group.sleep = sync
                group.run()
                self.assertEqual(api.changes, [])
                if change == "existing":
                    self.assertEqual(api.get(PVC + "data")["metadata"]["annotations"][BINDING_PENDING], "user-value")

    def test_fresh_identity_check_before_notifying(self):
        for change in ("lock", "claim", "volume", "tombstone", "staging", "token"):
            with self.subTest(change=change):
                api, worker = scenario(SlowBinder())
                group = worker()
                guard = group.before_write

                def race(*args, **kwargs):
                    c = api.store.get(PVC + "data")
                    if c and c["status"]["phase"] == "Pending":
                        v = api.store[PV + "target"]
                        if change == "lock":
                            del v["metadata"]["annotations"][LOCK]
                        if change == "claim":
                            c["metadata"]["uid"] = "other"
                        if change == "volume":
                            v["metadata"]["uid"] = "other"
                        if change == "tombstone":
                            api.store[PV + "old"]["spec"]["claimRef"]["uid"] = "other"
                        if change == "staging":
                            api.add(PVC + "stage", claim("stage", "new", "target"))
                        if change == "token":
                            c["metadata"]["annotations"]["k8ator.example/handoff-creation-id"] = "other"
                    return guard(*args, **kwargs)

                group.before_write = race
                with self.assertRaises(CutoverError):
                    group.run()
                self.assertEqual(api.changes, [])

    def test_pending_poll_yields_without_releasing_the_slot_or_claim(self):
        api, worker = scenario(SlowBinder())
        group = worker()
        def inspect(name):
            started = group.now()
            polls = group._binding_steps(name)
            self.assertEqual(group._poll_binding(polls), 0.2)
            self.assertEqual(started, group.now())
            self.assertFalse(api.changes)
            self.assertNotEqual(group.journal["members"][name]["step"], "rebound")
            self.assertIsNone(getattr(group, "_view", None))
            api.store[PVC + "data"]["metadata"]["uid"] = "foreign"
            group._poll_binding(polls)
        group.wait_member = inspect
        with self.assertRaisesRegex(CutoverError, "replacement claim changed"):
            group.run()
        self.assertFalse(api.changes)
        self.assertNotEqual(group.journal["members"]["data"]["step"], "rebound")
