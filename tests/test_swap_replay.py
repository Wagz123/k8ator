"""Replay boundaries for group swap. No cluster and no application workload."""
import json
import unittest

from k8ator.block_cutover import CutoverError, pv_metadata_digest
from k8ator.group_cutover import GroupEngine, rebuilt_claim


def pvc(name, uid, volume, storage_class, annotations=None, labels=None, spec_extra=None):
    body = {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": name, "namespace": "lab", "uid": uid, "resourceVersion": "4",
            "annotations": annotations or {"k8ator.example/group-cutover": "opt-in"},
            "labels": labels or {},
        },
        "spec": {
            "accessModes": ["ReadWriteOnce"],
            "resources": {"requests": {"storage": "64Mi"}},
            "storageClassName": storage_class,
            "volumeMode": "Filesystem",
            "volumeName": volume,
        },
        "status": {"phase": "Bound"},
    }
    if spec_extra:
        body["spec"].update(spec_extra)
    return body


def pv(name, uid, claim_name, claim_uid, storage_class):
    return {
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": name, "uid": uid, "resourceVersion": "4"},
        "spec": {
            "capacity": {"storage": "64Mi"},
            "volumeMode": "Filesystem",
            "accessModes": ["ReadWriteOnce"],
            "storageClassName": storage_class,
            "persistentVolumeReclaimPolicy": "Retain",
            "claimRef": {
                "apiVersion": "v1", "kind": "PersistentVolumeClaim",
                "namespace": "lab", "name": claim_name, "uid": claim_uid,
            },
            "csi": {"driver": "csi.trident.netapp.io", "volumeHandle": "handle-" + name},
        },
        "status": {"phase": "Bound"},
    }


class Api:
    def __init__(self):
        self.store = {}
        self.writes = []
        self.rv = 20

    def add(self, path, obj):
        self.store[path] = obj

    def get(self, path):
        if path in self.store:
            return json.loads(json.dumps(self.store[path]))
        raise CutoverError([f"GET {path} returned HTTP 404: not found"])

    def create(self, path, body):
        self.writes.append(("create", path, body.get("kind")))
        body = json.loads(json.dumps(body))
        dest = path.rstrip("/") + "/" + body["metadata"]["name"]
        if dest in self.store:
            raise CutoverError([f"POST {path} returned HTTP 409: AlreadyExists"])
        body["metadata"].setdefault("uid", "uid-" + body["metadata"]["name"])
        self.rv += 1
        body["metadata"]["resourceVersion"] = str(self.rv)
        body.setdefault("status", {})["phase"] = "Bound"
        self.store[dest] = body
        return json.loads(json.dumps(body))

    def replace(self, path, body):
        self.writes.append(("replace", path, body.get("kind")))
        body = json.loads(json.dumps(body))
        body["metadata"]["uid"] = self.store[path]["metadata"]["uid"]
        self.rv += 1
        body["metadata"]["resourceVersion"] = str(self.rv)
        if body.get("kind") == "PersistentVolume":
            ref = (body.get("spec") or {}).get("claimRef") or {}
            body.setdefault("status", {})["phase"] = "Bound"
            for obj in self.store.values():
                if obj.get("kind") == "PersistentVolumeClaim" and obj["metadata"]["uid"] == ref.get("uid"):
                    obj.setdefault("status", {})["phase"] = "Bound"
        self.store[path] = body
        return json.loads(json.dumps(body))

    def delete(self, path, body):
        self.writes.append(("delete", path, self.store[path]["metadata"]["uid"]))
        current = self.store.pop(path)
        uid = current["metadata"]["uid"]
        if current.get("kind") == "PersistentVolumeClaim":
            for obj in self.store.values():
                ref = (obj.get("spec") or {}).get("claimRef") or {}
                if obj.get("kind") == "PersistentVolume" and ref.get("uid") == uid:
                    obj.setdefault("status", {})["phase"] = "Released"

    def deletes(self, uid=None):
        return [item for item in self.writes if item[0] == "delete" and (uid is None or item[2] == uid)]


def engine(api, journal):
    plan = {
        "namespace": "lab", "runId": "replay1", "fidelity": "posix", "quiesce": "manual",
        "members": [{"sourceClaim": "data", "destinationClaim": "data-nvme", "targetStorageClass": "example-storage-nvme"}],
    }
    group = GroupEngine(api, plan, "writer-1", sleep=lambda _seconds: None, now=lambda: 0)
    group.journal = journal
    group.before_write = lambda: None
    group.assert_writer = lambda: None
    group.save_journal = lambda current, **options: current
    group.pause_after = lambda _name: None
    return group


def world(step, *, source_uid="src-uid", claim_ref_uid="dest-uid", claim_ref_name="data-nvme", pv_uid="pv-dest-uid", rebuilt_present=True):
    api = Api()
    source_pv = pv("pv-src", "pv-src-uid", "data", "src-uid", "example-storage-iscsi")
    dest_pv = pv("pv-dest", pv_uid, claim_ref_name, claim_ref_uid, "example-storage-nvme")
    snapshot = pvc("data", "src-uid", "pv-src", "example-storage-iscsi")
    intent = rebuilt_claim(snapshot, dest_pv, "lab", "replay1")
    api.add("/api/v1/persistentvolumes/pv-src", source_pv)
    api.add("/api/v1/persistentvolumes/pv-dest", dest_pv)
    if step == "copied":
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/data", snapshot)
    elif rebuilt_present:
        rebuilt = json.loads(json.dumps(intent))
        rebuilt["metadata"]["uid"] = "rebuilt-uid"
        rebuilt["metadata"]["resourceVersion"] = "9"
        rebuilt["status"] = {"phase": "Bound"}
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/data", rebuilt)
    if step != "destination-released":
        api.add("/api/v1/namespaces/lab/persistentvolumeclaims/data-nvme", pvc("data-nvme", "dest-uid", "pv-dest", "example-storage-nvme"))
    journal = {"generation": 3, "phase": "swapping", "writerPodUid": "writer-1", "members": {"data": {
        "sourceClaim": "data", "destinationClaim": "data-nvme", "step": step,
        "sourceUid": source_uid, "destinationUid": "dest-uid",
        "sourcePv": "pv-src", "sourcePvUid": "pv-src-uid",
        "destinationPv": "pv-dest", "destinationPvUid": "pv-dest-uid",
        "rebuiltUid": None if step == "copied" else "rebuilt-uid",
        "rebuiltIntent": intent, "sourceSnapshot": snapshot,
    }}}
    if step in {"copied", "source-released"}:
        journal["members"]["data"]["rebuiltUid"] = None
    return api, engine(api, journal), intent


class BulkReplayTests(unittest.TestCase):
    def test_only_waits_overlap_and_resume_precedes_new_work(self):
        _, group, _ = world("copied")
        group.plan.update(parallelCopies=2, members=[{"expected": {"source": {}}}]*4)
        group.journal["members"] = {n: {"step": "copied" if n != "d" else "destination-released"} for n in "abcd"}
        events = []
        def trace(name, *, overlap, prepared, combine_create):
            self.assertFalse(prepared or combine_create)
            self.assertTrue(overlap)
            events.append("+" + name)
            yield
            events.append("-" + name)
        group._swap_steps = trace
        group._switch_bindings()
        self.assertEqual(events, ["+d", "-d", "+a", "+b", "-a", "-b", "+c", "-c"])
        self.assertFalse(group._binding_waits)
        group.plan["pauseBetweenClaims"] = True
        group.swap_member = events.append
        group._switch_bindings()
        self.assertEqual(events[-4:], list("abcd"))

    def test_pipeline_stops_on_failed_check(self):
        _, group, _ = world("copied")
        group.plan.update(parallelCopies=2, members=[{"expected": {"source": {}}}]*3)
        group.journal["members"] = {n: {"step":"copied"} for n in "abc"}
        opened = []
        def failed(name, *, overlap, prepared, combine_create):
            self.assertFalse(prepared or combine_create)
            opened.append(name)
            yield
            raise CutoverError(["stale reservation"])
        group._swap_steps = failed
        with self.assertRaises(CutoverError):
            group._switch_bindings()
        self.assertEqual(opened, ["a", "b"])
        self.assertEqual(group._binding_waits, {})

    def test_conflict_rechecks_both_uid_and_version(self):
        from k8ator.block_cutover import ApiStatusError
        for change in ("resourceVersion", "uid", "claimRef", "persistent", "forbidden"):
            api, group, _ = world("destination-released")
            writes = []
            original = api.replace
            def replace(path, body):
                writes.append(body["metadata"]["resourceVersion"])
                if len(writes) == 1 or change == "persistent":
                    pv = api.store[path]
                    if change == "claimRef":
                        pv["spec"]["claimRef"]["uid"] = "foreign"
                    else:
                        pv["metadata"][change] = "12"
                    raise ApiStatusError("PUT", path, 403 if change == "forbidden" else 409, "{}")
                return original(path, body)
            api.replace = replace
            with self.subTest(change=change):
                if change == "resourceVersion":
                    group.reserve("data")
                    self.assertEqual(writes, ["4", "12"])
                else:
                    with self.assertRaises(CutoverError):
                        group.reserve("data")
                    self.assertEqual(len(writes), 3 if change == "persistent" else 1)


class SwapReplayTests(unittest.TestCase):
    def test_concurrent_claim_metadata_edit_prevents_source_delete(self):
        api, group, _ = world("copied")
        member = group.journal["members"]["data"]
        member["sourceSnapshot"] = json.loads(json.dumps(member["sourceSnapshot"]))
        claim = api.store["/api/v1/namespaces/lab/persistentvolumeclaims/data"]
        claim["metadata"]["labels"]["org.example/owner"] = "new-team"
        with self.assertRaisesRegex(CutoverError, "source PVC labels"):
            group.swap_all()
        self.assertEqual(api.deletes(), [])

    def test_lost_annotation_prevents_staging_release(self):
        api, group, intent = world("rebuilt-created")
        intent["metadata"]["annotations"]["meta.helm.sh/release-name"] = "ledger"
        with self.assertRaisesRegex(CutoverError, "release-name"):
            group.swap_member("data")
        self.assertEqual(api.deletes(), [])

    def test_persisted_pv_label_and_claim_annotation_are_checked_before_restart(self):
        api, group, _ = world("copied")
        member = group.journal["members"]["data"]
        source = api.store["/api/v1/persistentvolumes/pv-src"]
        source["metadata"]["labels"] = {"billing.example/id": "17"}
        member["metadataDrivers"] = ["csi.trident.netapp.io"]
        member["pvMetadataDigest"] = pv_metadata_digest(source, member["metadataDrivers"])
        member["sourceSnapshot"]["metadata"]["annotations"]["org.example/job"] = "private-value"
        group.swap_all()
        self.assertTrue(group.restart_audit("data", member)["ok"])
        dest = api.store["/api/v1/persistentvolumes/pv-dest"]
        del dest["metadata"]["labels"]["billing.example/id"]
        self.assertFalse(group.restart_audit("data", member)["ok"])
        dest["metadata"]["labels"]["billing.example/id"] = "17"
        claim = api.store["/api/v1/namespaces/lab/persistentvolumeclaims/data"]
        del claim["metadata"]["annotations"]["org.example/job"]
        audit = group.restart_audit("data", member)
        self.assertFalse(audit["ok"])
        self.assertNotIn("private-value", str(audit))

    def test_copied_deletes_the_original_source_once(self):
        api, group, _intent = world("copied")
        group.swap_member("data")
        self.assertEqual(api.deletes("src-uid"), [("delete", "/api/v1/namespaces/lab/persistentvolumeclaims/data", "src-uid")])
        self.assertEqual(len(api.deletes("rebuilt-uid")), 0)
        self.assertEqual(group.journal["members"]["data"]["step"], "rebound")
        self.assertEqual(api.store["/api/v1/namespaces/lab/persistentvolumeclaims/data"]["metadata"]["uid"], "uid-data")

    def test_source_released_does_not_delete_again_before_create(self):
        api, group, _intent = world("source-released", rebuilt_present=False)
        group.swap_member("data")
        self.assertEqual(api.deletes("src-uid"), [])
        self.assertEqual(len(api.deletes("dest-uid")), 1)
        self.assertEqual(group.journal["members"]["data"]["step"], "rebound")
        self.assertTrue(any(item["action"] == "skip-delete" and item["role"] == "source" for item in group.journal["audit"]))

    def test_rebuilt_created_adopts_its_own_uid_and_does_not_delete_it(self):
        api, group, _intent = world("rebuilt-created")
        group.swap_member("data")
        self.assertEqual(api.deletes("rebuilt-uid"), [])
        self.assertEqual(api.deletes("src-uid"), [])
        self.assertEqual(len(api.deletes("dest-uid")), 1)
        self.assertEqual(api.store["/api/v1/namespaces/lab/persistentvolumeclaims/data"]["metadata"]["uid"], "rebuilt-uid")
        self.assertEqual(group.journal["members"]["data"]["step"], "rebound")
        self.assertTrue(any(item["reason"] == "rebuilt claim" for item in group.journal["audit"]))

    def test_destination_released_reserves_without_another_delete(self):
        api, group, _intent = world("destination-released")
        group.swap_member("data")
        self.assertEqual(api.deletes(), [])
        self.assertEqual(group.journal["members"]["data"]["step"], "rebound")
        ref = api.store["/api/v1/persistentvolumes/pv-dest"]["spec"]["claimRef"]
        self.assertEqual(ref["uid"], "rebuilt-uid")
        self.assertEqual(ref["name"], "data")

    def test_rebound_adopts_without_deletes(self):
        api, group, _intent = world("destination-released", claim_ref_uid="rebuilt-uid", claim_ref_name="data")
        group.journal["members"]["data"]["step"] = "rebound"
        group.swap_member("data")
        self.assertEqual(api.deletes(), [])
        self.assertFalse(any(item[0] == "replace" for item in api.writes))

    def test_foreign_claim_is_not_deleted(self):
        api, group, intent = world("rebuilt-created")
        foreign = json.loads(json.dumps(intent))
        foreign["metadata"]["uid"] = "foreign-uid"
        foreign["metadata"]["resourceVersion"] = "11"
        api.store["/api/v1/namespaces/lab/persistentvolumeclaims/data"] = foreign
        with self.assertRaises(CutoverError) as caught:
            group.swap_member("data")
        self.assertIn("different claim", str(caught.exception))
        self.assertEqual(api.deletes(), [])
        self.assertEqual(api.store["/api/v1/namespaces/lab/persistentvolumeclaims/data"]["metadata"]["uid"], "foreign-uid")

    def test_changed_destination_pv_uid_is_not_adopted(self):
        api, group, _intent = world("rebuilt-created", pv_uid="other-pv-uid")
        with self.assertRaises(CutoverError) as caught:
            group.swap_member("data")
        self.assertIn("UID changed", str(caught.exception))
        self.assertEqual(api.deletes(), [])

    def test_foreign_claimref_is_not_replaced(self):
        api, group, _intent = world("destination-released", claim_ref_uid="stranger", claim_ref_name="other")
        with self.assertRaises(CutoverError) as caught:
            group.reserve("data")
        self.assertIn("claimRef", str(caught.exception))
        self.assertFalse(any(item[0] == "replace" for item in api.writes))
        self.assertEqual(api.store["/api/v1/persistentvolumes/pv-dest"]["spec"]["claimRef"]["uid"], "stranger")

    def test_existing_rebuilt_reservation_is_kept(self):
        api, group, _intent = world("destination-released", claim_ref_uid="rebuilt-uid", claim_ref_name="data")
        group.reserve("data")
        self.assertFalse(any(item[0] == "replace" for item in api.writes))
        self.assertTrue(any(item["action"] == "reserve-kept" for item in group.journal["audit"]))

    def test_shape_mismatch_is_not_adopted(self):
        api, group, _intent = world("rebuilt-created")
        api.store["/api/v1/namespaces/lab/persistentvolumeclaims/data"]["spec"]["storageClassName"] = "other"
        with self.assertRaises(CutoverError) as caught:
            group.swap_member("data")
        self.assertIn("storageClassName", str(caught.exception))
        self.assertEqual(api.deletes(), [])

    def test_identify_adopts_only_when_destination_shape_matches(self):
        api, group, _intent = world("rebuilt-created")
        group.ensure_identified()
        self.assertEqual(api.deletes(), [])
        api.store["/api/v1/persistentvolumes/pv-dest"]["metadata"]["uid"] = "other-pv-uid"
        with self.assertRaises(CutoverError) as caught:
            group.ensure_identified()
        self.assertIn("UID changed", str(caught.exception))

    def test_lingering_claim_uid_is_not_reused(self):
        api, group, _intent = world("copied")
        path = "/api/v1/namespaces/lab/persistentvolumeclaims/data"
        original = json.loads(json.dumps(api.store[path]))
        real_delete = api.delete

        def linger(target, body):
            real_delete(target, body)
            if target == path:
                api.store[path] = json.loads(json.dumps(original))

        api.delete = linger
        group.adopt_wait = 0
        with self.assertRaises(CutoverError) as caught:
            group.delete_original("data", "source", "source-released")
        self.assertIn("still present", str(caught.exception))
        self.assertEqual(group.journal["members"]["data"]["step"], "copied")
        self.assertFalse(any(item[0] == "create" for item in api.writes))
        self.assertEqual(api.store[path]["metadata"]["uid"], "src-uid")

    def test_release_is_recorded_only_after_the_uid_disappears(self):
        api, group, _intent = world("copied")
        path = "/api/v1/namespaces/lab/persistentvolumeclaims/data"
        original = json.loads(json.dumps(api.store[path]))
        real_delete = api.delete

        def linger(target, body):
            real_delete(target, body)
            if target == path:
                api.store[path] = json.loads(json.dumps(original))

        api.delete = linger

        def gone(_seconds):
            api.store.pop(path, None)

        group.sleep = gone
        group.adopt_wait = 30
        group.delete_original("data", "source", "source-released")
        self.assertEqual(group.journal["members"]["data"]["step"], "source-released")
        self.assertIsNone(api.store.get(path))
        self.assertFalse(any(item[0] == "create" for item in api.writes))


if __name__ == "__main__":
    unittest.main()


class CrashAtEveryMutation(unittest.TestCase):
    """Replay from the last durable checkpoint, never a Python object's newer fields."""

    class PowerLoss(BaseException):
        pass

    def trial(self, halt=None):
        api, worker, _ = world("copied")
        persisted = json.dumps(worker.journal)
        operations = []
        def boundary(op):
            operations.append(op)
            if len(operations) == halt:
                raise self.PowerLoss()
        def save(state, **options):
            nonlocal persisted
            boundary("before journal "+state["members"]["data"]["step"])
            persisted = json.dumps(state)
            boundary("after journal "+state["members"]["data"]["step"])
            return state
        worker.save_journal=save
        def interrupted(fn, method):
            def request(path, body):
                boundary("before "+method+" "+path)
                result=fn(path,body)
                boundary("after "+method+" "+path)
                return result
            return request
        for verb in ("delete","create","replace"):
            setattr(api,verb,interrupted(getattr(api,verb),verb))
        try:
            worker.swap_member("data")
        except self.PowerLoss:
            worker=engine(api,json.loads(persisted))
            worker.swap_member("data")
        self.assertEqual(worker.journal["members"]["data"]["step"],"rebound")
        self.assertEqual([x[2] for x in api.deletes()],["src-uid","dest-uid"])
        self.assertEqual(sum(x[0]=="create" for x in api.writes),1)
        self.assertEqual(api.store["/api/v1/persistentvolumes/pv-dest"]["spec"]["claimRef"]["uid"],"uid-data")
        self.assertEqual(api.store["/api/v1/persistentvolumes/pv-src"]["spec"]["claimRef"]["uid"],"src-uid")
        before=list(api.writes)
        worker.swap_member("data")
        self.assertEqual(before,api.writes)
        return operations

    def test_recovery_before_and_after_every_api_and_journal_write(self):
        sequence=self.trial()
        self.assertGreaterEqual(len(sequence),16)
        for i,op in enumerate(sequence,1):
            with self.subTest(boundary=i,operation=op):
                self.trial(i)


class UnexpectedWriterTests(unittest.TestCase):
    def test_a_returning_writer_fences_each_binding_operation(self):
        from k8ator.group_cutover import workload_blockers
        for step in ("copied","source-released","rebuilt-created","destination-released"):
            for claim in ("data","data-nvme"):
                with self.subTest(step=step,claim=claim):
                    api,worker,_=world(step,rebuilt_present=step!="source-released")
                    pod={"kind":"Pod","metadata":{"name":"rogue","uid":"unrelated"},"spec":{
                        "volumes":[{"persistentVolumeClaim":{"claimName":claim}}]}}
                    def barrier(pod=pod,worker=worker):
                        errors=workload_blockers({"data","data-nvme"},[pod],worker.plan,"write")
                        if errors:raise CutoverError(errors)
                    worker.before_write=barrier
                    with self.assertRaisesRegex(CutoverError,"still consumes"):
                        worker.swap_member("data")
                    self.assertFalse(api.writes)

    def test_recreation_missing_creation_token_is_not_adopted(self):
        api,worker,_=world("source-released")
        m=worker.journal['members']['data']
        m["intent"]="create-rebuilt"
        m["rebuiltIntent"]["metadata"]["annotations"]["k8ator.example/handoff-creation-id"]="a"*32
        with self.assertRaisesRegex(CutoverError,"creation identity"):
            worker.swap_member("data")
        self.assertFalse(api.writes)
