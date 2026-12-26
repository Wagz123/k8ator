"""Restart waits for the live original-name binding. No cluster calls."""
import json
import unittest

from k8ator.block_cutover import CutoverError
from k8ator.group_cutover import GroupEngine


def claim(uid="rebuilt-uid", phase="Bound", volume="pv-dest", version="31", namespace="lab", deleting=False):
    metadata = {"name": "webdata", "namespace": namespace, "uid": uid, "resourceVersion": version}
    if deleting:
        metadata["deletionTimestamp"] = "2026-12-11T00:00:00Z"
    return {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": metadata,
        "spec": {"volumeName": volume, "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "64Mi"}}},
        "status": {"phase": phase},
    }


def volume(uid="pv-uid", claim_uid="rebuilt-uid", name="webdata", version="44", namespace="lab", phase="Bound", pv_name="pv-dest"):
    return {
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": pv_name, "uid": uid, "resourceVersion": version},
        "spec": {
            "persistentVolumeReclaimPolicy": "Retain",
            "claimRef": {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "namespace": namespace, "name": name, "uid": claim_uid},
        },
        "status": {"phase": phase},
    }


class Api:
    def __init__(self, journal, pvc, pv):
        self.journal = journal
        self.pvc = pvc
        self.pv = pv
        self.replicas = 0
        self.replaced = []

    def _config(self):
        return {
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "journal", "namespace": "lab", "uid": "cm-uid", "resourceVersion": "7"},
            "data": {"journal": json.dumps(self.journal)},
        }

    def get(self, path):
        if path.endswith("/persistentvolumeclaims/webdata"):
            return json.loads(json.dumps(self.pvc))
        if "/persistentvolumes/" in path:
            return json.loads(json.dumps(self.pv))
        if path.endswith("/scale"):
            return {"metadata": {"name": "web", "namespace": "lab", "uid": "dep-uid", "resourceVersion": "9"}, "spec": {"replicas": self.replicas}}
        if "/configmaps/" in path:
            return self._config()
        raise CutoverError(["HTTP 404 not found"])

    def replace(self, path, body):
        self.replaced.append(path)
        if path.endswith("/scale"):
            self.replicas = body["spec"]["replicas"]
            return body
        self.journal = json.loads(body["data"]["journal"])
        return self._config()

    def create(self, path, body):
        raise CutoverError(["unexpected create"])


def engine(api):
    plan = {
        "namespace": "lab", "runId": "restart1", "fidelity": "posix", "quiesce": "selected",
        "scale": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}],
        "members": [{
            "sourceClaim": "webdata", "destinationClaim": "webdata-next",
            "targetStorageClass": "example-storage-nfs", "volumeMode": "Filesystem",
        }],
    }
    return GroupEngine(api, plan, "writer-1", sleep=lambda _seconds: None, now=lambda: 0)


def ready_journal():
    return {
        "generation": 4, "phase": "complete", "writerPodUid": "writer-1",
        "destinationWritten": True, "reopenAuthorized": False,
        "members": {"webdata": {
            "sourceClaim": "webdata", "destinationClaim": "webdata-next", "step": "rebound",
            "rebuiltUid": "rebuilt-uid", "destinationPv": "pv-dest", "destinationPvUid": "pv-uid",
        }},
        "scale": {"apps/v1/Deployment/web": {
            "apiVersion": "apps/v1", "kind": "Deployment", "name": "web",
            "uid": "dep-uid", "replicas": 1, "restored": False,
        }},
    }


class RestartGuardTests(unittest.TestCase):
    def test_staged_restore_waits_for_the_current_independent_reader(self):
        for receipt in ({}, {"matched": False}, {"matched": True, "seq": 1, "client": "old", "metadata": "complete"}):
            with self.subTest(receipt=receipt):
                journal = ready_journal()
                journal.update(stagePass="final-quiesced", freshVerifier={"seq": 2, "podUid": "reader", "jobUid": "job"}, freshClient=receipt)
                api = Api(journal, claim(), volume())
                with self.assertRaisesRegex(CutoverError, "independent read"):
                    engine(api).restore()
                self.assertFalse(api.journal["reopenAuthorized"])
                self.assertEqual(api.replicas, 0)

    def test_timestamp_aware_handoff_refuses_an_older_incomplete_reader_receipt(self):
        journal = ready_journal()
        journal["members"]["webdata"].update(mtimeDigest="a" * 64, digestFormat="k8ator.fresh-read.v2")
        journal["freshVerifier"] = {"seq": 2, "podUid": "reader", "jobUid": "job"}
        journal["freshClient"] = {"seq": 2, "client": "reader", "jobUid": "job", "matched": True, "metadata": "complete"}
        api = Api(journal, claim(), volume())
        with self.assertRaisesRegex(CutoverError, "modification times"):
            engine(api).restore()
        self.assertEqual(api.replicas, 0)
        api.journal["freshClient"]["modificationTimes"] = {"webdata": "a" * 64}
        with self.assertRaisesRegex(CutoverError, "independent read"):
            engine(api).restore()
        self.assertEqual(api.replicas, 0)
        api.journal.update(runId="restart1", freshSeq=2)
        api.journal["members"]["webdata"]["digest"] = "c" * 64
        pins = {"webdata": dict(claimUid="rebuilt-uid", pvUid="pv-uid", pv="pv-dest")}
        api.journal["freshVerifier"].update(runId="restart1", generation=3, members=pins)
        api.journal["freshClient"].update(generation=3, claims={"webdata": "c" * 64})
        self.assertEqual(engine(api).restore()["action"], "restored")

    def test_bound_original_name_restarts_and_records_the_read_versions(self):
        api = Api(ready_journal(), claim(), volume())
        result = engine(api).restore()
        self.assertEqual(result["action"], "restored")
        self.assertEqual(api.replicas, 1)
        audit = api.journal["audit"][-1]
        self.assertTrue(audit["ok"])
        binding = audit["bindings"][0]
        self.assertEqual(binding["claimUid"], "rebuilt-uid")
        self.assertEqual(binding["claimRefUid"], "rebuilt-uid")
        self.assertEqual(binding["claimResourceVersion"], "31")
        self.assertEqual(binding["pvResourceVersion"], "44")
        self.assertTrue(api.journal["scale"]["apps/v1/Deployment/web"]["restored"])

    def test_claimref_conflict_does_not_scale(self):
        api = Api(ready_journal(), claim(), volume(claim_uid="other-uid"))
        with self.assertRaises(CutoverError) as caught:
            engine(api).restore()
        self.assertIn("claimRef", str(caught.exception))
        self.assertEqual(api.replicas, 0)
        self.assertFalse(api.journal["audit"][-1]["ok"])
        self.assertFalse(api.journal["reopenAuthorized"])
        self.assertFalse(any(path.endswith("/scale") for path in api.replaced))

    def test_namespace_phase_and_termination_block_restart(self):
        cases = [
            claim(namespace="other"),
            claim(deleting=True),
            volume(namespace="other"),
            volume(phase="Released"),
        ]
        for index, obj in enumerate(cases):
            pvc, pv = (obj, volume()) if obj["kind"] == "PersistentVolumeClaim" else (claim(), obj)
            api = Api(ready_journal(), pvc, pv)
            with self.assertRaises(CutoverError):
                engine(api).restore()
            self.assertEqual(api.replicas, 0, index)
            self.assertFalse(api.journal["audit"][-1]["ok"])
            self.assertFalse(any(path.endswith("/scale") for path in api.replaced))

    def test_member_set_must_match_the_plan(self):
        journal = ready_journal()
        journal["members"] = {}
        api = Api(journal, claim(), volume())
        with self.assertRaises(CutoverError) as caught:
            engine(api).restore()
        self.assertIn("do not match the plan", str(caught.exception))
        self.assertEqual(api.replicas, 0)
        journal = ready_journal()
        journal["members"]["extra"] = dict(journal["members"]["webdata"])
        api = Api(journal, claim(), volume())
        with self.assertRaises(CutoverError):
            engine(api).restore()
        self.assertEqual(api.replicas, 0)

    def test_restore_takeover_allows_an_already_reopened_volume_attachment(self):
        journal = ready_journal()
        journal.update(reopenAuthorized=True, writerPodUid="old-restore")
        api = Api(journal, claim(), volume())
        worker = engine(api)
        worker.find_pod = lambda uid: {"status": {"phase": "Succeeded"}}
        worker.copy_helpers_stopped = lambda: True
        worker.attachments_present = lambda: True
        worker.adopt_writer(restoring=True)
        self.assertEqual(api.journal["writerPodUid"], worker.writer_uid)

    def test_scale_subresource_omits_zero(self):
        api = Api(ready_journal(), claim(), volume())
        original = api.get
        def read(path):
            obj = original(path)
            if path.endswith("/scale") and api.replicas == 0:
                obj.update(kind="Scale", apiVersion="autoscaling/v1", spec={})
            return obj
        api.get = read
        engine(api).restore()
        self.assertEqual(api.replicas, 1)

    def test_restored_counts_do_not_override_a_new_operator_scale(self):
        api = Api(ready_journal(), claim(), volume())
        api.replicas = 3
        with self.assertRaisesRegex(CutoverError, "replica count changed"):
            engine(api).restore()
        self.assertEqual(api.replicas, 3)
        self.assertFalse(any(path.endswith("/scale") for path in api.replaced))

    def test_readiness_requires_current_revision_and_is_durable(self):
        from unittest.mock import patch
        from k8ator.progress import group_status
        api = Api(ready_journal(), claim(), volume())
        worker = engine(api)
        current = {"metadata":{"uid":"dep-uid","resourceVersion":"8","generation":4},
                   "spec":{"replicas":1},"status":{"readyReplicas":1,"updatedReplicas":1,
                   "availableReplicas":1,"observedGeneration":4}}
        stale = {**current,"status":{**current["status"],"observedGeneration":3}}
        with patch.object(worker, "workload", side_effect=[stale, current]) as lookup:
            result = worker.restore()
        self.assertEqual(lookup.call_count, 2)
        observations = result["controllerReadiness"]["controllers"]
        self.assertEqual(observations["apps/v1/Deployment/web"]["state"], "ready")
        self.assertEqual(group_status(api.journal)["parents"][0]["readiness"]["ready"], 1)
        changed = {**current,"metadata":{**current["metadata"],"uid":"another"}}
        with patch.object(worker, "workload", return_value=changed):
            again = worker.restore()
        self.assertEqual(again["action"], "already-restored")
        self.assertEqual(again["controllerReadiness"]["controllers"]["apps/v1/Deployment/web"]["state"], "identity-changed")

    def test_already_restored_does_not_scale_again(self):
        journal = ready_journal()
        journal["scale"]["apps/v1/Deployment/web"]["restored"] = True
        journal["reopenAuthorized"] = True
        api = Api(journal, claim(), volume())
        result = engine(api).restore()
        self.assertEqual(result["action"], "already-restored")
        self.assertEqual(api.replicas, 0)
        self.assertFalse(any(path.endswith("/scale") for path in api.replaced))

    def test_ordinary_rollback_refuses_running_helper(self):
        j = ready_journal()
        j.update(phase="copying", destinationWritten=False)
        j["members"]["webdata"].update(helperToken="issued", intent="copy", step="copying")
        api = Api(j, claim(), volume())
        worker = engine(api)
        worker.pod = lambda name: {"status": {"phase": "Running"}}
        with self.assertRaisesRegex(CutoverError, "Copy workers"):
            worker.rollback()
        self.assertEqual(api.replicas, 0)

    def test_pre_handoff_abort_reopens_the_original_binding(self):
        journal = ready_journal()
        journal["phase"] = "identified"
        journal["destinationWritten"] = False
        journal["reopenAuthorized"] = False
        member = journal["members"]["webdata"]
        member.update({"sourceUid": "rebuilt-uid", "sourcePv": "pv-dest", "sourcePvUid": "pv-uid", "rebuiltUid": ""})
        api = Api(journal, claim(), volume())
        result = engine(api).rollback()
        self.assertEqual(result["action"], "aborted")
        self.assertEqual(api.replicas, 1)
        self.assertFalse(api.journal["reopenAuthorized"])
        self.assertTrue(api.journal["audit"][-1]["ok"])

    def test_abort_requires_original_identities_and_a_versioned_scale(self):
        for field in ("sourceUid", "sourcePvUid", "sourcePv", "uid", "resourceVersion", "deleting"):
            with self.subTest(field=field):
                j = ready_journal()
                j.update(phase="identified", destinationWritten=False)
                m = j["members"]["webdata"]
                m.update(sourceUid="rebuilt-uid", sourcePv="pv-dest", sourcePvUid="pv-uid", rebuiltUid="")
                if field.startswith("source"):
                    del m[field]
                api = Api(j, claim(), volume())
                original = api.get

                def read(path):
                    obj = original(path)
                    if path.endswith("/scale"):
                        if field == "deleting":
                            obj["metadata"]["deletionTimestamp"] = "2026-12-20T00:00:00Z"
                        else:
                            obj["metadata"].pop(field, None)
                    return obj
                api.get = read
                with self.assertRaises(CutoverError):
                    engine(api).rollback()
                self.assertEqual(api.replicas, 0)
                self.assertFalse(any(path.endswith("/scale") for path in api.replaced))

    def test_abort_after_destination_write_does_not_scale(self):
        journal = ready_journal()
        journal["phase"] = "copying"
        journal["destinationWritten"] = True
        api = Api(journal, claim(), volume())
        with self.assertRaises(CutoverError) as caught:
            engine(api).rollback()
        self.assertIn("destination write", str(caught.exception))
        self.assertEqual(api.replicas, 0)
        self.assertFalse(any(path.endswith("/scale") for path in api.replaced))


if __name__ == "__main__":
    unittest.main()
