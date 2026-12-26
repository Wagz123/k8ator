"""User dotfiles, including .k8ator, stay data. Control state stays outside the volume."""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from k8ator.group_cutover import (
    compare_mounted_trees, helper_pod, initial_owned_copy, owned_identity, remove_temporary_marker,
    render_bundle, sync_owned_tree,
)


def _mountinfo(source, dest):
    return "\n".join([
        f"10 1 98:1 /export/src {source} rw - ext4 /dev/loop20 rw",
        f"11 1 98:2 /export/dst {dest} rw - ext4 /dev/loop21 rw",
    ])


def _identity():
    return owned_identity("lab", "dot1", "src-uid", "src-pv", "dst-uid", "dst-pv", "cluster-uid", "ns-uid")


class CustomerTreeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "source"
        self.dest = self.root / "dest"
        self.state = self.root / "state"
        self.source.mkdir()
        self.dest.mkdir()
        os.mkdir(self.state, 0o700)
        (self.source / ".k8ator").mkdir()
        (self.source / ".k8ator" / "keep").write_bytes(b"user-keep")
        (self.source / ".hidden").write_bytes(b"dot")
        (self.source / "empty").mkdir()
        (self.source / "sub").mkdir()
        (self.source / "sub" / ".dot").write_bytes(b"nested")
        (self.source / "plain.txt").write_bytes(b"plain")
        self.identity = _identity()

    def test_reader_sees_every_dotfile_and_state_stays_off_the_volume(self):
        report = initial_owned_copy(self.source, self.dest, "posix", self.identity, self.state, _mountinfo(self.source, self.dest))
        delta = compare_mounted_trees(self.source, self.dest)
        self.assertTrue(report["exactFullTree"])
        self.assertTrue(delta["exactFullTree"])
        self.assertEqual(delta["onlySource"], [])
        self.assertEqual(delta["onlyDestination"], [])
        self.assertEqual(delta["changed"], [])
        paths = []
        for base, _, names in os.walk(self.dest):
            for name in names:
                paths.append(str((Path(base) / name).relative_to(self.dest)))
            if Path(base) != self.dest and not names and not os.listdir(base):
                paths.append(str(Path(base).relative_to(self.dest)))
        self.assertIn(".k8ator/keep", paths)
        self.assertIn(".hidden", paths)
        self.assertIn("sub/.dot", paths)
        self.assertIn("plain.txt", paths)
        self.assertIn("empty", paths)
        self.assertEqual((self.dest / ".k8ator" / "keep").read_bytes(), b"user-keep")
        self.assertFalse((self.dest / ".k8ator" / "binding.json").exists())
        self.assertTrue((self.state / "binding.json").is_file())
        self.assertTrue((self.state / "initial.json").is_file())
        self.assertFalse((self.state / "receipt.json").exists())

    def test_user_k8ator_files_are_not_deleted(self):
        initial_owned_copy(self.source, self.dest, "posix", self.identity, self.state, _mountinfo(self.source, self.dest))
        (self.source / ".k8ator" / "keep").unlink()
        report = sync_owned_tree(self.source, self.dest, "posix", self.identity, self.state)
        self.assertEqual((self.dest / ".k8ator" / "keep").read_bytes(), b"user-keep")
        self.assertFalse(report["exactFullTree"])
        self.assertIn(".k8ator/keep", report["treeDelta"]["onlyDestination"])

    def test_state_inside_a_customer_volume_is_refused(self):
        nested = self.dest / "control"
        os.mkdir(nested, 0o700)
        with self.assertRaises(ValueError):
            initial_owned_copy(self.source, self.dest, "posix", self.identity, nested)
        self.assertFalse((self.dest / "plain.txt").exists())

    def test_marker_removal_requires_proof_and_never_touches_user_k8ator(self):
        marker = self.root / "scratch-marker"
        marker.write_bytes(b"run-marker")
        digest = hashlib.sha256(b"run-marker").hexdigest()
        record = {"verifiedTree": "abc", "temporaryMarker": {"path": str(marker), "sha256": digest}}
        with self.assertRaises(ValueError):
            remove_temporary_marker(marker, record, {"verified": False, "sha256": "abc"})
        self.assertTrue(marker.exists())
        user = self.source / ".k8ator" / "keep"
        with self.assertRaises(ValueError):
            remove_temporary_marker(user, {"verifiedTree": "abc", "temporaryMarker": {"path": str(user), "sha256": hashlib.sha256(b"user-keep").hexdigest()}}, {"verified": True, "sha256": "abc"})
        self.assertEqual(user.read_bytes(), b"user-keep")
        remove_temporary_marker(marker, record, {"verified": True, "sha256": "abc"})
        self.assertFalse(marker.exists())

    def test_populated_destination_is_refused_without_dumping_it(self):
        for i in range(40):
            (self.dest / f"n{i:02d}").write_bytes(b"already")
        with self.assertRaises(ValueError) as caught:
            initial_owned_copy(self.source, self.dest, "posix", self.identity, self.state, _mountinfo(self.source, self.dest))
        self.assertIn("not an empty target volume", str(caught.exception))
        self.assertFalse((self.state / "preexisting.json").exists())
        self.assertFalse((self.dest / "plain.txt").exists())

        plan = {"image": "k8ator:test", "fidelity": "posix", "stateClaim": "run-state"}
        pod = helper_pod("lab", "run1", {"sourceClaim": "src", "destinationClaim": "dst"}, plan, "t" * 8)
        text = __import__("json").dumps(pod)
        self.assertNotIn("fsGroup", text)
        self.assertNotIn("seLinuxChangePolicy", text)
        self.assertNotIn("seLinuxOptions", text)
        mounts = pod["spec"]["containers"][0]["volumeMounts"]
        self.assertEqual([item["mountPath"] for item in mounts], ["/src", "/dst", "/run-state"])
        init_mounts = pod["spec"]["initContainers"][0]["volumeMounts"]
        self.assertEqual(init_mounts, [{"name": "run-state", "mountPath": "/run-state"}])
        bundle = render_bundle({
            "namespace": "lab", "runId": "dot1", "fidelity": "posix", "quiesce": "manual",
            "members": [{"sourceClaim": "src", "destinationClaim": "dst", "targetStorageClass": "basic"}],
        })
        self.assertFalse(any(item["kind"] == "PersistentVolumeClaim" for item in bundle))
        stored = __import__("json").loads(next(item for item in bundle if item["kind"] == "ConfigMap")["data"]["plan.json"])
        self.assertTrue(stored["stateClaim"])
        self.assertNotEqual(stored["stateClaim"], "src")
        self.assertEqual(bundle[-1]["kind"], "Job")


    def test_scan_budget_reaches_the_owned_volume_and_helper(self):
        from k8ator.group_cutover import normalize_plan, run_state_claim
        from k8ator.block_cutover import CutoverError
        p={"namespace":"lab","runId":"budget","fidelity":"posix","quiesce":"manual","stateClaim":"run-state",
           "members":[{"sourceClaim":"src","destinationClaim":"dst","targetStorageClass":"basic"}],"scanScratchBytes":512*1024**2}
        plan=normalize_plan(p)
        self.assertEqual(run_state_claim(plan,"run-state")["spec"]["resources"]["requests"]["storage"], str(2*1024**3))
        helper=helper_pod("lab","budget",plan["members"][0],plan,"t"*8)
        env={v["name"]:v["value"] for v in helper["spec"]["containers"][0]["env"]}
        self.assertEqual(env["K8ATOR_SCAN_SCRATCH_BYTES"],str(plan["scanScratchBytes"]))
        for bad in (True,-1,2**63):
            with self.assertRaises(CutoverError):
                normalize_plan({**p,"scanScratchBytes":bad})

    def test_run_state_wait_uses_storage_binding_mode(self):
        from copy import deepcopy
        from unittest.mock import Mock
        from k8ator.group_cutover import GroupEngine
        from k8ator.block_cutover import ApiStatusError, CutoverError, STARTUP_SECONDS
        plan = dict(namespace="lab", runId="dot1", fidelity="posix", quiesce="manual",
                    stateClaim="scratch", stateStorageClass="temp", members=[
                        dict(sourceClaim="src", destinationClaim="dst", targetStorageClass="other")])
        rules = next(obj["rules"] for obj in render_bundle(plan) if obj["kind"] == "ClusterRole")
        self.assertEqual([r for r in rules if "storageclasses" in r["resources"]],
                         [dict(apiGroups=["storage.k8s.io"], resources=["storageclasses"], verbs=["get"],
                               resourceNames=["temp"])])
        for case in ("immediate", "already-bound", "delayed", "forbidden", "timeout", "lost",
                     "replaced", "token", "class", "deleting", "disappeared"):
            with self.subTest(case=case):
                api = Mock()
                clock = [0.]
                engine = GroupEngine(api, plan, "writer", now=lambda: clock[0],
                                     sleep=lambda delay: clock.__setitem__(0, clock[0]+delay))
                engine.journal = dict(stateClaimIdentity=dict(uid="original", token="key", name="scratch"))
                pending = dict(metadata=dict(uid="original", annotations={"k8ator.example/state-token":"key"}),
                               spec=dict(storageClassName="temp"), status=dict(phase="Pending"))
                bound = deepcopy(pending)
                bound["status"]["phase"] = "Bound"
                bound["spec"]["volumeName"] = "allocated"
                if case == "lost": bound["status"]["phase"] = "Lost"
                if case == "replaced": bound["metadata"]["uid"] = "other"
                if case == "token": bound["metadata"]["annotations"].clear()
                if case == "class": bound["spec"]["storageClassName"] = "other"
                if case == "deleting": bound["metadata"]["deletionTimestamp"] = "now"
                if case == "disappeared": bound = None
                def get(path):
                    if path == "/apis/storage.k8s.io/v1/storageclasses/temp":
                        if case == "forbidden":
                            raise ApiStatusError("GET", path, 403, "denied")
                        return dict(volumeBindingMode="WaitForFirstConsumer" if case == "delayed" else "Immediate")
                    self.assertEqual(path, "/api/v1/namespaces/lab/persistentvolumeclaims/scratch")
                    return bound if case == "already-bound" or clock[0] and case != "timeout" else pending
                api.get.side_effect = get
                if case in ("immediate", "already-bound", "delayed", "forbidden"):
                    engine.ensure_run_state()
                    self.assertEqual(clock[0] > 0, case == "immediate")
                    self.assertEqual(api.get.call_count, 3 if case == "immediate" else 1 if case == "already-bound" else 2)
                else:
                    with self.assertRaises(CutoverError):
                        engine.ensure_run_state()
                    if case == "timeout":
                        self.assertEqual(clock[0], STARTUP_SECONDS)
                api.create.assert_not_called()
                api.patch.assert_not_called()

    def test_controller_creates_the_run_state_claim_without_a_web_bundle_object(self):
        from k8ator.block_cutover import CutoverError
        from k8ator.group_cutover import GroupEngine

        class Api:
            def __init__(self):
                self.created = []

            def get(self, path):
                raise CutoverError(["HTTP 404"])

            def create(self, path, body):
                self.created.append(body)
                body["metadata"]["uid"] = "new-state-uid"
                return body

        api = Api()
        plan = {
            "namespace": "lab", "runId": "dot1", "fidelity": "posix", "quiesce": "manual",
            "stateClaim": "run-state",
            "members": [{"sourceClaim": "src", "destinationClaim": "dst", "targetStorageClass": "basic"}],
        }
        engine = GroupEngine(api, plan, "writer")
        engine.journal = {}
        engine.save_journal = lambda journal: journal
        engine.ensure_run_state()
        self.assertEqual(engine.journal["stateClaimIdentity"]["uid"], "new-state-uid")
        api.get = lambda path: {"metadata": {"uid": "foreign"}}
        with self.assertRaisesRegex(CutoverError, "different PVC"):
            engine.ensure_run_state()
        self.assertEqual(api.created[0]["metadata"]["name"], "run-state")
        self.assertEqual(api.created[0]["metadata"]["labels"]["app.kubernetes.io/name"], "k8ator-run-state")
        self.assertNotIn("src", [item["metadata"]["name"] for item in api.created])


if __name__ == "__main__":
    unittest.main()
