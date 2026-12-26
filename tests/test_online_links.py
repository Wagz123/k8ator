"""Online clone ownership and mounted POSIX topology regression cases."""
from copy import deepcopy
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from k8ator import clone_seed as seeds, group_cutover as group, inventory, link_stage
from k8ator.block_cutover import CutoverError


class OnlineMountTests(unittest.TestCase):
    def test_rwop_requires_approved_seed_even_when_idle(self):
        claim = {"accessModes":["ReadWriteOncePod"]}
        for supported in (False, True):
            plan = group.warm_access_plan(claim, claim, snapshot_supported=supported,
                consumers=[], source_capacity=1, dest_capacity=1, final_source_capacity=1, final_dest_capacity=1)
            self.assertEqual(plan["route"], "snapshot-clone" if supported else "downtime")

    def test_rwop_cannot_change_modes_or_use_local_pvs(self):
        from k8ator.static_volume import pair_problems
        claim = {"spec":{"accessModes":["ReadWriteOncePod"]}}
        pv = {"metadata":{"name":"src"}, "spec":{"csi":{"driver":"example.csi","volumeHandle":"h","fsType":"ext4"},
              "accessModes":["ReadWriteOncePod"]}}
        target = deepcopy(pv)
        target["spec"]["csi"]["volumeHandle"] = "other"
        target["metadata"]["name"] = "dst"
        def problems():
            return str(pair_problems(pv,target,claim,claim,"posix"))
        self.assertNotIn("RWOP", problems())
        target["spec"]["accessModes"] = ["ReadWriteOnce"]
        self.assertIn("RWOP", problems())
        target["spec"]["accessModes"] = ["ReadWriteOncePod"]
        target["spec"].pop("csi")
        target["spec"]["local"] = {"path":"/vol/app"}
        self.assertIn("RWOP", problems())

    def test_separate_mount_is_independent_of_driver(self):
        spec = dict(csi=dict(driver="csi.trident.netapp.io", volumeAttributes={"protocol": "block"}))
        self.assertTrue(inventory._volume_source(spec)["separateOnlineMount"])
        self.assertFalse(inventory.separate_online_mount(dict(spec, volumeMode="Block")))
        self.assertTrue(inventory.separate_online_mount(dict(csi=dict(driver="other", fsType="ext4"))))
        self.assertTrue(inventory.separate_online_mount(dict(csi=dict(spec["csi"],driver="other"))))
        for field in (dict(volumeAttributes={"protocol": "file"}), dict(volumeAttributes=None)):
            self.assertFalse(inventory.separate_online_mount(dict(csi=dict(spec["csi"], **field))))

    def test_published_claims_excludes_terminal_pods_and_readonly_publications(self):
        def pod(name, phase, ro=False):
            return dict(status=dict(phase=phase), spec=dict(volumes=[
                {"persistentVolumeClaim": {"claimName": name, "readOnly": ro}}, {"emptyDir": {}}]))
        self.assertEqual(inventory.published_claims([
            pod("old", "Succeeded"), pod("bad", "Failed"), pod("queued", "Pending"),
            pod("reader", "Running", True), pod("writer", "Running")]), {"writer", "queued"})


    def test_online_cancellation_only_exempts_running_source_during_adoption(self):
        engine = object.__new__(group.GroupEngine)
        engine.plan = dict(fidelity="posix", warm=True, members=[dict(destinationPv="stage")])
        member = dict(step="copying", intent="copy", sourceUid="a", sourcePvUid="s",
                      destinationUid="b", destinationPvUid="t", destinationPv="stage")
        engine.journal = dict(members={"claim": member}, phase="copy-blocked", fidelity="posix",
                              quiesce="selected", scale={})
        seen = []
        engine.copy_helpers_stopped = lambda: True
        engine.adopt_writer = lambda: seen.append(getattr(engine, "_attachment_scope", None))
        engine._adopt_for_cancel()
        self.assertIsNone(engine._attachment_scope)
        for field, value in [("finalRequested", True), ("scale", {"app": {}}), ("phase", "complete")]:
            with patch.dict(engine.journal, {field:value}):
                engine._adopt_for_cancel()
        self.assertEqual(seen, [{"stage"}, None, None, None])
        engine.copy_helpers_stopped = lambda: False
        with self.assertRaises(CutoverError):
            engine._adopt_for_cancel()
        engine.copy_helpers_stopped = lambda: True
        with patch.dict(member, {"destinationPv":"other"}), self.assertRaises(CutoverError):
            engine._adopt_for_cancel()
        with patch.object(engine, "adopt_writer", side_effect=RuntimeError), self.assertRaises(RuntimeError):
            engine._adopt_for_cancel()
        self.assertIsNone(engine._attachment_scope)


class CloneTests(unittest.TestCase):
    def setUp(self):
        self.member = dict(sourceClaim="source", destinationClaim="target", sourcePv="pvc-source",
                           destinationPv="pvc-target", volumeMode="Filesystem", targetStorageClass="fast",
                           expected={side: dict(claimUid=side, pvUid=side + "-pv")
                                     for side in ("source", "destination")})
        self.plan = dict(namespace="app", runId="one", warm=True, cloneSeed=True, linkAware=True, cloneDriver="example.csi",
                         members=[self.member], fidelity="posix", quiesce="manual")
        self.name = seeds.name_for(self.plan, "source")
        self.spec = dict(accessModes=["ReadWriteOnce"], storageClassName="slow", volumeMode="Filesystem",
                         resources={"requests": {"storage": "512Mi"}}, dataSource=seeds.reference("source"))
        self.want = dict(metadata=dict(name=self.name, namespace="app"), spec=self.spec)
        self.record = dict(token="mine", uid="seed", pvUid="pv")
        self.claim = dict(metadata=dict(name=self.name, namespace="app", uid="seed", annotations={seeds.TOKEN: "mine"}),
                          spec=dict(self.spec, dataSourceRef=seeds.reference("source"), volumeName="pvc-seed"),
                          status=dict(phase="Bound"))
        self.pv = dict(metadata=dict(name="pvc-seed", uid="pv", annotations={"pv.kubernetes.io/provisioned-by": "example.csi"}),
                       spec=dict(claimRef=dict(namespace="app", name=self.name, uid="seed"), storageClassName="slow",
                                 persistentVolumeReclaimPolicy="Delete", capacity={"storage": "512Mi"},
                                 csi=dict(volumeHandle="pvc-seed", driver="example.csi", fsType="ext4")), status=dict(phase="Bound"))
        def get_pv(name):
            if name == self.pv["metadata"]["name"]:
                return self.pv
            return dict(spec=dict(csi=dict(driver="example.csi", fsType="ext4", volumeHandle=name)))
        self.engine = SimpleNamespace(plan=self.plan, namespace="app", journal={}, pv=get_pv)

    def test_replaced_claim_origin_volume_and_retained_pv_are_rejected(self):
        def verify():
            return seeds.verify(self.engine, self.member, self.claim, self.want, self.record)
        self.assertEqual(verify()["pvUid"], "pv")
        for target, key, value in [(self.pv["metadata"], "uid", "other"), (self.claim["metadata"], "uid", "other"),
                                   (self.pv["spec"]["csi"], "volumeHandle", "pvc-source"),
                                   (self.claim["metadata"]["annotations"], seeds.TOKEN, "stolen"),
                                   (self.claim["spec"], "dataSourceRef", seeds.reference("other")),
                                   (self.pv["spec"], "persistentVolumeReclaimPolicy", "Retain")]:
            with self.subTest(key=key), patch.dict(target, {key: value}), self.assertRaises(CutoverError):
                verify()

    def test_foreign_name_refused_before_manager_hold(self):
        self.engine.pvc = lambda name: self.claim
        self.engine.journal = {}
        with self.assertRaises(CutoverError):
            seeds.preflight(self.engine)
        self.engine.journal["onlineSeeds"] = {"source": self.record}
        seeds.preflight(self.engine)
        self.claim["metadata"]["uid"] = "replaced"
        with self.assertRaises(CutoverError):
            seeds.preflight(self.engine)

    def test_previously_migrated_source_can_seed_the_next_run(self):
        self.claim["metadata"]["uid"] = "new-claim"
        self.pv["spec"]["claimRef"]["uid"] = "new-claim"
        self.assertEqual(seeds.source_profile(self.claim, self.pv, "example.csi"), "slow")
        with self.assertRaises(CutoverError):
            seeds.verify(self.engine, self.member, self.claim, self.want, self.record)

    def test_custom_names_and_opaque_handles_are_pinned(self):
        self.pv["metadata"]["name"] = self.claim["spec"]["volumeName"] = "regional-copy"
        self.pv["spec"]["csi"]["volumeHandle"] = "region/437"
        record = seeds.verify(self.engine, self.member, self.claim, self.want, self.record)
        self.pv["spec"]["csi"]["volumeHandle"] = "region/438"
        with self.assertRaises(CutoverError):
            seeds.verify(self.engine, self.member, self.claim, self.want, dict(self.record, **record))
        self.plan.pop("cloneDriver")
        with self.assertRaises(CutoverError):
            group.normalize_plan(self.plan)

    def test_staging_access_uses_generated_state_claim(self):
        import json
        plan = dict(self.plan)
        plan.pop("stateClaim", None)
        docs = group.render_bundle(plan)
        role, = [d for d in docs if d["kind"] == "ClusterRole"]
        node, = [r for r in role["rules"] if r["resources"] == ["nodes"]]
        self.assertEqual(node["verbs"], ["get"])
        cm, = [d for d in docs if d["kind"] == "ConfigMap"]
        self.assertTrue(json.loads(cm["data"]["plan.json"])["stateClaim"])
        self.assertNotIn("stateClaim", plan)

    def test_only_online_passes_mount_clone(self):
        plan = group.normalize_plan(self.plan)
        for stage in ("initial", "warm", "final-quiesced"):
            m = dict(self.member, copyPass=stage)
            spec = group.helper_pod("app", "one", m, plan, "token")["spec"]
            mount = spec["volumes"][0]["persistentVolumeClaim"]
            self.assertEqual(mount, dict(readOnly=True, claimName="source" if stage == "final-quiesced" else self.name))
            self.assertIn("--link-aware", spec["containers"][0]["command"])
        with self.assertRaises(CutoverError):
            group.normalize_plan(dict(self.plan, warm=False))
        no_ids = deepcopy(self.plan)
        del no_ids["members"][0]["expected"]
        with self.assertRaises(CutoverError):
            group.normalize_plan(no_ids)

    def test_preview_separates_controller_and_business_keys_without_values(self):
        claim = dict(labels=[("app.kubernetes.io/name", "private")],
                     annotations=[("volume.kubernetes.io/selected-node", "node"),
                                  ("billing/project", "secret"), ("trident.netapp.io/driver", "private")],
                     pvMetadataKeys=dict(labels=["billing/owner"], controls=["openebs.io/cas-type"]))
        result = inventory.metadata_preview(claim, "csi.trident.netapp.io")
        self.assertEqual(result["finalClaim"]["labels"], ["app.kubernetes.io/name"])
        self.assertEqual(result["finalClaim"]["annotations"], ["billing/project"])
        self.assertEqual(result["targetVolume"]["labels"], ["billing/owner"])
        self.assertEqual(result["targetVolume"]["controls"], ["openebs.io/cas-type"])
        self.assertNotIn("private", str(result))
        self.assertNotIn("secret", str(result))

    def test_csi_topology_requires_a_standard_hostname(self):
        from k8ator.static_volume import required_hostname, topology_reasons
        key = "topology.hostpath.csi/node"
        spec = self.pv["spec"]
        expr = dict(key=key, operator="In", values=["one"])
        spec["nodeAffinity"] = dict(required=dict(nodeSelectorTerms=[dict(matchExpressions=[expr])]))
        self.assertIsNone(required_hostname(self.pv)[0])
        spec["csi"]["driver"] = "another.example.org"
        self.assertIsNone(required_hostname(self.pv)[0])
        expr["key"] = "kubernetes.io/hostname"
        self.assertEqual(required_hostname(self.pv), ("one", None))
        other = deepcopy(self.pv)
        expr["values"] = ["two"]
        self.assertTrue(topology_reasons(other, self.pv))
        expr["values"].append("one")
        self.assertIsNone(required_hostname(self.pv)[0])

    def test_pending_clones_and_unsafe_recreation(self):
        self.assertFalse(inventory.pending_clones([self.claim]))
        self.assertEqual(inventory.pending_clones([dict(self.claim, status=dict(phase="Pending"))]), {"source"})
        self.assertFalse(inventory.replacement_risk(dict(finalizers=[inventory.CLONING_FINALIZER])))
        self.assertTrue(inventory.replacement_risk(dict(finalizers=["vendor/custom"])))
        for key in ("cdi.kubevirt.io/storage.import.endpoint", "helm.sh/hook", seeds.TOKEN):
            self.assertTrue(inventory.replacement_risk(dict(annotations={key: "restricted"})))


class LinkTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.src, self.dst, self.state = [self.root / k for k in ("source", "target", "state")]
        for directory in (self.src, self.dst, self.state):
            directory.mkdir(mode=0o700)
        self.identity = group.owned_identity("app", "run", "a", "b", "c", "d", "e", "f")
        self.args = SimpleNamespace(source=str(self.src), destination=str(self.dst), state=str(self.state), mode="Filesystem",
                                    run_id="run", namespace="app", generation=1, source_uid="a", source_pv_uid="b",
                                    destination_uid="c", destination_pv_uid="d", single_phase=False)
        self.file = self.src / "original"
        self.file.write_bytes(b"database")
        (self.src / "sub").mkdir()
        os.link(self.file, self.src / "sub" / "alias")
        self.outside = self.root / "private"
        self.outside.write_bytes(b"private")
        (self.src / "external").symlink_to(self.outside)
        (self.src / "dangling").symlink_to("missing")

    def copy(self, step):
        self.args.cutover_pass = step
        with patch.object(group, "mount_identity_problems", return_value=[]), \
             patch.object(link_stage.trees, "filesystem_of_fd", return_value="ext4"):
            return link_stage.copy(self.args, self.identity)

    def _interrupted_offline(self):
        self.args.single_phase = self.args.link_aware = True
        self.args.file_attempt = "original"
        with patch("k8ator.transfer.copy_fds", side_effect=RuntimeError("lost worker")), self.assertRaises(RuntimeError):
            self.copy("final-quiesced")
        self.args.recover_files = "original"
        self.args.file_attempt = None

    def test_fenced_replay_recreates_links_without_following_them(self):
        self._interrupted_offline()
        report = self.copy("final-quiesced")
        self.assertTrue(report["cutoverEligible"])
        self.assertEqual(os.readlink(self.dst / "external"), str(self.outside))
        self.assertEqual(self.outside.read_bytes(), b"private")
        self.assertTrue((self.dst / "original").samefile(self.dst / "sub" / "alias"))
        self.assertEqual(os.readlink(self.dst / "dangling"), "missing")

    def test_replay_refuses_changed_link_or_source_before_rewriting(self):
        self._interrupted_offline()
        (self.dst / "external").symlink_to("elsewhere")
        with self.assertRaisesRegex(ValueError, "Unexpected path"):
            self.copy("final-quiesced")
        self.assertEqual(os.readlink(self.dst / "external"), "elsewhere")
        self.file.write_bytes(b"drift")
        with self.assertRaisesRegex(ValueError, "Frozen source changed"):
            self.copy("final-quiesced")

    def test_link_refresh_split_and_frozen_reopen(self):
        self.assertFalse(self.copy("initial")["cutoverEligible"])
        self.assertEqual(self.copy("warm")["fidelity"]["metadata"]["writtenBytes"], 0)
        self.assertTrue((self.dst / "original").samefile(self.dst / "sub" / "alias"))
        self.assertEqual(os.readlink(self.dst / "external"), str(self.outside))
        self.assertEqual(os.readlink(self.dst / "dangling"), "missing")
        self.file.unlink()
        self.file.write_bytes(b"replacement")
        (self.src / "external").unlink()
        final = self.copy("final-quiesced")
        self.assertTrue(final["cutoverEligible"])
        self.assertEqual((self.dst / "sub" / "alias").read_bytes(), b"database")
        self.assertEqual((self.dst / "original").read_bytes(), b"replacement")
        self.assertEqual(self.outside.read_bytes(), b"private")
        self.assertFalse((self.dst / "external").is_symlink())

    def test_equal_bytes_with_different_topology_or_identity_fail(self):
        self.copy("initial")
        self.identity["sourcePvUid"] = "another"
        with self.assertRaisesRegex(ValueError, "different volumes"):
            self.copy("warm")
        self.identity["sourcePvUid"] = "b"
        p = self.dst / "original"
        p.unlink()
        p.write_bytes(b"database")
        with self.assertRaisesRegex(ValueError, "outside this run"):
            self.copy("final-quiesced")

    def test_incomplete_family_and_bounded_scan(self):
        os.link(self.file, self.root / "other")
        with self.assertRaisesRegex(ValueError, "crosses"):
            self.copy("initial")
        with patch.object(link_stage, "LIMITS", (1, 512)), self.assertRaisesRegex(ValueError, "limit"):
            self.copy("initial")
        self.assertFalse(list(self.dst.iterdir()))
