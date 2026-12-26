"""Registry and disconnected installations use the same worker builders."""
import os
import unittest
from unittest.mock import patch

from k8ator import block_cutover, cutover_api, fresh_read, group_cutover, provision, smb_admit
from k8ator import remote_block_setup, schedule, split_block_setup, vm_cold, worker_policy
from k8ator.image_pull import worker_spec

IMAGE = "registry.example/team/controller@sha256:" + "a" * 64
POLICY = "K8ATOR_IMAGE_PULL_POLICY"
SECRETS = "K8ATOR_IMAGE_PULL_SECRETS"
PRIVATE = {POLICY: "Always", SECRETS: "robot,second.registry"}


class PullSettingsTests(unittest.TestCase):
    def check_private(self, spec):
        self.assertEqual(spec["imagePullSecrets"], [{"name": "robot"}, {"name": "second.registry"}])
        for c in [*spec.get("initContainers", []), *spec["containers"]]:
            self.assertEqual(c["image"], IMAGE)
            self.assertEqual(c["imagePullPolicy"], "Always")
            self.assertNotIn("envFrom", c)
        self.assertFalse(any(v.get("secret", {}).get("secretName") in PRIVATE[SECRETS].split(",")
                             for v in spec.get("volumes", [])))

    def test_group_coordinator_and_new_helper_with_init(self):
        row = dict(sourceClaim="first", destinationClaim="second", targetStorageClass="sc", volumeMode="Filesystem")
        plan = dict(namespace="lab", runId="pair", quiesce="manual", fidelity="posix",
                    image=IMAGE, members=[row], linkAware=True, stateClaim="scratch")
        with patch.dict(os.environ, PRIVATE):
            job = next(x for x in group_cutover.render_bundle(plan) if x["kind"] == "Job")
        spec = job["spec"]["template"]["spec"]
        self.check_private(spec)
        env = {x["name"]: x.get("value") for x in spec["containers"][0]["env"]}
        self.assertIn("K8ATOR_WRITER_POD_UID", env)
        with patch.dict(os.environ, {k: env[k] for k in PRIVATE}, clear=True):
            helper = group_cutover.helper_pod("lab", "pair", row, plan, "ticket")
            self.assertTrue(helper["spec"]["initContainers"])
            self.check_private(helper["spec"])

    def test_fresh_reader_and_probes(self):
        with patch.dict(os.environ, PRIVATE):
            reader = fresh_read.verifier_job("lab", "pair", 2, ["first"], IMAGE)
            self.check_private(reader["spec"]["template"]["spec"])
            for pod in (cutover_api.probe_pod("lab", "test", "a", IMAGE),
                        cutover_api.block_probe_pod("lab", "test", "a", IMAGE),
                        provision.placement_pod("lab", "pvc", "uid", IMAGE, {}),
                        block_cutover.helper_pod("lab", "pair", "a", "b", IMAGE, None)):
                self.check_private(pod["spec"])

    def test_smb_worker_and_initializer(self):
        side = dict(claim="s", pv="pv", pvcUid="uid", pvUid="storage")
        proof = dict(clusterUid="c", namespaceUid="n", leaseUid="l")
        with patch.dict(os.environ, PRIVATE):
            job = smb_admit.render_job("lab", "warm", side, dict(side, claim="d"), IMAGE, "", {}, proof, "ledger")
        spec = job["spec"]["template"]["spec"]
        self.assertTrue(spec["initContainers"])
        self.check_private(spec)

    def test_registry_and_offline_preflight_cover_copy_and_independent_reader(self):
        # Exercise the actual admission path. Dry runs must describe workers
        # that can be launched with the same settings after the handoff.
        for policy in ("Never", "IfNotPresent", "Always"):
            settings = {POLICY: policy, "K8ATOR_POD_PREFLIGHT": "1", "K8ATOR_RAW_COPY_GATE": "auto"}
            for mode, fidelity in (("Filesystem", "posix"), ("Block", "block")):
                pod_specs = []

                def admit(method, path, pod, token):
                    self.assertTrue(path.endswith("/pods?dryRun=All"))
                    pod_specs.append(pod["spec"])
                    return pod

                row = dict(sourceClaim="src", destinationClaim="dst", targetStorageClass="sc", volumeMode=mode)
                plan = dict(namespace="app", runId="move", quiesce="manual", fidelity=fidelity,
                            image=IMAGE, members=[row])
                with self.subTest(policy=policy, mode=mode), patch.dict(os.environ, settings, clear=True):
                    bundle = group_cutover.render_bundle(plan)
                    worker_policy.check_admission(bundle, admit, "user")
                    self.assertEqual(len(pod_specs), 2)
                    for spec in pod_specs:
                        self.assertNotIn("imagePullSecrets", spec)
                        self.assertEqual(spec["containers"][0]["imagePullPolicy"], policy)

    def test_dispatch_can_rotate_pull_secrets_without_changing_plan_or_image(self):
        plan = dict(namespace="app", runId="move", quiesce="manual", sourceClaim="src", destinationClaim="dst",
                    sourcePv="pv-src", destinationPv="pv-dst", targetStorageClass="",
                    expected=dict(source=dict(claimUid="one", pvUid="first"),
                                  destination=dict(claimUid="two", pvUid="second")))
        with patch.dict(os.environ, PRIVATE, clear=True):
            original = schedule.fixed_dispatch_job(plan, IMAGE)
        with patch.dict(os.environ, {POLICY: "Always", SECRETS: "rotated"}, clear=True):
            retry = schedule.fixed_dispatch_job(plan, IMAGE)
        self.assertEqual(original["metadata"], retry["metadata"])
        cutover_api._require_adoption(original, retry)
        spec = retry["spec"]["template"]["spec"]
        self.assertEqual(spec["imagePullSecrets"], [{"name": "rotated"}])
        worker, = spec["containers"]
        self.assertEqual(worker["image"], IMAGE)
        self.assertEqual(worker["imagePullPolicy"], "Always")
        self.assertIn(dict(name=SECRETS, value="rotated"), worker["env"])

    def test_two_node_and_vm_workers(self):
        state = dict(profile=dict(namespace="app", image=IMAGE), run="move")
        for contract, mode in ((remote_block_setup.CONTRACT, "Block"), (remote_block_setup.FILE_CONTRACT, "Filesystem")):
            binding = dict(contract=contract, namespace="app", namespaceUid="app-uid", runId="move")
            for side in ("source", "destination"):
                binding[side] = dict(node=side, claim=side, pv=side, localPath="/data/" + side, bytes=4096)
            stage = dict(binding=binding, executorNamespace="ops", executorAccount="reader", image=IMAGE,
                         readerUid=1000, readerGid=1000, deviceGid=20)
            pair = [dict(name=side, mode=mode, size=4096) for side in ("source", "destination")]
            with self.subTest(mode=mode), patch.dict(os.environ, PRIVATE, clear=True):
                for part in ("serve", "copy", "verify"):
                    pod, = remote_block_setup.render(binding, part, image=IMAGE, uid=1000, gid=1000,
                                                     device_gid=20, operator="operator")
                    self.check_private(pod["spec"])
                for write in (True, False):
                    self.check_private(vm_cold.pod(state, pair, write)["spec"])
                job, = split_block_setup.render(stage, "rebind")
                spec = job["spec"]["template"]["spec"]
                self.check_private(spec)
                # Recreate the reader's environment from the coordinator Job only.
                env = {e["name"]: e["value"] for e in spec["containers"][0]["env"] if "value" in e}
                with patch.dict(os.environ, env, clear=True):
                    self.check_private(split_block_setup.probe(stage, "destination", "attempt")["spec"])

    def test_standalone_keeps_legacy_defaults(self):
        with patch.dict(os.environ, {}, clear=True):
            job = fresh_read.verifier_job("lab", "read", 1, ["archive"], IMAGE)
            spec = job["spec"]["template"]["spec"]
            self.assertNotIn("imagePullSecrets", spec)
            self.assertEqual(spec["containers"][0]["imagePullPolicy"], "Never")

    def test_disconnected_or_public_installation(self):
        for policy in ("Never", "IfNotPresent"):
            with patch.dict(os.environ, {POLICY: policy, SECRETS: ""}):
                spec = worker_spec({"containers": [{"image": IMAGE}]}, coordinator=True)
                self.assertNotIn("imagePullSecrets", spec)
                self.assertEqual(spec["containers"][0]["imagePullPolicy"], policy)
                self.assertEqual(spec["containers"][0]["env"], [dict(name=POLICY, value=policy)])

    def test_bad_settings_do_not_render(self):
        for bad in [{POLICY: "sometimes"}, *({SECRETS: v} for v in (
                "other/ns", "Uppercase", "tail.", "secret,", ".secret", "d,d", "a..b", "x"*254))]:
            with self.subTest(bad=bad), patch.dict(os.environ, bad), self.assertRaises(ValueError):
                worker_spec({"containers": [{"image": IMAGE}]})
