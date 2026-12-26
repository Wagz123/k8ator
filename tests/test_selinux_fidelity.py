"""Dry fixtures for SELinux label fidelity. No enforcing cluster is required."""
import unittest

from k8ator.group_cutover import CutoverError, normalize_plan
from k8ator.selinux_fidelity import audit_selinux, block_security_note, strict_cutover_decision


def _plan(selinux=None, fidelity="posix"):
    body = {
        "namespace": "lab",
        "runId": "sel1",
        "fidelity": fidelity,
        "quiesce": "manual",
        "members": [{"sourceClaim": "src", "destinationClaim": "dst", "targetStorageClass": "basic", "volumeMode": "Block" if fidelity == "block" else "Filesystem"}],
    }
    if selinux is not None:
        body["selinux"] = selinux
    return body


def _strict(**extra):
    body = {
        "strict": True,
        "podSecurityContext": {},
        "containerSecurityContext": {},
        "exportPolicy": {"verifyPersistent": True},
        "observation": {"persistentLabelRead": True},
        "distribution": "disposable-enforcing",
        "enforcingDeployment": True,
    }
    body.update(extra)
    return body


class SelinuxFidelityTests(unittest.TestCase):
    def test_fs_group_is_not_label_fidelity(self):
        decision = audit_selinux(
            {"fsGroup": 65532, "fsGroupChangePolicy": "OnRootMismatch"},
            {},
            {"verifyPersistent": True},
            {"persistentLabelRead": True},
            enforcing_deployment=True,
        )
        self.assertTrue(decision["distinctFromFsGroup"])
        self.assertFalse(decision["refused"])
        self.assertFalse(decision["admitted"][0]["labelEvidence"])
        self.assertNotIn("fsGroup", " ".join(decision["reasons"]))

    def test_recursive_relabel_is_an_unsafe_source_mutation(self):
        decision = strict_cutover_decision(_strict(podSecurityContext={"seLinuxChangePolicy": "Recursive"}))
        self.assertTrue(decision["refused"])
        self.assertTrue(decision["unsafeSourceMutation"])
        self.assertTrue(any("Recursive" in reason for reason in decision["reasons"]))
        with self.assertRaises(CutoverError):
            normalize_plan(_plan(_strict(podSecurityContext={"seLinuxChangePolicy": "Recursive"})))

    def test_mount_context_reading_does_not_prove_persistent_labels(self):
        decision = strict_cutover_decision(_strict(observation={"seenThroughMountContext": True, "persistentLabelRead": True}))
        self.assertTrue(decision["refused"])
        self.assertTrue(decision["mountContext"])
        self.assertFalse(decision["persistentLabelsObservable"])
        self.assertTrue(any("context mount" in reason for reason in decision["reasons"]))

    def test_unobservable_source_is_refused_before_strict_cutover(self):
        decision = strict_cutover_decision(_strict(exportPolicy={}, observation={}))
        self.assertTrue(decision["refused"])
        self.assertTrue(any("not observable" in reason for reason in decision["reasons"]))
        self.assertNotIn("openshiftQualified", decision)

    def test_distro_name_cannot_change_evidence(self):
        baseline = strict_cutover_decision(_strict())
        for name in ("kind","test-provider","any"):
            self.assertEqual(strict_cutover_decision(_strict(distribution=name)),dict(baseline,distribution=name))

    def test_observable_enforcing_witness_can_pass_the_dry_gate(self):
        plan = normalize_plan(_plan(_strict()))
        self.assertFalse(plan["selinux"]["refused"])
        self.assertTrue(plan["selinux"]["persistentLabelsObservable"])
        self.assertTrue(plan["selinux"]["enforcingObserved"])

    def test_missing_enforcing_deployment_is_not_a_qualification(self):
        decision = strict_cutover_decision(_strict(enforcingDeployment=False))
        self.assertFalse(decision["enforcingObserved"])

    def test_raw_block_does_not_prove_export_labels(self):
        note = block_security_note()
        self.assertEqual(note["guestSecurityMetadata"], "bytes")
        self.assertEqual(note["exportPolicy"], "separate")
        self.assertFalse(note["labelFidelity"])
        with self.assertRaises(CutoverError) as caught:
            normalize_plan(_plan(_strict(), fidelity="block"))
        self.assertTrue(any("bytes" in reason for reason in caught.exception.reasons))


if __name__ == "__main__":
    unittest.main()
