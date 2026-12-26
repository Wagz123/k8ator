"""Each PV keeps its own mountOptions. Equality is not the rule."""
import unittest

from k8ator.block_cutover import with_claim_ref
from k8ator.static_volume import mount_option_report


def _pv(name, options):
    spec = {"capacity": {"storage": "1Gi"}}
    if options is not None:
        spec["mountOptions"] = options
    return {"metadata": {"name": name, "uid": name + "-uid"}, "spec": spec}


class MountOptionTests(unittest.TestCase):
    def test_discard_may_differ_from_an_empty_local_list(self):
        report = mount_option_report(["discard"], [])
        self.assertEqual(report["refusals"], [])
        self.assertTrue(report["differences"])
        self.assertIn("were not copied", report["differences"][0])
        self.assertEqual(report["securityFlags"], [])

    def test_contradictory_flags_on_one_volume_are_refused(self):
        report = mount_option_report(["discard"], ["ro", "rw"])
        self.assertTrue(any("ro+rw" in item for item in report["refusals"]))

    def test_security_effective_change_is_flagged_not_copied(self):
        report = mount_option_report(["ro"], ["discard"])
        self.assertEqual(report["refusals"], [])
        self.assertTrue(report["securityFlags"])
        self.assertIn("neither side was rewritten", report["securityFlags"][0])

    def test_changed_own_spec_is_refused(self):
        report = mount_option_report(["discard"], [], ["discard"], ["noexec"])
        self.assertTrue(any("destination PV's own original spec" in item for item in report["refusals"]))

    def test_reservation_keeps_the_target_list(self):
        source = _pv("src", ["discard"])
        destination = _pv("dst", [])
        claim = {"metadata": {"name": "web", "namespace": "lab", "uid": "claim-uid"}}
        updated = with_claim_ref(destination, claim, source)
        self.assertNotIn("mountOptions", updated["spec"])
        self.assertEqual(updated["spec"]["claimRef"]["uid"], "claim-uid")
        same = with_claim_ref(_pv("dst", ["noexec"]), claim, source)
        self.assertEqual(same["spec"]["mountOptions"], ["noexec"])


if __name__ == "__main__":
    unittest.main()
