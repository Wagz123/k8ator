"""Fixture halt is a simulated exception. It is not a killed pod and not a plan field."""
import unittest

from k8ator.block_cutover import CutoverError
from k8ator.group_cutover import GroupInterrupt, normalize_plan
from tests.test_swap_replay import world


class FixtureHaltTests(unittest.TestCase):
    def test_plan_cannot_select_the_boundary(self):
        plan = {
            "namespace": "lab", "runId": "replay1", "fidelity": "posix", "quiesce": "manual",
            "members": [{"sourceClaim": "data", "destinationClaim": "data-nvme", "targetStorageClass": "example-storage-nvme"}],
            "haltAfter": "rebuilt-created:data",
        }
        with self.assertRaises(CutoverError) as caught:
            normalize_plan(plan)
        self.assertIn("cannot be selected", str(caught.exception))

    def test_fixture_halt_is_not_a_killed_pod(self):
        _api, group, _intent = world("copied")
        group.fixture_halt = ("rebuilt-created", "data")
        with self.assertRaises(GroupInterrupt) as caught:
            group.swap_member("data")
        text = str(caught.exception)
        self.assertIn("fixture-halt rebuilt-created:data", text)
        self.assertIn("simulated exception", text)
        self.assertIn("not a killed pod", text)
        self.assertEqual(group.journal["members"]["data"]["step"], "rebuilt-created")
        group.fixture_halt = None
        group.swap_member("data")
        self.assertEqual(group.journal["members"]["data"]["step"], "rebound")


if __name__ == "__main__":
    unittest.main()
