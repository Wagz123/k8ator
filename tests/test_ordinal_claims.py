"""A transfer target may extend an ordinal name without becoming an ordinal."""
import unittest

from k8ator import block_cutover as block, group_cutover as group, ownership
from test_group_cutover import stateful_set


class OrdinalClaims(unittest.TestCase):
    def test_staging_suffix_is_not_an_ordinal(self):
        sts = stateful_set("Retain")
        generated = {"data-db-0", "data-db-1", "data-db-25"}
        staging = {"data", "data-db-0-new", "data-db-7-backup", "data-db-0-1"}
        self.assertEqual(group.claims_referenced(sts, generated | staging), generated)
        for name in generated:
            self.assertTrue(block.eligibility_blockers([name], [sts]))
        self.assertFalse(block.eligibility_blockers(staging, [sts]))
        plan = {"members": [], "quiesce": "manual"}
        self.assertEqual(group.workload_blockers(staging, [sts], plan, "write"), [])
        self.assertTrue(group.workload_blockers(generated, [sts], plan, "write"))

    def test_explicit_reference_owner_or_other_template_still_blocks(self):
        sts = stateful_set()
        target = "data-db-0-new"
        owner = {"kind": "StatefulSet", "uid": "sts-uid", "name": "db"}
        pvc = {"metadata": {"name": target, "ownerReferences": [owner]}}
        self.assertTrue(group.sts_controlled_claims(sts, [pvc]))
        sts["spec"]["template"]["spec"]["volumes"] = [
            {"name": "extra", "persistentVolumeClaim": {"claimName": target}}]
        self.assertTrue(block.eligibility_blockers([target], [sts]))
        self.assertEqual(group.claims_referenced(sts, [target]), {target})
        self.assertTrue(group.workload_blockers([target], [sts], {"quiesce": "manual"}, "write"))
        other = stateful_set()
        other["metadata"]["name"] = "db-0"
        self.assertEqual(group.claims_referenced(other, ["data-db-0-1"]), {"data-db-0-1"})

    def test_retain_every_ordinal_including_inactive(self):
        sts = stateful_set("Retain")
        members = [dict(sourceClaim=f"data-db-{i}", targetStorageClass="next") for i in range(2)]
        existing = [dict(metadata={"name": m["sourceClaim"] + s}) for m in members for s in ("", "-new")]
        self.assertEqual(ownership.select_templates(sts, members, existing)["data"]["new"], "next")
        with self.assertRaisesRegex(block.CutoverError, "every existing ordinal"):
            ownership.select_templates(sts, members, existing + [dict(metadata={"name": "data-db-3"})])
        with self.assertRaisesRegex(block.CutoverError, "Retain"):
            ownership.select_templates(stateful_set(), members, existing)
