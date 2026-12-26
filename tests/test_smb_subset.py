"""The verified SMB warm subset stays nonpromotable."""
import unittest

from k8ator.smb_subset import assess, boundary, exact_stream_set, local_sam, pvc_progress


def _plan():
    return {"profile": "smb-warm", "mode": "warm", "apply_dacl": False, "writers": []}


def _clear():
    return {"reparse": False, "attributes": 0x23, "sharing_violation": False, "shared_write_enforced": True}


class SubsetTests(unittest.TestCase):
    def test_local_sam_rejects_a_realm(self):
        self.assertTrue(local_sam("WORKGROUP"))
        self.assertFalse(local_sam("corp.example"))
        self.assertFalse(local_sam("user@corp"))

    def test_verified_mask_may_stage_and_stays_closed(self):
        decision = assess(_plan(), _clear(), {"domain": "WORKGROUP"})
        self.assertTrue(decision["stage"])
        self.assertEqual(decision["blocked"], [])
        self.assertFalse(decision["cutover"])
        self.assertFalse(decision["promotable"])

    def test_reparse_other_dos_writers_and_dacl_block_before_staging(self):
        observed = _clear()
        observed["reparse"] = True
        observed["attributes"] = 0x23 | 0x400
        observed["sharing_violation"] = True
        plan = _plan()
        plan["apply_dacl"] = True
        plan["inheritance"] = True
        decision = assess(plan, observed, {"domain": "CORP.EXAMPLE"})
        reasons = [item["reason"] for item in decision["blocked"]]
        self.assertFalse(decision["stage"])
        self.assertIn("reparse-not-followed", reasons)
        self.assertIn("dos-bit-outside-subset", reasons)
        self.assertIn("shared-write", reasons)
        self.assertIn("owner-dacl-not-verified", reasons)
        self.assertIn("inheritance-not-verified", reasons)
        self.assertIn("local-sam-required", reasons)

    def test_unproven_share_modes_block_staging(self):
        observed = _clear()
        observed["shared_write_enforced"] = False
        decision = assess(_plan(), observed, {"domain": "WORKGROUP"})
        self.assertFalse(decision["stage"])
        self.assertEqual(decision["blocked"][0]["reason"], "shared-write-unproven")

    def test_keep_is_accepted_only_while_nonpromotable(self):
        source = ["::$DATA", ":note:$DATA", ":empty:$DATA"]
        dest = source + [":keep:$DATA"]
        warm = exact_stream_set(source, dest, promotable=False)
        self.assertEqual(warm["outcome"], "accepted-nonpromotable")
        self.assertTrue(warm["acceptable"])
        self.assertFalse(warm["cutover"])
        promoted = exact_stream_set(source, dest, promotable=True)
        self.assertEqual(promoted["reason"], "cutover-not-justified")
        self.assertFalse(promoted["acceptable"])
        other = exact_stream_set(source, source + [":sentinel:$DATA"], promotable=False)
        self.assertEqual(other["reason"], "extra-stream")
        self.assertFalse(other["acceptable"])

    def test_boundary_blocks_a_changed_source(self):
        before = {"streams": [{"name": "::$DATA", "size": 4}], "dos": 0x23}
        self.assertTrue(boundary(before, dict(before))["consistent"])
        moved = boundary(before, {"streams": [{"name": "::$DATA", "size": 5}], "dos": 0x23})
        self.assertEqual(moved["reason"], "source-changed")
        self.assertFalse(moved["consistent"])

    def test_progress_is_per_pvc(self):
        row = pvc_progress("pvc-1", "source", 3, 9, "copy")
        self.assertEqual(row["progress"], "pvc")
        self.assertEqual(row["pvc"], "pvc-1")
        self.assertEqual(row["copied"], 3)
        self.assertEqual(row["total"], 9)
