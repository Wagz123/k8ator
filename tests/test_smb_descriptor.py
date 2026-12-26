"""Gated descriptor review. In-memory cases are not SMB proof."""
import os
import subprocess
import sys
import unittest

from k8ator.fidelity import GATED_PROFILES
from k8ator.smb_descriptor import required_mask, review
from k8ator.smb_native import (
    ACE_ALLOWED, ACE_DENIED, DACL, GROUP, OWNER, SACL,
    SE_DACL_PRESENT, SE_DACL_PROTECTED, SE_SACL_PRESENT,
    encode_ace, encode_acl, encode_descriptor,
)

OWNER_SID = "S-1-5-21-1470556801-2109876543-3141592653-1101"
GROUP_SID = "S-1-5-21-1470556801-2109876543-3141592653-513"
DENY_SID = "S-1-5-21-1470556801-2109876543-3141592653-1102"
ALLOW_SID = "S-1-5-21-1470556801-2109876543-3141592653-1103"


class DescriptorGateTests(unittest.TestCase):
    def test_module_does_not_import_prototype_clients(self):
        # Fixture modules in the combined suite import Impacket. The gate is
        # the classifier entrypoint, checked in a fresh interpreter.
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        script = (
            "from k8ator.smb_descriptor import review\n"
            "from k8ator.smb_native import encode_descriptor\n"
            "import sys\n"
            "assert 'impacket' not in sys.modules\n"
            "assert 'smbprotocol' not in sys.modules\n"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = root + os.pathsep + env.get("PYTHONPATH", "")
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)

    def test_smb_stays_gated_for_a_complete_descriptor(self):
        dacl = encode_acl([
            encode_ace(ACE_DENIED, 0, 0x2, DENY_SID),
            encode_ace(ACE_ALLOWED, 0, 0x2019F, ALLOW_SID),
        ])
        raw = encode_descriptor(SE_DACL_PRESENT | SE_DACL_PROTECTED, OWNER_SID, GROUP_SID, dacl, encode_acl([]))
        result = review(OWNER | GROUP | DACL | SACL, "STATUS_SUCCESS", raw)
        self.assertIn("smb", GATED_PROFILES)
        self.assertFalse(result["cutover"])
        self.assertEqual(result["families"]["owner"], "present")
        self.assertEqual(result["families"]["group"], "present")
        self.assertEqual(result["families"]["dacl"], "present")
        self.assertIn("DACL_PROTECTED", result["control_flags"])
        self.assertTrue(any("empty SACL" in item or "GATED_PROFILES" in item for item in result["blockers"]))

    def test_null_dacl_is_not_empty_and_blocks_cutover(self):
        null_raw = encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, None, None, null_dacl=True)
        empty_raw = encode_descriptor(SE_DACL_PRESENT | SE_DACL_PROTECTED, OWNER_SID, GROUP_SID, encode_acl([]), None)
        null_result = review(DACL, "STATUS_SUCCESS", null_raw)
        empty_result = review(DACL, "STATUS_SUCCESS", empty_raw)
        self.assertEqual(null_result["families"]["dacl"], "null")
        self.assertEqual(empty_result["families"]["dacl"], "empty")
        self.assertNotEqual(null_result["families"]["dacl"], empty_result["families"]["dacl"])
        self.assertFalse(null_result["cutover"])
        self.assertTrue(any("null" in item for item in null_result["blockers"]))

    def test_denied_sacl_is_not_an_empty_acl(self):
        raw = encode_descriptor(SE_DACL_PRESENT, OWNER_SID, GROUP_SID, encode_acl([]), None)
        result = review(SACL, "0xc0000061 STATUS_PRIVILEGE_NOT_HELD", raw)
        self.assertEqual(result["families"]["sacl"], "denied")
        self.assertNotEqual(result["families"]["sacl"], "empty")
        self.assertFalse(result["cutover"])

    def test_unrequested_portion_stays_unassessed(self):
        raw = encode_descriptor(0, OWNER_SID, GROUP_SID, None, None)
        result = review(OWNER | GROUP, "STATUS_SUCCESS", raw)
        self.assertEqual(result["families"]["dacl"], "not_assessed")
        self.assertEqual(result["families"]["sacl"], "not_assessed")
        self.assertTrue(required_mask() & SACL)

    def test_ace_order_is_preserved_by_the_classifier(self):
        dacl = encode_acl([
            encode_ace(ACE_DENIED, 0x03, 0x2, DENY_SID),
            encode_ace(ACE_ALLOWED, 0x0B, 0x2019F, ALLOW_SID),
        ])
        raw = encode_descriptor(SE_DACL_PRESENT | SE_DACL_PROTECTED | SE_SACL_PRESENT, OWNER_SID, GROUP_SID, dacl, encode_acl([]))
        from k8ator.smb_native import classify_security
        classified = classify_security(OWNER | GROUP | DACL | SACL, "STATUS_SUCCESS", raw)
        sids = [ace["sid"] for ace in classified["families"]["dacl"]["aces"]]
        flags = [ace["flags"] for ace in classified["families"]["dacl"]["aces"]]
        self.assertEqual(sids, [DENY_SID, ALLOW_SID])
        self.assertEqual(flags, [0x03, 0x0B])


if __name__ == "__main__":
    unittest.main()
