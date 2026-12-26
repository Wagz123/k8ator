"""Pin, policy, and classification checks. They do not open a share."""
import inspect
import unittest

from k8ator.fidelity import GATED_PROFILES
from k8ator.smbprotocol_adapter import (
    PINNED_SMBPROTOCOL,
    DescriptorClient,
    TransportPolicy,
    auth_plan,
    classify_query,
    classify_set,
    explain_status,
    promotion_allowed,
)


class SmbprotocolAdapterTests(unittest.TestCase):
    def test_pin_and_promotion_stay_closed(self):
        self.assertEqual(PINNED_SMBPROTOCOL, "1.17.0")
        self.assertFalse(promotion_allowed())
        self.assertIn("smb", GATED_PROFILES)

    def test_denied_is_not_success_or_empty(self):
        self.assertEqual(explain_status("0xc0000061 STATUS_PRIVILEGE_NOT_HELD"), "denied")
        self.assertEqual(explain_status("STATUS_ACCESS_DENIED"), "denied")
        self.assertEqual(explain_status("0xc0000022"), "denied")
        self.assertEqual(explain_status("STATUS_SUCCESS"), "success")
        self.assertEqual(explain_status("STATUS_NOT_SUPPORTED"), "unknown")

    def test_metadata_methods_do_not_take_a_create_disposition(self):
        self.assertNotIn("disposition", inspect.signature(DescriptorClient.query).parameters)
        self.assertNotIn("disposition", inspect.signature(DescriptorClient.set_security).parameters)
        self.assertIn("directory", inspect.signature(DescriptorClient.query).parameters)
        self.assertIn("directory", inspect.signature(DescriptorClient.set_security).parameters)

    def test_close_and_set_are_not_verified_reads(self):
        self.assertEqual(classify_query("success", None), "verified")
        self.assertEqual(classify_query("success", "STATUS_LOCK_NOT_GRANTED"), "unverified")
        self.assertEqual(classify_query("denied", None), "denied")
        self.assertEqual(classify_query("bogus", None), "unknown")
        self.assertEqual(classify_set("success", None), "acknowledged")
        self.assertEqual(classify_set("success", "close failed"), "unverified")
        self.assertNotEqual(classify_set("success", None), "verified")

    def test_kerberos_is_untested_and_does_not_downgrade(self):
        plan = auth_plan(TransportPolicy(auth_protocol="kerberos"))
        self.assertEqual(plan["kind"], "untested")
        self.assertNotEqual(plan.get("auth_protocol"), "ntlm")
        signed = auth_plan(TransportPolicy(require_signing=True, require_encryption=False, auth_protocol="ntlm"))
        self.assertTrue(signed["proceed"])
        self.assertTrue(signed["require_signing"])
        self.assertFalse(signed["require_encryption"])
        self.assertEqual(signed["auth_protocol"], "ntlm")
