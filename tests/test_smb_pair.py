import unittest
from unittest.mock import Mock
from k8ator.smb_native import SE_DACL_PRESENT, encode_ace, encode_acl, encode_descriptor
from k8ator.smb_pair import ACCESS_SYSTEM_SECURITY, READ_CONTROL, assess, compare


class SecurityComparisonTests(unittest.TestCase):
    def setUp(self):
        self.raw=encode_descriptor(SE_DACL_PRESENT,"S-1-5-18","S-1-5-32-544",encode_acl([encode_ace(0,0,1,"S-1-1-0")]),None)
        self.client=Mock()
        self.client.query.return_value={"kind":"verified","ntstatus":"STATUS_SUCCESS","raw":self.raw}

    def test_native_family_scope_and_required_access_masks(self):
        one=assess(self.client,"share","existing",False)
        calls=self.client.query.call_args_list
        self.assertEqual([c.args[3] for c in calls],[READ_CONTROL]*3+[READ_CONTROL|ACCESS_SYSTEM_SECURITY]*4)
        self.assertEqual(one["owner"]["sid"],"S-1-5-18")
        self.assertEqual(one["dacl"]["aceCount"],1)
        self.assertEqual(one["sacl"]["assessment"],"absent")
        result=compare(one,one)
        self.assertEqual(result["unverified"],["label","attribute","scope"])
        self.assertFalse(result["cutoverEligible"])

    def test_observable_owner_drift_survives_sacl_denial(self):
        one=assess(self.client,"share","existing",False)
        two={**one,"owner":{"assessment":"present","sid":"S-1-5-19"},
             "sacl":{"assessment":"denied","ntstatus":"0xc0000061"}}
        result=compare(one,two)
        self.assertEqual(result["different"],["owner"])
        self.assertIn("sacl",result["unverified"])
