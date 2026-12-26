import unittest
from unittest.mock import Mock
from k8ator.smb_file_security import apply_base, base_proof, MASK
from k8ator.smb_native import encode_descriptor, encode_acl, encode_ace, SE_DACL_PRESENT, SE_SACL_PRESENT
from k8ator.smb_streams import CONTRACT, SECURITY_CONTRACT, verify


class BaseFileSecurityTests(unittest.TestCase):
    def test_null_empty_order_and_distinct_owners_remain_distinct(self):
        def desc(acls, owner="S-1-5-18"):
            return encode_descriptor(SE_DACL_PRESENT | SE_SACL_PRESENT,owner,"S-1-5-32-544",acls,encode_acl([]))
        allow=encode_ace(0,0,1,"S-1-1-0")
        deny=encode_ace(1,0,2,"S-1-1-0")
        self.assertNotEqual(base_proof(desc(None)),base_proof(desc(encode_acl([]))))
        self.assertNotEqual(base_proof(desc(encode_acl([allow,deny]))),base_proof(desc(encode_acl([deny,allow]))))
        self.assertNotEqual(base_proof(desc(None)),base_proof(desc(None,"S-1-5-19")))

    def test_acknowledged_set_still_requires_readback(self):
        src=encode_descriptor(SE_DACL_PRESENT,"S-1-5-18","S-1-5-32-544",encode_acl([]),None)
        dst=encode_descriptor(SE_DACL_PRESENT,"S-1-5-19","S-1-5-32-544",encode_acl([]),None)
        client=Mock();client.query.return_value={"raw":dst,"kind":"verified"};client.set_security.return_value={"kind":"acknowledged"}
        with self.assertRaisesRegex(ValueError,"differs"):
            apply_base((client,"share"),"new",src,base_proof(src))
        self.assertEqual(client.set_security.call_args.args[2],1)
        self.assertEqual(client.query.call_args.args[2],MASK)

    def test_downgraded_or_missing_receipt_scope_is_refused(self):
        for data in ({"contract":CONTRACT,"baseSecurity":{}},{"contract":SECURITY_CONTRACT}):
            with self.assertRaisesRegex(ValueError,"receipt"):
                verify({},data)
