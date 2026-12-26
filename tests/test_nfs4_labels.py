from pathlib import Path
import unittest
from unittest.mock import patch
from k8ator.nfs4_labels import _advertises_labels, inode_label, require_label_mount
from k8ator.nfs4_qualify import QualificationError
from k8ator.nfs4_tree import verify_stage


class PersistentLabelTests(unittest.TestCase):
    def setUp(self):
        self.mount = dict(source="box:/vol", path="/mnt/test", fstype="nfs4",
                          options="rw,seclabel,vers=4.2", version="4.2")
        self.stats = "device box:/vol mounted on /mnt/test with fstype nfs4 statvers=1.1\n\tnfsv4:\tbm2=0x50000,acl=0x3\n"

    def test_negotiation_belongs_to_this_exact_mount(self):
        self.assertTrue(_advertises_labels(self.mount, self.stats))
        for stats in (self.stats.replace("50000", "40000"), self.stats.replace("/mnt/test", "/mnt/other"),
                      self.stats.replace("box:/vol", "other:/vol"), self.stats * 2):
            self.assertFalse(_advertises_labels(self.mount, stats))

    def test_receipt_contract_cannot_drop_a_recorded_label_digest(self):
        for version, digest in (("v2", "0" * 64), ("v3", None), ("v3", "invalid")):
            receipt = {"contract": "k8ator.nfs4-tree." + version, "staged": True,
                       "selinuxLabelDigest": digest}
            with self.assertRaisesRegex(QualificationError, "label digest"):
                verify_stage("/missing", "/missing", receipt)

    def test_enforcement_and_mount_overrides(self):
        with patch.object(Path, "read_bytes", return_value=b"0"):
            with self.assertRaisesRegex(QualificationError, "enforcing"):
                require_label_mount(self.mount)
        for name in ("context", "fscontext", "defcontext", "rootcontext"):
            with self.assertRaisesRegex(QualificationError, "context overrides"):
                require_label_mount(dict(self.mount, options=f"seclabel,{name}=fixture"))

    def test_missing_and_unlabeled_contexts_refuse(self):
        for value in (b"", b"system_u:object_r:unlabeled_t:s0\0", b"invalid", b"a:b:c:s0\0extra"):
            with patch("os.getxattr", return_value=value), self.assertRaises(QualificationError):
                inode_label(4)
        label = b"system_u:object_r:container_file_t:s0:c331,c332\0"
        with patch("os.getxattr", return_value=label):
            self.assertEqual(inode_label(4), label)
