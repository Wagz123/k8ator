"""Closed SMB gates. No cluster, no AD, and no cutover."""
import os
import tempfile
import unittest
from pathlib import Path

from k8ator.group_cutover import copy_tree
from k8ator.smb_capability import capability_report, refuse_fidelity, refuse_web_worker
from k8ator.smb_native import INHERITED, SE_DACL_PRESENT, encode_ace, encode_acl, encode_descriptor


class CapabilityTests(unittest.TestCase):
    def test_report_stays_closed_and_does_not_require_ad(self):
        report = capability_report()
        self.assertFalse(report["blanket"])
        self.assertFalse(report["ad_required"])
        self.assertFalse(report["cutover"])
        self.assertTrue(report["gated"])
        self.assertFalse(report["general_scheduling"])
        names = [item["name"] for item in report["capabilities"]]
        self.assertEqual(names, [
            "owner-group-dacl-sacl-query",
            "sacl-and-flush-subset",
            "acl-inheritance",
            "alternate-data-streams",
            "dos-attributes",
            "reparse-and-links",
            "external-writers-locks-durable-handles",
            "active-directory",
            "normal-web-worker",
        ])
        self.assertTrue(all(item["cutover"] is False for item in report["capabilities"]))
        by_name = {item["name"]: item["status"] for item in report["capabilities"]}
        self.assertEqual(by_name["acl-inheritance"], "untested")
        self.assertEqual(by_name["alternate-data-streams"], "live-subset")
        self.assertEqual(by_name["dos-attributes"], "live-subset")
        self.assertEqual(by_name["external-writers-locks-durable-handles"], "untested")
        self.assertEqual(by_name["active-directory"], "untested")
        self.assertEqual(by_name["normal-web-worker"], "live-subset")

    def test_normal_worker_and_fidelity_refuse_before_a_copy(self):
        worker = refuse_web_worker()
        self.assertTrue(worker["refused"])
        self.assertFalse(worker["scheduled"])
        self.assertIn("refusing general SMB worker scheduling", worker["message"])
        self.assertIn("smb_warm_fixture", worker["message"])
        fidelity = refuse_fidelity()
        self.assertTrue(fidelity["refused"])
        self.assertIn("unqualified", fidelity["message"])

    def test_inherited_bit_is_visible_and_is_not_a_cutover(self):
        ace = encode_ace(0x00, INHERITED, 0x00120089, "S-1-5-32-544")
        blob = encode_descriptor(SE_DACL_PRESENT, "S-1-5-32-544", "S-1-5-18", encode_acl([ace]), None)
        from k8ator.smb_native import parse_descriptor
        parsed = parse_descriptor(blob)
        self.assertEqual(parsed["status"], "complete")
        self.assertTrue(parsed["dacl"]["aces"][0]["inherited"])
        report = capability_report()
        inheritance = next(item for item in report["capabilities"] if item["name"] == "acl-inheritance")
        self.assertEqual(inheritance["status"], "untested")
        self.assertFalse(inheritance["cutover"])

    def test_copy_does_not_follow_a_symlink(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        source = root / "src"
        dest = root / "dst"
        source.mkdir()
        dest.mkdir()
        (source / "file").write_bytes(b"kept")
        outside = root / "outside"
        outside.write_bytes(b"secret")
        os.symlink(outside, source / "link")
        mountinfo = "\n".join([
            f"10 1 98:1 /export/src {source} rw - ext4 /dev/loop20 rw",
            f"11 1 98:2 /export/dst {dest} rw - ext4 /dev/loop21 rw",
        ])
        with self.assertRaises(ValueError) as caught:
            copy_tree(source, dest, "posix", mountinfo)
        self.assertIn("symlink", str(caught.exception))
        self.assertFalse((dest / "link").exists())
        self.assertFalse((dest / "outside").exists())
