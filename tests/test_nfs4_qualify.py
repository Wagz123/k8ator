import errno
import unittest

from k8ator.nfs4_qualify import (
    EMPTY, NONREPRESENTABLE, PRESENT, READ_DENIED, UNKNOWN, UNSUPPORTED,
    QualificationError, aces_equivalent, compare_aces, mode_only_acl, nfs_volume_source, observe, parse_nfs4_acl_text,
    project_inheritance, qualify_named_attributes, qualify_owner, qualify_sec_label, qualify_xattr_facility,
    qualification_report, qualify_mount, raw_key, require_child_readback, require_native_readback,
    require_proven, require_report, writer_fence,
)


class Nfs4QualifyTests(unittest.TestCase):
    def test_matching_acl_text_requires_matching_numeric_identity_and_domain(self):
        source = {"type": "ALLOW", "who": "user", "mask": "read", "flags": {},
                  "numericId": 2001, "domain": "source.test"}
        for target in (dict(source, numericId=2002), dict(source, domain="target.test")):
            left = observe("acl", implemented=True, payload=[source])
            right = observe("acl", implemented=True, payload=[target])
            with self.assertRaises(QualificationError):
                compare_aces(left, right)
            with self.assertRaises(QualificationError):
                require_native_readback([source], [target])

    def test_empty_acl_observation_requires_returned_empty_lists(self):
        measured = observe("acl", implemented=True, payload=[])
        with self.assertRaises(QualificationError):
            compare_aces(measured, {"state": EMPTY})
        self.assertTrue(compare_aces(measured, measured)["match"])

    def test_unsupported_and_denied_are_not_empty(self):
        unsupported = observe("acl", implemented=True, error=OSError(errno.EOPNOTSUPP, "Operation not supported"))
        self.assertEqual(unsupported["state"], UNSUPPORTED)
        denied = observe("acl", implemented=True, error=OSError(errno.EACCES, "Permission denied"))
        self.assertEqual(denied["state"], READ_DENIED)
        interface = observe("acl", implemented=False)
        self.assertEqual(interface["state"], UNSUPPORTED)
        empty = observe("acl", implemented=True, payload=[])
        self.assertEqual(empty["state"], EMPTY)
        for probe in (unsupported, denied, interface, {"field": "acl", "state": UNKNOWN}):
            with self.assertRaises(QualificationError) as caught:
                require_proven(probe)
            self.assertIn("refusing to treat", caught.exception.reasons[0])
        require_proven(empty)

    def test_enotsup_alias_and_unknown_errno_fail_closed(self):
        if hasattr(errno, "ENOTSUP"):
            probe = observe("xattr", implemented=True, error=OSError(errno.ENOTSUP, "not supported"))
            self.assertEqual(probe["state"], UNSUPPORTED)
        weird = observe("xattr", implemented=True, error=OSError(errno.EIO, "I/O error"))
        self.assertEqual(weird["state"], UNKNOWN)
        with self.assertRaises(QualificationError):
            require_proven(weird)

    def test_ace_order_principals_and_inherit_only_children(self):
        aces = [
            {"type": "DENY", "who": "user", "domain": "lab.example", "numericId": 2002, "mask": "write", "flags": {"inheritOnly": True}},
            {"type": "DENY", "who": "user", "domain": "lab.example", "numericId": 2003, "mask": "write", "flags": {"inheritOnly": True, "fileInherit": True}},
            {"type": "ALLOW", "who": "user", "domain": "lab.example", "numericId": 2001, "mask": "read", "flags": {"directoryInherit": True}},
            {"type": "ALLOW", "who": "OWNER@", "mask": "full", "flags": {}},
        ]
        projected = project_inheritance(aces)
        self.assertEqual([item["numericId"] for item in projected["access"]], [2001, None])
        self.assertEqual([item["numericId"] for item in projected["fileChildren"]], [2003])
        self.assertFalse(projected["fileChildren"][0]["inheritOnly"])
        self.assertEqual([item["numericId"] for item in projected["directoryChildren"]], [2003, 2001])
        self.assertTrue(projected["directoryChildren"][0]["inheritOnly"])
        self.assertFalse(projected["directoryChildren"][1]["inheritOnly"])
        file_only = project_inheritance([aces[1]])
        self.assertEqual(file_only["access"], [])
        self.assertEqual(file_only["fileChildren"][0]["numericId"], 2003)
        self.assertFalse(file_only["fileChildren"][0]["inheritOnly"])
        self.assertTrue(file_only["directoryChildren"][0]["inheritOnly"])
        self.assertTrue(file_only["directoryChildren"][0]["fileInherit"])
        self.assertFalse(file_only["directoryChildren"][0]["directoryInherit"])
        nowhere = project_inheritance([aces[0]])
        self.assertEqual(nowhere["access"], [])
        self.assertEqual(nowhere["fileChildren"], [])
        self.assertEqual(nowhere["directoryChildren"], [])
        left = observe("acl", implemented=True, payload=aces)
        compared = compare_aces(left, observe("acl", implemented=True, payload=[dict(item) for item in aces]))
        self.assertEqual(compared["access"][-1]["who"], "OWNER@")
        swapped = [aces[2], aces[1], aces[0], aces[3]]
        with self.assertRaises(QualificationError):
            compare_aces(left, observe("acl", implemented=True, payload=swapped))
        with self.assertRaises(QualificationError):
            compare_aces(left, observe("acl", implemented=True, payload=[]))

    def test_mode_mapping_and_flag_loss_fail_closed(self):
        submitted = [
            {"type": "DENY", "who": "user", "domain": "lab.example", "numericId": 2002, "mask": "write", "flags": {}},
            {"type": "ALLOW", "who": "user", "domain": "lab.example", "numericId": 2001, "mask": "read", "flags": {"fileInherit": True, "directoryInherit": True}},
        ]
        mode = [
            {"type": "ALLOW", "who": "OWNER@", "mask": "write", "flags": {}},
            {"type": "ALLOW", "who": "GROUP@", "mask": "read", "flags": {}},
            {"type": "ALLOW", "who": "EVERYONE@", "mask": "read", "flags": {}},
        ]
        self.assertTrue(mode_only_acl(mode))
        with self.assertRaises(QualificationError) as caught:
            require_native_readback(submitted, mode)
        self.assertIn("POSIX mode", caught.exception.reasons[0])
        dropped = [dict(submitted[1])]
        with self.assertRaises(QualificationError) as caught:
            require_native_readback(submitted, dropped)
        self.assertIn("lossy", caught.exception.reasons[0])
        rewritten = [dict(submitted[0]), {"type": "ALLOW", "who": "user", "domain": "lab.example", "numericId": 2001, "mask": "read", "flags": {}}]
        with self.assertRaises(QualificationError):
            require_native_readback(submitted, rewritten)
        require_native_readback(submitted, [dict(item) for item in submitted])
        expected = project_inheritance(submitted)["directoryChildren"]
        split = [
            {"type": "ALLOW", "who": "user", "domain": "lab.example", "numericId": 2001, "mask": "read", "flags": ""},
            {"type": "ALLOW", "who": "user", "domain": "lab.example", "numericId": 2001, "mask": "read", "flags": "fdi"},
        ]
        self.assertTrue(aces_equivalent(expected, split))
        self.assertFalse(aces_equivalent(expected, [split[0]]))

    def test_nfs4_getfacl_text_keeps_numeric_principals_and_flags(self):
        text = """# file: /mnt/inherit
D:i:2002:w
D:fi:2003:w
A:d:2001@example.com:rxtncy
A::OWNER@:rwaDxtTnNcCy
"""
        aces = parse_nfs4_acl_text(text)
        self.assertEqual(aces[0]["numericId"], 2002)
        self.assertEqual(aces[0]["who"], "2002")
        self.assertEqual(aces[0]["flags"], "i")
        self.assertTrue(aces[0]["inheritOnly"])
        self.assertFalse(aces[0]["fileInherit"])
        nowhere = project_inheritance([aces[0]])
        self.assertEqual(nowhere["fileChildren"], [])
        self.assertEqual(nowhere["directoryChildren"], [])
        file_only = project_inheritance([aces[1]])
        self.assertEqual(file_only["fileChildren"][0]["numericId"], 2003)
        self.assertTrue(file_only["directoryChildren"][0]["inheritOnly"])
        self.assertFalse(file_only["directoryChildren"][0]["directoryInherit"])
        self.assertEqual(aces[2]["domain"], "example.com")
        self.assertEqual(aces[2]["who"], "2001@example.com")
        self.assertEqual(aces[2]["mask"], "rxtncy")
        with self.assertRaises(QualificationError):
            parse_nfs4_acl_text("A::alice:r")

    def test_child_readback_keeps_named_aces_and_rejects_mode_only(self):
        parent = parse_nfs4_acl_text("D:i:2002:w\nD:fi:2003:w\nA:di:2004:rxtncy\nA:fd:2001:rxtncy\n")
        files = project_inheritance(parent)["fileChildren"]
        directories = project_inheritance(parent)["directoryChildren"]
        self.assertNotIn(2002, [ace["numericId"] for ace in files + directories])
        file_obs = parse_nfs4_acl_text("D::2003:w\nA::2001:rxtncy\nA::OWNER@:rwaxtTnNcCoy\nA:g:GROUP@:rxtncy\nA::EVERYONE@:rxtncy\n")
        dir_obs = parse_nfs4_acl_text("D:fi:2003:w\nA:d:2004:rxtncy\nA:fd:2001:rxtncy\nA::OWNER@:rwaDxtTnNcCoy\n")
        self.assertTrue(require_child_readback(files, file_obs)["match"])
        self.assertTrue(require_child_readback(directories, dir_obs)["match"])
        mode = parse_nfs4_acl_text("A::OWNER@:rwatTnNcCoy\nA:g:GROUP@:rtncy\nA::EVERYONE@:tcy\n")
        with self.assertRaises(QualificationError) as caught:
            require_child_readback(files, mode)
        self.assertIn("POSIX mode", caught.exception.reasons[0])

    def test_root_squash_is_nonrepresentable(self):
        squashed = qualify_owner(0, 65534)
        self.assertEqual(squashed["state"], NONREPRESENTABLE)
        with self.assertRaises(QualificationError):
            require_proven(squashed)
        self.assertEqual(qualify_owner(2001, 2001)["state"], PRESENT)

    def test_sec_label_format_and_policy_and_separate_xattr_facilities(self):
        label = qualify_sec_label({"format": 1, "policy": 7, "data": b"s0"})
        self.assertEqual(label["payload"]["format"], 1)
        self.assertEqual(label["payload"]["policy"], 7)
        self.assertFalse(label["enforced"])
        unknown = qualify_sec_label({"policy": 7, "data": b"s0"})
        self.assertEqual(unknown["state"], UNKNOWN)
        with self.assertRaises(QualificationError):
            require_proven(unknown)
        xattrs = qualify_xattr_facility(implemented=True, error=OSError(errno.EOPNOTSUPP, "xattr"))
        named = qualify_named_attributes(implemented=True, names=[])
        self.assertEqual(xattrs["state"], UNSUPPORTED)
        self.assertEqual(named["state"], EMPTY)
        self.assertNotEqual(xattrs["state"], named["state"])

    def test_static_and_csi_sources_do_not_trust_the_driver_name(self):
        static = nfs_volume_source({"spec": {"nfs": {"server": "192.0.2.40", "path": "/export/one"}}})
        csi = nfs_volume_source({"spec": {"csi": {"driver": "csi.example.test", "volumeHandle": "vol"}}})
        self.assertEqual(static["kind"], "static-nfs")
        self.assertEqual(csi["kind"], "csi-nfs")
        self.assertIn("not proof", csi["reason"])
        report = qualification_report(csi, [
            observe("acl", implemented=True, error=OSError(95, "Operation not supported")),
            qualify_xattr_facility(implemented=False),
            qualify_named_attributes(implemented=True, names=[]),
        ], access_modes=["ReadWriteMany"], pod_names=[])
        self.assertFalse(report["cutoverEligible"])
        self.assertFalse(report["writers"]["quiesced"])
        self.assertIn("empty Pod list", report["writers"]["reason"])
        with self.assertRaises(QualificationError):
            require_report(report, ["acl", "xattr"])
        require_report(report, ["named_attributes"])

    def test_writer_fence_ignores_access_mode(self):
        fence = writer_fence(["ReadWriteOnce"], [])
        self.assertFalse(fence["quiesced"])

    def test_missing_payload_is_not_an_empty_acl(self):
        missing = observe("acl", implemented=True)
        self.assertEqual(missing["state"], UNKNOWN)
        self.assertIn("missing payload", missing["reason"])
        with self.assertRaises(QualificationError):
            require_proven(missing)
        self.assertEqual(observe("acl", implemented=True, payload=[])["state"], EMPTY)
        self.assertEqual(qualify_xattr_facility(implemented=True)["state"], UNKNOWN)

    def test_raw_flags_keep_group_audit_and_unknown_bits(self):
        user = parse_nfs4_acl_text("A::2001:rxtncy")
        group = parse_nfs4_acl_text("A:g:2001:rxtncy")
        self.assertNotEqual(raw_key(user[0]), raw_key(group[0]))
        self.assertTrue(group[0]["identifierGroup"])
        with self.assertRaises(QualificationError):
            require_native_readback(user, group)
        success = parse_nfs4_acl_text("U:S:2001:r")
        failure = parse_nfs4_acl_text("U:F:2001:r")
        self.assertNotEqual(raw_key(success[0]), raw_key(failure[0]))
        self.assertTrue(success[0]["successfulAccess"])
        self.assertTrue(failure[0]["failedAccess"])
        inherited = parse_nfs4_acl_text("A:I:OWNER@:r")
        plain = parse_nfs4_acl_text("A::OWNER@:r")
        self.assertNotEqual(raw_key(inherited[0]), raw_key(plain[0]))
        unknown = parse_nfs4_acl_text("A:Z:OWNER@:r")
        self.assertEqual(unknown[0]["flags"], "Z")
        self.assertEqual(unknown[0]["semantics"], "unknown")
        with self.assertRaises(QualificationError) as caught:
            require_native_readback(unknown, unknown)
        self.assertIn("unknown ACE flag", caught.exception.reasons[0])
        self.assertIn("Z", caught.exception.reasons[0])

    def test_qualify_mount_requires_exact_nfsv4(self):
        mountinfo = "\n".join([
            "22 1 0:22 / /mnt/exact rw - nfs4 192.0.2.45:/example_export rw,vers=4.1,sec=sys",
            "23 1 0:23 / /mnt/parent rw - nfs 192.0.2.45:/other rw,vers=3,sec=sys",
            "24 1 0:24 / /mnt/v4 rw - nfs 192.0.2.45:/example_export rw,vers=4.1,sec=sys",
        ])
        proven = qualify_mount(
            "/mnt/exact", server="192.0.2.45", export="/example_export", mountinfo=mountinfo
        )
        self.assertEqual(proven["version"], "4.1")
        negotiated = qualify_mount("/mnt/v4", server="192.0.2.45", export="/example_export", mountinfo=mountinfo)
        self.assertEqual(negotiated["fstype"], "nfs")
        self.assertEqual(negotiated["version"], "4.1")
        with self.assertRaises(QualificationError) as caught:
            qualify_mount("/mnt/exact/child", designated="/mnt/exact", mountinfo=mountinfo)
        self.assertIn("not the designated mount", caught.exception.reasons[0])
        with self.assertRaises(QualificationError) as caught:
            qualify_mount("/mnt/parent/child", mountinfo=mountinfo)
        self.assertIn("enclosing", caught.exception.reasons[0])
        with self.assertRaises(QualificationError) as caught:
            qualify_mount("/mnt/parent", mountinfo=mountinfo)
        self.assertIn("not NFSv4", caught.exception.reasons[0])


if __name__ == "__main__":
    unittest.main()
