"""Mixed Unix pairs keep each endpoint's declaration, ACLs and mount policy."""
import os
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from k8ator import group_cutover, unix_nfs
from k8ator.static_volume import pair_problems
from test_group_cutover import claim, volume
from test_unix_nfs import plan


class MixedFilesystems(unittest.TestCase):
    def test_immutable_directions_and_declarations(self):
        for side, kinds in (("shared-nfs", ("clusterfs", "nfs4")),
                            ("nfs-shared", ("nfs", "clusterfs")),
                            ("disk-shared", ("ext4", "clusterfs")),
                            ("shared-disk", ("clusterfs", "xfs"))):
            with self.subTest(side=side):
                p = dict(plan(), unixNfs=side, linkAware=True, unixModeOnly=False, unixPosixAcl=True,
                         runFileAccess=True, runSharedType="clusterfs", namespaceUid="ns", clusterUid="cluster")
                canonical = group_cutover.normalize_plan(p)
                self.assertEqual(canonical, group_cutover.normalize_plan(canonical))
                self.assertIn(side, group_cutover.helper_command(canonical["members"][0], canonical))
                for bad in (dict(externalWriterExclusion=""), dict(nativeNfs4Acl=True), dict(linkAware=False),
                            dict(unixModeOnly=True, unixPosixAcl=False), dict(runSharedType="ext4")):
                    with self.assertRaises(group_cutover.CutoverError):
                        group_cutover.normalize_plan(dict(p, **bad))
                a, b = volume("first", "v1", "a", "a"), volume("second", "v2", "b", "b")
                x, y = claim("a", "a", "first"), claim("b", "b", "second")
                for pv, kind in zip((a,b), kinds):
                    pv["spec"]["csi"]["fsType"] = kind

                def problems():
                    return pair_problems(a, b, x, y, "posix", unix_nfs=side, shared_type="clusterfs")

                self.assertEqual(problems(), [])
                for pv, kind in zip((a,b), kinds):
                    for bad_fs in ("", None, "smb3", "fuse", "otherfs"):
                        pv["spec"]["csi"]["fsType"] = bad_fs
                        self.assertTrue(problems())
                    pv["spec"]["csi"]["fsType"] = kind
                for obj in (a, b, x, y):
                    obj["spec"]["accessModes"] = ["ReadWriteMany"]
                self.assertEqual(bool(problems()), "disk" in side)
                y["spec"]["accessModes"] = ["ReadWriteOnce"]
                self.assertTrue(problems())

    @patch.object(unix_nfs, "SHARED", frozenset({"clusterfs"}))
    def test_kernel_checks_follow_the_actual_side(self):
        kinds = {"shared": "clusterfs server rw,acl", "nfs": "nfs4 host:/vol rw,vers=4.2,hard,sec=sys",
                 "disk": "ext4 /dev/disk rw"}
        for side in ("shared-nfs", "nfs-shared", "shared-disk", "disk-shared"):
            roles = [unix_nfs.mount_role(side, endpoint) for endpoint in unix_nfs.SIDES]
            mounts = [("/src", True, roles[0]), ("/dst", False, roles[1])]
            def check(first, second, acl=True):
                table = f"21 1 0:1 / /src ro - {first}\n22 1 0:2 / /dst rw - {second}"
                roots = [SimpleNamespace(st_dev=i, st_mode=stat.S_IFDIR, st_ino=42) for i in (1,2)]
                with patch("pathlib.Path.read_text", return_value=table), patch.object(os, "stat", side_effect=roots):
                    with unix_nfs.worker(mounts, posix_acl=acl):
                        self.assertTrue(unix_nfs.active())
            first, second = (kinds[r] for r in roles)
            check(first, second)
            for a, b, acl in [(first, second, False), (second, first, True),
                              (first.replace(",acl", ",noacl"), second.replace(",acl", ",noacl"), True)]:
                with self.assertRaises(ValueError):
                    check(a, b, acl)
                self.assertFalse(unix_nfs.active())
