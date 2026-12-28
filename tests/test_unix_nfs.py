import errno
import os
import stat
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from k8ator import group_cutover as gc, unix_nfs, worker_loss
from k8ator.static_volume import pair_problems
from test_group_cutover import claim, volume


def plan():
    ids = {"claimUid": "claim-a", "pvUid": "pv-a"}
    return dict(namespace="lab", runId="simple", image="example:v1", fidelity="posix",
                externalWriterExclusion="operator-asserted", confirmOverwriteDestination=True,
                stateStorageClass="scratch", parallelCopies=1, quiesce="manual", fileOwners=True,
                unixNfs="destination", unixModeOnly=True, members=[
                    dict(sourceClaim="a", sourcePv="first", destinationClaim="b", destinationPv="second",
                         targetStorageClass="share", volumeMode="Filesystem",
                         expected=dict(source=ids, destination=dict(claimUid="claim-b", pvUid="pv-b")))])


class UnixFiles(unittest.TestCase):
    def test_recovery_contends_without_bypassing_or_replacing_the_lease(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            with gc.StageLease(d) as first:
                inode = os.fstat(first.fd).st_ino
                with self.assertRaisesRegex(ValueError, "held"):
                    with gc.StageLease(d):
                        self.fail()
                def release(wait):
                    first.__exit__(None, None, None)
                with patch.object(gc.time, "sleep", side_effect=release) as sleep:
                    with gc.StageLease(d, recovery=True) as second:
                        self.assertEqual(os.fstat(second.fd).st_ino, inode)
                    sleep.assert_called_once()
            with gc.StageLease(d):
                with patch.object(gc.time, "monotonic", side_effect=[0, 181]):
                    with self.assertRaisesRegex(ValueError, "held"):
                        with gc.StageLease(d, recovery=True):
                            self.fail()
            with patch.object(gc.fcntl, "flock", side_effect=lambda *a: Path(d, "lease").unlink()):
                with self.assertRaises(FileNotFoundError):
                    with gc.StageLease(d, recovery=True):
                        self.fail()

    @patch.object(unix_nfs,"SHARED",frozenset({"ceph"}))
    @patch.object(unix_nfs,"SHARED_DECLARATIONS",frozenset({"ceph",None,""}))
    def test_shared_posix_needs_explicit_linux_acl_and_kernel_mount(self):
        p = dict(plan(), unixNfs="shared", linkAware=True, unixModeOnly=False, unixPosixAcl=True)
        canonical = gc.normalize_plan(p)
        self.assertEqual(canonical, gc.normalize_plan(canonical))
        self.assertIn("shared", gc.helper_command(canonical["members"][0], canonical))
        for mismatch in (dict(unixPosixAcl=False, unixModeOnly=True), dict(nativeNfs4Acl=True),
                         dict(externalWriterExclusion=""), dict(linkAware=False)):
            with self.assertRaises(gc.CutoverError):
                gc.normalize_plan(dict(p, **mismatch))
        a, b = volume("first", "v1", "a", "a"), volume("second", "v2", "b", "b")
        x, y = claim("a", "a", "first"), claim("b", "b", "second")
        for obj in (a, b, x, y):
            obj["spec"]["accessModes"] = ["ReadWriteMany"]
        for v in (a, b):
            v["spec"]["csi"].pop("fsType", None)
        self.assertFalse(pair_problems(a, b, x, y, "posix", unix_nfs="shared"))
        self.assertTrue(pair_problems(a, b, x, y, "posix", unix_nfs="both"))
        self.assertTrue(pair_problems(a, b, x, y, "posix"))
        b["spec"]["csi"]["fsType"] = "xfs"
        self.assertTrue(pair_problems(a, b, x, y, "posix", unix_nfs="shared"))
        row = "20 1 0:9 / /src ro,relatime - ceph server rw,acl"
        check = lambda s: unix_nfs.mount_policy(s, "/src", True, True, shared=True)
        self.assertEqual(("ceph", True), check(row))
        for mismatch in ("ext4", "nfs", "tmpfs", "cifs", "fuse", "unknown"):
            with self.assertRaises(ValueError):
                check(row.replace("ceph", mismatch))
        for mismatch in (row.replace("acl", "noacl"), row.replace("ro,", "rw,"),
                         row.replace("/ /src", "/nested /src"), row + ",seclabel",
                         row + "\n" + row.replace("/src", "/src/nested")):
            with self.assertRaises(ValueError):
                check(mismatch)

    def test_native_acl_is_mutually_exclusive_and_travels_with_plan(self):
        pair = dict(plan(), unixNfs="both", unixModeOnly=False, nativeNfs4Acl=True, linkAware=True)
        p = gc.normalize_plan(pair)
        self.assertTrue(gc.blank_journal(p, "someone")["nativeNfs4Acl"])
        self.assertIn("--native-nfs4-acl",gc.helper_command(p["members"][0],p))
        for options in (dict(unixPosixAcl=True), dict(unixModeOnly=True), dict(unixNfs="source"),
                        dict(nativeNfs4Acl=1), dict(linkAware=False)):
            with self.assertRaises(gc.CutoverError):
                gc.normalize_plan(dict(pair, **options))

    def test_only_canonical_native_bytes_and_no_following_links(self):
        import struct
        acl = struct.pack(">IIIII", 1, 0, 0, 1, 3) + b"123X"
        with patch.object(unix_nfs, "_native_acl", True), patch.object(os, "getxattr", return_value=acl):
            self.assertEqual(unix_nfs.native_permissions(3)[unix_nfs.NATIVE], acl[:-1]+bytes(1))
            with self.assertRaises(ValueError):
                unix_nfs.native_permissions("/a/link")

    def test_explicit_contract(self):
        p = gc.normalize_plan(plan())
        self.assertEqual(p, gc.normalize_plan(p))
        self.assertTrue(gc.blank_journal(p, "someone")["unixModeOnly"])
        self.assertIn("--unix-nfs", gc.helper_command(p["members"][0], p))
        self.assertFalse(worker_loss.file_copy(p, p["members"][0]))
        self.assertTrue(worker_loss.file_copy(dict(p, stateClaim="s"), p["members"][0]))
        for opts in (dict(unixNfs="unknown"), dict(unixModeOnly=False), dict(warm=True, cloneSeed=True), dict(linkAware=1),
                     dict(stateStorageClass=""), dict(fileOwners=False), dict(externalWriterExclusion="none"),
                     dict(parallelCopies=2), dict(selinux={"required": True})):
            with self.subTest(opts=opts), self.assertRaises(gc.CutoverError):
                gc.normalize_plan(dict(plan(), **opts))

    def test_two_exports_and_explicit_posix_access_lists(self):
        p = dict(plan(), unixNfs="both", unixModeOnly=False, unixPosixAcl=True, linkAware=True)
        normalized = gc.normalize_plan(p)
        self.assertEqual(normalized, gc.normalize_plan(normalized))
        self.assertTrue(gc.blank_journal(normalized, "w")["unixPosixAcl"])
        args = gc.helper_command(normalized["members"][0], normalized)
        self.assertIn("--link-aware", args)
        self.assertIn("--unix-posix-acl", args)
        for key, value in (("linkAware", False), ("unixModeOnly", True), ("unixPosixAcl", 1)):
            with self.assertRaises(gc.CutoverError):
                gc.normalize_plan(dict(p, **{key:value}))

    def test_only_matching_dynamic_nfs_shares_accept_rwx(self):
        a, b = volume("first", "v1", "a", "a"), volume("second", "v2", "b", "b")
        x, y = claim("a", "a", "first"), claim("b", "b", "second")
        for c in (a,b,x,y):
            c["spec"]["accessModes"] = ["ReadWriteMany"]
        for pv in (a,b):
            pv["spec"]["csi"]["fsType"] = "nfs"
        self.assertEqual([], pair_problems(a,b,x,y,"posix",unix_nfs="both"))
        self.assertTrue(pair_problems(a,b,x,y,"posix",unix_nfs="source"))
        self.assertTrue(pair_problems(a,b,x,y,"posix"))
        y["spec"]["accessModes"] = ["ReadWriteOnce"]
        self.assertTrue(pair_problems(a,b,x,y,"posix",unix_nfs="both"))
        y["spec"]["accessModes"] = ["ReadWriteMany"]
        b["spec"]["csi"]["fsType"] = "xfs"
        self.assertTrue(pair_problems(a,b,x,y,"posix",unix_nfs="both"))

    def test_linux_acl_requires_explicit_policy_and_visible_metadata(self):
        st = SimpleNamespace(st_dev=17, st_mode=stat.S_IFREG | 0o600)
        key = "system.posix_acl_access"
        def read(fd, name):
            if name == key:
                return b"acl"
            raise OSError(errno.ENODATA, "absent")
        with patch.object(unix_nfs, "_devices", {17:("nfs", False)}), patch.object(os,"getxattr", side_effect=read):
            with self.assertRaises(ValueError):
                unix_nfs.check_attributes(3, {key}, st)
            with patch.object(unix_nfs, "_posix_acl", True):
                self.assertEqual({key},unix_nfs.check_attributes(3, {key}, st))
                with self.assertRaises(ValueError):
                    unix_nfs.check_attributes(3, set(), st)
                with self.assertRaises(ValueError):
                    unix_nfs.check_attributes(3, {key,"system.nfs4_acl"}, st)

    def test_must_match_both_actual_pvs(self):
        a, b = volume("first", "v1", "a", "a"), volume("second", "v2", "b", "b")
        x, y = claim("a", "a", "first"), claim("b", "b", "second")
        a["spec"]["csi"]["fsType"] = "ext4"
        b["spec"]["csi"]["fsType"] = "nfs"
        self.assertTrue(pair_problems(a, b, x, y, "posix"))
        self.assertEqual([], pair_problems(a, b, x, y, "posix", unix_nfs="destination"))
        self.assertTrue(pair_problems(a, b, x, y, "posix", unix_nfs="source"))
        self.assertEqual([], pair_problems(b, a, y, x, "posix", unix_nfs="source"))
        for kind in ("cifs", "smb", "ext4", "", "other"):
            b["spec"]["csi"]["fsType"] = kind
            self.assertTrue(pair_problems(a, b, x, y, "posix", unix_nfs="destination"))
        b["spec"]["csi"]["fsType"] = "nfs"
        b["spec"]["volumeMode"] = "Block"
        self.assertTrue(pair_problems(a, b, x, y, "posix", unix_nfs="destination"))

    def test_only_distinct_read_only_nfs_roots_may_share_a_device(self):
        row = "19 18 0:43 / /a ro - nfs host:/a rw,vers=3,hard,sec=sys"
        pair = row + "\n" + row.replace("/a", "/b").replace("19 ", "20 ")
        def check(table, inode=42, writable=False, network=True):
            roots = [SimpleNamespace(st_dev=17, st_ino=n, st_mode=stat.S_IFDIR) for n in (41, inode)]
            with patch("pathlib.Path.read_text", return_value=table), patch.object(os, "stat", side_effect=roots):
                role = "nfs" if network else "disk"
                with unix_nfs.worker([("/a", True, role), ("/b", not writable, role)]):
                    self.assertTrue(unix_nfs.active())
        check(pair)
        for table, options in (
            (pair, {"inode": 41}), (pair, {"inode": 0}),
            (pair.replace("/b ro", "/b rw"), {"writable": True}),
            (pair.replace(" - nfs ", " - ext4 "), {"network": False}),
            (pair.replace("host:/b rw,vers=3", "host:/b rw,vers=4.2"), {}),
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                check(table, **options)
            self.assertFalse(unix_nfs.active())

    def test_no_hidden_submount_or_soft_export(self):
        line = "19 18 0:43 / /data ro,relatime - nfs4 host:/export rw,vers=4.2,hard,sec=sys"
        check = lambda table: unix_nfs.mount_policy(table, "/data", True, True)
        self.assertEqual(("nfs4", True), check(line))
        for bad in (line.replace("hard", "soft"), line.replace("ro,", "rw,"), line.replace("sys", "krb5"),
                    line.replace("hard", "seclabel"), line.replace(" / ", " /sub "), "",
                    line + "\n" + line.replace("/data", "/data/nested")):
            with self.assertRaises(ValueError):
                check(bad)

    def test_worker_categories_are_not_synthetic_nfs_inode_categories(self):
        st = SimpleNamespace(st_dev=17, st_mode=stat.S_IFREG | 0o640)
        label = b"system_u:object_r:nfs_t:s0\0"
        def get(path, key):
            if key == "security.selinux":
                return label
            raise OSError(errno.ENODATA, "absent")
        with patch.object(unix_nfs, "_devices", {17: ("nfs4", False)}), \
                patch.object(os, "getxattr", side_effect=get), \
                patch.object(unix_nfs.Path, "read_bytes", return_value=b"system_u:system_r:container_t:s0:c24,c27\0"):
            self.assertEqual(unix_nfs.check_attributes(3, set(), st), set())
            with self.assertRaises(ValueError):
                unix_nfs.check_attributes(3, {"security.selinux"}, st)
            for label in (b"system_u:object_r:nfs_t:s0:c24,c27\0", b"system_u:object_r:custom_t:s0\0"):
                with self.assertRaises(ValueError):
                    unix_nfs.check_attributes(3, set(), st)
            with patch.object(unix_nfs, "_devices", {17: ("ext4", False)}):
                label = unix_nfs.worker_labels.UNLABELED
                with self.assertRaises(ValueError):
                    unix_nfs.check_attributes(3, set(), st)

    def test_network_filesystem_context_only_on_unlabeled_nfs(self):
        st = SimpleNamespace(st_dev=17, st_mode=stat.S_IFDIR | 0o750)
        default = b"system_u:object_r:network_fs_t:s0\0"
        label = default

        def get(path, key):
            if key == "security.selinux":
                return label
            raise OSError(errno.ENODATA, "absent")

        with patch.object(os, "getxattr", side_effect=get), \
                patch.object(unix_nfs.Path, "read_bytes", return_value=b"system_u:system_r:pod_t:s0\0"):
            for kind in ("nfs", "nfs4", "ext4", "xfs", "ceph"):
                with self.subTest(kind=kind), patch.object(unix_nfs, "_devices", {17: (kind, False)}):
                    label = default
                    if kind in unix_nfs.NETWORK:
                        self.assertEqual(unix_nfs.check_attributes(3, {"security.selinux"}, st), set())
                    else:
                        with self.assertRaises(ValueError):
                            unix_nfs.check_attributes(3, {"security.selinux"}, st)
                    for label in (default[:-1] + b":c12\0", b"system_u:object_r:custom_t:s0\0", None):
                        with self.assertRaises(ValueError):
                            unix_nfs.check_attributes(3, {"security.selinux"}, st)

    def test_unsupported_security_and_application_data_refused(self):
        st = SimpleNamespace(st_dev=17, st_mode=stat.S_IFREG | 0o600)
        with patch.object(unix_nfs, "_devices", {17: ("nfs", False)}):
            for key in ("user.data", "trusted.test", "security.capability", "system.posix_acl_access"):
                with self.assertRaises(ValueError):
                    unix_nfs.check_attributes(3, {key}, st)
            with patch.object(os, "getxattr", return_value=b"hidden acl"), self.assertRaises(ValueError):
                unix_nfs.check_attributes(3, set(), st)
            with patch.object(os, "getxattr", side_effect=OSError(errno.EACCES, "denied")), self.assertRaises(OSError):
                unix_nfs.check_attributes(3, set(), st)
        with patch.object(unix_nfs, "_devices", {17: ("ext4", False)}):
            with patch.object(os, "getxattr", return_value=b"system_u:object_r:private_t:s0\0"), self.assertRaises(ValueError):
                unix_nfs.check_attributes(3, {"security.selinux"}, st)

class ConsoleRequest(unittest.TestCase):
    def test_operator_configuration_and_scope(self):
        body=dict(stopFirst=True, unixNfs="source", unixModeOnly=True, externalWriterExclusion="operator-asserted")
        def check(ns="lab", **changes):
            return unix_nfs.dashboard_request(dict(body, **changes), ns, [{}])
        self.assertEqual(unix_nfs.dashboard_request({}, "lab", []), {})
        with patch.dict(os.environ, {"K8ATOR_CONTROLLER": "managed", "K8ATOR_FILE_OWNER_NAMESPACES":"lab",
                                     "K8ATOR_STATE_STORAGE_CLASS":"scratch", "K8ATOR_VERIFY_VOLUME_LABELS":"0"}):
            options=check()
            self.assertEqual(options["stateStorageClass"], "scratch")
            self.assertEqual(options["parallelCopies"], 1)
            self.assertTrue(options["fileOwners"])
            for choice in (dict(ns="other"), dict(stopFirst=0),dict(unixModeOnly=1),
                           dict(externalWriterExclusion="none"),dict(stateStorageClass="my-choice"),
                           dict(notBefore="tomorrow"),dict(linkAware=1),dict(snapshotClass="c"),
                           dict(cloneSeed=True),dict(parallelCopies=2),dict(unixNfs="unknown")):
                with self.subTest(choice=choice), self.assertRaises(ValueError):
                    check(**choice)
            self.assertTrue(check(stopFirst=False)["fileOwners"])
            for stop in (True, False):
                self.assertEqual(check(stopFirst=stop, notBefore="2036-09-18T01:24:00+04:00"), options)
                with self.assertRaisesRegex(ValueError, "timezone"):
                    check(stopFirst=stop, notBefore="2036-09-18T01:24:00")
            self.assertEqual("auto", unix_nfs.dashboard_request(body, "lab", [{}, {}])["parallelCopies"])
            for key,value in [("K8ATOR_VERIFY_VOLUME_LABELS","1"),("K8ATOR_STATE_STORAGE_CLASS",""),
                              ("K8ATOR_CONTROLLER","")]:
                with patch.dict(os.environ, {key:value}),self.assertRaises(ValueError):
                    check()

    def test_before_submission(self):
        a,b=volume("first","v1","a","a"),volume("second","v2","b","b")
        x,y=claim("a","a","first"),claim("b","b","second")
        a["spec"]["csi"]["fsType"]="ext4"
        b["spec"]["csi"]["fsType"]="nfs"
        def check(options):
            unix_nfs.dashboard_pair(options,x,y,a,b)
        check({"unixNfs":"destination"})
        unix_nfs.dashboard_pair({"unixNfs":"source"},y,x,b,a)
        for options in ({},{"unixNfs":"source"}):
            with self.assertRaises(ValueError):
                check(options)
        for obj,key,value in [(a["spec"]["claimRef"],"uid","other"),(x["status"],"phase","Pending"),
                               (y["spec"],"accessModes",["ReadWriteMany"]),(b["metadata"],"deletionTimestamp","now")]:
            with patch.dict(obj,{key:value}),self.assertRaises(ValueError):
                check({"unixNfs":"destination"})


    def test_group_pins_and_aliases(self):
        p = dict(plan(), warm=True, parallelCopies="auto")
        p["members"].append(dict(p["members"][0], sourceClaim="c", destinationClaim="d",
                                 sourcePv="third", destinationPv="fourth", expected={
            "source": {"claimUid": "claim-c", "pvUid": "pv-c"},
            "destination": {"claimUid": "claim-d", "pvUid": "pv-d"}}))
        normalized = gc.normalize_plan(p)
        self.assertEqual(normalized, gc.normalize_plan(normalized))
        self.assertTrue(normalized["warm"])
        self.assertEqual("auto", normalized["parallelCopies"])
        for key, value in (("pvUid", "pv-b"), ("claimUid", "claim-a")):
            with patch.dict(p["members"][1]["expected"]["destination"], {key: value}), self.assertRaises(gc.CutoverError):
                gc.normalize_plan(p)
        seen = set()
        pv = {"spec": {"csi": {"driver": "test.csi", "volumeHandle": "shared"}}}
        unix_nfs.unique_volume(seen, pv)
        with self.assertRaises(ValueError):
            unix_nfs.unique_volume(seen, pv)
        with self.assertRaises(ValueError):
            unix_nfs.unique_volume(seen, {})

    def test_live_mount_only_shared_on_application_node(self):
        p = gc.normalize_plan(dict(plan(), warm=True))
        for stage, node, shared in (("initial", "worker", True), ("warm", "worker", True),
                                     ("initial", None, False), ("final-quiesced", "worker", False)):
            m = dict(p["members"][0], copyPass=stage, warmNode=node, sharePublication=True)
            spec = gc.helper_pod("lab", "simple", m, p, "token")["spec"]
            self.assertEqual(spec["volumes"][0]["persistentVolumeClaim"].get("readOnly", False), not shared)
            self.assertTrue(spec["containers"][0]["volumeMounts"][0]["readOnly"])
            if shared:
                self.assertIn("worker", str(spec["affinity"]))
            for c in spec.get("initContainers", []):
                self.assertFalse(any(v["name"] == "source" for v in c.get("volumeMounts", [])))

    def test_group_readback_probes_all_before_verifying(self):
        from k8ator import fresh_read
        args = SimpleNamespace(mount=["a=/a", "b=/b"], profile="posix", unix_nfs="destination",
                               link_aware=False, termination_report=None)
        with patch("k8ator.worker_labels.start"), patch.object(fresh_read.fs_recovery, "probe"), \
                patch.object(unix_nfs, "worker") as scope, patch.object(fresh_read, "verify_tree", return_value={}) as verify:
            self.assertEqual(0, fresh_read.read_all(args))
            scope.assert_called_once_with([("/a", True, "nfs"), ("/b", True, "nfs")], posix_acl=False, native_acl=False)
            self.assertEqual(2, verify.call_count)
            args.mount.append("a=/other")
            with self.assertRaises(ValueError):
                fresh_read.read_all(args)
