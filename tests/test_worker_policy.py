import copy
import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from k8ator import worker_policy as policy, worker_labels as labels
from k8ator.cutover_api import block_probe_pod, probe_pod
from k8ator.group_cutover import render_bundle, normalize_plan, CutoverError
from k8ator.mount_gate import admission_mount_reasons, GATE
from k8ator.provision import placement_pod


def migration(n=1, block=False):
    mode = "Block" if block else "Filesystem"
    return dict(namespace="lab", runId="move", quiesce="manual", fidelity="block" if block else "posix",
                members=[dict(sourceClaim=f"app-{i}", destinationClaim=f"new-{i}",
                              volumeMode=mode, targetStorageClass="new") for i in range(n)])


def consumer(group, change="OnRootMismatch"):
    return {"spec": {"securityContext": {"fsGroup": group, "fsGroupChangePolicy": change},
                     "volumes": [{"persistentVolumeClaim": {"claimName": "app-0"}}]}}


class WorkerAdmission(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"K8ATOR_POD_PREFLIGHT": "1"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.pods = []

    def admit(self, method, path, pod, token):
        self.assertEqual((method, path, token), ("POST", "/api/v1/namespaces/lab/pods?dryRun=All", "operator"))
        self.assertIn({"name": GATE}, pod["spec"]["schedulingGates"])
        self.assertIs(pod["spec"]["automountServiceAccountToken"], False)
        self.pods.append(pod["spec"])
        return copy.deepcopy(pod)

    def test_default_run_keeps_portable_workers(self):
        bundle = render_bundle(migration())
        job = next(o for o in bundle if o["kind"] == "Job")
        coordinator = job["spec"]["template"]["spec"]
        security = coordinator["containers"][0]["securityContext"]
        self.assertNotIn("runAsUser", security)
        self.assertTrue(security["runAsNonRoot"])
        self.assertEqual(security["seccompProfile"]["type"], "RuntimeDefault")
        policy.check_admission(bundle, self.admit, "operator")
        self.assertEqual(len(self.pods), 2)
        for spec in self.pods:
            self.assertNotIn("serviceAccountName", spec)
            self.assertNotIn("fsGroup", spec["securityContext"])
            self.assertEqual(spec["securityContext"]["runAsUser"], 65532)

    def test_file_scope_bounded_bulk_preflight(self):
        os.environ.update(K8ATOR_FILE_OWNER_NAMESPACES="lab", K8ATOR_FILE_WORKER_ACCOUNT="files",
                          K8ATOR_PROBE_WORKER_ACCOUNT="probe", K8ATOR_VERIFY_VOLUME_LABELS="1")
        plan = dict(migration(200), fileOwners=True, restartGroups={"app-0": 1234})
        bundle = render_bundle(plan)
        policy.check_admission(bundle, self.admit, "operator")
        self.assertEqual(len(self.pods), 2)
        for spec in self.pods:
            self.assertEqual(spec["serviceAccountName"], "files")
            self.assertIn(dict(name="K8ATOR_CHECK_FILE_LABELS", value="1"), spec["containers"][0]["env"])
        self.assertIn(dict(name="K8ATOR_RESTART_GROUP", value="1234"), self.pods[0]["containers"][0]["env"])
        self.assertNotIn("K8ATOR_RESTART_GROUP", str(self.pods[1]))
        job = next(o for o in bundle if o["kind"] == "Job")
        coordinator = job["spec"]["template"]["spec"]
        self.assertNotIn(coordinator["serviceAccountName"], ["files", "probe"])
        self.assertIn(dict(name="K8ATOR_FILE_WORKER_ACCOUNT", value="files"), coordinator["containers"][0]["env"])
        with self.assertRaisesRegex(ValueError, "Link"):
            policy.check_admission(render_bundle(dict(plan, linkAware=True)), self.admit, "operator")

    def test_device_owner_is_explicit_and_excludes_files_and_coordinators(self):
        from k8ator.block_cutover import helper_pod as standalone
        os.environ.update(K8ATOR_RAW_DEVICE_OWNER_NAMESPACES="lab", K8ATOR_PROBE_WORKER_ACCOUNT="probe")
        rendered = render_bundle(migration(block=True))
        job = next(o for o in rendered if o["kind"] == "Job")
        executor = job["spec"]["template"]["spec"]["containers"][0]
        self.assertTrue(executor["securityContext"]["runAsNonRoot"])
        self.assertIn(dict(name="K8ATOR_RAW_DEVICE_OWNER_NAMESPACES", value="lab"), executor["env"])
        policy.check_admission(rendered, self.admit, "operator")
        self.assertEqual(len(self.pods), 2)
        for spec in self.pods + [block_probe_pod("lab", "p", "a", "image")["spec"],
                                 standalone("lab", "move", "src", "dst", "image", None)["spec"]]:
            self.assertIs(spec["automountServiceAccountToken"], False)
            self.assertEqual(spec["serviceAccountName"], "k8ator-device-owner")
            self.assertEqual(spec["securityContext"]["runAsUser"], 0)
            ctx = spec["containers"][0]["securityContext"]
            self.assertEqual(ctx["capabilities"], {"drop": ["ALL"]})
            self.assertTrue(ctx["readOnlyRootFilesystem"])
            self.assertFalse(ctx["allowPrivilegeEscalation"])
            self.assertEqual(ctx["runAsUser"], 0)
        for pod in (probe_pod("lab", "test", "claim", "image"),
                    block_probe_pod("lab-other", "test", "claim", "image")):
            self.assertTrue(pod["spec"]["securityContext"]["runAsNonRoot"])
            self.assertEqual(pod["spec"]["serviceAccountName"], "probe")
        with self.assertRaises(ValueError):
            policy.configure_device("lab", probe_pod("lab", "test", "a", "image")["spec"])
        bad = copy.deepcopy(self.pods[0])
        bad["volumes"].append({"name": "other", "hostPath": {"path": "/"}})
        with self.assertRaises(ValueError):
            policy.configure_device("lab", bad)

    def test_device_and_placement_use_only_separate_nonroot_identity(self):
        os.environ.update(K8ATOR_PROBE_WORKER_ACCOUNT="probe", K8ATOR_FILE_WORKER_ACCOUNT="files")
        policy.check_admission(render_bundle(migration(block=True)), self.admit, "operator")
        self.assertEqual(len(self.pods), 2)
        reader = self.pods[1]
        self.assertEqual(len(reader["volumes"]), 1)
        self.assertTrue(reader["volumes"][0]["persistentVolumeClaim"]["readOnly"])
        self.assertIn("k8ator.block_ready", reader["containers"][0]["command"])
        for spec in self.pods + [p["spec"] for p in (
                placement_pod("lab", "target", "uid", "image", {}),
                probe_pod("lab", "probe", "claim", "image"),
                block_probe_pod("lab", "probe", "claim", "image"))]:
            self.assertEqual(spec["serviceAccountName"], "probe")
            self.assertIs(spec["automountServiceAccountToken"], False)
            c = spec["containers"][0]["securityContext"]
            self.assertEqual(c["capabilities"], {"drop": ["ALL"]})
            self.assertTrue(c.get("runAsNonRoot") or spec["securityContext"]["runAsNonRoot"])

    def test_reject_missing_permission_and_injected_access(self):
        bundle = render_bundle(migration())
        with self.assertRaisesRegex(ValueError, "403"):
            policy.check_admission(bundle, lambda *a: {"code": 403}, "operator")
        pod = probe_pod("lab", "test", "claim", "image")
        for change in (dict(serviceAccountName="other"), dict(automountServiceAccountToken=True),
                       dict(securityContext={"fsGroup": 1001}),
                       dict(securityContext={"seLinuxChangePolicy": "Recursive"})):
            other = copy.deepcopy(pod)
            other["spec"].update(change)
            self.assertTrue(admission_mount_reasons(pod, other))
        for account in ("default", "a/b", "bad.name"):
            os.environ["K8ATOR_FILE_WORKER_ACCOUNT"] = account
            with self.assertRaises(ValueError):
                policy.configure_files({"automountServiceAccountToken": False})
        os.environ["K8ATOR_FILE_WORKER_ACCOUNT"] = "data"
        with self.assertRaises(ValueError):
            policy.configure_files({})

    def test_review_actual_reader_and_clean_only_the_refused_attempt(self):
        from k8ator.fresh_read import verifier_job
        from k8ator.mount_gate import MountGateRefusal
        job = verifier_job("lab", "change", 1, ["source"], "image")
        policy.configure_reader("lab", job)
        pod = copy.deepcopy(job["spec"]["template"])
        pod["metadata"].update(name="reader", uid="a-pod", resourceVersion="123")
        calls = []

        def api(method, path, body, token):
            calls.append((method, path, body))
            if method == "PATCH":
                return {"metadata": {"uid": "a-pod"}, "spec": {}}
            return pod

        policy.release_reader(api, "caller", "lab", job, "a-job", pod)
        self.assertEqual([c[0] for c in calls], ["GET", "GET", "PATCH"])
        self.assertEqual(calls[-1][2]["metadata"]["resourceVersion"], "123")
        calls.clear()
        pod["spec"]["securityContext"]["fsGroup"] = 55
        with self.assertRaises(MountGateRefusal):
            policy.release_reader(api, "caller", "lab", job, "a-job", pod)
        self.assertEqual([c[0] for c in calls], ["GET", "DELETE", "DELETE"])
        self.assertEqual(calls[-1][2]["preconditions"]["uid"], "a-job")
        self.assertEqual(calls[-2][2]["preconditions"]["uid"], "a-pod")

    def test_pin_admitted_restart_group(self):
        plan = dict(migration(), fileOwners=True)
        api = lambda *args: {"items": [consumer(1234)]}
        policy.pin_restart_groups(plan, api, "test")
        self.assertNotIn("restartGroups", plan)
        os.environ["K8ATOR_VERIFY_VOLUME_LABELS"] = "1"
        policy.pin_restart_groups(plan, api, "test")
        self.assertEqual(normalize_plan(plan)["restartGroups"], {"app-0": 1234})
        for bad in ({"other": 123}, {"app-0": True}, {"app-0": -1}):
            with self.assertRaises(CutoverError):
                normalize_plan(dict(plan, restartGroups=bad))
        for items in ([consumer(11, None)], [consumer(11, "Always")], [consumer(11), consumer(12)]):
            with self.assertRaises(ValueError):
                policy.restart_groups(plan, items)
        self.assertEqual(policy.restart_groups(plan, [dict(consumer(11, "Always"), status={"phase": "Succeeded"})]), {})
        with self.assertRaises(ValueError):
            policy.pin_restart_groups(plan, lambda *a: {"items": [], "metadata": {"continue": "more"}}, "token")


class ManagedLabels(unittest.TestCase):
    def test_default_label_requires_matching_mounts_and_uncategorized_worker(self):
        mount = "41 32 8:1 / /src ro,nosuid - ext4 /dev/x rw,seclabel"
        with patch.dict(os.environ, {"K8ATOR_CHECK_FILE_LABELS": "1"}), patch.object(labels, "_expected", None), \
             patch.object(labels.Path, "read_bytes", return_value=b"system_u:system_r:worker_t:s0") as process, \
             patch.object(labels.Path, "read_text", return_value=mount), \
             patch.object(os, "getxattr", return_value=labels.UNLABELED) as get:
            labels.start([("/src", True)])
            self.assertTrue(labels.active())
            self.assertIsNone(labels.check_inode(7, set()))
            self.assertEqual(labels.check_inode(7, {labels.LABEL}), labels.UNLABELED)
            get.return_value = b"system_u:object_r:another_t:s0"
            with self.assertRaises(ValueError):
                labels.check_inode(8, set())
            with self.assertRaises(ValueError):
                labels.start([("/src", True)])
            self.assertFalse(labels.active())
            get.return_value = labels.UNLABELED
            process.return_value = b"system_u:system_r:container_t:s0:c23,c49"
            with self.assertRaises(ValueError):
                labels.start([("/src", True)])

    def test_default_label_never_converts_implicit_to_explicit(self):
        from k8ator import fidelity
        with patch.object(labels, "_expected", labels.UNLABELED), \
             patch.object(os, "getxattr", return_value=labels.UNLABELED), \
             patch.object(os, "listxattr", return_value=[]) as names, patch.object(os, "setxattr") as write:
            with self.assertRaisesRegex(ValueError, "destination SELinux"):
                fidelity.apply_security(7, "posix", (1, 1, 0o600, {labels.LABEL:labels.UNLABELED}))
            names.return_value = [labels.LABEL]
            with self.assertRaisesRegex(ValueError, "destination SELinux"):
                fidelity.apply_security(7, "posix", (1, 1, 0o600, {}))
            write.assert_not_called()

    def test_root_would_trigger_kubelet_rewrite(self):
        labels.check_restart_root(SimpleNamespace(st_gid=7, st_mode=0o2775), 7)
        for gid, mode in ((8, 0o2775), (7, 0o775), (7, 0o2750)):
            with self.assertRaises(ValueError):
                labels.check_restart_root(SimpleNamespace(st_gid=gid, st_mode=mode), 7)

    def test_mounts_need_visible_per_inode_labels(self):
        row = "41 32 8:1 / /src ro,nosuid - ext4 /dev/x rw,seclabel"
        labels._check_mount(row, "/src", True)
        labels._check_mount(row.replace("ext4", "xfs"), "/src", True)
        for table in ("", row+"\n"+row, row+",context=x", row.replace("seclabel","relatime"),
                      row.replace("ext4", "nfs4"), row.replace(" ro,", " rw,"), row.replace(" / ", " /sub ")):
            with self.assertRaises(ValueError):
                labels._check_mount(table, "/src", True)

    def test_indexed_worker_includes_category_and_never_sets_it(self):
        from k8ator import posix_tree as trees
        target = b"system_u:object_r:container_file_t:s0:c7,c28\0"
        meta = dict(kind="file", uid=0, gid=0, mode=0o644, mtime_ns=5, atime_ns=4,
                    user={"user.tag": b"x"}, acl={labels.LABEL: target})
        with patch.object(labels, "_expected", target), patch.object(os, "listxattr", return_value=[labels.LABEL]), \
             patch.object(os, "getxattr", return_value=target), patch.object(os, "setxattr") as write, \
             patch.object(os, "fchmod"), patch.object(os, "fchown") as chown, patch.object(os, "utime"):
            self.assertEqual(trees._scan_names(8, [labels.LABEL], "item")[1], meta["acl"])
            trees._apply_meta(8, meta, "item")
            write.assert_called_once_with(8, "user.tag", b"x")
            with self.assertRaises(trees.PosixRefusal):
                trees._apply_meta(8, dict(meta, acl={}), "item")
            self.assertEqual(1, chown.call_count)
            with self.assertRaises(trees.PosixRefusal):
                trees._scan_names(8, [labels.LABEL, "security.capability"], "item")
            with self.assertRaisesRegex(ValueError, "Missing SELinux"):
                trees._scan_names(8, [], "item")

    def test_indexed_symlink_label_checked_without_following_or_relabeling(self):
        from k8ator import posix_tree as trees
        target = b"system_u:object_r:container_file_t:s0:c7,c28\0"
        meta = dict(uid=0, gid=0, mtime_ns=5, atime_ns=4, acl={labels.LABEL: target})
        with patch.object(labels, "_expected", target), patch.object(os, "listxattr", return_value=[labels.LABEL]), \
             patch.object(os, "getxattr", return_value=target) as read, patch.object(os, "setxattr") as write, \
             patch.object(os, "chown") as chown, patch.object(os, "utime"):
            trees._apply_link_meta(9, "ref", meta)
            read.assert_called_once_with("/proc/self/fd/9/ref", labels.LABEL, follow_symlinks=False)
            read.return_value = target.replace(b"c28", b"c29")
            with self.assertRaisesRegex(ValueError, "Unexpected SELinux"):
                trees._apply_link_meta(9, "ref", meta)
            self.assertEqual(1, chown.call_count)
            write.assert_not_called()

    def test_require_exact_label(self):
        with self.assertRaises(ValueError):
            labels._file_context(b"system_u:system_r:container_t:s0")
        target = labels._file_context(b"system_u:system_r:container_t:s0:c7,c28\n")
        self.assertEqual(target, b"system_u:object_r:container_file_t:s0:c7,c28\0")
        with patch.object(labels, "_expected", target), patch.object(os, "getxattr", return_value=target) as read:
            self.assertEqual(labels.check_inode(7, {labels.LABEL}), target)
            read.return_value = target.replace(b"c28", b"c29")
            with self.assertRaises(ValueError):
                labels.check_inode("/src/a", {labels.LABEL})
            with self.assertRaises(ValueError):
                labels.check_inode(7, set())
