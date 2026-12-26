"""Online filesystem preflight owns only its short-lived, identity-checked claim."""
import copy
import unittest
from unittest.mock import patch

from k8ator import preflight_clone as clone
from k8ator.clone_cleanup import ATTACHMENTS
from k8ator.cutover_api import CutoverAdmissionError, cluster_probe, source_probe_node


class ActivePreflight(unittest.TestCase):
    def setUp(self):
        approved = patch.dict("os.environ", K8ATOR_CLONE_DRIVERS="example.csi")
        approved.start()
        self.addCleanup(approved.stop)
        self.base = "/api/v1/namespaces/app/persistentvolumeclaims"
        self.src = dict(name="live", uid="src", pv="original", pvUid="v1", driver="example.csi",
                        handle="h1", csiFsType="ext4", accessModes=["ReadWriteOnce"])
        self.dst = dict(name="stage", uid="dst", pv="future", pvUid="v2", driver="example.csi", handle="h2")
        self.source = dict(metadata=dict(name="live", namespace="app", uid="src"), status={"phase": "Bound"},
                           spec=dict(volumeName="original", storageClassName="fast", accessModes=["ReadWriteOnce"]))
        self.storage = dict(metadata={"uid": "sc"}, provisioner="example.csi", reclaimPolicy="Delete")
        self.volumes = {s["pv"]: self.volume(s["pv"], s["pvUid"], s["name"], s["uid"], s["handle"])
                        for s in (self.src, self.dst)}
        self.created, self.deleted, self.inspected = [], [], []
        self.temporary = None
        self.allowed = True
        self.on_create = lambda: None
        self.on_probe = lambda: None
        self.on_delete = lambda: self.volumes.pop("isolated", None)
        self.attachments = []

    def volume(self, name, uid, pvc, pvc_uid, handle):
        return dict(metadata=dict(name=name, uid=uid, annotations={"pv.kubernetes.io/provisioned-by": "example.csi"}),
                    spec=dict(persistentVolumeReclaimPolicy="Delete", storageClassName="fast", capacity={"storage": "1Gi"},
                              claimRef=dict(namespace="app", name=pvc, uid=pvc_uid),
                              csi=dict(driver="example.csi", fsType="ext4", volumeHandle=handle)), status={"phase": "Bound"})

    def kube(self, method, path, body, token):
        if method == "GET":
            if path == ATTACHMENTS:
                return {"items": self.attachments}
            if path.startswith(ATTACHMENTS + "/"):
                return next((a for a in self.attachments if a["metadata"]["name"] == path.split("/")[-1]),
                            {"code": 404})
            if path.startswith("/api/v1/persistentvolumes/"):
                return self.volumes.get(path.split("/")[-1], {"code": 404})
            if path.endswith("storageclasses/fast"):
                return self.storage
            if path == self.base + "/live":
                return self.source
            self.assertEqual(path, self.base + "/" + self.created[-1])
            return self.temporary or {"code": 404}
        if path.endswith("selfsubjectaccessreviews"):
            return {"status": {"allowed": self.allowed}}
        if method == "POST":
            self.assertEqual(path, self.base)
            name = body["metadata"]["name"]
            self.assertEqual(body["spec"]["dataSource"], {"kind": "PersistentVolumeClaim", "name": "live"})
            self.created.append(name)
            self.temporary = copy.deepcopy(body)
            self.temporary["metadata"].update(uid="temporary", resourceVersion="11")
            self.temporary["spec"].update(dataSourceRef=body["spec"]["dataSource"], volumeName="isolated")
            self.temporary["status"] = {"phase": "Bound"}
            self.volumes["isolated"] = self.volume("isolated", "v3", name, "temporary", "h3")
            self.on_create()
            return self.temporary
        self.assertEqual(method, "DELETE")
        self.assertEqual(path, self.base + "/" + self.created[-1])
        self.assertEqual(body["preconditions"], {"uid": "temporary", "resourceVersion": "11"})
        self.deleted.append(self.created[-1])
        self.temporary = None
        self.on_delete()
        return {"code": 200}

    def probe(self, kube, token, ns, name, image, run, uid, *, confirm):
        self.assertEqual((name, uid), (self.created[-1], "temporary"))
        self.inspected.append(name)
        self.on_probe()
        confirm()
        return {"fstype": "ext4"}

    def inspect(self):
        with patch("k8ator.cutover_api.cluster_probe", self.probe):
            return clone.inspect_active(self.kube, "caller", "app", self.src, self.dst, "image", "run")

    @staticmethod
    def attachment(volume):
        return {"metadata": {"name": "attach-" + volume, "uid": "id-" + volume},
                "spec": {"source": {"persistentVolumeName": volume}}}

    def test_waits_for_own_detach_then_for_reclaim_without_touching_other_volumes(self):
        other = self.attachment("original")
        self.attachments = [other, self.attachment("isolated")]
        self.on_delete = lambda: None
        def advance(_):
            if len(self.attachments) > 1:
                self.assertFalse(self.deleted)
                self.attachments.pop()
            else:
                self.assertEqual(self.created, self.deleted)
                self.volumes.pop("isolated")
        with patch.object(clone.time, "sleep", side_effect=advance) as sleep:
            self.assertEqual(self.inspect()["inspection"], "isolated-clone")
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(self.attachments, [other])
        self.assertEqual(set(self.volumes), {"original", "future"})

    def test_rechecks_binding_after_detach_before_delete(self):
        self.attachments = [self.attachment("isolated")]
        def replace(_):
            self.attachments.clear()
            self.volumes["isolated"]["metadata"]["uid"] = "new"
        with patch.object(clone.time, "sleep", side_effect=replace), self.assertRaisesRegex(
                CutoverAdmissionError, "cleanup"):
            self.inspect()
        self.assertFalse(self.deleted)

    def test_temporary_volume_replacement_is_not_a_reclaim_receipt(self):
        self.on_delete = lambda: self.volumes["isolated"]["metadata"].update(uid="new")
        with self.assertRaisesRegex(CutoverAdmissionError, "temporary PV"):
            self.inspect()
        self.assertEqual(len(self.deleted), 1)
        self.assertIn("isolated", self.volumes)

    def test_timeout_does_not_approve_or_retry_delete(self):
        self.on_delete = lambda: None
        with patch.object(clone.time, "monotonic", side_effect=[0, 1, 122]), self.assertRaisesRegex(
                CutoverAdmissionError, "Still waiting for temporary PV"):
            self.inspect()
        self.assertEqual(len(self.deleted), 1)

    def test_unknown_or_incomplete_attachment_list_stops_cleanup(self):
        for listing in ({"code": 403}, {"items": [], "metadata": {"continue": "next"}}):
            def api(method, path, body, token):
                return listing if path == ATTACHMENTS else self.kube(method, path, body, token)
            with patch("k8ator.cutover_api.cluster_probe", self.probe), self.assertRaisesRegex(
                    CutoverAdmissionError, "attachments"):
                clone.inspect_active(api, "caller", "app", self.src, self.dst, "image", "run")
        self.assertFalse(self.deleted)

    def test_attachment_permissions_checked_before_provisioning(self):
        def api(method, path, body, token):
            if path.endswith("selfsubjectaccessreviews"):
                attrs = body["spec"]["resourceAttributes"]
                if attrs["resource"] == "volumeattachments" and attrs["verb"] == "list":
                    return {"status": {"allowed": False}}
            return self.kube(method, path, body, token)
        with self.assertRaisesRegex(CutoverAdmissionError, "volumeattachments"):
            clone.inspect_active(api, "caller", "app", self.src, self.dst, "image", "run")
        self.assertFalse(self.created)

    def test_repeat_checks_get_distinct_clones_and_remove_only_their_own(self):
        for _ in range(2):
            self.assertEqual(self.inspect()["inspection"], "isolated-clone")
        self.assertEqual(len(set(self.created)), 2)
        self.assertEqual(self.created, self.inspected)
        self.assertEqual(self.created, self.deleted)

    def test_no_permission_or_disallowed_storage_never_creates_a_clone(self):
        self.allowed = False
        with self.assertRaises(CutoverAdmissionError):
            self.inspect()
        self.allowed = True
        for key, value in (("reclaimPolicy", "Retain"), ("volumeBindingMode", "WaitForFirstConsumer"),
                           ("provisioner", "changed")):
            with patch.dict(self.storage, {key: value}), self.assertRaises(CutoverAdmissionError):
                self.inspect()
        with patch.dict("os.environ", K8ATOR_CLONE_DRIVERS=""), self.assertRaises(CutoverAdmissionError):
            self.inspect()
        self.assertFalse(self.created)

    def test_clone_must_not_alias_either_live_volume(self):
        for handle in ("h1", "h2"):
            self.on_create = lambda: self.volumes["isolated"]["spec"]["csi"].update(volumeHandle=handle)
            with self.assertRaisesRegex(CutoverAdmissionError, "cleanup"):
                self.inspect()
        self.assertFalse(self.inspected)
        self.assertFalse(self.deleted)

    def test_replacement_during_probe_blocks_cleanup_and_handoff(self):
        self.on_probe = lambda: self.temporary["metadata"].update(uid="replacement")
        with self.assertRaisesRegex(CutoverAdmissionError, "cleanup"):
            self.inspect()
        self.assertFalse(self.deleted)

    def test_failed_probe_cleans_verified_clone(self):
        def fail():
            raise CutoverAdmissionError("No readable mount")
        self.on_probe = fail
        with self.assertRaisesRegex(CutoverAdmissionError, "readable"):
            self.inspect()
        self.assertEqual(self.deleted, self.created)

    def test_pending_timeout_removes_owned_unbound_claim(self):
        def pending():
            self.temporary["status"]["phase"] = "Pending"
            del self.temporary["spec"]["volumeName"]
        self.on_create = pending
        with patch("k8ator.preflight_clone.time.monotonic", side_effect=[0, 125, 126]), self.assertRaisesRegex(
                CutoverAdmissionError, "did not bind"):
            self.inspect()
        self.assertEqual(self.deleted, self.created)
        self.assertFalse(self.inspected)

    def test_failed_last_identity_check_cannot_release_pod(self):
        calls = []
        def api(method, path, body, token):
            calls.append(method)
            if method == "DELETE":
                self.assertEqual(body["preconditions"], {"uid": "owned", "resourceVersion":"4"})
            return {"metadata": {"name": "pod", "uid": "owned", "resourceVersion":"4"}}
        def fail():
            raise CutoverAdmissionError("identity changed")
        with self.assertRaises(CutoverAdmissionError):
            cluster_probe(api, "caller", "app", "copy", "image", "run", "id", confirm=fail)
        self.assertEqual(calls, ["POST", "GET", "DELETE"])

    def test_exclusive_claim_can_be_detected_for_isolation(self):
        pod = {"spec": {"nodeName": "worker", "volumes": [{"persistentVolumeClaim": {"claimName": "live"}}]}}
        source = dict(self.src, accessModes=["ReadWriteOncePod"])
        self.assertTrue(clone.enabled(source))
        self.assertEqual(source_probe_node(lambda *_: {"items": [pod]}, "token", "app", source,
                                           include_exclusive=True), "worker")
