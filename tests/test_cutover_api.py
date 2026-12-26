import json
import unittest

from k8ator.cutover_api import (
    CutoverAdmissionError, FIXED_COMMAND, FIXED_EXECUTE, admit as _admit, admit_restore, fstype_from_mountinfo,
    kubernetes_bytes, qualify_side, same_volume_reason,
)
from k8ator.group_cutover import plan_config_name


class MountedLabelProbe(unittest.TestCase):
    def test_installer_opt_in_only_preserves_nonroot_read_only_probe(self):
        from unittest.mock import patch
        from k8ator.cutover_api import probe_pod
        with patch.dict("os.environ", K8ATOR_FILE_OWNER_NAMESPACES="app", K8ATOR_VERIFY_VOLUME_LABELS="1"):
            for ns in ("app", "other"):
                s = probe_pod(ns, "read", "claim", "image")["spec"]
                c, = s["containers"]
                self.assertEqual(c.get("env", []), [{"name": "K8ATOR_CHECK_FILE_LABELS", "value": "1"}] if ns == "app" else [])
                self.assertFalse(s["automountServiceAccountToken"])
                self.assertTrue(s["securityContext"]["runAsNonRoot"])
                self.assertEqual(c["securityContext"]["capabilities"], {"drop": ["ALL"]})
                self.assertTrue(c["volumeMounts"][0]["readOnly"])
                self.assertTrue(s["volumes"][0]["persistentVolumeClaim"]["readOnly"])

    def test_label_pair_requires_complete_evidence_and_enabled_workers(self):
        from k8ator.cutover_api import qualify_pair
        v = {"volumeMode": "Filesystem"}
        valid = {"fstype": "ext4", "rootMetadata": "verified-label"}
        qualify_pair(v, v, valid, valid, verify_labels=True)
        with self.assertRaises(CutoverAdmissionError):
            qualify_pair(v, v, valid, valid)
        for status in ("selinux", "unassessed", "inspected", None):
            with self.assertRaises(CutoverAdmissionError):
                qualify_pair(v, v, valid, dict(valid, rootMetadata=status), verify_labels=True)

    def test_mismatched_category_or_unknown_security_metadata_cannot_qualify(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from k8ator.cutover_api import _root_metadata
        with TemporaryDirectory() as path, patch.dict("os.environ", K8ATOR_CHECK_FILE_LABELS="1"), \
                patch("k8ator.worker_labels.start") as start, patch("k8ator.worker_labels.check_inode") as inode, \
                patch("os.listxattr", return_value=["security.selinux"]) as attrs:
            self.assertEqual(_root_metadata(path), "verified-label")
            start.assert_called_once_with([(path, True)])
            inode.assert_called_once()
            attrs.return_value.append("security.unknown")
            self.assertEqual(_root_metadata(path), "unassessed")
            attrs.return_value.pop()
            inode.side_effect = ValueError("category")
            self.assertEqual(_root_metadata(path), "unassessed")
            start.side_effect = PermissionError("denied")
            self.assertEqual(_root_metadata(path), "unassessed")


class SourceProbePlacement(unittest.TestCase):
    @staticmethod
    def pod(node, phase="Running", name="ledger"):
        return {"spec": {"nodeName": node, "volumes": [{"persistentVolumeClaim": {"claimName": name}}]},
                "status": {"phase": phase}}

    def locate(self, result, access="ReadWriteOnce"):
        from k8ator.cutover_api import source_probe_node

        def api(*args):
            self.assertEqual(args, ("GET", "/api/v1/namespaces/lab/pods", None, "caller"))
            return result

        return source_probe_node(api, "caller", "lab", {"name": "ledger", "accessModes": [access]})

    def test_live_node_only(self):
        pods = [self.pod("a"), self.pod("a", "Pending"), self.pod("b", "Failed"),
                self.pod("b", "Succeeded"), self.pod("b", name="other")]
        self.assertEqual(self.locate({"items": pods}), "a")
        self.assertIsNone(self.locate({"items": []}))
        self.assertIsNone(self.locate(None, "ReadWriteMany"))
        self.assertIsNone(self.locate(None, "ReadWriteOncePod"))

    def test_refuse_ambiguous_or_incomplete_placement(self):
        for result in [None, {"code": 403}, {"items": [], "metadata": {"continue": "more"}},
                       {"items": [self.pod(None, "Pending")]}, {"items": [self.pod("a"), self.pod("b")]}]:
            with self.subTest(result=result), self.assertRaises(CutoverAdmissionError):
                self.locate(result)

    def test_already_mounted_destination_stops_both_probes(self):
        from k8ator.cutover_api import source_probe_node
        pods = [self.pod("worker-a"), self.pod("worker-b", name="next")]
        with self.assertRaisesRegex(CutoverAdmissionError, "destination disk is in use"):
            source_probe_node(lambda *args: {"items": pods}, TOKEN, "lab",
                              {"name": "ledger", "accessModes": ["ReadWriteOnce"]}, block_target="next")

    def test_raw_destination_and_immediate_execution_follow_the_actual_first_probe(self):
        from unittest.mock import patch

        for live in (False, True):
            api = Api()
            for obj in api.store.values():
                obj["spec"].update(volumeMode="Block", accessModes=["ReadWriteOnce"])
            api.store["/api/v1/namespaces/lab/pods"] = {"items": [self.pod("worker-a", name="webdata")] if live else []}
            with self.subTest(live=live), patch("k8ator.cutover_api.cluster_block_probe",
                                                return_value={"bytes": 64 << 20, "node": "worker-a"}) as submit:
                _admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True)
                self.assertEqual([(c.args[3], c.kwargs["node"]) for c in submit.call_args_list],
                                 [("webdata", "worker-a" if live else None), ("webdata-next", "worker-a")])
                job = next(o for o in api.created if o["kind"] == "Job")
                self.assertIn({"name": "K8ATOR_BLOCK_PROBE_NODE", "value": "worker-a"},
                              job["spec"]["template"]["spec"]["containers"][0]["env"])
                _admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True)
                self.assertEqual(submit.call_count, 2)

    def test_read_only_probes_use_scheduler_and_gates(self):
        from k8ator.cutover_api import cluster_probe, cluster_block_probe
        from k8ator.mount_gate import GATE

        def api(method, path, obj, token):
            self.assertEqual(method, "POST")
            spec = obj["spec"]
            self.assertNotIn("nodeName", spec)
            self.assertIn({"name": GATE}, spec["schedulingGates"])
            self.assertTrue(spec["volumes"][0]["persistentVolumeClaim"]["readOnly"])
            required = spec["affinity"]["nodeAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
            self.assertEqual(required["nodeSelectorTerms"], [{"matchFields": [
                {"key": "metadata.name", "operator": "In", "values": ["worker-a"]}]}])
            return {"code": 403}

        for submit in [cluster_probe, cluster_block_probe]:
            with self.subTest(submit=submit), self.assertRaises(CutoverAdmissionError) as error:
                submit(api, "caller", "lab", "ledger", "image:test", "run", "claim", node="worker-a")
            self.assertEqual(error.exception.code, "forbidden")


def admit(*args, **kwargs):
    kwargs.setdefault("probe", lambda side, observed: {"fstype": "ext4", "source": "mountinfo"})
    return _admit(*args, **kwargs)

IMAGE = "docker.io/library/k8ator:cutover-admission"
TOKEN = "a" * 24


def ext4(side, observed):
    del side, observed
    return {"fstype": "ext4", "source": "mountinfo"}


def claim(name, uid, pv, sc="example-storage-iscsi"):
    return {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": name, "namespace": "lab", "uid": uid, "resourceVersion": "3",
            "annotations": {"k8ator.example/group-cutover": "opt-in"},
        },
        "spec": {
            "volumeName": pv, "storageClassName": sc, "volumeMode": "Filesystem",
            "resources": {"requests": {"storage": "64Mi"}},
        },
        "status": {"phase": "Bound", "capacity": {"storage": "64Mi"}},
    }


def volume(name, uid, claim_name, claim_uid, sc="example-storage-iscsi"):
    driver = "example.com/alpha" if "src" in name else "other.example/beta"
    return {
        "apiVersion": "v1", "kind": "PersistentVolume",
        "metadata": {"name": name, "uid": uid, "resourceVersion": "4"},
        "spec": {
            "capacity": {"storage": "64Mi"},
            "storageClassName": sc,
            "claimRef": {"namespace": "lab", "name": claim_name, "uid": claim_uid},
            "csi": {"driver": driver, "volumeHandle": "opaque-" + name, "fsType": "ext4"},
        },
        "status": {"phase": "Bound", "capacity": {"storage": "67108864"}},
    }


class Api:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.created = []
        self.calls = []
        self.store = {
            "/api/v1/namespaces/lab/persistentvolumeclaims/webdata": claim("webdata", "src-uid", "pv-src"),
            "/api/v1/namespaces/lab/persistentvolumeclaims/webdata-next": claim("webdata-next", "dst-uid", "pv-dst"),
            "/api/v1/persistentvolumes/pv-src": volume("pv-src", "pv-src-uid", "webdata", "src-uid"),
            "/api/v1/persistentvolumes/pv-dst": volume("pv-dst", "pv-dst-uid", "webdata-next", "dst-uid"),
        }

    def kube(self, method, path, body, token):
        self.calls.append((method, path, token))
        if token != TOKEN:
            return {"code": 401}
        if method == "POST" and path.endswith("/selfsubjectaccessreviews"):
            return {"status": {"allowed": self.allowed}}
        if method == "GET":
            if path in ("/api/v1/namespaces/kube-system", "/api/v1/namespaces/lab"):
                return {"kind": "Namespace", "metadata": {"uid": path.rsplit("/", 1)[1] + "-uid"}}
            return json.loads(json.dumps(self.store.get(path, {"code": 404})))
        if method == "POST":
            if not self.allowed:
                return {"code": 403}
            self.created.append(body)
            stored = json.loads(json.dumps(body))
            self.store[path + "/" + body["metadata"]["name"]] = stored
            return stored
        return {"code": 405}

    def read_class(self, name):
        fs = "nfs" if name == "example-storage-nfs" else "ext4"
        backend = "ontap-nas" if fs == "nfs" else "ontap-san"
        return {"provisioner": "csi.trident.netapp.io", "parameters": {"fsType": fs, "backendType": backend}}


def payload(**extra):
    body = {
        "namespace": "lab", "runId": "ext4api1", "sourceClaim": "webdata", "destinationClaim": "webdata-next",
        "targetStorageClass": "example-storage-iscsi", "quiesce": "selected",
        "scale": [{"apiVersion": "apps/v1", "kind": "Deployment", "name": "web"}],
    }
    body.update(extra)
    return body


class CutoverApiTests(unittest.TestCase):

    def test_retired_reverse_command_never_creates_a_job(self):
        from k8ator.cutover_api import CutoverAdmissionError, admit_rollback
        api = Api()
        with self.assertRaises(CutoverAdmissionError) as refused:
            admit_rollback(TOKEN, {"namespace":"lab", "runId":"disk"}, image="worker", kube=api.kube)
        self.assertEqual(refused.exception.status, 409)
        self.assertEqual(refused.exception.code, "return-migration-required")
        self.assertEqual(api.calls, [])

    def test_classless_static_volume_without_csi_uses_the_mount(self):
        api = Api()
        for obj in api.store.values():
            spec = obj.setdefault("spec", {})
            spec.pop("storageClassName", None)
            spec.pop("csi", None)
        body = payload()
        body["targetStorageClass"] = ""
        result = admit(TOKEN, body, image=IMAGE, kube=api.kube, read_class=api.read_class, execute=False)
        self.assertFalse(result["generalEligibility"])
        self.assertEqual(result["sourceClass"], "")
        self.assertEqual(result["qualification"][0]["result"], "qualified")
        self.assertFalse(result["qualification"][0]["ignored"]["storageClassPresent"])
        self.assertEqual(result["pvNames"], ["pv-dst", "pv-src"])

    def test_named_and_unnamed_pv_authorization(self):
        from k8ator.group_cutover import render_bundle
        member = {
            "sourceClaim": "webdata", "destinationClaim": "webdata-next",
            "targetStorageClass": "example-storage-iscsi", "volumeMode": "Filesystem",
        }
        base = {"namespace": "lab", "runId": "ext4api1", "fidelity": "posix", "quiesce": "manual", "members": [member]}
        unnamed = next(obj for obj in render_bundle(base) if obj["kind"] == "ClusterRole")
        unnamed_rule = next(rule for rule in unnamed["rules"] if rule["resources"] == ["persistentvolumes"])
        self.assertIn("list", unnamed_rule["verbs"])
        self.assertNotIn("resourceNames", unnamed_rule)
        named_member = dict(member, sourcePv="pv-src", destinationPv="pv-dst")
        named = next(obj for obj in render_bundle(dict(base, members=[named_member])) if obj["kind"] == "ClusterRole")
        named_rule = next(rule for rule in named["rules"] if rule["resources"] == ["persistentvolumes"] and "update" in rule["verbs"])
        self.assertEqual(named_rule["resourceNames"], ["pv-dst", "pv-src"])
        self.assertNotIn("list", named_rule["verbs"])

    def test_client_command_is_rejected_before_any_call(self):
        api = Api()
        with self.assertRaises(Exception) as caught:
            admit(TOKEN, payload(command=["sh"]), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        self.assertEqual(caught.exception.code, "client-field")
        self.assertEqual(api.calls, [])
        self.assertEqual(api.created, [])

    def test_missing_token_and_nfs_create_nothing(self):
        api = Api()
        with self.assertRaises(Exception) as missing:
            admit("short", payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        self.assertEqual(missing.exception.status, 401)
        def nfs_probe(side, observed):
            return {"fstype": "nfs4", "source": "mountinfo"}
        with self.assertRaises(Exception) as nfs:
            _admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=nfs_probe)
        self.assertEqual(nfs.exception.code, "unqualified-profile")
        self.assertFalse(nfs.exception.trace["writes"])
        self.assertIn("shared-protocol", nfs.exception.trace["sides"][0]["reasons"][0])
        self.assertEqual(api.created, [])

    def test_denied_caller_creates_no_object(self):
        api = Api(allowed=False)
        with self.assertRaises(Exception) as caught:
            admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        self.assertEqual(caught.exception.status, 403)
        self.assertEqual(api.created, [])

    def test_bulk_resume_requires_a_separate_authorized_list(self):
        from unittest.mock import patch
        from k8ator.cutover_api import admit_resume, _object_path
        from k8ator.group_cutover import render_bundle
        members = [
            dict(sourceClaim=f"source-{i}", destinationClaim=f"staging-{i}",
                 sourcePv=f"old-{i}", destinationPv=f"new-{i}", targetStorageClass="standard",
                 volumeMode="Filesystem", expected={s: dict(claimUid=f"{s}-{i}", pvUid=f"pv-{s}-{i}")
                                                 for s in ("source", "destination")})
            for i in range(200)
        ]
        plan = dict(namespace="lab", runId="bulk-retry", members=members, scale=[], image=IMAGE,
                    fidelity="posix", quiesce="manual", confirmOverwriteDestination=True, allowSetRetain=True)
        api = Api()
        allow_list = False
        def request(method, path, body, token):
            if path.endswith("/selfsubjectaccessreviews"):
                a = body["spec"]["resourceAttributes"]
                if a["verb"] == "list" and a["resource"] == "persistentvolumes":
                    return {"status": {"allowed": allow_list}}
            return api.kube(method, path, body, token)
        def resume():
            return admit_resume(TOKEN, {"namespace":"lab", "runId":"bulk-retry"}, image=IMAGE, kube=request)
        with patch.dict("os.environ", K8ATOR_BULK_PV_INVENTORY="1"):
            for obj in render_bundle(plan):
                if obj["kind"] not in {"Job", "ConfigMap"}:
                    continue
                if obj["kind"] == "Job":
                    obj["metadata"]["uid"] = "stopped-worker"
                    obj["status"] = {"conditions": [{"type": "Failed", "status": "True"}]}
                coll, name = _object_path(obj)
                api.store[coll + "/" + name] = obj
            with self.assertRaisesRegex(CutoverAdmissionError, "Caller cannot list"):
                resume()
            self.assertFalse(api.created)
            allow_list = True
            self.assertTrue(resume()["created"])
            self.assertEqual(api.created[-1]["kind"], "Job")
            self.assertTrue(any(v["name"] == "K8ATOR_BULK_PV_INVENTORY"
                                for v in api.created[-1]["spec"]["template"]["spec"]["containers"][0]["env"]))

    def test_failed_executor_resumes_with_pinned_plan_and_rechecks_caller(self):
        from k8ator.cutover_api import admit_resume, _object_path
        api = Api()
        admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        job = next(obj for obj in api.created if obj["kind"] == "Job")
        collection, name = _object_path(job)
        original = api.store[collection + "/" + name]
        original["metadata"]["uid"] = "job-1"
        def resume():
            return admit_resume(TOKEN, {"namespace":"lab", "runId":"ext4api1"}, image=IMAGE, kube=api.kube)
        self.assertEqual(resume()["phase"], "Active")
        original["status"] = {"conditions":[{"type":"Failed", "status":"True"}]}
        api.allowed = False
        with self.assertRaisesRegex(Exception, "Caller cannot"):
            resume()
        api.allowed = True
        first = resume()
        self.assertTrue(first["created"])
        retry = api.store[collection + "/" + first["job"]]
        retry["metadata"]["uid"] = "job-2"
        self.assertEqual(resume()["job"], first["job"])
        retry["status"] = {"conditions":[{"type":"Complete", "status":"True"}]}
        self.assertEqual(resume()["phase"], "Complete")
        mounted = retry["spec"]["template"]["spec"]["volumes"][0]["configMap"]["name"]
        snap = api.store["/api/v1/namespaces/lab/configmaps/" + mounted]
        self.assertTrue(snap["immutable"])
        original["metadata"]["annotations"]["k8ator.example/plan-sha256"] = "0" * 64
        with self.assertRaisesRegex(Exception, "cannot be verified"):
            resume()

    def test_execute_forwards_only_the_fixed_job_and_retry_does_not_duplicate(self):
        api = Api()
        first = admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        self.assertTrue(first["created"])
        self.assertEqual(first["sameName"], "webdata")
        config = next(obj for obj in api.created if obj["kind"] == "ConfigMap")
        plan = json.loads(config["data"]["plan.json"])
        self.assertEqual((plan["clusterUid"], plan["namespaceUid"]), ("kube-system-uid", "lab-uid"))
        self.assertEqual(plan["members"][0]["expected"], {
            "source": {"claimUid": "src-uid", "pvUid": "pv-src-uid"},
            "destination": {"claimUid": "dst-uid", "pvUid": "pv-dst-uid"},
        })
        self.assertEqual(first["sourceClass"], "example-storage-iscsi")
        jobs = [obj for obj in api.created if obj["kind"] == "Job"]
        self.assertEqual(len(jobs), 1)
        container = jobs[0]["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(container["command"], FIXED_COMMAND)
        self.assertEqual(container["args"], FIXED_EXECUTE)
        self.assertEqual(container["image"], IMAGE)
        self.assertFalse(any(obj["kind"] in {"PersistentVolume", "PersistentVolumeClaim"} for obj in api.created))
        second = admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        self.assertFalse(second["created"])
        self.assertEqual(len([obj for obj in api.created if obj["kind"] == "Job"]), 1)
        self.assertEqual(first["pvNames"], ["pv-dst", "pv-src"])
        cluster = next(obj for obj in api.created if obj["kind"] == "ClusterRole")
        mutations = [rule for rule in cluster["rules"] if rule["resources"] == ["persistentvolumes"] and "update" in rule["verbs"]]
        self.assertEqual(mutations[0]["resourceNames"], ["pv-dst", "pv-src"])
        self.assertNotIn("list", mutations[0]["verbs"])
        attachments = next(rule for rule in cluster["rules"] if rule["resources"] == ["volumeattachments"])
        self.assertFalse(set(attachments["verbs"]) & {"update", "patch", "delete"})

    def test_retry_refuses_a_broader_role_or_different_job(self):
        api = Api()
        admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        role_name = next(obj["metadata"]["name"] for obj in api.created if obj["kind"] == "ClusterRole")
        stored = api.store["/apis/rbac.authorization.k8s.io/v1/clusterroles/" + role_name]
        stored["rules"][0]["resourceNames"].append("pv-unrelated")
        with self.assertRaises(Exception) as broader:
            admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        self.assertEqual(broader.exception.code, "adopt-broader")
        stored["rules"][0]["resourceNames"].remove("pv-unrelated")
        job_name = next(obj["metadata"]["name"] for obj in api.created if obj["kind"] == "Job")
        job = api.store["/apis/batch/v1/namespaces/lab/jobs/" + job_name]
        job["spec"]["template"]["spec"]["containers"][0]["command"] = ["sh"]
        with self.assertRaises(Exception) as unrelated:
            admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        self.assertEqual(unrelated.exception.code, "adopt-unrelated")
        job["metadata"]["ownerReferences"] = [{"apiVersion": "v1", "kind": "Pod", "name": "other", "uid": "other-uid"}]
        job["spec"]["template"]["spec"]["containers"][0]["command"] = FIXED_COMMAND
        with self.assertRaises(Exception) as owned:
            admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        self.assertEqual(owned.exception.code, "adopt-unrelated")

    def test_replacement_since_preview_refuses_before_probes_or_writes(self):
        api = Api()
        pins = {"source": {"claimUid": "src-uid", "pvUid": "old-source-pv"},
                "destination": {"claimUid": "dst-uid", "pvUid": "pv-dst-uid"}}
        with self.assertRaises(CutoverAdmissionError) as failure:
            admit(TOKEN, payload(expected=pins), image=IMAGE, kube=api.kube, read_class=api.read_class,
                  execute=True, probe=lambda *args: self.fail("stale plan reached a probe"))
        self.assertEqual((failure.exception.status, failure.exception.code), (409, "identity-stale"))
        self.assertEqual(api.created, [])

    def test_selinux_root_probe_blocks_scale_and_job_submission(self):
        api = Api()
        def labeled(side, observed):
            return {**ext4(side, observed), "rootMetadata": "selinux"}
        with self.assertRaisesRegex(CutoverAdmissionError, "SELinux"):
            admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=labeled)
        self.assertEqual(api.created, [])

    def test_changed_retry_conflicts(self):
        api = Api()
        admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        name = plan_config_name("lab", "ext4api1")
        stored = api.store["/api/v1/namespaces/lab/configmaps/" + name]
        stored["data"]["plan.json"] = json.dumps({"namespace": "lab", "runId": "other"})
        with self.assertRaises(Exception) as caught:
            admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        self.assertEqual(caught.exception.status, 409)

    def test_restore_uses_the_stored_plan_command(self):
        api = Api()
        admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)
        first = admit_restore(TOKEN, {"namespace": "lab", "runId": "ext4api1"}, image=IMAGE, kube=api.kube)
        self.assertTrue(first["created"])
        self.assertEqual(first["job"]["args"], ["restore", "--plan", "/plan/plan.json"])
        self.assertEqual(first["job"]["image"], IMAGE)
        second = admit_restore(TOKEN, {"namespace": "lab", "runId": "ext4api1"}, image=IMAGE, kube=api.kube)
        self.assertFalse(second["created"])

    def test_restore_hides_the_plan_from_a_caller_who_cannot_read_it(self):
        api = Api()
        admit(TOKEN, payload(), image=IMAGE, kube=api.kube, read_class=api.read_class, execute=True, probe=ext4)

        def hidden(method, path, body, token):
            if method == "GET" and "/configmaps/" in path:
                return {"code": 403}
            return api.kube(method, path, body, token)

        with self.assertRaises(Exception) as caught:
            admit_restore(TOKEN, {"namespace": "lab", "runId": "ext4api1"}, image=IMAGE, kube=hidden)
        self.assertEqual(caught.exception.status, 403)
        self.assertEqual(caught.exception.code, "forbidden")

    def test_two_drivers_need_a_real_mount_and_equivalent_quantities(self):
        self.assertEqual(kubernetes_bytes("64Mi"), kubernetes_bytes("67108864"))
        self.assertEqual(kubernetes_bytes("65536Ki"), kubernetes_bytes("64Mi"))
        self.assertNotEqual(kubernetes_bytes("64M"), kubernetes_bytes("64Mi"))
        mountinfo = "\n".join([
            "36 1 8:1 / / rw - ext4 /dev/root rw",
            "80 36 0:40 / /volume rw - ext4 /dev/mapper/data rw",
        ])
        self.assertEqual(fstype_from_mountinfo(mountinfo, "/volume/marker"), "")
        self.assertEqual(fstype_from_mountinfo(mountinfo, "/volume"), "ext4")
        for driver in ("example.com/alpha", "other.example/beta"):
            missing = qualify_side("source", {
                "name": "web.data", "pv": "pv.data", "volumeMode": "Filesystem",
                "driver": driver, "handle": "opaque-handle", "storageClass": "fast.example.com",
                "csiFsType": "ext4", "requestBytes": kubernetes_bytes("64Mi"), "capacityBytes": kubernetes_bytes("64Mi"),
            }, None)
            self.assertEqual(missing["result"], "missing")
            self.assertNotIn(driver, " ".join(missing["reasons"]))
            good = qualify_side("source", {
                "name": "web.data", "pv": "pv.data", "volumeMode": "Filesystem",
                "driver": driver, "handle": "opaque-handle", "storageClass": "not-a-filesystem",
                "csiFsType": None,
            }, {"fstype": "ext4", "source": "mountinfo"})
            self.assertEqual(good["result"], "qualified")
            self.assertTrue(good["ignored"]["driverPresent"])
        conflict = qualify_side("target", {"volumeMode": "Filesystem", "csiFsType": "xfs", "driver": "example.com/alpha"}, {"fstype": "ext4", "source": "mountinfo"})
        self.assertEqual(conflict["code"], "conflicting-evidence")
        unknown = qualify_side("target", {"volumeMode": "Filesystem", "driver": "example.com/alpha"}, {"fstype": "btrfs", "source": "mountinfo"})
        self.assertEqual(unknown["code"], "unqualified-profile")
        self.assertEqual(same_volume_reason({"name": "a", "uid": "1", "pv": "pv", "pvUid": "u"}, {"name": "b", "uid": "2", "pv": "pv", "pvUid": "u"}), "source and destination are the same PV")
        dotted = Api()
        with self.assertRaises(Exception) as caught:
            admit(TOKEN, payload(sourceClaim="web.data", targetStorageClass="storage.example.com"), image=IMAGE, kube=dotted.kube, read_class=dotted.read_class, execute=False)
        self.assertNotEqual(caught.exception.code, "invalid-request")


if __name__ == "__main__":
    unittest.main()
