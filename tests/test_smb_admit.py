"""Admission mounts claims. It does not infer an SMB server from CSI."""
import json
import os
import unittest

from k8ator.cutover_api import CutoverAdmissionError
from k8ator.smb_admit import FIXED_COMMAND, admit_warm
from k8ator.smb_warm_worker import main as worker_main
from k8ator.smb_warm_worker import stage as worker_stage


def _claim(name, uid, volume):
    return {
        "kind": "PersistentVolumeClaim",
        "metadata": {"name": name, "uid": uid, "namespace": "example-smb"},
        "spec": {"volumeName": volume},
    }


def _csi(driver, handle="", attributes=None, secret=None, secret_namespace="example-smb"):
    csi = {"driver": driver}
    if handle != "":
        csi["volumeHandle"] = handle
    if attributes is not None:
        csi["volumeAttributes"] = attributes
    if secret is not None:
        csi["nodeStageSecretRef"] = {"name": secret, "namespace": secret_namespace}
    return {"kind": "PersistentVolume", "metadata": {}, "spec": {"csi": csi}}


class AdmitTests(unittest.TestCase):
    def _kube(self, volumes, secret=None):
        claims = {
            "smb-src": _claim("smb-src", "uid-src", "pv-src"),
            "smb-dst": _claim("smb-dst", "uid-dst", "pv-dst"),
        }
        posted = {}
        calls = []

        def kube(method, path, body, token):
            self.assertEqual(token, "caller-token-0123456789")
            calls.append((method, path))
            if method == "GET" and path.endswith("/persistentvolumeclaims/smb-src"):
                return claims["smb-src"]
            if method == "GET" and path.endswith("/persistentvolumeclaims/smb-dst"):
                return claims["smb-dst"]
            if method == "GET" and path.endswith("/persistentvolumes/pv-src"):
                found = volumes["pv-src"]
                found.setdefault("metadata", {})["uid"] = found["metadata"].get("uid") or "uid-pv-src"
                return found
            if method == "GET" and path.endswith("/persistentvolumes/pv-dst"):
                found = volumes["pv-dst"]
                found.setdefault("metadata", {})["uid"] = found["metadata"].get("uid") or "uid-pv-dst"
                return found
            if method == "GET" and path == "/api/v1/namespaces/example-smb":
                return {"kind": "Namespace", "metadata": {"name": "example-smb", "uid": "uid-ns"}}
            if method == "GET" and path == "/api/v1/namespaces/kube-system":
                return {"kind": "Namespace", "metadata": {"name": "kube-system", "uid": "uid-cluster"}}
            if method == "GET" and "/secrets/k8ator-smb-data" in path:
                return secret if secret is not None else {"code": 404}
            if method == "GET" and "/persistentvolumeclaims/smb-ledger-" in path:
                return {"code": 404}
            if method == "POST" and path.endswith("/persistentvolumeclaims"):
                posted["ledger"] = body
                return {
                    "kind": "PersistentVolumeClaim",
                    "metadata": {"name": body["metadata"]["name"], "uid": "uid-ledger"},
                    "spec": {"volumeName": "pv-ledger"},
                    "status": {"phase": "Bound"},
                }
            if method == "POST" and path.endswith("/leases"):
                posted["lease"] = body
                return {"kind": "Lease", "metadata": {"name": body["metadata"]["name"], "uid": "uid-lease"}}
            if method == "POST" and path.endswith("/jobs"):
                posted["job"] = body
                return {"kind": "Job", "metadata": body["metadata"]}
            return {"code": 404}

        return kube, posted, calls

    def test_worker_owned_scratch_and_ledger_reuse(self):
        from pathlib import Path
        import tempfile
        from k8ator.smb_warm_worker import prepare_state
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "owned"
            prepare_state(root, initializer=True, worker=os.getuid())
            self.assertFalse(root.exists())
            prepare_state(root, worker=os.getuid())
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            marker = root / "saved"
            marker.write_text("keep")
            prepare_state(root, worker=os.getuid())
            self.assertEqual(marker.read_text(), "keep")

    def test_reject_shared_ledger_and_symlink_without_changing_them(self):
        from pathlib import Path
        import tempfile
        from k8ator.smb_warm_worker import prepare_state
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch) / "owned"
            other = Path(scratch) / "other"
            other.mkdir()
            other.chmod(0o700)
            root.symlink_to(other)
            with self.assertRaises(PermissionError):
                prepare_state(root, worker=os.getuid())
            self.assertEqual(other.stat().st_mode & 0o777, 0o700)
            root.unlink()
            root.mkdir()
            root.chmod(0o750)
            with self.assertRaises(PermissionError):
                prepare_state(root, worker=os.getuid())
            self.assertEqual(root.stat().st_mode & 0o777, 0o750)

    def test_resume_storage_class_is_set_by_the_operator_only(self):
        for storage in ("", "scratch-local"):
            with self.subTest(storage=storage):
                kube, posted, _ = self._kube({
                    "pv-src": {"kind": "PersistentVolume", "metadata": {}, "spec": {"local": {}}},
                    "pv-dst": {"kind": "PersistentVolume", "metadata": {}, "spec": {"nfs": {}}},
                })
                admit_warm("caller-token-0123456789", self._payload(), image="private:test",
                           kube=kube, state_class=storage)
                spec = posted["ledger"]["spec"]
                if storage:
                    self.assertEqual(spec["storageClassName"], storage)
                else:
                    self.assertNotIn("storageClassName", spec)

    def test_request_cannot_choose_the_resume_class(self):
        kube, posted, _ = self._kube({})
        with self.assertRaises(CutoverAdmissionError):
            admit_warm("caller-token-0123456789", dict(self._payload(), storageClassName="other"),
                       image="private:test", kube=kube)
        self.assertFalse(posted)

    def test_explicit_index_limit_reserves_bound_capacity_and_reaches_worker(self):
        kube, posted, calls = self._kube({"pv-src": _csi("smb.csi.k8s.io", "a"), "pv-dst": _csi("smb.csi.k8s.io", "b")})
        def provision(capacity):
            def request(method, path, body, token):
                obj = kube(method, path, body, token)
                if method == "POST" and obj.get("kind") == "PersistentVolumeClaim":
                    obj["status"]["capacity"] = {"storage": capacity}
                return obj
            return request
        args = ("caller-token-0123456789", self._payload())
        with self.assertRaisesRegex(CutoverAdmissionError, "too small"):
            admit_warm(*args, image="private:test", kube=provision("64Mi"), index_bytes=32*1024**2)
        self.assertNotIn("job", posted)
        admit_warm(*args, image="private:test", kube=provision("128Mi"), index_bytes=32*1024**2)
        self.assertEqual(posted["ledger"]["spec"]["resources"]["requests"]["storage"], str(128*1024**2))
        env = posted["job"]["spec"]["template"]["spec"]["containers"][0]["env"]
        self.assertIn({"name":"K8ATOR_SCAN_SCRATCH_BYTES","value":str(32*1024**2)}, env)

    def _payload(self):
        return {
            "namespace": "example-smb", "runId": "warm1",
            "sourceClaim": "smb-src", "destinationClaim": "smb-dst",
        }

    def test_request_cannot_supply_a_server_or_secret(self):
        kube, _posted, _calls = self._kube({
            "pv-src": _csi("example.com/other", "opaque-token"),
            "pv-dst": _csi("example.com/other", "another-token"),
        })
        with self.assertRaises(CutoverAdmissionError) as caught:
            admit_warm("caller-token-0123456789", dict(self._payload(), secretName="smb-provision-cred"), image="k8ator-smb-warm:test", kube=kube)
        self.assertEqual(caught.exception.code, "client-field")

    def test_arbitrary_driver_opaque_handle_and_no_secret_mounts_only_claims(self):
        kube, posted, calls = self._kube({
            "pv-src": _csi("example.com/other", "opaque-token"),
            "pv-dst": _csi("example.com/other", "another-opaque"),
        })
        body = admit_warm("caller-token-0123456789", self._payload(), image="k8ator-smb-warm:test", kube=kube)
        self.assertEqual(body["nativeMetadata"], "inaccessible")
        self.assertEqual(body["baseline"], "mounted-pvc")
        self.assertEqual(body["handles"], {"source": "opaque", "destination": "opaque"})
        self.assertFalse(body["fidelity"]["daclEqualsFull"])
        job = posted["job"]
        encoded = json.dumps(job)
        self.assertNotIn("opaque-token", encoded)
        self.assertNotIn("smb-provision-cred", encoded)
        self.assertNotIn("volumeHandle", encoded)
        names = [item["name"] for item in job["spec"]["template"]["spec"]["volumes"]]
        self.assertEqual(names, ["source", "target", "ledger"])
        env = {item["name"]: item["value"] for item in job["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertEqual(env["K8ATOR_CLUSTER_UID"], "uid-cluster")
        self.assertEqual(env["K8ATOR_SOURCE_PV_UID"], "uid-pv-src")
        self.assertEqual(env["K8ATOR_LEASE_UID"], "uid-lease")
        self.assertNotIn("opaque-token", json.dumps(env))
        secret_calls = [path for _method, path in calls if "/secrets/" in path]
        self.assertEqual(secret_calls, ["/api/v1/namespaces/example-smb/secrets/k8ator-smb-data"])
        self.assertFalse(any("/secrets/" in path and "kube-system" in path for _method, path in calls))

    def test_no_attributes_and_no_backend_secret_are_not_required(self):
        kube, posted, calls = self._kube({
            "pv-src": _csi("smb.csi.k8s.io"),
            "pv-dst": {"kind": "PersistentVolume", "metadata": {"name": "pv-dst"}, "spec": {"hostPath": {"path": "/mnt/ignored"}}},
        })
        body = admit_warm("caller-token-0123456789", self._payload(), image="k8ator-smb-warm:test", kube=kube)
        self.assertEqual(body["drivers"]["source"], "smb.csi.k8s.io")
        self.assertEqual(body["drivers"]["destination"], "hostPath")
        self.assertEqual(body["handles"]["source"], "absent")
        self.assertEqual(body["provisionerCredential"], "absent")
        env = posted["job"]["spec"]["template"]["spec"]["containers"][0]["env"]
        self.assertFalse(any(item["name"].endswith("_HOST") or item["name"].endswith("_SUBDIR") for item in env))
        self.assertNotIn("hostPath", json.dumps(posted["job"]))
        self.assertTrue(any(path.endswith("/secrets/k8ator-smb-data") for _method, path in calls))

    def test_provisioner_secret_is_not_mounted_or_fetched_outside_the_namespace(self):
        kube, posted, calls = self._kube({
            "pv-src": _csi(
                "smb.csi.k8s.io",
                "192.0.2.153/share-a#example-smb/src/smb-src#pv-src#",
                {"source": "//192.0.2.153/share-a", "subDir": "example-smb/src/smb-src"},
                secret="smb-provision-cred",
                secret_namespace="kube-system",
            ),
            "pv-dst": _csi("smb.csi.k8s.io", "opaque", secret="smb-provision-cred", secret_namespace="example-smb"),
        })
        body = admit_warm("caller-token-0123456789", self._payload(), image="k8ator-smb-warm:test", kube=kube)
        self.assertEqual(body["provisionerCredential"], "ignored")
        self.assertEqual(body["nativeMetadata"], "inaccessible")
        encoded = json.dumps(posted["job"])
        self.assertNotIn("smb-provision-cred", encoded)
        self.assertNotIn("share-a", encoded)
        self.assertNotIn("subDir", encoded)
        self.assertFalse(any("/secrets/" in path and "kube-system" in path for _method, path in calls))
        self.assertEqual(posted["job"]["spec"]["template"]["spec"]["containers"][0]["command"], FIXED_COMMAND)

    def test_scoped_secret_mounts_only_when_bound_to_both_volumes(self):
        secret = {
            "kind": "Secret",
            "metadata": {
                "name": "k8ator-smb-data",
                "namespace": "example-smb",
                "annotations": {
                    "k8ator.example/namespace": "example-smb",
                    "k8ator.example/source-volume": "pv-src",
                    "k8ator.example/destination-volume": "pv-dst",
                },
            },
            "data": {"password": "c2VjcmV0"},
        }
        kube, posted, _calls = self._kube({
            "pv-src": _csi("example.com/other", "opaque-token"),
            "pv-dst": _csi("example.com/other", "another-opaque"),
        }, secret=secret)
        body = admit_warm("caller-token-0123456789", self._payload(), image="k8ator-smb-warm:test", kube=kube)
        self.assertEqual(body["credential"]["state"], "bound")
        self.assertNotIn("c2VjcmV0", json.dumps(body))
        names = [item["name"] for item in posted["job"]["spec"]["template"]["spec"]["volumes"]]
        self.assertEqual(names, ["source", "target", "ledger", "accounts"])
        self.assertEqual(posted["job"]["spec"]["template"]["spec"]["volumes"][3]["secret"]["secretName"], "k8ator-smb-data")
        self.assertNotIn("password", json.dumps(posted["job"]["spec"]["template"]["spec"]["containers"][0]["env"]))

    def test_unbound_or_provisioner_named_secret_is_not_mounted(self):
        secret = {
            "kind": "Secret",
            "metadata": {
                "name": "k8ator-smb-data",
                "namespace": "other-ns",
                "annotations": {
                    "k8ator.example/namespace": "other-ns",
                    "k8ator.example/source-volume": "pv-src",
                    "k8ator.example/destination-volume": "pv-dst",
                },
            },
        }
        kube, posted, _calls = self._kube({
            "pv-src": _csi("example.com/other"),
            "pv-dst": _csi("example.com/other"),
        }, secret=secret)
        body = admit_warm("caller-token-0123456789", self._payload(), image="k8ator-smb-warm:test", kube=kube)
        self.assertEqual(body["credential"]["reason"], "cross-namespace")
        self.assertEqual([item["name"] for item in posted["job"]["spec"]["template"]["spec"]["volumes"]], ["source", "target", "ledger"])

    def test_bare_worker_still_refuses_and_stage_does_not_invent_an_endpoint(self):
        with self.assertRaises(SystemExit) as caught:
            worker_main([])
        self.assertIn("refusing general SMB worker scheduling", str(caught.exception))
        previous = {key: os.environ.get(key) for key in (
            "K8ATOR_NAMESPACE", "K8ATOR_RUN_ID", "K8ATOR_SOURCE_CLAIM", "K8ATOR_DEST_CLAIM",
            "K8ATOR_SOURCE_PV", "K8ATOR_DEST_PV", "K8ATOR_DATA_SECRET", "K8ATOR_BASELINE",
        )}
        os.environ.update({
            "K8ATOR_NAMESPACE": "example-smb",
            "K8ATOR_RUN_ID": "warm1",
            "K8ATOR_SOURCE_CLAIM": "smb-src",
            "K8ATOR_DEST_CLAIM": "smb-dst",
            "K8ATOR_SOURCE_PV": "pv-src",
            "K8ATOR_DEST_PV": "pv-dst",
            "K8ATOR_BASELINE": "mounted-pvc",
        })
        os.environ.pop("K8ATOR_DATA_SECRET", None)
        import io
        from contextlib import redirect_stdout
        try:
            buffer = io.StringIO()
            with redirect_stdout(buffer):
                self.assertEqual(worker_stage(), 2)
            receipt = json.loads(buffer.getvalue())
            self.assertEqual(receipt["nativeMetadata"], "inaccessible")
            self.assertFalse(receipt["fidelity"]["daclEqualsFull"])
            self.assertNotIn("job-subset1", buffer.getvalue())
            self.assertNotIn("worker-warm", buffer.getvalue())
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
