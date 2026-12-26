import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from k8ator import fidelity, transfer
from k8ator.inventory import inventory
from k8ator.progress import records


class StagingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tree = self.root / "source"
        self.tree.mkdir()
        (self.tree / "a").write_bytes(b"aaa")
        self.image = self.root / "raw"
        self.image.write_bytes(bytes(range(100)) * 2000)
        self.plan = {"name": "db", "parallelism": 2, "claims": [
            {"namespace": "prod", "name": "data", "mode": "Filesystem",
             "fidelity": "fixture-content-only", "source": str(self.tree)},
            {"namespace": "dev", "name": "data", "mode": "Block", "source": str(self.image)},
        ]}
        self.stage = self.root / "staging"
        self.state = self.root / "reports"

    def run_stage(self, op):
        return transfer.run_pass(self.plan, self.stage, self.state, op, allow_fixtures=True)

    def test_parallel_copy_and_resync_same_name_different_namespace(self):
        self.assertEqual(self.run_stage("copy")["status"], "Complete")
        dest = self.stage / "db" / "claims"
        self.assertEqual((dest / "dev/data/data").read_bytes(), self.image.read_bytes())
        self.assertEqual((dest / "prod/data/data/a").read_bytes(), b"aaa")
        self.image.write_bytes(bytes(self.image.stat().st_size))
        (self.tree / "a").unlink()
        (self.tree / "a").mkdir()
        (self.tree / "a/b").write_bytes(b"changed")
        run = self.run_stage("sync")
        self.assertEqual(run["status"], "Complete")
        self.assertEqual((dest / "dev/data/data").read_bytes(), self.image.read_bytes())
        self.assertEqual((dest / "prod/data/data/a/b").read_bytes(), b"changed")
        for claim in run["claims"]:
            self.assertEqual(claim["done"], claim["total"])
            self.assertEqual(claim["phase"], "Verified")
        self.assertEqual(len(records(self.state)), 2)
        refused = self.run_stage("copy")
        self.assertEqual(refused["status"], "Failed")
        self.assertTrue(refused.get("preflight"))
        self.assertIn("new staging", refused["error"])
        self.assertTrue(any(run["status"] == "Complete" for run in records(self.state)))

    def test_missing_profile_is_not_silent_content_only(self):
        del self.plan["claims"][0]["fidelity"]
        run = self.run_stage("copy")
        self.assertEqual(run["status"], "Failed")
        self.assertEqual(next(c for c in run["claims"] if c["namespace"] == "prod")["phase"], "Failed")

    def test_acl_failure_cannot_complete(self):
        self.plan["claims"] = self.plan["claims"][:1]
        self.plan["claims"][0]["fidelity"] = "smb"
        with patch.object(transfer, "check_profile"), patch.object(transfer, "apply_security"), \
             patch.object(transfer, "capture", side_effect=lambda p, _: ("source" if p.is_relative_to(self.tree) else "different", b"", 0)):
            run = self.run_stage("copy")
        self.assertEqual(run["claims"][0]["phase"], "Failed")
        self.assertEqual(run["status"], "Failed")

    def test_nfs4_native_acl_required_even_if_unlisted(self):
        with patch.object(os, "listxattr", return_value=[], create=True), \
             patch.object(os, "getxattr", side_effect=OSError("native ACL inaccessible"), create=True):
            with self.assertRaisesRegex(OSError, "native ACL inaccessible"):
                fidelity.unix_security(self.tree, "nfs4")

    def test_refuse_staging_under_source(self):
        with self.assertRaisesRegex(ValueError, "disjoint"):
            transfer.run_pass(self.plan, self.tree / "out", self.state, "copy", allow_fixtures=True)
        self.assertFalse((self.tree / "out").exists())
        self.assertFalse(self.state.exists())

    def test_symlink_is_not_followed(self):
        outside = self.root / "outside"
        outside.write_bytes(b"secret-outside")
        (self.tree / "link").symlink_to(outside)
        run = self.run_stage("copy")
        prod = next(claim for claim in run["claims"] if claim["namespace"] == "prod")
        self.assertEqual(prod["phase"], "Failed")
        self.assertIn("Link", prod["error"])
        staged = self.stage / "db" / "claims" / "prod" / "data"
        blob = b"".join(path.read_bytes() for path in staged.rglob("*") if path.is_file()) if staged.exists() else b""
        self.assertNotIn(b"secret-outside", blob)

    def test_symlink_staging_path_is_not_used(self):
        real = self.root / "real-stage"
        real.mkdir()
        link = self.root / "link-stage"
        link.symlink_to(real, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "Symlink"):
            transfer.run_pass(self.plan, link, self.state, "copy", allow_fixtures=True)
        self.assertEqual(list(real.iterdir()), [])
        self.assertFalse(self.state.exists())

    def test_posix_copies_user_xattr(self):
        os.setxattr(self.tree / "a", "user.k8ator", b"x")
        self.plan["claims"] = [self.plan["claims"][0]]
        self.plan["claims"][0]["fidelity"] = "posix"
        run = self.run_stage("copy")
        self.assertEqual(run["status"], "Complete")
        copied = self.stage / "db" / "claims" / "prod" / "data" / "data" / "a"
        self.assertEqual(os.getxattr(copied, "user.k8ator"), b"x")

    def test_nfs4_and_smb_are_gated_unqualified(self):
        for profile in ("nfs4", "smb"):
            with self.assertRaisesRegex(ValueError, "unqualified"):
                fidelity.check_profile(profile, self.tree, self.tree)

    def test_incomplete_downward_api_does_not_use_local_identity(self):
        os.environ["KUBERNETES_SERVICE_HOST"] = "198.51.100.1"
        try:
            with self.assertRaisesRegex(ValueError, "downward API") as caught:
                self.run_stage("copy")
        finally:
            os.environ.pop("KUBERNETES_SERVICE_HOST", None)
        self.assertIn("Refusing local", str(caught.exception))
        self.assertFalse((self.stage / "db").exists())
        self.assertFalse(self.state.exists())
        self.assertEqual((self.tree / "a").read_bytes(), b"aaa")

    def test_busy_lock_does_not_rewrite_the_completed_run(self):
        import subprocess
        import sys
        first = self.run_stage("copy")
        self.assertEqual(first["status"], "Complete")
        original = (self.state / f"{first['id']}.json").read_bytes()
        binding = (self.stage / "db" / "binding.json").read_bytes()
        lock = self.stage / "db" / ".lock"
        proc = subprocess.Popen([sys.executable, "-c",
            "import fcntl,sys,time\n"
            f"f=open({str(lock)!r},'a+b')\n"
            "fcntl.flock(f, fcntl.LOCK_EX)\n"
            "sys.stdout.write('locked\\n'); sys.stdout.flush()\n"
            "time.sleep(30)\n"], stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(proc.stdout.readline().strip(), "locked")
            failed = [self.run_stage("sync"), self.run_stage("sync")]
        finally:
            proc.kill()
            proc.communicate(timeout=5)
        self.assertEqual({item["status"] for item in failed}, {"Failed"})
        self.assertEqual(len({item["id"] for item in failed}), 2)
        for item in failed:
            self.assertIn("did not rewrite", item["error"])
            self.assertNotEqual(item["id"], first["id"])
        self.assertEqual((self.state / f"{first['id']}.json").read_bytes(), original)
        self.assertEqual((self.stage / "db" / "binding.json").read_bytes(), binding)

    def test_corrupt_run_stays_isolated(self):
        from http import HTTPStatus
        from k8ator.__main__ import get_route
        from k8ator.progress import read_runs
        first = self.run_stage("copy")
        (self.state / "broken.json").write_text("{", encoding="utf-8")
        runs, bad = read_runs(self.state)
        self.assertIn(first["id"], [item["id"] for item in runs])
        self.assertEqual(bad[0]["file"], "broken.json")
        status, body, _content = get_route("/api/runs", local=True, state=self.state, current=lambda: {})
        self.assertEqual(status, HTTPStatus.OK)
        self.assertTrue(any(item["id"] == first["id"] for item in body["runs"]))
        self.assertEqual(body["unreadable"][0]["file"], "broken.json")

    def test_identity_stub_before_state_validation_writes_nothing(self):
        self.state.mkdir()
        (self.state / "keep").write_bytes(b"keep")

        def identity_of(path, role):
            if role == "state":
                raise ValueError("inert identity failed before state validation")
            return {"kind": "kubernetes", "namespace": "prod", "name": "data", "pvcUID": "pvc-" + role,
                    "pvUID": "pv-" + role, "volumeMode": "Filesystem",
                    "backend": {"kind": "csi", "driver": "test.csi", "volumeHandle": "vol-" + role}}

        plan = {"name": "db", "parallelism": 1, "claims": [self.plan["claims"][0]]}
        with self.assertRaisesRegex(ValueError, "before state validation"):
            transfer.run_pass(plan, self.stage, self.state, "copy", allow_fixtures=True, identity_of=identity_of)
        self.assertEqual(list(self.state.glob("*.json")), [])
        self.assertEqual((self.state / "keep").read_bytes(), b"keep")
        self.assertFalse((self.stage / "db").exists())


class InventoryTests(unittest.TestCase):
    def test_owner_chain_and_namespace_collision(self):
        class Api:
            def items(self, path):
                ns = path.split("/namespaces/")[1].split("/")[0]
                if path.endswith("/jobs"): return []
                if path.endswith("/replicasets"):
                    return [{"metadata": {"uid": "rs", "ownerReferences": [{"controller": True, "kind": "Deployment", "name": "web", "uid": "dep"}]}}]
                if path.endswith("/pods"):
                    return [{"metadata": {"name":"p", "ownerReferences":[{"controller":True,"kind":"ReplicaSet","name":"web-r","uid":"rs"}]},
                             "spec":{"volumes":[{"name":"vol","persistentVolumeClaim":{"claimName":"data"}}],
                                     "initContainers":[{"name":"init","volumeDevices":[{"name":"vol","devicePath":"/dev/input"}]}]}}]
                return [{"metadata":{"name":"data","uid":ns+"-uid","annotations":{"private":"secret value"}},
                         "spec":{"volumeName":ns+"-pv","volumeMode":"Block"}, "status":{"phase":"Bound"}}]
            def get(self,path):
                return {"spec":{"claimRef":{"uid":path.rsplit("/",1)[-1].replace("-pv","-uid")},"csi":{"driver":"test.csi"}}}
        result = inventory(Api(), ["red","blue"])["claims"]
        self.assertEqual({(c["ns"],c["name"]) for c in result}, {("red","data"),("blue","data")})
        self.assertEqual(result[0]["pods"][0][1], "Deployment/web")
        self.assertIn("init /dev/input", result[0]["pods"][0])
        self.assertNotIn("secret value", json.dumps(result))

    def test_empty_class_is_not_default_and_missing_pv_is_one_row(self):
        from urllib.error import HTTPError

        class Api:
            def items(self, path):
                if path.endswith(("/pods", "/jobs", "/replicasets")):
                    return []
                def pvc(name, volume, klass):
                    spec = {"volumeName": volume, "volumeMode": "Filesystem"}
                    if klass is not None:
                        spec["storageClassName"] = klass
                    return {"metadata": {"name": name, "uid": name, "labels": {}, "annotations": {}},
                            "spec": spec, "status": {"phase": "Bound"}}
                return [pvc("gone", "missing-pv", ""), pvc("kept", "kept-pv", None), pvc("plain", "plain-pv", None)]

            def get(self, path):
                if path.endswith("/missing-pv"):
                    raise HTTPError(path, 404, "not found", None, None)
                if path.endswith("/plain-pv"):
                    return {"spec": {"claimRef": {"uid": "plain"}, "csi": {"driver": "test.csi"}}}
                if path.endswith("/denied-pv"):
                    raise HTTPError(path, 403, "forbidden", None, None)
                return {"spec": {"claimRef": {"uid": "kept"}, "storageClassName": "gold", "csi": {"driver": "test.csi"}}}

        rows = {row["name"]: row for row in inventory(Api(), ["ns"])["claims"]}
        self.assertEqual(set(rows), {"gone", "kept", "plain"})
        self.assertEqual(rows["gone"]["risk"], "PV not found")
        self.assertIn("404", rows["gone"]["warning"])
        self.assertEqual(rows["gone"]["pvcClass"], "")
        self.assertTrue(rows["gone"]["pvcClassPresent"])
        self.assertEqual(rows["kept"]["sc"], "gold")
        self.assertFalse(rows["kept"]["pvcClassPresent"])
        self.assertEqual(rows["plain"]["sc"], "")
        self.assertFalse(rows["plain"]["pvClassPresent"])
        self.assertNotIn("standard", json.dumps(list(rows.values())))

        class Denied(Api):
            def items(self, path):
                if not path.endswith("/persistentvolumeclaims"):
                    return []
                return [{"metadata": {"name": "secret", "uid": "secret", "labels": {}, "annotations": {}},
                         "spec": {"volumeName": "denied-pv"}, "status": {"phase": "Bound"}}]

        with self.assertRaises(HTTPError) as caught:
            inventory(Denied(), ["ns"])
        caught.exception.close()
        self.assertEqual(caught.exception.code, 403)


if __name__ == "__main__":
    unittest.main()
