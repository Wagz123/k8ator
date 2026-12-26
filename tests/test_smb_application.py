import base64
import unittest
from unittest.mock import Mock, patch

from k8ator.group_cutover import normalize_plan, CutoverError
from k8ator.smb_binding import endpoint
from k8ator.smb_handoff import app_login
from k8ator.smb_native import encode_sid
from k8ator.smb_tree import reject_local_sids


class ApplicationHandoff(unittest.TestCase):
    def setUp(self):
        self.login = {"namespace": "tenant", "name": "ledger-login"}
        self.pv = {
            "spec": {
                "mountOptions": ["vers=3.1.1", "seal"],
                "csi": {
                    "driver": "smb.csi.k8s.io",
                    "volumeHandle": "ledger-source",
                    "volumeAttributes": {"source": "//192.0.2.1/ledger"},
                    "nodeStageSecretRef": self.login,
                },
            }
        }

    def test_endpoint_rejects_overrides_and_subtrees(self):
        self.assertEqual(endpoint(self.pv)["host"], "192.0.2.1")
        for option in ("ip=192.0.2.9", "vers=3.0", "guest", "nosharesock"):
            self.pv["spec"]["mountOptions"] = ["vers=3.1.1", "seal", option]
            with self.subTest(option=option), self.assertRaises(ValueError):
                endpoint(self.pv)
        self.pv["spec"]["mountOptions"] = ["vers=3.1.1", "seal"]
        self.pv["spec"]["csi"]["volumeAttributes"]["source"] += "/subdir"
        with self.assertRaises(ValueError):
            endpoint(self.pv)

    def test_immutable_secret_identity_and_namespace(self):
        result = {
            "immutable": True,
            "metadata": {"uid": "original"},
            "data": {
                k: base64.b64encode(v).decode()
                for k, v in {"domain": b"EXAMPLE", "username": b"app", "password": b"test"}.items()
            },
        }
        read = Mock(return_value=result)
        side = {"endpoint": endpoint(self.pv), "loginUid": "original"}
        self.assertEqual(app_login(read, side)["username"], "EXAMPLE\\app")
        read.assert_called_once_with("/api/v1/namespaces/tenant/secrets/ledger-login")
        for field, value in (("immutable", False), ("metadata", {"uid": "replaced"})):
            with self.subTest(field=field), patch.dict(result, {field: value}), self.assertRaises(ValueError):
                app_login(read, side)

    def test_generic_handoff_cannot_admit_native_smb(self):
        with self.assertRaises(CutoverError):
            normalize_plan(
                {
                    "fidelity": "smb-clone",
                    "namespace": "app",
                    "runId": "run",
                    "quiesce": "manual",
                    "members": [{"sourceClaim": "a", "destinationClaim": "b", "targetStorageClass": ""}],
                }
            )

    def test_deterministic_tree_order_and_cross_directory_hardlinks(self):
        from k8ator.smb_tree import add_children, link_family, survey_index, visit_pending
        with survey_index() as db:
            visited = []
            for key, path, directory in visit_pending(db):
                visited.append(path)
                if path == "":
                    add_children(db, key, [("b", 0), ("a!", 0), ("a", 0x10)])
                elif path == "a":
                    add_children(db, key, [("nested", 0)])
            self.assertEqual(visited, ["", "a", "a\\nested", "a!", "b"])
            self.assertEqual(link_family(db, 2**64-1, "a\\nested", 2), "a\\nested")
            self.assertEqual(link_family(db, 2**64-1, "b", 2), "a\\nested")
            self.assertIsNone(db.execute("SELECT 1 FROM links WHERE seen != total").fetchone())

    def test_scratch_exhaustion_and_repeated_entries_do_not_complete_survey(self):
        from k8ator.smb_tree import add_children, survey_index
        with survey_index() as db, self.assertRaisesRegex(ValueError, "Repeated entry"):
            add_children(db, b"", [("same", 0), ("same", 0)])
        with patch.dict("os.environ", K8ATOR_SCAN_SCRATCH_BYTES="32768"):
            with self.assertRaisesRegex(ValueError, "scratch"), survey_index() as db:
                add_children(db, b"", ((str(i).ljust(150, "x"), 0) for i in range(10000)))
