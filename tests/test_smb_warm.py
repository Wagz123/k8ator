"""Bounded SMB warm-copy cases. No share and no secret values."""
import hashlib
import unittest

from k8ator.fidelity import GATED_PROFILES, gated_profile
from k8ator.smb_warm import (
    NT_STATUS_NO_SUCH_FILE, NT_STATUS_OK, NT_STATUS_PRIVILEGE_NOT_HELD,
    CredentialRef, interpret_stream_delete, prune_gate, warm_copy,
)

CRED = {"namespace": "example-smb", "name": "smb-author-cred", "username_key": "username", "password_key": "password", "domain_key": "domain"}
SOURCE = {"handle": "192.0.2.153/share-a#src#", "pvc_uid": "pvc-src", "share": "share-a", "subdir": "example-smb/src/smb-src", "path": "example-smb/src/smb-src/warm-088c2f4/nested.bin"}
TARGET = {"handle": "192.0.2.153/share-b#dst#", "pvc_uid": "pvc-dst", "share": "share-b", "subdir": "example-smb/dst/smb-dst", "path": "example-smb/dst/smb-dst/warm-088c2f4/nested.bin"}
EMPTY = b""
MARK = b"BIN\x00\xffRT"


class Fake:
    def __init__(self):
        self.writes = []
        self.deletes = []
        self.target_streams = []
        self.dacl = None
        self.sacl_status = NT_STATUS_PRIVILEGE_NOT_HELD

    def list_streams(self, endpoint, cred, path):
        assert set(cred) == {"namespace", "name", "usernameKey", "passwordKey", "domainKey"}
        if path == SOURCE["path"]:
            return NT_STATUS_OK, [
                {"name": "::$DATA", "size": 4, "sha256": hashlib.sha256(b"main").hexdigest()},
                {"name": ":empty:$DATA", "size": 0, "sha256": hashlib.sha256(EMPTY).hexdigest()},
                {"name": ":binmark:$DATA", "size": len(MARK), "sha256": hashlib.sha256(MARK).hexdigest()},
            ]
        return NT_STATUS_OK, list(self.target_streams)

    def read_stream(self, endpoint, cred, path, name):
        payload = {"::$DATA": b"main", ":empty:$DATA": EMPTY, ":binmark:$DATA": MARK}[name]
        return NT_STATUS_OK, payload

    def write_stream(self, endpoint, cred, path, name, payload):
        self.writes.append((name, payload))
        self.target_streams = [item for item in self.target_streams if item["name"] != name]
        self.target_streams.append({"name": name, "size": len(payload), "sha256": hashlib.sha256(payload).hexdigest()})
        return NT_STATUS_OK

    def delete_stream(self, endpoint, cred, path, name, method):
        self.deletes.append((method, name))
        if method == "deleteFile":
            self.target_streams = [item for item in self.target_streams if item["name"] != name]
            return NT_STATUS_OK
        return NT_STATUS_NO_SUCH_FILE

    def query_security(self, endpoint, cred, path, portion):
        if portion == "sacl":
            return self.sacl_status, None
        return NT_STATUS_OK, self.dacl

    def set_owner_group_dacl(self, endpoint, cred, path, owner, group, dacl):
        self.owner = owner
        self.group = group
        self.dacl = dacl
        return NT_STATUS_OK


def plan(**extra):
    body = {
        "profile": "smb-warm", "mode": "warm", "case_sensitive": True,
        "endpoint": {"namespace": "example-smb", "address": "192.0.2.153", "port": 445},
        "credential": CRED, "source": SOURCE, "target": TARGET,
        "staging_prefix": "example-smb/dst/smb-dst/warm-088c2f4",
        "owner": "S-1-5-21-1-2-3-1003", "group": "S-1-5-21-1-2-3-1003",
        "dacl": "D:P(A;;FA;;;S-1-5-21-1-2-3-1003)", "apply_dacl": True,
    }
    body.update(extra)
    return body


class WarmTests(unittest.TestCase):
    def test_generic_copy_stays_refused_and_cutover_stays_gated(self):
        self.assertIn("smb", GATED_PROFILES)
        with self.assertRaises(ValueError):
            gated_profile("smb")
        with self.assertRaises(ValueError):
            warm_copy(plan(mode="generic-copy", profile="smb"), Fake())

    def test_metadata_only_resync_does_not_rewrite_matching_bytes(self):
        fake = Fake()
        fake.target_streams = [
            {"name": "::$DATA", "size": 4, "sha256": hashlib.sha256(b"main").hexdigest()},
            {"name": ":empty:$DATA", "size": 0, "sha256": hashlib.sha256(EMPTY).hexdigest()},
            {"name": ":binmark:$DATA", "size": len(MARK), "sha256": hashlib.sha256(MARK).hexdigest()},
        ]
        receipt = warm_copy(plan(metadata_only=True), fake)
        self.assertEqual(fake.writes, [])
        self.assertEqual(fake.owner, plan()["owner"])
        self.assertEqual(receipt["security"]["outcome"], "matched")
        self.assertFalse(receipt["promotable"])
        self.assertFalse(receipt["cutoverEligible"])
        self.assertEqual(receipt["sacl"]["ntstatus"], NT_STATUS_PRIVILEGE_NOT_HELD)
        self.assertFalse(receipt["sacl"]["passed"])

    def test_stale_stream_delete_is_not_treated_as_success(self):
        fake = Fake()
        fake.target_streams = [{"name": ":binmark:$DATA", "size": 7, "sha256": "stale"}]
        # Source listing from Fake includes binmark, so plant a source without it via subclass.
        class NoMark(Fake):
            def list_streams(self, endpoint, cred, path):
                status, streams = super().list_streams(endpoint, cred, path)
                if path == SOURCE["path"]:
                    streams = [item for item in streams if item["name"] != ":binmark:$DATA"]
                    streams.append({"name": ":keep:$DATA", "size": 4, "sha256": "keep"})
                return status, streams
            def read_stream(self, endpoint, cred, path, name):
                if name == ":keep:$DATA":
                    return NT_STATUS_OK, b"KEEP"
                if name == ":binmark:$DATA":
                    raise AssertionError("stale stream must not be read from the source")
                return super().read_stream(endpoint, cred, path, name)
        fake = NoMark()
        fake.target_streams = [
            {"name": ":old:$DATA", "size": 1, "sha256": "stale"},
            {"name": ":keep:$DATA", "size": 4, "sha256": "keep"},
        ]
        receipt = warm_copy(plan(job_entries=[":old:$DATA"], writers=[]), fake)
        self.assertEqual(fake.deletes, [("deleteFile", ":old:$DATA")])
        self.assertEqual(receipt["stale"][0]["outcome"], "removed")
        self.assertEqual(receipt["stale"][0]["ntstatus"], NT_STATUS_OK)
        self.assertTrue(receipt["stale"][0]["literal"].endswith("nested.bin:old:$DATA"))
        self.assertTrue(any(item["name"] == "::$DATA" for item in fake.target_streams))
        self.assertTrue(any(item["name"] == ":keep:$DATA" for item in fake.target_streams))
        self.assertFalse(any(item["name"] == ":old:$DATA" for item in fake.target_streams))
        self.assertFalse(receipt["promotable"])
        self.assertEqual(receipt["sacl"]["ntstatus"], NT_STATUS_PRIVILEGE_NOT_HELD)
        client = NoMark()
        client.target_streams = [{"name": ":old:$DATA", "size": 1, "sha256": "stale"}, {"name": ":keep:$DATA", "size": 4, "sha256": "keep"}]
        refused = warm_copy(plan(stream_delete_method="del", job_entries=[":old:$DATA"], writers=[]), client)
        self.assertEqual(refused["stale"][0]["outcome"], "unsupported")
        self.assertEqual(refused["stale"][0]["ntstatus"], NT_STATUS_NO_SUCH_FILE)
        effect = interpret_stream_delete("rm", NT_STATUS_NO_SUCH_FILE, True)
        self.assertFalse(effect["removed"])

    def test_empty_stream_and_exact_name_and_case_policy(self):
        fake = Fake()
        receipt = warm_copy(plan(), fake)
        names = [item[0] for item in fake.writes]
        self.assertIn(":empty:$DATA", names)
        self.assertIn(EMPTY, [item[1] for item in fake.writes])
        self.assertTrue(any(item["name"] == ":empty:$DATA" and item["size"] == 0 for item in receipt["outcomes"]))
        self.assertNotEqual(receipt["credential"].get("passwordKey"), "")
        self.assertNotIn("value", receipt["credential"])
        with self.assertRaises(ValueError):
            CredentialRef("example-smb", "name", "user", "p@ss word", "WORKGROUP")

    def test_prune_requires_enumeration_identity_root_and_no_writers(self):
        ok = prune_gate(NT_STATUS_OK, SOURCE, {**TARGET, "path": TARGET["path"]}, "example-smb/dst/smb-dst/warm-088c2f4", [], {":old:$DATA"}, [":old:$DATA"])
        self.assertEqual(ok["delete"], [":old:$DATA"])
        blocked = prune_gate("NT_STATUS_ACCESS_DENIED", SOURCE, TARGET, "example-smb/dst/smb-dst/warm-088c2f4", ["writer"], {":old:$DATA"}, [":other:$DATA"])
        self.assertEqual(blocked["delete"], [])
        self.assertTrue(blocked["reasons"])
        outside = prune_gate(NT_STATUS_OK, SOURCE, {**TARGET, "path": "example-smb/dst/smb-dst/roundtrip-rt1/nested.bin"}, "example-smb/dst/smb-dst/warm-088c2f4", [], set(), [])
        self.assertTrue(any("staging root" in reason for reason in outside["reasons"]))


if __name__ == "__main__":
    unittest.main()
