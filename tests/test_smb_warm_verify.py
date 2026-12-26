"""Targeted SMB warm-copy checks. No cluster and no secret values."""
import hashlib
import unittest

from k8ator.smb_warm import NT_STATUS_OK, NT_STATUS_PRIVILEGE_NOT_HELD, warm_copy

CRED = {
    "namespace": "example-smb", "name": "smb-author-cred",
    "username_key": "username", "password_key": "password", "domain_key": "domain",
}
SOURCE = {
    "handle": "192.0.2.153/share-a#src#", "pvc_uid": "pvc-src", "share": "share-a",
    "subdir": "example-smb/src/smb-src", "path": "example-smb/src/smb-src/warm-verify/nested.bin",
}
TARGET = {
    "handle": "192.0.2.153/share-b#dst#", "pvc_uid": "pvc-dst", "share": "share-b",
    "subdir": "example-smb/dst/smb-dst", "path": "example-smb/dst/smb-dst/warm-verify/nested.bin",
}
ADS = ":mark:$DATA"
SOURCE_ADS = b"source-ads"
TARGET_ADS = b"TARGET-ADS"


def plan(**extra):
    body = {
        "profile": "smb-warm", "mode": "warm", "case_sensitive": True, "metadata_only": True,
        "endpoint": {"namespace": "example-smb", "address": "192.0.2.153", "port": 445},
        "credential": CRED, "source": SOURCE, "target": TARGET,
        "staging_prefix": "example-smb/dst/smb-dst/warm-verify",
        "apply_dacl": False, "writers": [],
    }
    body.update(extra)
    return body


class Store:
    def __init__(self, source, target, *, corrupt=False, target_list=None, refresh=None):
        self.source = dict(source)
        self.target = dict(target)
        self.corrupt = corrupt
        self.target_list = target_list
        self.refresh = refresh
        self.writes = []
        self.deletes = []
        self.reads = []
        self.lists = []

    def list_streams(self, endpoint, cred, path):
        self.lists.append(path)
        if path == SOURCE["path"]:
            streams = [{"name": name, "size": len(payload)} for name, payload in self.source.items()]
            return NT_STATUS_OK, streams
        if self.refresh is not None and self.lists.count(path) > 2:
            return self.refresh
        if self.target_list is not None and path == TARGET["path"] and len(self.lists) == 2:
            return self.target_list
        streams = [{"name": name, "size": len(payload)} for name, payload in self.target.items()]
        return NT_STATUS_OK, streams

    def read_stream(self, endpoint, cred, path, name):
        self.reads.append((path, name))
        if path == TARGET["path"] and self.corrupt and any(item[0] == name for item in self.writes):
            return NT_STATUS_OK, b"corrupt-readback"
        store = self.source if path == SOURCE["path"] else self.target
        if name not in store:
            return "NT_STATUS_NO_SUCH_FILE", None
        return NT_STATUS_OK, store[name]

    def write_stream(self, endpoint, cred, path, name, payload):
        self.writes.append((name, payload))
        self.target[name] = payload
        return NT_STATUS_OK

    def delete_stream(self, endpoint, cred, path, name, method):
        self.deletes.append((method, name))
        if method != "deleteFile":
            return "NT_STATUS_NO_SUCH_FILE"
        self.target.pop(name, None)
        return NT_STATUS_OK

    def query_security(self, endpoint, cred, path, portion):
        if portion == "sacl":
            return NT_STATUS_PRIVILEGE_NOT_HELD, None
        return NT_STATUS_OK, None

    def set_owner_group_dacl(self, endpoint, cred, path, owner, group, dacl):
        return NT_STATUS_OK


class VerifyTests(unittest.TestCase):
    def assert_not_promotable(self, receipt):
        self.assertFalse(receipt["promotable"])
        self.assertFalse(receipt["cutoverEligible"])
        self.assertTrue(receipt["partial"])
        self.assertFalse(receipt["sacl"]["passed"])
        self.assertEqual(receipt["sacl"]["ntstatus"], NT_STATUS_PRIVILEGE_NOT_HELD)

    def test_same_size_ads_without_hashes_is_not_skipped(self):
        self.assertEqual(len(SOURCE_ADS), len(TARGET_ADS))
        changed = Store({ADS: SOURCE_ADS}, {ADS: TARGET_ADS})
        receipt = warm_copy(plan(), changed)
        self.assertEqual(changed.writes, [(ADS, SOURCE_ADS)])
        self.assertIn((SOURCE["path"], ADS), changed.reads)
        self.assertIn((TARGET["path"], ADS), changed.reads)
        self.assertTrue(any(item["name"] == ADS and item["outcome"] == "copied" for item in receipt["outcomes"]))
        self.assertEqual(changed.target[ADS], SOURCE_ADS)
        self.assert_not_promotable(receipt)

        same = Store({ADS: SOURCE_ADS}, {ADS: SOURCE_ADS})
        receipt = warm_copy(plan(), same)
        self.assertEqual(same.writes, [])
        self.assertGreaterEqual(len(same.reads), 2)
        self.assertTrue(any(item["name"] == ADS and item["outcome"] == "unchanged" for item in receipt["outcomes"]))
        self.assert_not_promotable(receipt)

    def test_matching_digests_skip_without_reading(self):
        digest = hashlib.sha256(SOURCE_ADS).hexdigest()
        client = Store({ADS: SOURCE_ADS}, {ADS: b"different!"})
        client.source_meta = digest

        def list_streams(endpoint, cred, path):
            client.lists.append(path)
            payload = client.source[ADS] if path == SOURCE["path"] else client.target[ADS]
            return NT_STATUS_OK, [{"name": ADS, "size": len(payload), "sha256": digest}]

        client.list_streams = list_streams
        client.read_stream = lambda *args: (_ for _ in ()).throw(AssertionError("digest match must not read"))
        receipt = warm_copy(plan(), client)
        self.assertEqual(client.writes, [])
        self.assertTrue(any(item["outcome"] == "unchanged" for item in receipt["outcomes"]))
        self.assert_not_promotable(receipt)

    def test_corrupt_target_readback_is_not_copied_and_blocks_prune(self):
        client = Store({ADS: SOURCE_ADS, ":keep:$DATA": b"KEEP"}, {ADS: TARGET_ADS, ":old:$DATA": b"OLD"}, corrupt=True)
        receipt = warm_copy(plan(job_entries=[":old:$DATA"]), client)
        self.assertFalse(any(item.get("outcome") == "copied" for item in receipt["outcomes"]))
        self.assertTrue(any(item.get("reason") == "target readback did not match" for item in receipt["outcomes"]))
        self.assertEqual(client.deletes, [])
        self.assertEqual(receipt["stale"][0]["outcome"], "refused")
        self.assertEqual(receipt["stale"][0]["reason"], "incomplete transfer")
        self.assert_not_promotable(receipt)

    def test_multiple_stale_streams_keep_an_updated_survivor_set(self):
        client = Store(
            {"::$DATA": b"main", ":keep:$DATA": b"KEEP"},
            {"::$DATA": b"main", ":keep:$DATA": b"KEEP", ":old:$DATA": b"OLD", ":drop:$DATA": b"DROP"},
        )
        receipt = warm_copy(plan(metadata_only=False, job_entries=[":old:$DATA", ":drop:$DATA"]), client)
        self.assertEqual(client.deletes, [("deleteFile", ":old:$DATA"), ("deleteFile", ":drop:$DATA")])
        self.assertEqual([item["outcome"] for item in receipt["stale"]], ["removed", "removed"])
        self.assertEqual(set(client.target), {"::$DATA", ":keep:$DATA"})
        self.assert_not_promotable(receipt)
        masked = Store({"::$DATA": b"main"}, {"::$DATA": b"main", ":old:$DATA": b"OLD"})
        refused = warm_copy(plan(metadata_only=False, stream_delete_method="del", job_entries=[":old:$DATA"]), masked)
        self.assertEqual(refused["stale"][0]["outcome"], "unsupported")
        self.assertEqual(refused["stale"][0]["ntstatus"], "NT_STATUS_NO_SUCH_FILE")
        self.assertIn(":old:$DATA", masked.target)
        self.assert_not_promotable(refused)

    def test_missing_writer_state_blocks_stale_deletion(self):
        client = Store(
            {"::$DATA": b"main"},
            {"::$DATA": b"main", ":old:$DATA": b"OLD"},
        )
        body = plan(metadata_only=False, job_entries=[":old:$DATA"])
        del body["writers"]
        receipt = warm_copy(body, client)
        self.assertEqual(client.deletes, [])
        self.assertEqual(receipt["stale"][0]["removed"], False)
        self.assertIn("missing", receipt["stale"][0]["reason"])
        ambiguous = Store({"::$DATA": b"main"}, {"::$DATA": b"main", ":old:$DATA": b"OLD"})
        refused = warm_copy(plan(metadata_only=False, writers=None, job_entries=[":old:$DATA"]), ambiguous)
        self.assertEqual(ambiguous.deletes, [])
        self.assertIn("ambiguous", refused["stale"][0]["reason"])
        self.assert_not_promotable(refused)

    def test_duplicate_or_incomplete_listing_does_not_write_or_prune(self):
        duplicate = Store({ADS: SOURCE_ADS}, {ADS: TARGET_ADS})
        duplicate.target[":Mark:$DATA"] = b"other"
        # Same name twice under the case-sensitive listing.
        def list_streams(endpoint, cred, path):
            duplicate.lists.append(path)
            if path == SOURCE["path"]:
                return NT_STATUS_OK, [
                    {"name": ADS, "size": len(SOURCE_ADS)},
                    {"name": ADS, "size": len(SOURCE_ADS)},
                ]
            return NT_STATUS_OK, [{"name": ADS, "size": len(TARGET_ADS)}, {"name": ":old:$DATA", "size": 3}]
        duplicate.list_streams = list_streams
        receipt = warm_copy(plan(job_entries=[":old:$DATA"]), duplicate)
        self.assertEqual(duplicate.writes, [])
        self.assertEqual(duplicate.deletes, [])
        self.assertTrue(any(item["outcome"] == "ambiguous" for item in receipt["outcomes"]))
        self.assertFalse(receipt["promotable"])
        self.assertTrue(receipt["partial"])
        self.assertFalse(receipt["sacl"]["passed"])

        incomplete = Store({ADS: SOURCE_ADS}, {})
        incomplete.target_list = (NT_STATUS_OK, None)
        receipt = warm_copy(plan(), incomplete)
        self.assertEqual(incomplete.writes, [])
        self.assertEqual(incomplete.deletes, [])
        self.assertTrue(any(item["field"] == "target-streams" and item["outcome"] == "incomplete" for item in receipt["outcomes"]))
        self.assertFalse(receipt["promotable"])

    def test_unsafe_paths_and_same_share_overlap_happen_before_write(self):
        cases = [
            {"target": {**TARGET, "path": "example-smb/dst/../secret"}},
            {"source": {**SOURCE, "path": "example-smb/src/./smb-src/nested.bin"}},
            {"target": {**TARGET, "path": "example-smb/dst/nested.bin:mark:$DATA"}},
            {"target": {**TARGET, "path": "example-smb\\dst\\nested.bin"}},
            {"staging_prefix": ""},
            {"target": {**TARGET, "path": ""}},
        ]
        for override in cases:
            client = Store({ADS: SOURCE_ADS}, {ADS: TARGET_ADS})
            with self.assertRaises(ValueError):
                warm_copy(plan(**override), client)
            self.assertEqual(client.lists, [])
            self.assertEqual(client.writes, [])
            self.assertEqual(client.deletes, [])

        overlapped = {
            "handle": "192.0.2.153/share-a#other#", "pvc_uid": "pvc-other", "share": "Share-A",
            "subdir": "example-smb/dst/other", "path": "example-smb/src/smb-src/warm-verify/Nested.bin",
        }
        client = Store({ADS: SOURCE_ADS}, {})
        with self.assertRaisesRegex(ValueError, "overlap"):
            warm_copy(plan(
                case_sensitive=False,
                source={**SOURCE, "share": "share-a"},
                target=overlapped,
                staging_prefix="example-smb/src/smb-src/warm-verify",
            ), client)
        self.assertEqual(client.lists, [])
        self.assertEqual(client.writes, [])
        distinct = Store({ADS: SOURCE_ADS}, {})
        receipt = warm_copy(plan(
            case_sensitive=True,
            source={**SOURCE, "share": "share-a"},
            target={**overlapped, "share": "share-a"},
            staging_prefix="example-smb/src/smb-src/warm-verify",
        ), distinct)
        self.assertTrue(distinct.writes)
        self.assert_not_promotable(receipt)


class PruneIntegrityTests(unittest.TestCase):
    def test_vanished_unchanged_source_stream_blocks_deletion(self):
        digest = hashlib.sha256(b"main").hexdigest()
        target_lists = []

        class Vanish(Store):
            def list_streams(self, endpoint, cred, path):
                self.lists.append(path)
                if path == SOURCE["path"]:
                    return NT_STATUS_OK, [{"name": "::$DATA", "size": 4, "sha256": digest}]
                target_lists.append(path)
                if len(target_lists) == 1:
                    return NT_STATUS_OK, [
                        {"name": "::$DATA", "size": 4, "sha256": digest},
                        {"name": ":old:$DATA", "size": 3},
                        {"name": ":drop:$DATA", "size": 4},
                    ]
                return NT_STATUS_OK, [
                    {"name": ":old:$DATA", "size": 3},
                    {"name": ":drop:$DATA", "size": 4},
                ]

        client = Vanish({"::$DATA": b"main"}, {})
        receipt = warm_copy(plan(job_entries=[":old:$DATA", ":drop:$DATA"]), client)
        self.assertEqual(client.deletes, [])
        self.assertEqual(client.writes, [])
        self.assertEqual([item["outcome"] for item in receipt["stale"]], ["refused", "refused"])
        self.assertTrue(all(item["reason"] == "incomplete enumeration" for item in receipt["stale"]))
        self.assertFalse(receipt["promotable"])
        self.assertTrue(receipt["partial"])

    def test_failed_delete_check_stops_remaining_requested_deletes(self):
        listings = []

        class SurvivorDrops(Store):
            def list_streams(self, endpoint, cred, path):
                self.lists.append(path)
                if path == SOURCE["path"]:
                    return NT_STATUS_OK, [{"name": "::$DATA", "size": 4}]
                listings.append(path)
                if len(listings) < 3:
                    return NT_STATUS_OK, [
                        {"name": "::$DATA", "size": 4},
                        {"name": ":old:$DATA", "size": 3},
                        {"name": ":drop:$DATA", "size": 4},
                    ]
                return NT_STATUS_OK, [{"name": ":drop:$DATA", "size": 4}]

        client = SurvivorDrops({"::$DATA": b"main"}, {})
        receipt = warm_copy(plan(metadata_only=False, job_entries=[":old:$DATA", ":drop:$DATA"]), client)
        self.assertEqual(client.deletes, [("deleteFile", ":old:$DATA")])
        self.assertEqual(receipt["stale"][0]["removed"], False)
        self.assertEqual(receipt["stale"][1]["name"], ":drop:$DATA")
        self.assertEqual(receipt["stale"][1]["outcome"], "refused")
        self.assertEqual(receipt["stale"][1]["reason"], "prior delete did not verify")
        self.assertFalse(receipt["promotable"])

        class AmbiguousReadback(Store):
            def list_streams(self, endpoint, cred, path):
                self.lists.append(path)
                if path == SOURCE["path"]:
                    return NT_STATUS_OK, [{"name": "::$DATA", "size": 4}]
                n = sum(1 for item in self.lists if item == path)
                if n < 3:
                    return NT_STATUS_OK, [
                        {"name": "::$DATA", "size": 4},
                        {"name": ":old:$DATA", "size": 3},
                        {"name": ":drop:$DATA", "size": 4},
                    ]
                return NT_STATUS_OK, [
                    {"name": "::$DATA", "size": 4},
                    {"name": ":drop:$DATA", "size": 4},
                    {"name": ":drop:$DATA", "size": 4},
                ]

        ambiguous = AmbiguousReadback({"::$DATA": b"main"}, {})
        receipt = warm_copy(plan(metadata_only=False, job_entries=[":old:$DATA", ":drop:$DATA"]), ambiguous)
        self.assertEqual(ambiguous.deletes, [("deleteFile", ":old:$DATA")])
        self.assertEqual(receipt["stale"][0]["outcome"], "ambiguous")
        self.assertEqual(receipt["stale"][1]["outcome"], "refused")
        self.assertEqual(receipt["stale"][1]["reason"], "prior delete did not verify")
        self.assertFalse(receipt["promotable"])


if __name__ == "__main__":
    unittest.main()
