import json
import unittest

from k8ator.group_cutover import normalize_plan, rebuilt_claim, reservation_decision
from k8ator.static_volume import (
    BETA_STORAGE_CLASS, claim_ref_body, claim_storage_class, class_conflict_record, classify,
    effective_storage_class, mount_identity_problems, pair_problems, release_policy_problems,
    reservation_problems, reservation_record_proves, reserve_decision, source_access_qualification,
)


def local_pv(name, node, path, policy="Retain", phase="Bound", claim_uid="claim", mode="Filesystem", read_only=False):
    return {
        "metadata": {"name": name, "uid": "uid-" + name, "resourceVersion": "7"},
        "spec": {
            "capacity": {"storage": "64Mi"},
            "accessModes": ["ReadOnlyMany"] if read_only else ["ReadWriteOnce"],
            "persistentVolumeReclaimPolicy": policy,
            "storageClassName": "",
            "volumeMode": mode,
            "local": {"path": path, "fsType": "ext4"},
            "nodeAffinity": {"required": {"nodeSelectorTerms": [{
                "matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": [node]}],
            }]}},
            "claimRef": {"uid": claim_uid, "name": "webdata", "namespace": "lab"} if phase != "Available" else None,
        },
        "status": {"phase": phase},
    }


def claim(name, pv, class_name="", beta=None):
    annotations = {"k8ator.example/group-cutover": "opt-in"}
    if beta is not None:
        annotations[BETA_STORAGE_CLASS] = beta
    spec = {
        "accessModes": ["ReadWriteOnce"], "volumeMode": "Filesystem", "volumeName": pv,
        "resources": {"requests": {"storage": "64Mi"}}, "storageClassName": class_name,
    }
    return {
        "metadata": {"name": name, "namespace": "lab", "uid": "claim-" + name, "annotations": annotations},
        "spec": spec, "status": {"phase": "Bound"},
    }


class StaticVolumeTests(unittest.TestCase):
    def test_beta_annotation_wins_and_is_not_copied_onto_the_target(self):
        source = claim("webdata", "pv-src", class_name="", beta="legacy")
        info = effective_storage_class(source)
        self.assertEqual(info["effective"], "legacy")
        self.assertTrue(info["conflict"])
        destination = local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst")
        record = class_conflict_record(source, "")
        self.assertFalse(record["betaCopied"])
        self.assertIn("overrides the selected target", record["visibleConflict"])
        rebuilt = rebuilt_claim(source, destination, "lab", "run1")
        self.assertEqual(rebuilt["spec"]["storageClassName"], "")
        self.assertNotIn(BETA_STORAGE_CLASS, rebuilt["metadata"]["annotations"])
        self.assertIn("k8ator.example/storage-class-conflict", rebuilt["metadata"]["annotations"])

    def test_classless_claim_stays_empty_when_a_default_class_exists(self):
        member = {"classless": True, "targetStorageClass": ""}
        self.assertEqual(claim_storage_class(member), "")
        self.assertIn("storageClassName", {"storageClassName": claim_storage_class(member)})
        plan = normalize_plan({
            "namespace": "lab", "runId": "static1", "fidelity": "posix", "quiesce": "manual",
            "members": [{"sourceClaim": "webdata", "destinationClaim": "webdata-next", "classless": True}],
        })
        self.assertEqual(plan["members"][0]["targetStorageClass"], "")
        self.assertTrue(plan["members"][0]["classless"])

    def test_wrong_uid_already_bound_released_and_topology(self):
        available = local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst", phase="Available")
        available["spec"]["claimRef"] = None
        self.assertTrue(any("UID" in item for item in reservation_problems(available, "other", "7")))
        bound = local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst", phase="Bound")
        self.assertTrue(any("already bound" in item for item in reservation_problems(bound, "uid-pv-dst", "7")))
        released = local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst", phase="Released", claim_uid="former")
        self.assertTrue(any("Released" in item for item in reservation_problems(released, "uid-pv-dst", "7")))
        source = local_pv("pv-src", "sample-worker-1", "/var/mnt/src")
        other_node = local_pv("pv-dst", "sample-worker-2", "/var/mnt/dst")
        source_claim = claim("webdata", "pv-src")
        source_claim["spec"]["volumeName"] = "pv-src"
        dest_claim = claim("webdata-next", "pv-dst")
        reasons = pair_problems(source, other_node, source_claim, dest_claim, "posix")
        self.assertTrue(any("nodeAffinity" in item for item in reasons))

    def test_same_path_read_only_and_unresolved_nfs_name(self):
        source = local_pv("pv-src", "sample-worker-1", "/var/mnt/data")
        duplicate = local_pv("pv-dst", "sample-worker-1", "/var/mnt/data")
        reasons = pair_problems(source, duplicate, claim("webdata", "pv-src"), claim("webdata-next", "pv-dst"), "posix")
        self.assertTrue(any("same underlying" in item for item in reasons))
        readonly = local_pv("pv-src", "sample-worker-1", "/var/mnt/src", read_only=True)
        reasons = pair_problems(readonly, local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst"), claim("webdata", "pv-src"), claim("webdata-next", "pv-dst"), "posix")
        self.assertFalse(any("read-only" in item or "ReadWriteOnce" in item for item in reasons))
        access = source_access_qualification(readonly)
        self.assertTrue(access["copyAllowed"])
        self.assertFalse(access["writeBehaviorRestorable"])
        destination = local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst", read_only=True)
        refused = pair_problems(local_pv("pv-src", "sample-worker-1", "/var/mnt/src"), destination, claim("webdata", "pv-src"), claim("webdata-next", "pv-dst"), "posix")
        self.assertTrue(any(item.startswith("destination") and "ReadWriteOnce" in item for item in refused))
        nfs = {
            "metadata": {"name": "pv-nfs", "uid": "uid-nfs"},
            "spec": {"accessModes": ["ReadWriteOnce"], "nfs": {"server": "filer.example", "path": "/export"}, "storageClassName": ""},
            "status": {"phase": "Bound"},
        }
        reasons = pair_problems(nfs, local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst"), claim("webdata", "pv-nfs"), claim("webdata-next", "pv-dst"), "posix")
        self.assertTrue(any("unresolved" in item for item in reasons))

    def test_manual_csi_is_not_non_csi_and_delete_blocks_release(self):
        manual = {"metadata": {"name": "pv"}, "spec": {"csi": {"driver": "example.com/static", "volumeHandle": "vol"}}}
        dynamic = {"metadata": {"name": "pv", "annotations": {"pv.kubernetes.io/provisioned-by": "example.com/static"}}, "spec": {"csi": {"driver": "example.com/static", "volumeHandle": "vol"}}}
        plain = local_pv("pv-src", "sample-worker-1", "/var/mnt/src")
        self.assertEqual(classify(manual)["classification"], "manual-csi")
        self.assertEqual(classify(dynamic)["classification"], "dynamic-csi")
        self.assertEqual(classify(plain)["classification"], "non-csi")
        delete_pv = local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst", policy="Delete")
        problems = release_policy_problems(plain, delete_pv)
        self.assertTrue(any("Delete" in item and "destination" in item for item in problems))
        self.assertEqual(release_policy_problems(plain, local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst")), [])

    def test_compare_and_swap_reserves_our_name_and_keeps_a_foreign_ref(self):
        available = local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst", phase="Available")
        available["spec"].pop("claimRef", None)
        body = claim_ref_body(available, "lab", "webdata-next")
        self.assertEqual(body["metadata"]["uid"], "uid-pv-dst")
        self.assertEqual(body["metadata"]["resourceVersion"], "7")
        self.assertEqual(body["spec"]["claimRef"]["name"], "webdata-next")
        self.assertNotIn("uid", body["spec"]["claimRef"])
        foreign = local_pv("pv-dst", "sample-worker-1", "/var/mnt/dst", phase="Available")
        foreign["spec"]["claimRef"] = {"namespace": "lab", "name": "stranger", "uid": "stranger"}
        decision, reasons = reserve_decision(foreign, "uid-pv-dst", "7", "lab", "webdata-next")
        self.assertEqual(decision, "refuse")
        self.assertTrue(any("not cleared" in item for item in reasons))
        with self.assertRaises(ValueError):
            claim_ref_body(foreign, "lab", "webdata-next")
        owned = json.loads(json.dumps(body))
        owned["metadata"]["resourceVersion"] = "8"
        decision, reasons = reserve_decision(owned, "uid-pv-dst", "7", "lab", "webdata-next", False)
        self.assertEqual(decision, "refuse")
        self.assertTrue(any("did not record" in item for item in reasons))
        record = {"runId": "staticrace1", "pvUid": "uid-pv-dst", "namespace": "lab", "name": "webdata-next"}
        self.assertTrue(reservation_record_proves(record, None, "staticrace1", "uid-pv-dst", "lab", "webdata-next", "lab/staticrace1"))
        self.assertFalse(reservation_record_proves(record, "other/run", "staticrace1", "uid-pv-dst", "lab", "webdata-next", "lab/staticrace1"))
        decision, reasons = reserve_decision(owned, "uid-pv-dst", "7", "lab", "webdata-next", True)
        self.assertEqual((decision, reasons), ("resume", []))

    def test_nested_paths_and_iscsi_portal_alias_are_refused(self):
        parent = local_pv("pv-src", "sample-worker-1", "/var/mnt/data")
        child = local_pv("pv-dst", "sample-worker-1", "/var/mnt/data/child")
        reasons = pair_problems(parent, child, claim("webdata", "pv-src"), claim("webdata-next", "pv-dst"), "posix")
        self.assertTrue(any("overlap" in item for item in reasons))
        left = {"metadata": {"name": "pv-a", "uid": "a"}, "spec": {"accessModes": ["ReadWriteOnce"], "iscsi": {"targetPortal": "198.51.100.101:3260", "iqn": "iqn.2026-12.com.example:disk", "lun": 1}}, "status": {"phase": "Bound"}}
        right = {"metadata": {"name": "pv-b", "uid": "b"}, "spec": {"accessModes": ["ReadWriteOnce"], "iscsi": {"targetPortal": "198.51.100.102:3260", "iqn": "iqn.2026-12.com.example:disk", "lun": 1}}, "status": {"phase": "Bound"}}
        reasons = pair_problems(left, right, claim("webdata", "pv-a"), claim("webdata-next", "pv-b"), "posix")
        self.assertTrue(any("portals" in item for item in reasons))

    def test_mounted_directory_identity(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, dest, child = root / "src", root / "dst", root / "src" / "child"
            source.mkdir(); dest.mkdir(); child.mkdir()
            self.assertEqual(mount_identity_problems(source, dest, ""), [])
            self.assertTrue(mount_identity_problems(source, child, ""))
            self.assertTrue(mount_identity_problems(source, source, ""))
            siblings = "\n".join([
                f"10 1 98:0 /data/src {source} rw - ext4 /dev/loop10 rw",
                f"11 1 98:0 /data/dst {dest} rw - ext4 /dev/loop10 rw",
            ])
            self.assertEqual(mount_identity_problems(source, dest, siblings), [])
            nested = "\n".join([
                f"10 1 98:0 /data {source} rw - ext4 /dev/loop10 rw",
                f"11 1 98:0 /data/child {dest} rw - ext4 /dev/loop10 rw",
            ])
            self.assertIn("filesystem roots are nested", mount_identity_problems(source, dest, nested)[0])
            spaced = "\n".join([
                f"10 1 98:0 /data/my\\040dir {source} rw - ext4 /dev/loop10 rw",
                f"11 1 98:0 /data/my\\040dir/child {dest} rw - ext4 /dev/loop10 rw",
            ])
            self.assertIn("filesystem roots are nested", mount_identity_problems(source, dest, spaced)[0])
            enclosing = f"12 1 98:0 /var/lib {root} rw - ext4 /dev/loop10 rw"
            self.assertIn("enclosing mount", mount_identity_problems(source, dest, enclosing)[0])
            root_only = "1 0 8:1 / / rw - ext4 /dev/sda1 rw"
            self.assertIn("enclosing mount", mount_identity_problems(source, dest, root_only)[0])

    def test_nested_nfs_exports_on_one_server_are_refused_before_copy(self):
        def nfs(name, path):
            return {
                "metadata": {"name": name, "uid": "uid-" + name},
                "spec": {
                    "accessModes": ["ReadWriteOnce"], "capacity": {"storage": "64Mi"},
                    "persistentVolumeReclaimPolicy": "Retain",
                    "nfs": {"server": "192.0.2.10", "path": path},
                },
                "status": {"phase": "Bound"},
            }
        nested = pair_problems(nfs("pv-a", "/export"), nfs("pv-b", "/export/child"), claim("webdata", "pv-a"), claim("webdata-next", "pv-b"), "posix")
        self.assertTrue(any("NFS exports on the same server are nested" in item for item in nested))
        disjoint = pair_problems(nfs("pv-a", "/export/a"), nfs("pv-b", "/export/b"), claim("webdata", "pv-a"), claim("webdata-next", "pv-b"), "posix")
        self.assertFalse(any("nested" in item for item in disjoint))

    def test_available_pv_during_cutover_is_still_refused(self):
        with self.assertRaises(Exception) as caught:
            reservation_decision({"status": {"phase": "Available"}, "spec": {"claimRef": {"uid": "staging"}}}, "staging", "rebuilt")
        self.assertIn("Available", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
