import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from k8ator.fresh_read import (
    DIGEST_FORMAT, FreshReadError, displayed_fresh_client, issue_fresh_verifier, observe_fresh_read, verify_tree,
)
from k8ator.progress import group_status


def tree_with(name, payload, mode=0o644):
    root = Path(tempfile.mkdtemp())
    with (root / os.fsdecode(name)).open("xb") as marker:
        marker.write(payload)
        # The fixture needs exact mode bits even under a restrictive umask.
        os.fchmod(marker.fileno(), mode)
    return root


def journal():
    return {
        "namespace": "lab", "runId": "group-1", "phase": "complete", "generation": 4,
        "writerPodUid": "writer-pod",
        "members": {
            "alpha": {
                "step": "rebound", "digest": "v2-alpha", "digestFormat": DIGEST_FORMAT,
                "rebuiltUid": "claim-a", "destinationPvUid": "pv-a", "destinationPv": "pv-a-name", "bytes": 4, "total": 4,
            },
            "beta": {
                "step": "rebound", "digest": "v2-beta", "digestFormat": DIGEST_FORMAT,
                "rebuiltUid": "claim-b", "destinationPvUid": "pv-b", "destinationPv": "pv-b-name", "bytes": 4, "total": 4,
            },
        },
    }


def observed(digest_alpha="v2-alpha", digest_beta="v2-beta", seq=1, generation=4, pod="reader-pod", job="reader-job", metadata="complete", fully=True):
    return {
        "runId": "group-1", "seq": seq, "generation": generation, "jobUid": job, "podUid": pod,
        "fullyObserved": fully, "metadata": metadata, "fidelity": "posix",
        "digest": "combined" if fully and metadata == "complete" else "",
        "members": {
            "alpha": {"digest": digest_alpha, "claimUid": "claim-a", "pvUid": "pv-a", "pv": "pv-a-name"},
            "beta": {"digest": digest_beta, "claimUid": "claim-b", "pvUid": "pv-b", "pv": "pv-b-name"},
        },
    }


class VerifyTreeTests(unittest.TestCase):
    def test_populated_lost_found_and_weird_names_use_structured_counts(self):
        root = Path(tempfile.mkdtemp())
        (root / "lost+found").write_bytes(b"application-data")
        (root / "payload").write_bytes(b"alpha")
        parent = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for name in (b"tab\there", b"high\xff"):
                fd = os.open(name, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o644, dir_fd=parent)
                os.write(fd, b"x")
                os.close(fd)
        finally:
            os.close(parent)
        report = verify_tree(root)
        self.assertEqual(report["digestFormat"], DIGEST_FORMAT)
        self.assertEqual(report["files"], 4)
        self.assertEqual(report["bytes"], len(b"application-data") + len(b"alpha") + 2)
        self.assertTrue(report["rootIncluded"])
        self.assertEqual(report["metadata"], "complete")
        again = verify_tree(root)
        self.assertEqual(again["contentDigest"], report["contentDigest"])
        (root / "lost+found").write_bytes(b"application-data-changed")
        changed = verify_tree(root)
        self.assertNotEqual(changed["contentDigest"], report["contentDigest"])

    def test_same_bytes_with_different_mode_are_a_metadata_mismatch(self):
        left = tree_with(b"marker", b"same-bytes", 0o644)
        right = tree_with(b"marker", b"same-bytes", 0o600)
        first = verify_tree(left)
        second = verify_tree(right)
        self.assertEqual(first["contentDigest"], second["contentDigest"])
        self.assertNotEqual(first["metadataDigest"], second["metadataDigest"])
        self.assertNotEqual(first["sha256"], second["sha256"])
        self.assertTrue(first["complete"] and second["complete"])

    def test_unreadable_metadata_is_incomplete_and_has_no_digest(self):
        root = tree_with(b"marker", b"bytes")
        with mock.patch("k8ator.fresh_read.capture", side_effect=OSError("operation not permitted")):
            report = verify_tree(root)
        self.assertEqual(report["metadata"], "incomplete")
        self.assertFalse(report["complete"])
        self.assertEqual(report["sha256"], "")
        self.assertIn("unreadable", report["metadataReason"])

    def test_gated_profile_does_not_claim_a_faithful_read(self):
        root = tree_with(b"marker", b"bytes")
        report = verify_tree(root, "nfs4")
        self.assertEqual(report["metadata"], "incomplete")
        self.assertEqual(report["sha256"], "")
        self.assertIn("gated", report["metadataReason"])


class PlacementTests(unittest.TestCase):
    def test_only_prefer_a_proven_rwo_worker(self):
        from k8ator.fresh_read import prefer_copy_worker, verifier_job
        j = journal()
        stats = dict(selection="released", slotNode="worker.one", slotNodeUid="node-id")
        j.update(quiesce="selected", transferStats=stats)
        for n, row in j["members"].items():
            row.update(volumeMode="Filesystem", helperUid=n, sourceClassification="dynamic-csi",
                       destinationClassification="dynamic-csi", copyPlacement=dict(node="worker.one", nodeUid="node-id", podUid=n),
                       sourceSnapshot=dict(spec=dict(accessModes=["ReadWriteOnce"])),
                       rebuiltIntent=dict(spec=dict(accessModes=["ReadWriteOnce"])))

        def placement(**existing):
            job = verifier_job("lab", "g", 1, j["members"], "worker")
            spec = job["spec"]["template"]["spec"]
            spec.update(existing)
            prefer_copy_worker(job, j)
            self.assertNotIn("nodeName", spec)
            self.assertTrue(all(v["persistentVolumeClaim"]["readOnly"] for v in spec["volumes"] if "persistentVolumeClaim" in v))
            return spec.get("affinity")

        node = placement()["nodeAffinity"]
        self.assertEqual(set(node), {"preferredDuringSchedulingIgnoredDuringExecution"})
        self.assertEqual(next(iter(node.values()))[0]["preference"]["matchFields"],
                         [dict(key="metadata.name", operator="In", values=["worker.one"])])
        self.assertIsNone(placement(nodeSelector={"tenant": "blue"}))
        self.assertEqual(placement(affinity={"nodeAffinity": {}}), {"nodeAffinity": {}})
        for field, values in ((stats, dict(slotNode="other")), (stats, dict(slotNodeUid="replaced")),
                              (j, dict(coordinatorRestarts=1)), (j, dict(stagePass="final-quiesced")),
                              (row, dict(helperUid="changed")), (row, dict(fileMountRetry={"attempt": 1})),
                              (row, dict(volumeMode="Block")), (row, dict(sourceClassification="manual-csi")),
                              (row["rebuiltIntent"]["spec"], dict(accessModes=["ReadWriteOncePod"]))):
            with self.subTest(values=values), mock.patch.dict(field, values):
                self.assertIsNone(placement())


class ObserveTests(unittest.TestCase):
    def test_independent_read_must_match_a_recorded_timestamp_digest(self):
        current = issue_fresh_verifier(journal(), job_uid="job-1", pod_uid="pod-1")
        current["members"]["alpha"]["mtimeDigest"] = "1" * 64
        sample = observed()
        sample.update(seq=current["freshVerifier"]["seq"], podUid="pod-1", jobUid="job-1")
        sample["members"]["alpha"]["mtimeDigest"] = "2" * 64
        self.assertFalse(observe_fresh_read(current, sample)["freshClient"]["matched"])
        sample["members"]["alpha"]["mtimeDigest"] = "1" * 64
        self.assertTrue(observe_fresh_read(current, sample)["freshClient"]["matched"])


    def test_later_mismatch_is_shown_and_the_match_stays_in_history(self):
        issued = issue_fresh_verifier(journal(), job_uid="reader-job", pod_uid="reader-pod")
        good = observe_fresh_read(issued, observed())
        self.assertTrue(good["freshClient"]["matched"])
        self.assertIs(observe_fresh_read(good, observed()), good)
        reissued = issue_fresh_verifier(good, job_uid="reader-job-2", pod_uid="reader-pod-2")
        bad = observe_fresh_read(reissued, observed(digest_alpha="nope", seq=2, job="reader-job-2", pod="reader-pod-2"))
        self.assertFalse(bad["freshClient"]["matched"])
        self.assertTrue(bad["freshHistory"][-1]["matched"])
        status = group_status(bad)
        self.assertEqual(status["operation"], "Final cutover")
        self.assertFalse(status["freshClient"]["matched"])
        self.assertEqual(status["freshClient"]["priorMatches"], 1)

    def test_failed_verifier_creation_revokes_old_match_before_post(self):
        from unittest.mock import patch
        from k8ator import __main__ as main, journal_codec
        from k8ator.schedule import ScheduleError
        good = observe_fresh_read(issue_fresh_verifier(journal(), job_uid="reader-job", pod_uid="reader-pod"), observed())
        stored = {"metadata": {"resourceVersion": "5"}, "data":{"journal": journal_codec.encode(good)}}
        def kube(verb, path, body, token):
            if verb=="PUT":
                stored.update(body)
                stored["metadata"]["resourceVersion"]="6"
                return stored
            if verb=="POST":
                data = journal_codec.decode(stored["data"]["journal"])
                self.assertNotIn("freshClient", data)
                self.assertNotIn("freshVerifier", data)
                self.assertTrue(data["freshHistory"][-1]["matched"])
                calls.append("denied")
                return {"code":403}
            if "configmaps" in path:
                return stored
            for name,m in good["members"].items():
                if path.endswith("/"+name):
                    return dict(metadata=dict(uid=m["rebuiltUid"]), spec=dict(volumeName=m["destinationPv"]))
                if path.endswith("/"+m["destinationPv"]):
                    return dict(metadata=dict(uid=m["destinationPvUid"]), spec=dict(claimRef=dict(uid=m["rebuiltUid"])))
            self.fail(path)
        calls = []
        with patch.object(main,"_caller_kube",side_effect=kube), patch("k8ator.group_cutover.binding_metadata_problems",return_value=[]):
            with self.assertRaises(ScheduleError):
                main._group_readback(dict(namespace="lab",runId="group-1"), "token", "actor", lambda *a:True, "local:test", None)
        self.assertEqual(calls, ["denied"])

    def test_reissued_verifier_displaces_match_immediately(self):
        first = issue_fresh_verifier(journal(), job_uid="reader-job", pod_uid="reader-pod")
        good = observe_fresh_read(first, observed())
        self.assertTrue(displayed_fresh_client(good)["matched"])
        second = issue_fresh_verifier(good, job_uid="new-job", pod_uid="other")
        self.assertNotIn("freshClient", second)
        self.assertTrue(second["freshHistory"][-1]["matched"])
        second["freshClient"] = good["freshClient"]  # older saved journal
        self.assertIsNone(displayed_fresh_client(second))
        self.assertNotIn("freshClient", group_status(second))

    def test_stale_wrong_identity_and_other_run_do_not_replace(self):
        issued = issue_fresh_verifier(journal(), job_uid="reader-job", pod_uid="reader-pod")
        current = observe_fresh_read(issued, observed())
        stale = observe_fresh_read(current, observed(seq=0))
        self.assertTrue(stale["freshClient"]["matched"])
        self.assertEqual(stale["freshRejected"][-1]["reason"], "stale")
        wrong_claim = observed()
        wrong_claim["members"]["alpha"]["claimUid"] = "other-claim"
        refused = observe_fresh_read(current, wrong_claim)
        self.assertEqual(refused["freshClient"]["client"], "reader-pod")
        self.assertEqual(refused["freshRejected"][-1]["reason"], "identity")
        wrong_pv = observed()
        wrong_pv["members"]["beta"]["pv"] = "other-pv"
        self.assertEqual(observe_fresh_read(current, wrong_pv)["freshRejected"][-1]["reason"], "identity")
        wrong_pod = observed(pod="other-pod")
        self.assertEqual(observe_fresh_read(current, wrong_pod)["freshRejected"][-1]["reason"], "verifier")
        other = observed()
        other["runId"] = "group-old"
        untouched = observe_fresh_read(current, other)
        self.assertIs(untouched, current)
        self.assertNotIn("freshRejected", untouched)

    def test_failed_read_can_be_replaced_by_a_later_issued_match(self):
        issued = issue_fresh_verifier(journal(), job_uid="reader-job", pod_uid="reader-pod")
        failed = observe_fresh_read(issued, observed(digest_alpha="nope"))
        self.assertFalse(failed["freshClient"]["matched"])
        again = issue_fresh_verifier(failed, job_uid="reader-job-2", pod_uid="reader-pod-2")
        fixed = observe_fresh_read(again, observed(seq=2, job="reader-job-2", pod="reader-pod-2"))
        self.assertTrue(fixed["freshClient"]["matched"])
        self.assertEqual(fixed["freshClient"]["seq"], 2)
        self.assertFalse(fixed["freshHistory"][-1]["matched"])

    def test_interrupted_verifier_does_not_clear_a_displayed_result(self):
        issued = issue_fresh_verifier(journal(), job_uid="reader-job", pod_uid="reader-pod")
        good = observe_fresh_read(issued, observed())
        interrupted = observe_fresh_read(good, observed(fully=False, metadata="incomplete"))
        self.assertTrue(interrupted["freshClient"]["matched"])
        self.assertTrue(interrupted["freshHistory"][-1]["interrupted"])

    def test_worker_and_conflicting_retry_are_refused(self):
        with self.assertRaises(FreshReadError):
            issue_fresh_verifier(journal(), job_uid="job", pod_uid="writer-pod")
        issued = issue_fresh_verifier(journal(), job_uid="reader-job", pod_uid="reader-pod")
        first = observe_fresh_read(issued, observed())
        conflict = observed(digest_alpha="other")
        self.assertEqual(observe_fresh_read(first, conflict)["freshRejected"][-1]["reason"], "conflict")
        self.assertTrue(observe_fresh_read(first, conflict)["freshClient"]["matched"])

    def test_legacy_copy_digest_is_not_a_v2_match(self):
        body = journal()
        body["members"]["alpha"]["digestFormat"] = "k8ator.copy-manifest.v1"
        issued = issue_fresh_verifier(body, job_uid="reader-job", pod_uid="reader-pod")
        recorded = observe_fresh_read(issued, observed())
        self.assertFalse(recorded["freshClient"]["matched"])
        self.assertEqual(recorded["freshClient"]["digestFormat"], DIGEST_FORMAT)
        self.assertIsNone(displayed_fresh_client({"freshClient": {"matched": True, "client": "worker"}}))


if __name__ == "__main__":
    unittest.main()
