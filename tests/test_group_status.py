import unittest

from k8ator.progress import group_status


def journal(phase, step, written=True):
    return {
        "namespace": "lab", "runId": "group-1", "phase": phase, "destinationWritten": written, "quiesce": "selected",
        "scale": {"apps/v1/Deployment/web": {"kind": "Deployment", "name": "web"}},
        "members": {
            "beta": {"step": step, "bytes": 2048},
            "alpha": {"step": step, "bytes": 1024},
        },
    }


class GroupStatusTests(unittest.TestCase):
    def test_recovery_history_survives_pass_change_without_private_tokens(self):
        rec = journal("copying","copying",False)
        rec.update(coordinatorRestarts=1)
        first = rec["members"]["alpha"]
        first.update(replacementCount=2,workerFailover=dict(fileAttempt="private-proof"))
        second = rec["members"]["beta"]
        second.update(replacementCount=1)
        live = group_status(rec)
        self.assertTrue(live["recoveringWorker"])
        self.assertEqual(live["workerFailovers"],3)
        self.assertNotIn("private-proof", str(live))
        first.pop("workerFailover")
        rec.update(phase="complete")
        for member in rec["members"].values():
            member.update(step="rebound")
        done = group_status(rec)
        self.assertEqual(done["coordinatorRestarts"],1)
        self.assertEqual(done["workerFailovers"],3)
        self.assertNotIn("recoveringWorker",done)

    def test_verify_is_not_handoff_and_weights_are_the_journal_bytes(self):
        status = group_status(journal("swapping", "copied"))
        self.assertEqual(status["phase"], "verify")
        self.assertEqual(status["operation"], "swap")
        self.assertFalse(status["pendingFinal"])
        self.assertNotEqual(status["operation"], "Verify")
        self.assertFalse(status["cutover"])
        self.assertEqual([(row["name"], row["done"], row["total"], row["phase"]) for row in status["claims"]], [
            ("alpha", 1024, 1024, "Verifying"),
            ("beta", 2048, 2048, "Verifying"),
        ])
        self.assertEqual(status["parents"][0]["name"], "web")

    def test_handoff_requires_every_member_rebound(self):
        status = group_status(journal("complete", "rebound"))
        self.assertEqual(status["phase"], "handoff")
        self.assertTrue(status["cutover"])
        self.assertTrue(all(row["phase"] == "Verified" for row in status["claims"]))

    def test_missing_bytes_do_not_invent_a_percent(self):
        body = journal("copying", "", written=False)
        body["members"]["alpha"]["bytes"] = None
        body["members"]["beta"]["bytes"] = None
        status = group_status(body)
        self.assertTrue(all(row["total"] is None and row["phase"] == "Copying" for row in status["claims"]))
        self.assertFalse(status["cutover"])


    def test_warm_wait_is_pending_cutover_and_not_verified(self):
        status = group_status(journal("warm", "copied"))
        self.assertEqual(status["phase"], "verify")
        self.assertEqual(status["operation"], "copy")
        self.assertEqual(status["status"], "Staged")
        self.assertTrue(status["pendingFinal"])
        self.assertFalse(status["cutover"])
        self.assertTrue(all(row["phase"] == "Verifying" for row in status["claims"]))
        self.assertNotIn("freshClient", status)

    def test_refresh_is_a_warm_resync_and_warm_again_is_not_verified(self):
        refreshing_body = journal("refreshing", "")
        refreshing_body["members"]["alpha"]["done"] = 100
        refreshing_body["members"]["alpha"]["total"] = 1024
        refreshing_body["members"]["beta"]["done"] = 0
        refreshing_body["members"]["beta"]["total"] = 2048
        refreshing = group_status(refreshing_body)
        self.assertEqual(refreshing["operation"], "sync")
        self.assertEqual(refreshing["status"], "Running")
        self.assertFalse(refreshing["pendingFinal"])
        self.assertFalse(refreshing["cutover"])
        self.assertTrue(all(row["phase"] == "Copying" for row in refreshing["claims"]))
        recovered = group_status(journal("warm", "copied"))
        self.assertTrue(recovered["pendingFinal"])
        self.assertFalse(recovered["cutover"])
        self.assertTrue(all(row["phase"] == "Verifying" for row in recovered["claims"]))
        self.assertFalse(any(row["phase"] == "Verified" for row in recovered["claims"]))

    def test_aborted_full_bytes_are_a_failed_attempt(self):
        status = group_status(journal("aborted", "copied"))
        self.assertEqual(status["status"], "Failed")
        self.assertEqual(status["phase"], "verify")
        self.assertFalse(status["cutover"])
        self.assertFalse(status["pendingFinal"])
        self.assertTrue(all(row["phase"] == "Failed" and row["done"] == row["total"] for row in status["claims"]))
        self.assertNotIn("freshClient", status)

    def test_complete_without_every_rebind_is_not_cutover(self):
        body = journal("complete", "rebound")
        body["members"]["beta"]["step"] = "copied"
        status = group_status(body)
        self.assertEqual(status["phase"], "verify")
        self.assertEqual(status["operation"], "swap")
        self.assertNotEqual(status["status"], "Complete")
        self.assertFalse(status["cutover"])
        self.assertNotEqual(status["operation"], "Final cutover")
        self.assertFalse(all(row["phase"] == "Verified" for row in status["claims"]))

    def test_unwritten_warm_phase_does_not_claim_pending_cutover(self):
        body = journal("warm", "pending", written=False)
        status = group_status(body)
        self.assertFalse(status["pendingFinal"])
        self.assertFalse(status["cutover"])
        self.assertEqual(status["status"], "Running")

    def test_initial_copy_after_the_first_member_is_not_verify(self):
        body = journal("copying", "copying", written=True)
        body["members"]["alpha"]["written"] = False
        body["members"]["alpha"]["done"] = 100
        body["members"]["alpha"]["total"] = 1024
        body["members"]["beta"]["step"] = "copied"
        body["members"]["beta"]["written"] = True
        body["members"]["beta"]["done"] = 2048
        body["members"]["beta"]["total"] = 2048
        status = group_status(body)
        self.assertEqual(status["operation"], "copy")
        self.assertEqual(status["status"], "Running")
        self.assertFalse(status["pendingFinal"])
        self.assertFalse(status["cutover"])
        self.assertNotEqual(status["operation"], "sync")
        phases = {row["name"]: row["phase"] for row in status["claims"]}
        self.assertEqual(phases["alpha"], "Copying")
        self.assertEqual(phases["beta"], "Verifying")
        self.assertNotIn("Verified", phases.values())

    def test_written_members_still_copying_are_a_warm_resync(self):
        body = journal("copying", "copying", written=True)
        body["members"]["alpha"]["written"] = True
        body["members"]["alpha"]["done"] = 1024
        body["members"]["alpha"]["total"] = 1024
        body["members"]["beta"]["written"] = True
        body["members"]["beta"]["step"] = ""
        body["members"]["beta"]["done"] = 0
        body["members"]["beta"]["total"] = 2048
        status = group_status(body)
        self.assertEqual(status["operation"], "sync")
        self.assertEqual(status["phase"], "verify")
        self.assertEqual(status["status"], "Running")
        self.assertFalse(status["pendingFinal"])
        self.assertFalse(status["cutover"])
        self.assertTrue(all(row["phase"] != "Verified" for row in status["claims"]))

    def test_full_bytes_still_copying_are_not_verified(self):
        body = journal("copying", "copying", written=True)
        for member in body["members"].values():
            member["written"] = True
            member["done"] = member["bytes"]
            member["total"] = member["bytes"]
        status = group_status(body)
        self.assertEqual(status["operation"], "sync")
        self.assertFalse(status["pendingFinal"])
        self.assertFalse(status["cutover"])
        self.assertTrue(all(row["phase"] == "Copying" and row["done"] == row["total"] for row in status["claims"]))

    def test_all_copied_before_the_warm_phase_is_pending_not_verified(self):
        body = journal("copying", "copied", written=True)
        for member in body["members"].values():
            member["written"] = True
        status = group_status(body)
        self.assertEqual(status["operation"], "copy")
        self.assertEqual(status["status"], "Staged")
        self.assertTrue(status["pendingFinal"])
        self.assertFalse(status["cutover"])
        self.assertEqual(status["phase"], "verify")
        self.assertTrue(all(row["phase"] == "Verifying" for row in status["claims"]))

    def test_aborted_refresh_stays_failed_and_warm_recovery_is_pending(self):
        failed = journal("aborted", "", written=True)
        for member in failed["members"].values():
            member["written"] = True
            member["done"] = member["bytes"]
            member["total"] = member["bytes"]
        status = group_status(failed)
        self.assertEqual(status["status"], "Failed")
        self.assertEqual(status["operation"], "copy")
        self.assertFalse(status["pendingFinal"])
        self.assertFalse(status["cutover"])
        self.assertNotEqual(status["operation"], "sync")
        self.assertTrue(all(row["phase"] == "Failed" and row["done"] == row["total"] for row in status["claims"]))
        recovered = journal("warm", "copied", written=True)
        for member in recovered["members"].values():
            member["written"] = True
        again = group_status(recovered)
        self.assertEqual(again["status"], "Staged")
        self.assertTrue(again["pendingFinal"])
        self.assertFalse(again["cutover"])
        self.assertTrue(all(row["phase"] == "Verifying" for row in again["claims"]))
        self.assertFalse(any(row["phase"] == "Verified" for row in again["claims"]))


if __name__ == "__main__":
    unittest.main()
