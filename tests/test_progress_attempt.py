import json
import tempfile
import unittest
from pathlib import Path

from k8ator.progress import Pass, read_runs

CLAIMS = [
    {"namespace": "shop", "name": "small", "mode": "Filesystem"},
    {"namespace": "shop", "name": "large", "mode": "Filesystem"},
]


class AttemptTests(unittest.TestCase):
    def test_restart_does_not_add_the_previous_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            first = Pass(state, "move", "sync", CLAIMS)
            first.update("shop/small", done=40, total=100, phase="Copying")
            first.update("shop/large", done=10, total=900, phase="Copying")
            second = Pass.continue_running(state, "move", "sync", CLAIMS)
            self.assertEqual(second.run["id"], first.run["id"])
            self.assertTrue(second.run["restarted"])
            self.assertEqual(second.run["attempt"], 2)
            self.assertEqual(second.run["restartCount"], 1)
            self.assertEqual(second.rows["shop/small"]["done"], 0)
            self.assertEqual(second.run["attempts"][0]["claims"][0]["done"], 40)
            second.update("shop/small", done=10, total=100, phase="Copying")
            saved = json.loads((state / f"{first.run['id']}.json").read_text())
            small = next(row for row in saved["claims"] if row["name"] == "small")
            self.assertEqual(small["done"], 10)
            self.assertEqual(saved["attempts"][0]["claims"][0]["done"], 40)
            self.assertEqual(len(list(state.glob("*.json"))), 1)
            self.assertNotIn("cutover", saved)

    def test_read_runs_leaves_old_records_unnumbered(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            old = {
                "id": "old", "name": "move", "operation": "sync", "started": "2026-12-11T00:00:00+00:00",
                "status": "Complete",
                "claims": [{"namespace": "shop", "name": "small", "mode": "Filesystem", "done": 5, "total": 5, "phase": "Verified"}],
            }
            raw = json.dumps(old)
            (state / "old.json").write_text(raw)
            runs, bad = read_runs(state)
            self.assertEqual(bad, [])
            self.assertEqual(runs[0], old)
            self.assertEqual((state / "old.json").read_text(), raw)

    def test_completed_and_failed_records_are_not_resumed(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            done = Pass(state, "move", "sync", CLAIMS)
            for key in ("shop/small", "shop/large"):
                done.update(key, phase="Verified", done=1, total=1)
            done.finish()
            self.assertEqual(done.run["status"], "Complete")
            fresh = Pass.continue_running(state, "move", "sync", CLAIMS)
            self.assertNotEqual(fresh.run["id"], done.run["id"])
            self.assertEqual(fresh.run["attempt"], 1)
            self.assertFalse(fresh.run["restarted"])
            failed = Pass(state, "other", "copy", CLAIMS)
            failed.fail_all("stopped")
            another = Pass.continue_running(state, "other", "copy", CLAIMS)
            self.assertNotEqual(another.run["id"], failed.run["id"])


if __name__ == "__main__":
    unittest.main()
