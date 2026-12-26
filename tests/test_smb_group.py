import json
import os
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from k8ator import handoff_queue as queue, smb_group


class GroupTest(unittest.TestCase):
    def setUp(self):
        self.ids = ["a"*64, "b"*64]
        self.rows = {}
        for name, key in zip(("alpha", "beta"), self.ids):
            self.rows[key] = dict(namespace="tenant", runId=name, source=name, sourceUid=name,
                                  destination=name+"-dest", destinationUid=name+"-dest",
                                  deployment=name, executor="ops-"+name, profile=queue.PORTABLE,
                                  step="final", status="Ready", issue="", summary={}, automatic=True,
                                  kubernetesOnly=True, twoStage=True, updated=1, canCoordinate=True)
        self.body = dict(namespace="tenant", ids=self.ids, step="final", confirm=True, confirmClusterOnly=True, together=True)

    def cm(self):
        return dict(metadata=dict(uid="uid", resourceVersion="1"),
                    data={k: json.dumps(v) for k, v in self.rows.items()})

    def enqueue(self, **changes):
        def api(method, path, data, token):
            if method == "GET":
                return self.cm()
            self.assertEqual(method, "PATCH")
            self.assertEqual(data["metadata"], self.cm()["metadata"])
            self.rows.update({k: json.loads(v) for k, v in data["data"].items()})
            return self.cm()
        with patch.dict(os.environ, K8ATOR_HANDOFF_QUEUE="enabled", K8ATOR_CONSOLE_NAMESPACE="ops"):
            return queue.enqueue(api, None, dict(self.body, **changes))

    def test_keep_members_through_switch_and_release(self):
        group = smb_group.selection(self.rows)
        self.assertEqual(self.enqueue()["queued"], 2)
        self.body.pop("together")
        for phase in ("switch", "release"):
            for row in self.rows.values():
                row.update(step=phase, status="Ready")
                self.assertEqual(row["group"], group)
            with self.assertRaises(ValueError):
                self.enqueue(step=phase, ids=self.ids[:1])
            self.assertEqual(self.enqueue(step=phase, ids=self.ids[::-1])["queued"], 2)

    def test_wrong_scope_fails_before_queue_mutation(self):
        for changes in [dict(together=1), dict(step="seed"), dict(notBefore="tomorrow")]:
            with self.assertRaises(ValueError):
                self.enqueue(**changes)
        for bad in [dict(deployment="alpha"), dict(sourceUid="alpha-dest"), dict(namespace="elsewhere"),
                    dict(canCoordinate=False), dict(status="Working")]:
            row = self.rows[self.ids[1]]
            with patch.dict(row, bad), self.assertRaises(ValueError):
                self.enqueue()
        self.assertTrue(all(r["status"] == "Ready" for r in self.rows.values()))

    def test_private_barrier_blocks_missing_stale_and_failed_members(self):
        self.enqueue()
        with tempfile.TemporaryDirectory() as tmp:
            groups = []
            for key, row in self.rows.items():
                folder = Path(tmp)/row["runId"]
                folder.mkdir(mode=0o700)
                progress = folder/"progress.json"
                progress.write_text(json.dumps(dict(mailbox="uid", key=key, row=row)))
                progress.chmod(0o600)
                groups.append(smb_group.Group(SimpleNamespace(key=key, folder=folder, p=dict(siteDigest='pinned')), self.cm(), row))
            a, b = groups
            point = "group-final-drained.json"
            self.assertFalse(a.arrived(point))
            for g in groups:
                marker = g.runner.folder/point
                marker.write_text(json.dumps(g.marker(g.runner.key, point)))
                marker.chmod(0o600)
            self.assertTrue(a.arrived(point))
            with patch.object(a, 'site', 'changed'), self.assertRaises(ValueError):
                a.arrived(point)
            with self.assertRaises(ValueError):
                a.wait("drained")
            for change in [dict(mailbox="other"), dict(key="other"), dict(row=dict(row, status="Blocked"))]:
                item = dict(mailbox="uid", key=key, row=row)
                item.update(change)
                progress.write_text(json.dumps(item))
                with self.assertRaises(ValueError):
                    a.arrived(point)
