import unittest
from types import SimpleNamespace
from unittest.mock import Mock, call

from k8ator import block_cutover as bc, block_release, group_cutover as gc, worker_loss


def page(*items, token="", version="18"):
    return {"metadata": {"continue": token, "resourceVersion": version}, "items": list(items)}


class CutoverInventoryTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock()
        self.engine = SimpleNamespace(api=self.api, journal_namespace="control")
        self.engine.find_pod = lambda uid: gc.GroupEngine.find_pod(self.engine, uid)
        self.active = dict(metadata=dict(uid="old"), status=dict(phase="Running"))
        self.attachment = dict(spec=dict(source=dict(persistentVolumeName="target")))

    def test_page_two_predecessor_prevents_exclusion(self):
        self.api.get.side_effect = [page(token="a+/="), page(self.active)]
        self.assertFalse(gc.GroupEngine._writer_excluded(self.engine, "old"))
        path = "/api/v1/namespaces/control/pods"
        self.assertEqual(self.api.get.call_args_list,
                         [call(path), call(path + "?continue=a%2B%2F%3D")])

    def test_missing_and_ambiguous_pod_identity(self):
        self.api.get.side_effect = [page(token="more"), page()]
        self.assertIsNone(self.engine.find_pod("old"))
        for last in [page(self.active), page({"metadata": {}})]:
            self.api.get.side_effect = [page(self.active, token="next"), last]
            with self.assertRaises(bc.CutoverError):
                self.engine.find_pod("old")

    def test_release_waits_for_late_attachment(self):
        for last, pending in [(page(self.attachment), True), (page(), False)]:
            self.api.get.side_effect = [page(token="p2"), page(token="p3"), last]
            self.assertEqual(block_release.pending(self.engine, {"target"}), pending)
        self.api.get.side_effect = [page(token="next"), page(self.attachment)]
        row = dict(sourcePv="source", destinationPv="target")
        self.assertEqual(worker_loss._attachments(self.engine, row), [self.attachment])

    def test_even_a_first_page_match_cannot_hide_a_broken_list(self):
        for bad in [page(version="19"), page(version=""), page(token="same"), {},
                    {"items": None}, {"items": [None]}, {"items": [], "metadata": {"continue": 5}},
                    {"items": [], "metadata": {"resourceVersion": "18", "remainingItemCount": 1}},
                    bc.ApiStatusError("GET", "/pods", 410, "expired")]:
            with self.subTest(failure=bad):
                self.api.get.side_effect = [page(self.active, token="same"), bad]
                with self.assertRaises(bc.CutoverError):
                    self.engine.find_pod("old")
                self.api.get.side_effect = [page(self.attachment, token="same"), bad]
                with self.assertRaises(bc.CutoverError):
                    block_release.pending(self.engine, {"target"})

    def test_one_page_uses_one_request(self):
        self.api.get.return_value = page(self.active)
        self.assertEqual(self.engine.find_pod("old"), self.active)
        self.api.get.assert_called_once_with("/api/v1/namespaces/control/pods")

    def test_pv_limit_is_preserved_and_consistency_is_required(self):
        path = "/api/v1/persistentvolumes"
        pv = {"metadata": {"name": "source"}}
        self.api.get.side_effect = [page(token="a"), page(pv)]
        self.assertEqual(bc.Api.validation_list(self.api, path, {"source"}), {"source": pv})
        self.assertEqual(self.api.get.call_args_list,
                         [call(path + "?limit=500"), call(path + "?limit=500&continue=a")])
        self.api.get.side_effect = [page(pv, token="a"), page(version="20")]
        with self.assertRaises(bc.CutoverError):
            bc.Api.validation_list(self.api, path, {"source"})
