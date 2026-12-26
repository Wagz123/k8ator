"""Read-only CSI identity checks, with no node writer."""
from unittest import TestCase
from k8ator import nvme_discovery as devices


class Identity(TestCase):
    def test_ambiguous_publish_context_refused(self):
        info = dict(target="nqn.2026-01.example.org:sub", ns_uuid="12345678-1234-4321-a123-1234567890ab")
        self.assertEqual(devices.identity(info), (info["target"],info["ns_uuid"]))
        for extra in (dict(other=info["target"]),dict(ns_uuid=""),dict(namespaceUuid=info["ns_uuid"])):
            with self.assertRaises(ValueError):
                devices.identity(dict(info,**extra))

    def test_no_host_writer(self):
        for name in ("queue","run","restage_request","Discovery","authorized"):
            self.assertFalse(hasattr(devices,name))
