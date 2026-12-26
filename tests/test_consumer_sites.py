import unittest
from k8ator.inventory import consumer_index


class ConsumerSiteTests(unittest.TestCase):
    def test_aliases_share_one_consumer_and_preserve_every_site(self):
        pod = {"metadata": {"name": "worker", "uid": "u", "deletionTimestamp": "now"},
               "status": {"phase": "Running"},
               "spec": {"volumes": [
                   {"name": "a", "persistentVolumeClaim": {"claimName": "shared", "readOnly": True}},
                   {"name": "b", "persistentVolumeClaim": {"claimName": "shared"}}],
                   "containers": [{"name": "main", "volumeMounts": [{"name": "a", "mountPath": "/one"}]}],
                   "initContainers": [{"name": "init", "volumeMounts": [
                       {"name": "b", "mountPath": "/two", "subPathExpr": "$(POD)", "readOnly": True}]}],
                   "ephemeralContainers": [{"name": "debug", "volumeDevices": [{"name": "b", "devicePath": "/dev/test"}]}]}}
        rows, details = consumer_index([pod], {})
        self.assertEqual(len(rows["shared"]), 1)
        (consumer,) = details["shared"]
        self.assertEqual((consumer["declaredAccess"], consumer["phase"], consumer["terminating"]),
                         ("write-capable", "Running", True))
        self.assertEqual([s["readOnly"] for s in consumer["sites"]], [True, True, False])
        self.assertEqual(consumer["sites"][1]["subPathExpr"], "$(POD)")
        self.assertEqual(consumer["sites"][2]["containerGroup"], "ephemeralContainers")

    def test_no_mount_and_explicit_readonly_are_distinct(self):
        pod = {"metadata": {"name": "p"}, "spec": {"volumes": [
            {"name": "unused", "ephemeral": {}}, {"name": "data", "persistentVolumeClaim": {"claimName": "shared"}}],
            "containers": [{"name": "app","volumeMounts": [{"name": "data", "mountPath": "/data", "readOnly": True}]}]}}
        _, details = consumer_index([pod], {})
        self.assertEqual(details["p-unused"][0]["declaredAccess"], "unknown")
        self.assertEqual(details["shared"][0]["declaredAccess"], "read-only")
