import json
import unittest
from pathlib import Path

from k8ator.block_cutover import helper_pod as block_helper
from k8ator.cutover_api import probe_pod
from k8ator.group_cutover import helper_pod as group_helper
from k8ator.mount_gate import GATE, MountGateRefusal, admission_mount_reasons, arm, review_and_release


ROOT = Path(__file__).resolve().parents[1]


def customer_pod():
    return arm({
        "metadata": {"name": "copy", "namespace": "lab"},
        "spec": {
            "restartPolicy": "Never",
            "securityContext": {"runAsUser": 65532, "runAsNonRoot": True},
            "containers": [{
                "name": "copy",
                "image": "k8ator:test",
                "command": ["python"],
                "volumeMounts": [{"name": "source", "mountPath": "/src", "readOnly": True}],
            }],
            "volumes": [{"name": "source", "persistentVolumeClaim": {"claimName": "web", "readOnly": True}}],
        },
    })


class Api:
    def __init__(self, pod):
        self.pod = pod
        self.patched = []
        self.deleted = []

    def get(self, path):
        return json.loads(json.dumps(self.pod))

    def patch(self, path, body):
        self.patched.append(body)
        released = json.loads(json.dumps(self.pod))
        released["spec"].pop("schedulingGates", None)
        released["metadata"]["resourceVersion"] = "2"
        return released

    def delete(self, path, body):
        self.deleted.append(body)
        return {}


def admitted(pod, **spec):
    found = json.loads(json.dumps(pod))
    found["metadata"].update({"uid": "uid-1", "resourceVersion": "1"})
    found["spec"].update(spec)
    return found


class MountGateTests(unittest.TestCase):

    def test_injected_fsgroup_is_deleted_before_scheduling(self):
        requested = customer_pod()
        poisoned = admitted(requested)
        poisoned["spec"]["securityContext"]["fsGroup"] = 65532
        poisoned["spec"]["securityContext"]["fsGroupChangePolicy"] = "OnRootMismatch"
        api = Api(poisoned)
        with self.assertRaises(MountGateRefusal) as caught:
            review_and_release(api, "lab", requested)
        self.assertTrue(any("fsGroup" in reason for reason in caught.exception.reasons))
        self.assertEqual(api.patched, [])
        self.assertEqual(api.deleted[0]["preconditions"]["uid"], "uid-1")
        self.assertEqual(api.deleted[0]["preconditions"]["resourceVersion"], "1")

    def test_node_name_and_cleared_read_only_are_refused(self):
        requested = customer_pod()
        moved = admitted(requested, nodeName="worker-a")
        reasons = " ".join(admission_mount_reasons(requested, moved))
        self.assertIn("nodeName was bound", reasons)
        self.assertIn("does not prove the volume stayed unmounted", reasons)
        opened = admitted(requested)
        opened["spec"]["volumes"][0]["persistentVolumeClaim"]["readOnly"] = False
        self.assertTrue(any("read-only" in reason for reason in admission_mount_reasons(requested, opened)))

    def test_clean_admission_releases_only_after_review(self):
        requested = customer_pod()
        api = Api(admitted(requested))
        released = review_and_release(api, "lab", requested)
        self.assertEqual(api.deleted, [])
        self.assertEqual(api.patched[0]["metadata"]["resourceVersion"], "1")
        self.assertIsNone(api.patched[0]["spec"]["schedulingGates"])
        self.assertNotIn("schedulingGates", released["spec"])

    def test_stripped_gate_does_not_claim_deletion_prevented_a_mount(self):
        requested = customer_pod()
        stripped = admitted(requested)
        stripped["spec"].pop("schedulingGates", None)
        api = Api(stripped)
        with self.assertRaises(MountGateRefusal) as caught:
            review_and_release(api, "lab", requested)
        text = " ".join(caught.exception.reasons)
        self.assertIn("discarded the barrier", text)
        self.assertIn("does not prove the volume stayed unmounted", text)
        self.assertTrue(api.deleted)
        self.assertEqual(api.patched, [])


if __name__ == "__main__":
    unittest.main()
