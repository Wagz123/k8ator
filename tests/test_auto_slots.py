"""Automatic admission and real group-engine replay with delayed Kubernetes binding."""
import json
import os
import unittest
from unittest.mock import patch

from k8ator import auto_slots as slots, copy_control, group_cutover as gc
from test_binding_window import group
from test_large_cutover import plan
from test_named_prebind import PV


def worker():
    conditions = [dict(type=k, status="False") for k in ("MemoryPressure", "DiskPressure", "PIDPressure")]
    return dict(metadata=dict(name="worker", labels={"kubernetes.io/hostname": "worker"}), spec={},
                status=dict(conditions=conditions + [dict(type="Ready", status="True")],
                            allocatable=dict(cpu="1600m", memory="3Gi", pods="110")))


def local(v, name):
    terms = [dict(matchExpressions=[dict(key="kubernetes.io/hostname", operator="In", values=["worker"])])]
    v["spec"].pop("csi", None)
    v["metadata"].get("annotations", {}).pop("pv.kubernetes.io/provisioned-by", None)
    v["spec"].update(local=dict(path="/var/lib/k8ator-local/" + name),
                     nodeAffinity=dict(required=dict(nodeSelectorTerms=terms)))
    return v


def bundle(**kw):
    docs = gc.render_bundle(plan(9, **kw))
    role = next(o for o in docs if o["kind"] == "Role")
    cluster = next(o for o in docs if o["kind"] == "ClusterRole")
    config = next(o for o in docs if o["kind"] == "ConfigMap")
    return json.loads(config["data"]["plan.json"]), role["rules"] + cluster["rules"]


class Slots(unittest.TestCase):
    def setUp(self):
        self.plan = plan(9)
        self.volumes = [local(dict(metadata=dict(uid=str(i)), spec={}), str(i)) for i in range(18)]
        self.node = worker()
        self.quotas = dict(items=[])
        self.responses = {"/api/v1/nodes/worker": self.node, "/api/v1/namespaces/shop/resourcequotas": self.quotas}

    def get(self, path):
        if path not in self.responses:
            raise gc.CutoverError(["forbidden"])
        return self.responses[path]

    def choose(self):
        return slots.select(self.plan, self.volumes, self)

    def test_node_and_group_bounds(self):
        self.assertEqual(slots.Selection(8, 8, "capacity", "worker"), self.choose())
        for cpu, memory, pods, expected in (("750m", "4Gi", 90, 3), ("2", "512Mi", 90, 2),
                                           ("4", "4Gi", 5, 2), ("?", "2Gi", 99, 1)):
            self.node["status"]["allocatable"] = dict(cpu=cpu, memory=memory, pods=pods)
            self.assertEqual(self.choose().copies, expected)
        self.responses["/api/v1/nodes/worker"] = worker()
        self.assertEqual(3, slots.select(plan(3), self.volumes[:6], self).copies)

    def test_worker_health_and_missing_permissions(self):
        for key, value in (("unschedulable", True), ("taints", [dict(effect="NoSchedule")])):
            self.node["spec"] = {key: value}
            self.assertEqual(self.choose().reason, "worker")
        self.node["spec"] = {}
        self.node["status"]["conditions"][0]["status"] = "Unknown"
        self.assertEqual(self.choose().copies, 1)
        self.responses.clear()
        self.assertEqual(self.choose().reason, "unavailable")

    def test_quota_and_truncated_response(self):
        hard = {"pods": "11", "requests.cpu": "750m", "requests.memory": "768Mi"}
        used = {"pods": "4", "requests.cpu": "250m", "requests.memory": "384Mi"}
        self.quotas["items"].append(dict(spec=dict(hard=hard), status=dict(hard=hard, used=used)))
        self.assertEqual(self.choose(), slots.Selection(3, 3, "quota", "worker"))
        used["pods"] = "10"
        self.assertEqual(self.choose().copies, 1)
        del used["pods"]
        self.assertEqual(self.choose().reason, "unavailable")
        self.quotas.update(items=[], metadata={"continue": "next-page"})
        self.assertEqual(self.choose().reason, "unavailable")

    def test_overlap_stale_and_conflicting_placement(self):
        self.plan.update(autoNode="other")
        self.assertEqual(self.choose(), slots.Selection())
        self.plan.pop("autoNode")
        self.volumes[0]["spec"]["local"]["path"] += "/../1"
        self.assertEqual(self.choose(), slots.Selection())
        self.volumes[0]["spec"]["local"]["path"] = "/var/lib/k8ator-local/1/sub"
        self.assertEqual(self.choose(), slots.Selection())
        local(self.volumes[0], "0")["metadata"]["deletionTimestamp"] = "now"
        self.assertEqual(self.choose(), slots.Selection())

    def test_driver_trust_mobility_and_attachment_limits(self):
        driver = "disk.example"
        for i, v in enumerate(self.volumes):
            v["spec"] = dict(csi=dict(driver=driver, volumeHandle=str(i)))
            v["metadata"]["annotations"] = {"pv.kubernetes.io/provisioned-by": driver}
        self.assertEqual(self.choose(), slots.Selection())
        self.plan.update(parallelDrivers=[driver])
        self.assertEqual(self.choose(), slots.Selection(1, 8, "mobile"))
        self.plan.update(autoNode="worker")
        self.assertEqual(self.choose().copies, 1)
        entry = dict(name=driver)
        self.responses[slots.STORAGE + "csinodes/worker"] = dict(metadata=dict(name="worker"), spec=dict(drivers=[entry]))
        self.assertEqual(self.choose().copies, 1)
        entry["allocatable"] = dict(count=10)
        self.responses[slots.STORAGE + "volumeattachments"] = dict(items=[dict(spec=dict(nodeName="worker", attacher=driver))]*3)
        self.assertEqual(self.choose(), slots.Selection(3, 3, "attachments", "worker"))
        self.volumes[1]["spec"]["csi"]["volumeHandle"] = "0"
        self.assertEqual(self.choose(), slots.Selection())

    @patch.dict(os.environ, {"K8ATOR_PARALLEL_COPIES": "auto", "K8ATOR_PARALLEL_DRIVERS": "disk.example",
                             "K8ATOR_COPY_NODE": ""})
    def test_render_policy_and_read_only_permissions(self):
        auto, rules = bundle(warm=True)
        self.assertEqual(auto["parallelCopies"], "auto")
        self.assertEqual(gc.normalize_plan(auto), auto)
        for name, verbs in (("nodes", ["get"]), ("csinodes", ["get"]), ("resourcequotas", ["list"])):
            self.assertEqual([r["verbs"] for r in rules if r["resources"] == [name]], [verbs])
        self.assertFalse(any(r["resources"] == ["persistentvolumes"] and "resourceNames" not in r for r in rules))
        for kw in (dict(parallelCopies=1), dict(parallelCopies=3, copyNode="worker"), dict(pauseBetweenClaims=True)):
            fixed, rules = bundle(**kw)
            self.assertEqual(fixed.get("parallelCopies", 1), kw.get("parallelCopies", 1))
            self.assertFalse(any(r["resources"] in (["resourcequotas"], ["csinodes"]) for r in rules))
        self.assertNotIn("parallelCopies", gc.normalize_plan(plan()))
        with patch.dict(os.environ, {"K8ATOR_PARALLEL_COPIES": "1"}):
            self.assertNotIn("parallelCopies", bundle()[0])

    def engine(self):
        api, make = group(9)
        engine = make()
        engine.plan.update(parallelCopies="auto")
        engine.plan.pop("copyNode")
        for key, val in api.store.items():
            if key.startswith(PV):
                local(val, key[len(PV):])
        api.store["/api/v1/nodes/worker"] = self.node
        api.store["/api/v1/namespaces/lab/resourcequotas"] = self.quotas
        return engine

    def test_auto_engine_limits_and_restores_immutable_policy(self):
        engine = self.engine()
        engine.run()
        self.assertEqual(engine.plan["parallelCopies"], "auto")
        stats = copy_control.display(engine.journal)
        self.assertEqual((stats["ceiling"], stats["bindingCeiling"]), (8, 8))
        self.assertEqual(stats["slotReason"], slots.REASONS["capacity"])
        self.assertEqual(engine.api.events[:3], [("delete", "a"), ("delete", "b"), ("delete", "stage-a")])
        self.assertEqual(len([e for e in engine.api.events if e[0] == "create"]), 9)

    def test_uid_mismatch_cannot_fall_back_to_serial(self):
        engine = self.engine()
        engine.api.store[PV + "target-a"]["metadata"]["uid"] = "replacement"
        with self.assertRaisesRegex(gc.CutoverError, "identity changed"):
            engine._pinned_volumes()
        self.assertFalse(engine.api.events)

    def test_adoption_keeps_the_current_failed_helpers_reason(self):
        for failed_uid in ("active", "past", None):
            with self.subTest(failed_uid=failed_uid):
                engine = self.engine()
                engine.ensure_run_state = lambda: None
                progress = dict(phase="failed", failedHelperUid=failed_uid, error="incompatible logical sectors")
                engine.journal = dict(members={"a": dict(step="copying", helperUid="active", progress=progress)})
                copy_control.start(engine.journal, 4)["slotNode"] = "worker"
                with self.assertRaisesRegex(gc.CutoverError, "capacity changed") as caught:
                    engine.copy_all()
                self.assertEqual("incompatible logical sectors" in str(caught.exception), failed_uid == "active")
                self.assertFalse(engine.api.events)

    def test_changed_budget_during_adoption_cannot_issue_new_helpers(self):
        engine = self.engine()
        engine.ensure_run_state = lambda: None
        engine.journal = dict(members={"a": {"step": "copying"}})
        copy_control.start(engine.journal, 4)["slotNode"] = "worker"
        with self.assertRaisesRegex(gc.CutoverError, "capacity changed"):
            engine.copy_all()
        self.assertFalse(engine.api.events)
