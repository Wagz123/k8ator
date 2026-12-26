from types import SimpleNamespace
import unittest
from unittest.mock import patch

from k8ator import auto_slots as slots, group_cutover as gc
from test_auto_slots import worker
from test_large_cutover import plan


class RawSlots(unittest.TestCase):
    def setUp(self):
        p = plan(4, parallelCopies="auto", parallelDrivers=["disk.example"])
        p["fidelity"] = "block"
        for m in p["members"]:
            m["volumeMode"] = "Block"
        self.plan = gc.normalize_plan(p)
        self.node = worker()
        self.node["metadata"]["uid"] = "node-1"
        self.driver = {"name": "disk.example"}
        self.claims, self.volumes, self.attached = {}, [], []
        for member in self.plan["members"]:
            row = dict(member, blockNode="worker", step="identified")
            self.claims[member["sourceClaim"]] = row
            for side in ("source", "destination"):
                row[side+"Classification"] = "dynamic-csi"
                row[side+"Driver"] = "disk.example"
                name = row[side+"Pv"]
                meta = dict(name=name, uid=member["expected"][side]["pvUid"],
                            annotations={"pv.kubernetes.io/provisioned-by": "disk.example"})
                self.volumes.append(dict(metadata=meta,spec=dict(volumeMode="Block",
                    csi=dict(driver="disk.example", volumeHandle="handle-"+name))))
            self.attached.append(dict(metadata=dict(uid="attachment-"+name),status=dict(attached=True),
                spec=dict(attacher="disk.example", nodeName="worker",source=dict(persistentVolumeName=row["sourcePv"]))))
        self.quota = []
        self.engine = SimpleNamespace(api=self, plan=self.plan, journal={"members":self.claims})
        self.responses = {"/api/v1/nodes/worker":self.node,
                          "/api/v1/namespaces/shop/resourcequotas":dict(items=self.quota),
                          slots.STORAGE+"csinodes/worker":dict(metadata=dict(name="worker"),spec=dict(drivers=[self.driver])),
                          slots.STORAGE+"volumeattachments":dict(items=self.attached)}
        self.source = slots.source_placement(self.engine)

    def get(self, url):
        return self.responses[url]

    def choose(self):
        return slots.select(self.plan, self.volumes, self, source=self.source)

    def test_released_devices_and_published_limit(self):
        self.assertIsNotNone(self.source)
        self.assertEqual(self.choose().copies, 1)
        other = self.attached.pop()
        self.attached.clear()
        self.assertEqual(self.choose(), slots.Selection(2,2,"raw","worker"))
        other["spec"]["source"]["persistentVolumeName"] = "elsewhere"
        self.attached.append(other)
        self.assertEqual(self.choose().copies, 1)
        self.driver["allocatable"] = dict(count=7)
        self.assertEqual(self.choose(), slots.Selection(3,3,"attachments","worker"))
        self.driver["allocatable"]["count"] = 3
        self.assertEqual(self.choose().copies, 1)

    def test_uncertain_source_must_stay_serial(self):
        for obj,key,bad in [(self.attached[0]["status"],"attached",False),
                            (self.attached[0]["spec"],"nodeName","elsewhere"),
                            (self.claims["source-0"],"sourceClassification","manual-csi"),
                            (self.claims["source-0"],"blockNode","elsewhere"),
                            (self.claims["source-0"],"destinationDriver","disk-b.example")]:
            with patch.dict(obj,{key:bad}):
                self.assertIsNone(slots.source_placement(self.engine))
        self.attached.append(self.attached[0])
        self.assertIsNone(slots.source_placement(self.engine))
        self.attached.clear()
        self.assertEqual(slots.select(self.plan,self.volumes,self).copies,1)

    def test_alias_pressure_quota_and_identity(self):
        self.attached.clear()
        first = self.volumes[0]["spec"]["csi"]
        for obj,key,bad in [(self.volumes[1]["spec"]["csi"],"volumeHandle",first["volumeHandle"]),
                            (self.node["metadata"],"uid","replacement"),
                            (self.node["spec"],"unschedulable",True),
                            (self.volumes[1]["spec"],"volumeMode","Filesystem"),
                            (self.responses[slots.STORAGE+"volumeattachments"],"metadata",{"continue":"more"})]:
            with patch.dict(obj,{key:bad}):
                self.assertEqual(self.choose().copies,1)
        self.quota.append(dict(spec=dict(hard={"pods":"4"}),status=dict(hard={"pods":"4"},used={"pods":"1"})))
        self.assertEqual(self.choose().copies,1)

    def test_no_fixed_bypass_or_mixed_group(self):
        for limit in (2,12):
            raw=gc.normalize_plan(dict(self.plan,parallelCopies=limit,copyNode="worker"))
            self.assertEqual((raw["parallelCopies"],raw["copyLimit"]),("auto",limit))
            self.assertNotIn("copyNode",raw)
        for opt in ("warm","cloneSeed","pauseBetweenClaims","groupSnapshot"):
            self.assertFalse(slots.eligible(dict(self.plan,**{opt:True})))
        self.plan["members"][0]["volumeMode"]="Filesystem"
        self.assertFalse(slots.eligible(self.plan))

    def test_detach_failure_stops_more_starts_and_drains_issued_work(self):
        start,done=[],[]
        def steps(name):
            start.append(name)
            yield
            if name=="a":
                raise gc.CutoverError(["detach failed"])
            yield
            done.append(name)
        with self.assertRaises(gc.CutoverError):
            gc.run_copy_queue(["a","b","c"],2,steps,lambda _:None)
        self.assertEqual(start,["a","b"])
        self.assertEqual(done,["b"])

    def test_switch_and_reader_window_rechecks_the_copy_worker(self):
        from contextlib import nullcontext
        self.attached.clear()
        self.engine._validation_view = nullcontext
        self.engine._pinned_volumes = lambda: self.volumes
        self.engine.journal["transferStats"] = dict(slotNode="worker", slotNodeUid="node-1", bindingCeiling=2)
        for row in self.claims.values():
            row.update(step="copied", digest="ok", blockVerification={"fullDeviceDigest": True})
        self.assertEqual(slots.raw_window(self.engine), 2)
        for row in self.claims.values():
            row["step"] = "rebound"
        self.assertEqual(slots.raw_window(self.engine), 2)
        for obj,key,value in [(self.claims["source-0"],"copyRecovery",{"uid":"a"}),
                              (self.claims["source-0"],"deviceRetries",{"handoff":"a"}),
                              (self.claims["source-0"],"blockNode","other"),
                              (self.node["metadata"],"uid","changed"),
                              (self.plan,"copyLimit",1),
                              (self.engine.journal["transferStats"],"slotNodeUid","")]:
            with patch.dict(obj,{key:value}):
                self.assertEqual(slots.raw_window(self.engine), 1)
