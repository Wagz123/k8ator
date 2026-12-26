import copy
import unittest
from unittest.mock import Mock, patch
from k8ator.nfs4_binding import receipt_digest
from k8ator.split_block_setup import plan, private_aliases, probe, render
from k8ator.static_volume import topology_reasons
from k8ator.split_block_handoff import SplitBlockHandoff, check_placement
from k8ator.block_cutover import CutoverError


class SplitBlockTest(unittest.TestCase):
    def setUp(self):
        self.b={"contract":"k8ator.remote-block.v1","namespace":"work","runId":"move","namespaceUid":"work-uid"}
        for role,node in (("source","node1"),("destination","node2")):
            self.b[role]={"node":node,"claim":role,"pv":role+"-pv","claimUid":role+"-c","pvUid":role+"-v","localPath":"/dev/sde","bytes":4096}
        self.receipt={"mode":"verify","generation":receipt_digest(self.b),"sourceSha256":"a"*64,"destinationSha256":"a"*64,
                      "matched":True,"bytesCompared":4096,"bytesWritten":0,"bytesDifferent":0}
        for role,num in (("source",1),("destination",2)):
            self.receipt[role]={"bytes":4096,"wwid":"naa."+str(num)*16,"sector":512}
        self.opts=dict(namespace="ops",account="mover",image="private:v1",uid=2000,gid=2000,device_gid=21,exclusive=True)

    def make_reader_fixture(self):
        stage = plan(self.b, self.receipt, **self.opts)
        engine = object.__new__(SplitBlockHandoff)
        engine.binding, engine.stage = self.b, stage
        engine.namespace, engine.actor_namespace = self.b["namespace"], stage["executorNamespace"]
        engine.alias_uids = None
        pvs, claims = {}, {}
        aliases = iter(private_aliases(stage))
        for side in ("source", "destination"):
            pv, claim = next(aliases), next(aliases)
            name = pv["metadata"]["name"]
            pv["metadata"]["uid"] = name + "-pv"
            claim["metadata"]["uid"] = name + "-claim"
            pvs[name], claims[name] = pv, claim
            app = copy.deepcopy(pv)
            app["metadata"] = {"name": self.b[side]["pv"], "uid": self.b[side]["pvUid"]}
            app["spec"]["accessModes"] = ["ReadWriteOnce"]
            pvs[app["metadata"]["name"]] = app
        engine.pv = pvs.get
        engine.api = Mock()
        def get(path):
            if path.endswith("/namespaces/work"):
                return {"metadata": {"uid": self.b["namespaceUid"]}}
            return claims[path.rsplit("/", 1)[1]]
        engine.api.get.side_effect = get
        def bind():
            for name, claim in claims.items():
                pvs[name]["spec"]["claimRef"]["uid"] = claim["metadata"]["uid"]
                claim["status"] = {"phase": "Bound"}
        return engine, pvs, claims, bind

    def test_first_reader_reservation_waits_for_reciprocal_binding(self):
        engine, _, claims, bind = self.make_reader_fixture()
        with patch("k8ator.split_block_handoff.time.sleep", side_effect=lambda _: bind()) as pause:
            engine.verify_volumes()
        pause.assert_called_once()
        self.assertEqual(set(engine.alias_uids), {"source", "destination"})
        next(iter(claims.values()))["status"]["phase"] = "Pending"
        with self.assertRaisesRegex(CutoverError, "lost its reciprocal binding"):
            engine.verify_volumes()

    def test_reader_replacement_while_pending_is_refused(self):
        engine, _, claims, bind = self.make_reader_fixture()
        def replace_and_bind(_):
            next(iter(claims.values()))["metadata"]["uid"] = "another-claim"
            bind()
        with patch("k8ator.split_block_handoff.time.sleep", side_effect=replace_and_bind):
            with self.assertRaisesRegex(CutoverError, "was replaced"):
                engine.verify_volumes()
        self.assertIsNone(engine.alias_uids)

    def test_reader_wrong_reservation_is_rejected_before_wait(self):
        engine, pvs, claims, _ = self.make_reader_fixture()
        pvs[next(iter(claims))]["spec"]["claimRef"]["uid"] = "unexpected-claim"
        with patch("k8ator.split_block_handoff.time.sleep") as pause:
            with self.assertRaisesRegex(CutoverError, "lost its reciprocal binding"):
                engine.verify_volumes()
        pause.assert_not_called()

    def test_probe_has_one_read_only_device_and_no_service_account_token(self):
        p=plan(self.b,self.receipt,**self.opts)
        for role in ("source","destination"):
            spec=probe(p,role,"test")["spec"]
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertTrue(spec["volumes"][0]["persistentVolumeClaim"]["readOnly"])
            self.assertEqual(spec["nodeSelector"]["kubernetes.io/hostname"],self.b[role]["node"])
        docs=render(p,"prepare")
        pvs=[x for x in docs if x["kind"]=="PersistentVolume"]
        self.assertEqual(len(pvs),2)
        self.assertTrue(all(pv["spec"]["accessModes"]==["ReadOnlyMany"] for pv in pvs))
        self.assertTrue(topology_reasons(*pvs))
        self.assertEqual(topology_reasons(*pvs,split_local_block=True),[])

    def test_stale_writable_incomplete_and_aliased_receipts_refuse(self):
        for change in ({"generation":"old"},{"mode":"copy"},{"bytesWritten":1},{"bytesCompared":2048},{"sourceSha256":"b"*64},
                      {"destination":self.receipt["source"]}):
            with self.subTest(patch=change),self.assertRaises(ValueError):
                plan(self.b,{**self.receipt,**change},**self.opts)
        for change in ({"namespace":"work"},{"exclusive":False}):
            with self.assertRaises(ValueError):
                plan(self.b,self.receipt,**{**self.opts,**change})

    def test_filesystem_pair_still_requires_overlapping_placements(self):
        p=plan(self.b,self.receipt,**self.opts)
        left,right=[copy.deepcopy(x) for x in render(p,"prepare") if x["kind"]=="PersistentVolume"]
        for pv in (left,right):pv["spec"]["volumeMode"]="Filesystem"
        self.assertTrue(topology_reasons(left,right,split_local_block=True))

    def test_application_placement_checks_pinning_and_taints(self):
        node={"metadata":{"name":"node2","labels":{"kubernetes.io/hostname":"node2","rack":"east"}},
              "spec":{"taints":[{"key":"storage","value":"test","effect":"NoSchedule"}]}}
        admitted={"nodeSelector":{"rack":"east"},"tolerations":[{"key":"storage","operator":"Equal","value":"test","effect":"NoSchedule"}]}
        check_placement(admitted,node)
        for change in ({"nodeName":"node1"},{"nodeSelector":{"rack":"west"}},{"tolerations":[]},
                      {"affinity":{"nodeAffinity":{"requiredDuringSchedulingIgnoredDuringExecution":{"nodeSelectorTerms":[]}}}}):
            with self.subTest(patch=change),self.assertRaises(CutoverError):
                check_placement({**admitted,**change},node)

    def test_only_stopped_replicasets_of_observed_stopped_deployments_are_dormant(self):
        from k8ator.split_block_handoff import dormant_deployment_revision
        owner={"apiVersion":"apps/v1","kind":"Deployment","uid":"parent","name":"app","controller":True}
        rs={"kind":"ReplicaSet","spec":{"replicas":0},"status":{"replicas":0},"metadata":{"ownerReferences":[owner]}}
        parent={"metadata":{"name":"app","uid":"parent","generation":2},"status":{"observedGeneration":2},"spec":{"replicas":0}}
        self.assertTrue(dormant_deployment_revision(rs,{"parent":parent}))
        self.assertFalse(dormant_deployment_revision(rs,{}))
        for key,field,value in (("spec","replicas",1),("status","observedGeneration",1),("spec","paused",True)):
            changed=copy.deepcopy(parent);changed[key][field]=value
            self.assertFalse(dormant_deployment_revision(rs,{"parent":changed}))
        rs["spec"]["replicas"]=1
        self.assertFalse(dormant_deployment_revision(rs,{"parent":parent}))
