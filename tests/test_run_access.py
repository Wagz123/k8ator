"""Consent belongs to one namespace generation, one run and its pinned PVCs."""
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from k8ator import discovery, run_access, destination_access
from k8ator import group_cutover as group
from test_large_cutover import plan


class RunAccess(unittest.TestCase):
    def setUp(self):
        self.env = patch.dict(os.environ, K8ATOR_CONTROLLER="scoped", K8ATOR_DISCOVERY="quickstart")
        self.env.start()
        self.addCleanup(self.env.stop)
        self.guard = discovery.operation(SimpleNamespace(discovery=True), "shop", "ns-id")
        self.guard.__enter__()
        self.addCleanup(self.guard.__exit__, None, None, None)
        self.approval = dict(runId="r1", namespaceUid="ns-id", mode=run_access.FILES)
        self.payload = dict(namespace="shop", runId="r1", volumeAccess=self.approval,
                            members=[dict(sourceUid="s", destinationUid="d", sourcePvUid="a", destinationPvUid="b")])

    def test_deny_scope_replay(self):
        self.assertEqual(run_access.request(self.payload, run_access.FILES), self.approval)
        for changed in (dict(namespace="default"), dict(runId="r2"), dict(members=[{}]),
                        dict(volumeAccess=dict(self.approval, namespaceUid="changed"))):
            with self.assertRaises(ValueError):
                run_access.request(dict(self.payload, **changed), run_access.FILES)
        for mode in ("scoped", "inventory", ""):
            with self.assertRaises(ValueError), patch.dict(os.environ,K8ATOR_DISCOVERY=mode):
                run_access.request(self.payload, run_access.FILES)

    def test_shared_reader_uses_approved_direction_and_permissions(self):
        import hashlib
        from test_unix_nfs import plan as base
        p = dict(base(), namespace="shop", runId="r1", namespaceUid="ns-id", clusterUid="test",
                 unixNfs="nfs-shared", unixModeOnly=False, unixPosixAcl=True, linkAware=True,
                 runFileAccess=True, runSharedType="clusterfs")
        approval = dict(self.approval, scratchClass="scratch", sharedFilesystem="clusterfs")
        payload = dict(self.payload, unixNfs=p["unixNfs"], volumeAccess=approval)
        self.assertEqual(run_access.request(payload, run_access.FILES), approval)
        with self.assertRaises(ValueError):
            run_access.request(dict(payload, volumeAccess=dict(self.approval, scratchClass="scratch")),
                               run_access.FILES)
        raw = json.dumps(group.normalize_plan(p))
        cfg = dict(immutable=True, data={"plan.json": raw})
        role = dict(metadata=dict(uid="role", annotations={
            "k8ator.example/plan-sha256": hashlib.sha256(raw.encode()).hexdigest()}))
        def get(path):
            return cfg if "/configmaps/" in path else role
        j = group.blank_journal(json.loads(raw), "writer")
        j["members"] = {"a": dict(destinationClaim="b", sourceUid="claim-a", sourcePvUid="pv-a",
                                  destinationUid="claim-b", destinationPvUid="pv-b")}
        self.assertEqual(run_access.reader_plan(j, p["image"], get)["unixNfs"], "nfs-shared")
        for change in (dict(unixNfs="shared-nfs"), dict(unixModeOnly=True), dict(unixPosixAcl=False),
                       dict(nativeNfs4Acl=True), dict(linkAware=1)):
            with self.assertRaisesRegex(ValueError, "verification profile"):
                run_access.reader_plan(dict(j, **change), p["image"], get)

    def test_group_is_not_an_implicit_capability(self):
        self.assertIsNone(run_access.request({}, run_access.RAW))
        self.approval.update(mode=run_access.RAW,group=42)
        self.assertEqual(run_access.request(self.payload, run_access.RAW)["group"], 42)
        for invalid in (True,0,-1,2**31,"6",None):
            with self.assertRaises(ValueError):
                run_access.request(dict(self.payload,volumeAccess=dict(self.approval,group=invalid)),run_access.RAW)

    def test_fixed_worker_read_only_probe(self):
        p = plan(1,clusterUid="cluster-id",namespaceUid="ns-id",runFileAccess=True,fileOwners=True)
        objs = group.render_bundle(p)
        saved = next(o for o in objs if o["kind"]=="ConfigMap")
        self.assertTrue(saved["immutable"])
        p = json.loads(saved["data"]["plan.json"])
        e = SimpleNamespace(plan=p, namespace=p["namespace"])
        pod = destination_access._pod(e,p["members"][0])["spec"]
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertEqual(len(pod["volumes"]),1)
        self.assertTrue(pod["volumes"][0]["persistentVolumeClaim"]["readOnly"])
        container, = pod["containers"]
        self.assertTrue(container["volumeMounts"][0]["readOnly"])
        self.assertEqual(container["securityContext"]["capabilities"]["add"],["DAC_OVERRIDE"])
        self.assertFalse(container["securityContext"]["allowPrivilegeEscalation"])
        self.assertNotIn("initContainers",pod)

    def test_large_inventory_requires_separate_opt_in(self):
        from k8ator.cutover_api import _require_named_pv_rules
        bulk = dict(self.payload, members=plan(16)["members"])
        self.assertFalse(run_access.inventory(bulk))
        consent = dict(self.approval, mode="list-cluster-volumes")
        self.assertTrue(run_access.inventory(dict(bulk, inventoryApproval=consent)))
        for bad in [dict(bulk, inventoryApproval=True),dict(bulk,inventoryApproval=dict(consent,runId="other")),
                    dict(self.payload,inventoryApproval=consent)]:
            with self.assertRaises(ValueError):
                run_access.inventory(bad)
        with self.assertRaises(ValueError), patch.dict(os.environ,K8ATOR_DISCOVERY="scoped"):
            run_access.inventory(dict(bulk,inventoryApproval=consent))
        p = plan(16,clusterUid="cluster-id",namespaceUid="ns-id")
        names = [m[s+"Pv"] for m in p["members"] for s in ("source","destination")]
        with patch.dict(os.environ,K8ATOR_BULK_PV_INVENTORY="0"):
            _require_named_pv_rules(group.render_bundle(p),names)
            p["runVolumeInventory"] = True
            docs = {o["kind"]:o for o in group.render_bundle(p)}
            _require_named_pv_rules(docs.values(), names, inventory=True)
        self.assertTrue(docs["ConfigMap"]["immutable"])
        identity = docs["ServiceAccount"]["metadata"]["name"]
        self.assertNotEqual(identity, group.coordinator_account(dict(p,namespaceUid="changed")))
        self.assertEqual(identity, docs['Job']['spec']['template']['spec']['serviceAccountName'])
        for kind in ("RoleBinding","ClusterRoleBinding"):
            self.assertEqual(identity,docs[kind]['subjects'][0]['name'])
        for kind in ("ClusterRole","ClusterRoleBinding"):
            self.assertEqual(docs[kind]["metadata"]["ownerReferences"][0]["uid"],"ns-id")
        role = docs["ClusterRole"]
        role['metadata']['uid'] = 'original'
        binding = docs["ClusterRoleBinding"]
        binding["metadata"]["uid"] = "live-binding"
        stored = json.loads(docs["ConfigMap"]["data"]["plan.json"])
        run_access.check_stored(stored, docs["ConfigMap"], lambda: role, lambda: binding)
        for wrong in ({}, dict(binding, subjects=[]), dict(binding,
                      metadata=dict(binding["metadata"],deletionTimestamp="gone"))):
            with self.assertRaises(ValueError):
                run_access.check_stored(stored, docs["ConfigMap"], lambda: role, lambda: wrong)
        with self.assertRaises(ValueError):
            run_access.check_stored(dict(stored,runVolumeInventory=False), docs["ConfigMap"], lambda:role)
        with self.assertRaises(ValueError):
            run_access.check_stored(p, dict(docs["ConfigMap"],immutable=False), lambda:role)
        with self.assertRaises(ValueError):
            run_access.check_stored(p, docs["ConfigMap"], lambda:{})
        with self.assertRaises(ValueError):
            run_access.check_stored(dict(p,namespaceUid="other"), docs["ConfigMap"], lambda:role)
        role['metadata']['annotations'].clear()
        with self.assertRaises(ValueError):
            run_access.check_stored(p, docs["ConfigMap"], lambda:role)

    def test_inventory_control_rechecks_scope_and_live_grants(self):
        p = plan(16,clusterUid="cluster-id",namespaceUid="ns-id",runVolumeInventory=True)
        docs = {o["kind"]:o for o in group.render_bundle(p)}
        for kind in ("ClusterRole","ClusterRoleBinding"):
            docs[kind]["metadata"]["uid"] = kind
        journal = dict(namespace="shop",namespaceUid="ns-id",runId="r1",runVolumeInventory=True)
        def get(path):
            if "/configmaps/" in path:
                return docs["ConfigMap"]
            return docs["ClusterRole" if "/clusterroles/" in path else "ClusterRoleBinding"]
        self.assertTrue(run_access.control_plan(journal,get)["runVolumeInventory"])
        for key in ("namespaceUid","runId","runVolumeInventory"):
            with self.assertRaises(ValueError):
                run_access.control_plan(dict(journal,**{key:"replaced"}),get)
        docs["ClusterRole"]["rules"][-1]["verbs"].append("watch")
        with self.assertRaises(ValueError):
            run_access.control_plan(journal,get)

    def test_each_plan_reauthorizes_every_pv_and_shared_controls_once(self):
        from k8ator.schedule import authorize_requested, ScheduleError
        p = plan(16,scale=[dict(kind="Deployment",name="app")])
        def execute(fail=None):
            attempts = []
            def allow(who,ns,verb,api,res,name=""):
                attempts.append((verb,res,name))
                return attempts[-1] != fail
            for i, m in enumerate(p["members"]):
                authorize_requested("caller", dict(p, **m), allow, shared=i==len(p["members"])-1)
            return attempts
        for _ in range(2):
            calls = execute()
            self.assertEqual(len(calls), 16*2*3+3)
            self.assertEqual(len(set(calls)), len(calls))
            for request in (calls[0], calls[-1], ("patch","persistentvolumes","new-15"),
                            ("create","jobs","")):
                with self.assertRaises(ScheduleError):
                    execute(request)

    def test_raw_plan_pins_namespace_and_group(self):
        p = plan(1,namespaceUid="ns-id",supplementalGroup=6,runDeviceAccess=True)
        p.update(fidelity="block",evictPods=[],quiesce="manual")
        p["members"][0]["volumeMode"]="Block"
        objs = group.render_bundle(p)
        cfg = next(o for o in objs if o["kind"]=="ConfigMap")
        self.assertTrue(cfg["immutable"])
        data=json.loads(cfg["data"]["plan.json"])
        self.assertEqual(data["supplementalGroup"],6)
        self.assertTrue(data["runDeviceAccess"])
        for bad in [dict(p,supplementalGroup=0),dict(p,namespaceUid="")]:
            with self.assertRaises(group.CutoverError):
                group.render_bundle(bad)

    def test_kernel_type_is_run_local_and_both_declarations_required(self):
        from k8ator import unix_nfs
        from k8ator.static_volume import pair_problems
        from test_unix_nfs import plan as nfs_plan
        from test_group_cutover import claim, volume
        x, y = claim("a","a","first"), claim("b","b","second")
        a, b = volume("first","v1","a","a"), volume("second","v2","b","b")
        for obj in (x,y,a,b):
            obj["spec"]["accessModes"]=["ReadWriteMany"]
        for pv in (a,b):
            pv["spec"]["csi"]["fsType"]="testfs"
        def validate():
            return pair_problems(a,b,x,y,"posix",unix_nfs="shared",shared_type="testfs")
        self.assertFalse(validate())
        self.assertTrue(pair_problems(a,b,x,y,"posix",unix_nfs="shared"))
        for fs in ("","ext4","cifs","testfs2",None):
            a["spec"]["csi"]["fsType"]=fs
            self.assertTrue(validate())
        options = dict(self.approval, scratchClass="temporary", sharedFilesystem="testfs")
        payload = dict(self.payload, unixNfs="shared",volumeAccess=options)
        self.assertEqual(run_access.request(payload,run_access.FILES),options)
        for fs in ("ext4","nfs4","cifs","fuse","testfs,other","",42):
            with self.assertRaises(ValueError):
                run_access.request(dict(payload,volumeAccess=dict(options,sharedFilesystem=fs)),run_access.FILES)
        p=dict(nfs_plan(),unixNfs="shared",linkAware=True,unixModeOnly=False,unixPosixAcl=True,
               runFileAccess=True,runSharedType="testfs",namespaceUid="ns-id",clusterUid="test")
        job=next(o for o in group.render_bundle(p) if o['kind']=='Job')
        container=job['spec']['template']['spec']['containers'][0]
        self.assertIn(dict(name="K8ATOR_SHARED_FILESYSTEMS",value="testfs"),container["env"])
        self.assertNotIn("testfs",unix_nfs.SHARED)
        with self.assertRaises(ValueError):
            unix_nfs.mount_policy("20 1 0:9 / /src ro,relatime - testfs host rw,acl", "/src",True,True,shared=True)
