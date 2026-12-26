"""Portable SMB must prove a complete, unchanged tree before the supervised switch."""
import unittest
from unittest.mock import patch, Mock

from k8ator import smb_portable as mover, replica_handoff as replica, smb_workload
from k8ator.nfs4_binding import receipt_digest


class PortableTests(unittest.TestCase):
    def setUp(self):
        self.binding = dict(contract=replica.SMB, namespaceUid="tenant")
        self.auth = {}
        self.policy = dict(sourceFrozen=True, destinationExclusive=True, fullEnumeration=True,
                           sameSecurityDomain=True, distinctBacking=True, excludeLocalDomains=[])
        for side in replica.SIDES:
            ep = dict(host=side, share="files")
            self.binding[side] = dict(endpoint=ep)
            self.auth[side] = dict(ep, username="admin", password="test")
        self.tree = dict(files=3, streams=4, directories=2, bytes=32, sha256="f"*64)
        self.empty = dict(files=0, directories=1, streams=0)

    def test_refuse_incomplete_provenance_or_redirect_before_connect(self):
        for key in self.policy:
            with self.subTest(key=key), patch.object(mover.smb_tree, "scan") as scan:
                with self.assertRaises(ValueError):
                    mover.stage(self.binding, self.auth, dict(self.policy, **{key: 1}))
                scan.assert_not_called()
        for key, value in (("host", "other"), ("share", "elsewhere"), ("port", 1445)):
            with self.assertRaises(ValueError):
                mover.endpoints(self.binding, dict(self.auth, source=dict(self.auth["source"], **{key: value})))

    def test_scan_before_create_and_recheck_after_close(self):
        changed = dict(self.tree, sha256="e"*64)
        for scans in ([self.tree, self.tree], [self.tree, dict(self.empty, streams=1)],
                      [self.tree, self.empty, changed], [self.tree, self.empty, self.tree, changed]):
            with patch.object(mover.smb_tree, "scan", side_effect=scans), patch.object(mover, "stage_tree") as copy:
                with self.assertRaises(ValueError):
                    mover.stage(self.binding, self.auth, self.policy)
                self.assertEqual(copy.call_count, int(len(scans)>2))

    def test_inherited_audit_requires_an_empty_target_and_live_success_before_copy(self):
        tree = dict(self.tree, directoriesWithAuditInheritance=2)
        with patch("k8ator.smb_audit_probe.check_audit_inheritance") as probe, \
                patch.object(mover.smb_tree, "scan", side_effect=[tree, tree]), \
                patch.object(mover, "stage_tree") as copy:
            with self.assertRaisesRegex(ValueError, "empty"):
                mover.stage(self.binding, self.auth, self.policy)
            probe.assert_not_called()
            copy.assert_not_called()
        with patch("k8ator.smb_audit_probe.check_audit_inheritance", side_effect=ValueError("missing audit")), \
                patch.object(mover.smb_tree, "scan", side_effect=[tree, self.empty]), \
                patch.object(mover, "stage_tree") as copy:
            with self.assertRaisesRegex(ValueError, "missing audit"):
                mover.stage(self.binding, self.auth, self.policy)
            copy.assert_not_called()
        with patch("k8ator.smb_audit_probe.check_audit_inheritance") as probe, \
                patch.object(mover.smb_tree, "scan", side_effect=[tree, self.empty, tree, tree]), \
                patch.object(mover, "stage_tree"):
            proof = mover.stage(self.binding, self.auth, self.policy)
            probe.assert_called_once_with(self.auth["destination"])
        self.assertIs(proof["auditInheritanceChecked"], True)
        for changed in (dict(auditInheritanceChecked=False), dict(auditInheritanceChecked=1),
                        dict(contract="k8ator.smb-tree.v1"), dict(directoriesWithAuditInheritance=3)):
            with self.assertRaises(ValueError):
                mover.prepare(None, self.binding, {}, dict(proof, **changed))

    def test_future_child_access_risk_is_separate_from_existing_tree_proof(self):
        tree = dict(self.tree, directoriesWithoutFileInheritance=2)
        with patch.object(mover.smb_tree, "scan", side_effect=[tree, self.empty, tree, tree]), \
                patch.object(mover, "stage_tree"):
            proof = mover.stage(self.binding, self.auth, self.policy)
        self.assertIn("different defaults", proof["warnings"][0])
        self.assertEqual(proof["sha256"], tree["sha256"])
        self.assertIs(proof["cutoverEligible"], False)
        self.assertIsNone(mover.inheritance_warning(self.tree))
        for value in ("unsafe", -1, 3, True):
            with self.assertRaises(ValueError):
                mover.inheritance_warning(dict(tree, directoriesWithoutFolderInheritance=value))

    def test_only_unused_target_defaults_can_be_local(self):
        domains = ["S-1-5-21-11-12-13"]
        policy = dict(self.policy, excludeLocalDomains=domains)
        scans = [self.tree, self.empty, self.tree, self.tree]
        with patch.object(mover.smb_tree, "scan", side_effect=scans) as scan, \
                patch.object(mover, "stage_tree"):
            mover.stage(self.binding, self.auth, policy)
        self.assertEqual([c.args[1] for c in scan.call_args_list], [domains, [], domains, domains])
        for idx in (0, 2, 3):
            replies = scans.copy()
            replies[idx] = ValueError("Server-local SID")
            with self.subTest(idx=idx), patch.object(mover.smb_tree, "scan", side_effect=replies), \
                    patch.object(mover, "stage_tree") as copy:
                with self.assertRaisesRegex(ValueError, "local SID"):
                    mover.stage(self.binding, self.auth, policy)
                self.assertEqual(copy.call_count, int(idx > 0))

    def test_receipt_bound_to_live_pair_cannot_open_writers(self):
        with patch.object(mover.smb_tree, "scan", side_effect=[self.tree, self.empty, self.tree, self.tree]), \
                patch.object(mover, "stage_tree"):
            proof = mover.stage(self.binding, self.auth, self.policy)
        self.assertIs(proof["cutoverEligible"], False)
        self.assertEqual(proof["binding"], receipt_digest(self.binding))
        for key, value in (("contract","other"),("binding","old"),("cutoverEligible",True),
                           ("files",False),("bytes",-1),("directories",0),("streams",2)):
            with self.assertRaises(ValueError):
                mover.prepare(None, self.binding, {}, dict(proof, **{key:value}))
        with patch("k8ator.smb_handoff.check_bindings", side_effect=ValueError("drift")):
            with self.assertRaisesRegex(ValueError, "drift"):
                mover.prepare(None, self.binding, {}, proof)

    def test_restart_requires_all_three_readbacks_for_exact_generation(self):
        from k8ator import smb_kubernetes as cluster
        for s in replica.SIDES:
            self.binding[s]["pvUid"] = s
        stage = dict(contract=cluster.CONTRACT, sha256=self.tree["sha256"], kubernetesBinding=self.binding,
                     guardUids={str(i):str(i) for i in range(6)},
                     replicas={s:dict(v, mountDigest=receipt_digest([])) for s,v in cluster.pins(self.binding).items()})
        journal = dict.fromkeys(("frozenReadback", "postBindReadback", "releaseReadback"), stage["sha256"])
        self.assertTrue(smb_workload.verified_release(stage, journal))
        for name in journal:
            self.assertFalse(smb_workload.verified_release(stage, dict(journal, **{name:"other"})))
        self.binding["contract"] = "old-profile"
        self.assertFalse(smb_workload.verified_release(stage, journal))
        self.assertFalse(smb_workload.verified_release({}, {}))

    def test_prebound_replay_checks_live_reservation_and_creation_marker(self):
        engine = object.__new__(replica.ReplicaHandoff)
        engine.stage = {"id":"example"}
        engine.journal = dict(nativeStage=receipt_digest(engine.stage), frozenReadback="verified")
        member = dict(intent="create-rebuilt", prebind=True, sourceClaim="billing")
        for method in ("assert_writer", "assert_locks", "verify_fence", "_check_prebind", "pvc", "_adopt_lost_create"):
            setattr(engine, method, Mock())
        engine.pvc.return_value = None
        engine.reconcile_request(member)
        engine._check_prebind.assert_called_once_with(member, None)
        engine._adopt_lost_create.assert_not_called()
        engine.pvc.return_value = {"metadata":{"uid":"new"}}
        engine.reconcile_request(member)
        engine._adopt_lost_create.assert_called_once_with("billing", engine.pvc.return_value)
        engine._check_prebind.side_effect = replica.CutoverError(["drift"])
        with self.assertRaises(replica.CutoverError):
            engine.reconcile_request(member)
        self.assertEqual(engine._adopt_lost_create.call_count, 1)
