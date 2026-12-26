"""Failure cases for private storage observers and static NFS CSI endpoints."""
import copy
import unittest
from k8ator import replica_handoff as replica
from k8ator.nfs4_binding import replica_export, receipt_digest
from k8ator.cutover_api import CutoverAdmissionError


class ReplicaProofTests(unittest.TestCase):
    def test_static_nfs_csi_cannot_retarget_or_hide_subdirectory(self):
        pv = dict(metadata={}, spec=dict(csi=dict(driver="nfs.csi.k8s.io", volumeHandle="static",
                  volumeAttributes=dict(server="192.0.2.10",share="/data"))))
        self.assertEqual(replica_export(pv), "192.0.2.10:/data")
        for attr in (dict(subDir="sub"),dict(share="/data/../alias"),dict(server="ambiguous")):
            changed = copy.deepcopy(pv)
            changed["spec"]["csi"]["volumeAttributes"].update(attr)
            with self.assertRaises(CutoverAdmissionError):
                replica_export(changed)
        pv["spec"]["storageClassName"]="dynamic"
        with self.assertRaises(CutoverAdmissionError):
            replica_export(pv)
