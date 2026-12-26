import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from k8ator import vm_cold as vm, vm_disk


def guest():
    volumes = [dict(name="data", dataVolume=dict(name="data")),
               dict(name="log", persistentVolumeClaim=dict(claimName="log"))]
    devices = dict(disks=[dict(name=x["name"], disk=dict(bus="virtio")) for x in volumes])
    return dict(metadata=dict(uid="uid", annotations={vm.OPT:"opt-in"}),
                status=dict(printableStatus="Stopped"), spec=dict(runStrategy="Halted",
                template=dict(spec=dict(domain=dict(devices=devices), volumes=volumes))))


def profile():
    g = guest()
    after, _ = vm.mapping(g, dict(data="mirror", log="replica"))
    return dict(profile=dict(namespace="sample", vm="vm", image="disk:123"), operator="alice", run="aaa",
                resources={}, phase="planned", plan=dict(vmUid="uid", namespaceUid="unit", before=g["spec"],
                after=after, disks=[[dict(pv="pv-a", name="data", mode="Block", size=4096),
                                    dict(pv="pv-b", name="mirror", mode="Block", size=4096)]]))


class Cold(unittest.TestCase):
    def test_all_or_none(self):
        g = guest()
        m = g["spec"]["template"]["spec"]
        for targets in (dict(data="mirror"), dict(data="log", log="test"), dict(data="x", log="x"),
                        dict(data="d", log="l", unknown="target"), dict(data="a", log="../bad")):
            with self.assertRaises(ValueError):
                vm.mapping(g, targets)
        result, pairs = vm.mapping(g, dict(data="mirror", log="replica"))
        self.assertEqual(len(pairs), 2)
        self.assertEqual(result[1]["persistentVolumeClaim"]["claimName"], "replica")
        self.assertEqual(m["volumes"][1]["persistentVolumeClaim"]["claimName"], "log")
        ops = vm.changes(profile()["plan"], "v1")
        self.assertEqual([x["op"] for x in ops], ["test", "test", "test", "replace"])
        self.assertEqual(ops[-1]["value"], result)

    def test_refuse_busy_or_hidden_disks(self):
        for key, value in (("ready", True), ("created", True), ("printableStatus", "Running"),
                           ("stateChangeRequests", [{}]), ("snapshotInProgress", "snap"), ("restoreInProgress", "r"),
                           ("volumeRequests", [{}]), ("memoryDumpRequest", {"claimName":"dump"})):
            g = guest()
            g["status"][key] = value
            with self.assertRaises(ValueError):
                vm.mapping(g, dict(data="a", log="b"))
        for index in range(7):
            g = guest()
            spec = g["spec"]["template"]["spec"]
            if index == 0:
                g["spec"]["runStrategy"] = "Always"
            elif index == 1:
                g["spec"]["dataVolumeTemplates"] = [{}]
            elif index == 2:
                g["metadata"]["ownerReferences"] = [{}]
            elif index == 3:
                spec["domain"]["devices"]["tpm"] = {"persistent":True}
            elif index == 4:
                spec["volumes"][0]["dataVolume"]["hotpluggable"] = True
            elif index == 5:
                spec["domain"]["devices"]["disks"][1]["shareable"] = True
            else:
                g["metadata"].pop("annotations")
            with self.assertRaises(ValueError):
                vm.mapping(g, dict(data="a", log="b"))

    def test_owner_and_geometry(self):
        common = dict(volumeMode="Block", accessModes=["ReadWriteOnce"])
        claim = dict(metadata=dict(name="x", namespace="ns", uid="claim", annotations={vm.OPT:"opt-in"},
                     ownerReferences=[dict(kind="DataVolume", uid="dv", controller=True)]),
                     spec=dict(volumeName="pv", resources=dict(requests=dict(storage="1Gi")), **common),
                     status=dict(phase="Bound", capacity=dict(storage="1Gi")))
        pv = dict(metadata=dict(uid="disk", name="pv"), status=dict(phase="Bound"),
                  spec=dict(claimRef=dict(name="x", namespace="ns", uid="claim"),
                            csi=dict(driver="example.csi", volumeHandle="vd1"),
                            capacity=dict(storage="1Gi"), **common))
        dv = dict(metadata=dict(uid="dv", name="x", generation=1, annotations={vm.OPT:"opt-in"}),
                  status=dict(phase="Succeeded", claimName="x"), spec=dict(source=dict(blank={})))
        for unapproved in (None, "other.csi"):
            with self.assertRaises(ValueError):
                vm.pin(claim, pv, dv, True, driver=unapproved)
        self.assertEqual(vm.pin(claim, pv, dv, True, driver="example.csi")["dvUid"], "dv")
        for obj, field, changed in ((dv["metadata"], "uid", "new"), (dv["spec"], "source", {"http":{}}),
                                    (dv["status"], "phase", "UploadReady"), (pv["spec"]["claimRef"], "uid", "old"),
                                    (pv["spec"], "capacity", {"storage":"2Gi"}), (pv["spec"], "volumeMode", "Filesystem")):
            with patch.dict(obj, {field:changed}), self.assertRaises(ValueError):
                vm.pin(claim, pv, dv, True, driver="example.csi")
        with self.assertRaises(ValueError):
            vm.pin(claim, pv)

    def test_guard_and_reopen(self):
        state = profile()
        policies = vm.policies(state)
        self.assertEqual(len(policies), 8)
        self.assertTrue(all(p["spec"]["failurePolicy"] == "Fail" for p in policies[::2]))
        other = dict(state, run="next")
        self.assertEqual(policies[0]["metadata"], vm.policies(other)[0]["metadata"])
        self.assertNotEqual(vm.worker_name(state), vm.worker_name(other))
        for write in (False, True):
            spec = vm.pod(state, state["plan"]["disks"][0], write)["spec"]
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertEqual([v["persistentVolumeClaim"]["readOnly"] for v in spec["volumes"]], [True, not write])
            self.assertEqual("--copy" in spec["containers"][0]["command"], write)

    def test_no_patch_on_readback_mismatch(self):
        state = profile()
        with tempfile.TemporaryDirectory() as tmp:
            s = vm.Session(Path(tmp)/"vm.json", state)
            with patch.object(s, "hold"), patch.object(s, "discard_worker"), patch.object(vm, "kubectl") as k, \
                    patch.object(s, "execute", side_effect=[{"sha256":"first"}, {"sha256":"second"}]):
                with self.assertRaises(ValueError):
                    s.switch()
                k.assert_not_called()
                self.assertEqual(state["phase"], "copy")
                with self.assertRaises(ValueError):
                    s.finish(False)

    def test_lost_patch_response_never_writes_again(self):
        state = profile()
        state["phase"] = "committing"
        result = copy.deepcopy(guest())
        result["spec"]["template"]["spec"]["volumes"] = state["plan"]["after"]
        with tempfile.TemporaryDirectory() as tmp:
            s = vm.Session(Path(tmp)/"vm.json", state)
            with patch.object(s, "hold"), patch.object(s, "discard_worker"), patch.object(vm, "kubectl", return_value=result), \
                    patch.object(s, "execute") as execute, patch.object(s, "fresh") as fresh:
                with self.assertRaises(ValueError):
                    s.finish(True)
                s.switch()
                execute.assert_not_called()
                fresh.assert_called_once_with(True)
                self.assertEqual(state["phase"], "switched")

    def test_unsafe_disk_images(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"disk.img"
            p.symlink_to("unknown")
            with self.assertRaises(ValueError):
                vm_disk.image(tmp)
            p.unlink()
            p.write_bytes(bytes(512))
            os.link(p, Path(tmp)/"second")
            with self.assertRaises(ValueError):
                vm_disk.image(tmp)
            (Path(tmp)/"second").unlink()
            p.write_bytes(b"short")
            with self.assertRaises(ValueError):
                vm_disk.image(tmp)


class AdmissionDelay(unittest.TestCase):
    def test_wait_for_release_observation(self):
        from types import SimpleNamespace
        state = profile()
        docs = vm.policies(state)[:2]
        name = docs[0]["metadata"]["name"]
        probe = vm.guard_probe.config_map(docs, state["profile"]["namespace"])
        denied = SimpleNamespace(returncode=1, stderr=(
            f"ValidatingAdmissionPolicy '{name}' with binding '{name}' denied request: k8ator-enforced-{name}"))
        accepted = SimpleNamespace(returncode=0)
        with patch.object(vm.time, "sleep"), patch.object(vm.subprocess, "run",
                side_effect=[accepted,denied,denied,denied,accepted]) as dry_run:
            vm.prove(docs, probe)
            self.assertEqual(dry_run.call_count, 2)
            vm.prove(docs, probe, held=False)
            self.assertEqual(dry_run.call_count, 5)
        with patch.object(vm.subprocess, "run", return_value=SimpleNamespace(returncode=1,stderr="forbidden")):
            with self.assertRaises(ValueError):
                vm.prove(docs, probe, held=False)
