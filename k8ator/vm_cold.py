"""Operator-only, offline, all-disk KubeVirt switch in a dedicated namespace."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import time

from .image_pull import worker_spec
from . import guard_probe, handoff_guard
from .block_cutover import parse_quantity
from .cutover_api import k8s_subdomain
from .nfs4_qualify import QualificationError
from .private_executor import exclusive, kubectl, load
from .run_state import save
from .vm_disk import check

OPT = "k8ator.example/group-cutover"
RUN = "k8ator.example/vm-run"
RESOURCES = (
    ("kubevirt.io", ["virtualmachineinstances", "virtualmachineinstancemigrations",
                     "virtualmachineinstancereplicasets"]),
    ("snapshot.kubevirt.io", ["virtualmachinesnapshots", "virtualmachinerestores"]),
    ("pool.kubevirt.io", ["virtualmachinepools"]),
    ("export.kubevirt.io", ["virtualmachineexports"]),
    ("clone.kubevirt.io", ["virtualmachineclones"]),
    ("snapshot.storage.k8s.io", ["volumesnapshots"]),
    ("cdi.kubevirt.io", ["dataimportcrons", "volumeuploadsources", "volumeclonesources"]),
)


def uid(obj):
    meta = obj["metadata"]
    check(meta.get("uid") and not meta.get("deletionTimestamp"), "Missing or terminating resource")
    return meta["uid"]


def opted(obj):
    return obj["metadata"].get("annotations", {}).get(OPT) == "opt-in"


# A stopped guest can still have a restart or disk change pending. Require the declared
# halted state and the observed state to agree before pinning the disk set.
def mapping(vm, targets):
    spec = vm["spec"]
    status = vm.get("status", {})
    check(opted(vm) and not vm["metadata"].get("ownerReferences") and spec.get("runStrategy") == "Halted"
          and status.get("printableStatus") == "Stopped" and not any(status.get(k) for k in
          ("created", "ready", "stateChangeRequests", "volumeRequests", "snapshotInProgress",
           "restoreInProgress", "volumeUpdateState", "memoryDumpRequest")),
          "Approve a standalone VM and wait for complete guest shutdown")
    check(not set(spec) - {"template", "runStrategy"}, "VM templates, instancetypes and managed volumes need review")
    machine = spec["template"]["spec"]
    devices = machine["domain"]["devices"]
    check(not any(devices.get(k) for k in ("tpm", "filesystems", "hostDevices", "gpus", "autoattachVSOCK"))
          and not machine["domain"].get("firmware", {}).get("bootloader", {}).get("efi", {}).get("persistent")
          and machine.get("volumes") and not machine.get("startStrategy"),
          "Unexpected device or persistent VM state")
    volumes = copy.deepcopy(machine["volumes"])
    disks = devices["disks"]
    check(len(disks) == len(volumes) and {d["name"] for d in disks} == {v["name"] for v in volumes}
          and all("disk" in d and not d.get("shareable") and not d["disk"].get("readonly") for d in disks),
          "Only dedicated disks are supported")
    pairs = []
    for volume in volumes:
        if set(volume) == {"name", "containerDisk"}:
            continue
        kind = "dataVolume" if "dataVolume" in volume else "persistentVolumeClaim"
        field = "name" if kind == "dataVolume" else "claimName"
        check(set(volume) == {"name", kind} and set(volume[kind]) == {field},
              "Unsupported volume, hot plug or read-only disk")
        name = volume[kind][field]
        check(name in targets, "Every persistent disk needs a target")
        pairs.append((kind, name, targets[name]))
        volume[kind][field] = targets[name]
    names = [v for pair in pairs for v in pair[1:]]
    check(pairs and len(pairs) == len(targets) and all(map(k8s_subdomain, names))
          and len(set(names)) == len(names), "Extra, missing or overlapping VM disks")
    return volumes, pairs


def pin(pvc, pv, dv=None, target=False, *, driver=None):
    name = pvc["metadata"]["name"]
    spec, volume = pvc["spec"], pv["spec"]
    ref = volume["claimRef"]
    csi = volume["csi"]
    owners = pvc["metadata"].get("ownerReferences", [])
    mode = spec.get("volumeMode", "Filesystem")
    size = parse_quantity(volume["capacity"]["storage"])
    check(opted(pvc) and pvc["status"]["phase"] == pv["status"]["phase"] == "Bound"
          and ref["name"] == name and ref["namespace"] == pvc["metadata"]["namespace"]
          and ref["uid"] == uid(pvc) and spec["volumeName"] == pv["metadata"]["name"]
          and mode in ("Block", "Filesystem") and mode == volume.get("volumeMode", "Filesystem")
          and spec["accessModes"] == volume["accessModes"] == ["ReadWriteOnce"]
          and isinstance(driver, str) and driver and csi.get("driver") == driver and csi["volumeHandle"] and not csi.get("readOnly")
          and (mode == "Block" or csi.get("fsType") == "ext4")
          and not volume.get("nodeAffinity") and not pvc["status"].get("allocatedResourceStatuses")
          and size == parse_quantity(pvc["status"]["capacity"]["storage"])
          == parse_quantity(spec["resources"]["requests"]["storage"]) > 0,
          "Expected approved, stable RWO CSI block or ext4 storage")
    if dv is not None:
        check(opted(dv) and dv["metadata"]["name"] == name and not dv["metadata"].get("ownerReferences")
              and dv["status"]["phase"] == "Succeeded" and dv["status"]["claimName"] == name
              and dv["spec"].get("contentType", "kubevirt") == "kubevirt"
              and (not target or dv["spec"].get("source") == {"blank": {}})
              and len(owners) == 1 and owners[0]["kind"] == "DataVolume"
              and owners[0]["uid"] == uid(dv) and owners[0].get("controller"),
              "Require standalone completed CDI ownership and a blank target DataVolume")
    else:
        check(not owners and not spec.get("dataSource") and not spec.get("dataSourceRef"),
              "Direct PVC must be standalone")
    return dict(name=name, uid=uid(pvc), pv=spec["volumeName"], pvUid=uid(pv),
                dvUid=uid(dv) if dv else None, dvGeneration=dv["metadata"]["generation"] if dv else None,
                handle=csi["volumeHandle"], mode=mode, size=size)


def inventory(profile, *, reversed_map=False):
    ns, name = profile["namespace"], profile["vm"]
    check(k8s_subdomain(ns) and k8s_subdomain(name) and re.fullmatch(
        r"[a-zA-Z0-9._:/-]+(?::[a-zA-Z0-9_.-]+|@sha256:[0-9a-f]{64})", profile["image"])
        and not profile["image"].endswith(":latest"), "Use valid names and a versioned, trusted image")
    namespace = kubectl("get", "namespace", ns, "-o", "json")
    check(namespace["metadata"].get("labels", {}).get("k8ator.example/vm-exclusive") == "true",
          "Dedicated VM namespace required")
    def listing(resource):
        return kubectl("-n", ns, "get", resource, "-o", "json")["items"]
    resources = ["pods"] + [kind+"."+group for group, kinds in RESOURCES for kind in kinds]
    check(not listing(",".join(resources)), "Another consumer, VM operation or storage operation is present")
    vms = listing("virtualmachines.kubevirt.io")
    check(len(vms) == 1 and vms[0]["metadata"]["name"] == name, "Expected one exclusive VM")
    vm = vms[0]
    after, pairs = mapping(vm, profile["targets"])
    claims = {x["metadata"]["name"]: x for x in listing("pvc")}
    dvs = {x["metadata"]["name"]: x for x in listing("datavolumes.cdi.kubevirt.io")}
    check(len(claims) == 2 * len(pairs) and len(dvs) == 2 * sum(p[0] == "dataVolume" for p in pairs),
          "Unexpected claims or importers in the namespace")
    disks, handles, pvs = [], set(), set()
    for kind, src, dst in pairs:
        sides = []
        for claim in (src, dst):
            pvc = claims[claim]
            pv = kubectl("get", "pv", pvc["spec"]["volumeName"], "-o", "json")
            item = pin(pvc, pv, dvs[claim] if kind == "dataVolume" else None, (claim == src if reversed_map else claim == dst),
                       driver=profile.get("driver"))
            check(item["handle"] not in handles and item["pv"] not in pvs, "Shared backing volume")
            handles.add(item["handle"])
            pvs.add(item["pv"])
            sides.append(item)
        check(all(sides[0][k] == sides[1][k] for k in ("size", "mode")), "Volume geometry differs")
        disks.append(sides)
    attached = kubectl("get", "volumeattachments.storage.k8s.io", "-o", "json")["items"]
    check(not any(x["spec"]["source"].get("persistentVolumeName") in pvs for x in attached),
          "Wait for all guest disks to detach before continuing")
    return dict(namespaceUid=uid(namespace), vmUid=uid(vm), before=vm["spec"], after=after,
                disks=disks), vm["metadata"]["resourceVersion"]


def worker_name(state):
    return "k8ator-disk-" + state["run"]


def policies(state):
    plan = state["plan"]
    ns = json.dumps(state["profile"]["namespace"])
    operator = "request.userInfo.username == " + json.dumps(state["operator"])
    local = f"request.namespace == {ns}"
    pvs = json.dumps([item["pv"] for pair in plan["disks"] for item in pair])
    same = "k8ator-vm-" + hashlib.sha256(plan["namespaceUid"].encode()).hexdigest()[:20]
    rules = [
        ("disk", [("", ["persistentvolumeclaims"]), ("cdi.kubevirt.io", ["datavolumes"]), *RESOURCES],
         local, "false"),
        ("pv", [("", ["persistentvolumes"])], "request.name in " + pvs, "false"),
        ("vm", [("kubevirt.io", ["virtualmachines"])], local,
         f"request.operation == 'UPDATE' && {operator} && dyn(object).spec.runStrategy == 'Halted'"),
        ("pod", [("", ["pods"])], local,
         f"{operator} && object.metadata.name == {json.dumps(worker_name(state))}"),
    ]
    docs = []
    for key, groups, match, allow in rules:
        name = same + "-" + key
        ops = ["CREATE", "UPDATE"] if key == "pod" else ["CREATE", "UPDATE", "DELETE"]
        constraints = dict(matchPolicy="Equivalent", resourceRules=[
            dict(apiGroups=[group], apiVersions=["*"], operations=ops, resources=kinds)
            for group, kinds in groups])
        docs.append(dict(apiVersion=handoff_guard.API, kind="ValidatingAdmissionPolicy",
                         metadata=dict(name=name), spec=dict(failurePolicy="Fail", matchConstraints=constraints,
                         matchConditions=[dict(name="vm-hold", expression=match)],
                         validations=[dict(expression=allow, message="K8ator offline VM disk hold")])))
        docs.append(dict(apiVersion=handoff_guard.API, kind="ValidatingAdmissionPolicyBinding",
                         metadata=dict(name=name), spec=dict(policyName=name, validationActions=["Deny"])))
    return guard_probe.instrument(docs, state["profile"]["namespace"])


def prove(docs, probe, *, held=True):
    for item in docs:
        if item["kind"] != "ValidatingAdmissionPolicy":
            continue
        name = item["metadata"]["name"]
        probe["metadata"]["annotations"] = {guard_probe.ANNOTATION: name}
        expected = f"ValidatingAdmissionPolicy '{name}' with binding '{name}' denied request: k8ator-enforced-{name}"
        for _ in range(50):
            result = subprocess.run(["kubectl", "replace", "--dry-run=server", "-f", "-"],
                                    input=json.dumps(probe), capture_output=True, text=True, timeout=20)
            if result.returncode:
                check(expected in result.stderr, "Unexpected admission response: " + result.stderr[:300])
            if bool(result.returncode) == held:
                break
            time.sleep(.25)
        else:
            raise TimeoutError("API server has not observed the VM admission change for " + name)


def pod(state, pair, write):
    a, b = pair
    mode = a["mode"]
    args = ["python", "-m", "k8ator.vm_disk", mode, str(a["size"])] + (["--copy"] if write else [])
    container = dict(name="disk", image=state["profile"]["image"], command=args,
                     securityContext=dict(allowPrivilegeEscalation=False, readOnlyRootFilesystem=True,
                                          capabilities=dict(drop=["ALL"])),
                     resources=dict(requests=dict(cpu="100m", memory="64Mi"), limits=dict(memory="256Mi")))
    volumes = []
    for key, side in (("origin", a), ("target", b)):
        ro = key == "origin" or not write
        volumes.append(dict(name=key, persistentVolumeClaim=dict(claimName=side["name"], readOnly=ro)))
        if mode == "Block":
            container.setdefault("volumeDevices", []).append(dict(name=key, devicePath="/dev/"+key))
        else:
            container.setdefault("volumeMounts", []).append(dict(name=key, mountPath="/"+key, readOnly=ro))
    return dict(apiVersion="v1", kind="Pod",
                metadata=dict(name=worker_name(state), namespace=state["profile"]["namespace"]),
                spec=worker_spec(dict(automountServiceAccountToken=False, enableServiceLinks=False, restartPolicy="Never",
                          securityContext=dict(runAsNonRoot=True, runAsUser=107, runAsGroup=107,
                                               seccompProfile=dict(type="RuntimeDefault")),
                          activeDeadlineSeconds=86400, volumes=volumes, containers=[container])))


def raw(path):
    return kubectl("get", "--raw", path)


def operator():
    return kubectl("auth", "whoami", "-o", "json")["status"]["userInfo"]["username"]


def changes(plan, rv):
    return [dict(op="test", path="/metadata/uid", value=plan["vmUid"]),
            dict(op="test", path="/metadata/resourceVersion", value=rv),
            dict(op="test", path="/spec", value=plan["before"]),
            dict(op="replace", path="/spec/template/spec/volumes", value=plan["after"])]


class Session:
    def __init__(self, path, state):
        self.path, self.state = path, state
        self.profile = state["profile"]
        self.ns = self.profile["namespace"]
        self.base = "/api/v1/namespaces/" + self.ns
        self.docs = policies(state)
        self.probe = guard_probe.config_map(self.docs, self.ns)
        self.objects = [(self.base + "/configmaps/" + self.probe["metadata"]["name"], self.probe)]
        self.objects.extend((handoff_guard.BASE + "/" + handoff_guard.RESOURCE_TYPES[item["kind"]]
                             + "/" + item["metadata"]["name"], item) for item in self.docs)
        self.worker = self.base + "/pods/" + worker_name(state)

    def record(self, **fields):
        self.state.update(fields)
        save(self.path, self.state)

    def ensure(self, path, wanted):
        resources = self.state["resources"]
        meta = wanted["metadata"]
        meta["annotations"] = {RUN: self.state["run"]}
        if path not in resources:
            found = kubectl("-n", self.ns, "get", wanted["kind"], meta["name"],
                            "--ignore-not-found", "-o", "json", raw=True)
            obj = json.loads(found) if found.strip() else kubectl("create", "-f", "-", "-o", "json", body=wanted)
            check(obj["metadata"].get("annotations", {}).get(RUN) == self.state["run"], "Foreign VM hold or worker")
            resources[path] = uid(obj)
            self.record()
        current = raw(path)
        check(uid(current) == resources[path], "Replaced VM hold or worker")
        return current

    def remove(self, path, wanted):
        resources = self.state["resources"]
        found = kubectl("-n", self.ns, "get", wanted["kind"], wanted["metadata"]["name"],
                        "--ignore-not-found", "-o", "json", raw=True)
        if found.strip():
            obj = json.loads(found)
            meta = obj["metadata"]
            if path not in resources and meta.get("annotations", {}).get(RUN) != self.state["run"]:
                check(path != self.worker, "Unexpected Pod at the VM worker name")
                return
            check(meta["uid"] == resources.get(path, meta["uid"]) and meta.get("annotations", {}).get(RUN)
                  == self.state["run"], "Refusing to delete a replacement")
            if not meta.get("deletionTimestamp"):
                kubectl("delete", "--raw", path, "-f", "-", body=dict(apiVersion="v1", kind="DeleteOptions",
                        preconditions=dict(uid=meta["uid"])))
            if path == self.worker:
                kubectl("-n", self.ns, "wait", "--for=delete", "pod/" + worker_name(self.state),
                        "--timeout=150s", raw=True)
        resources.pop(path, None)
        self.record()

    def hold(self):
        for path, doc in self.objects:
            self.ensure(path, doc)
        for retry in range(40):
            try:
                handoff_guard.verify_guard(raw, self.docs, {
                    doc["kind"]+"/"+doc["metadata"]["name"]:self.state["resources"][path]
                    for path, doc in self.objects[1:]})
                break
            except QualificationError:
                if retry == 39:
                    raise
                time.sleep(.5)
        prove(self.docs, raw(self.objects[0][0]))

    def fresh(self, switched=False):
        profile = self.profile
        expected = copy.deepcopy(self.state["plan"])
        if switched:
            profile = dict(profile, targets={v:k for k,v in profile["targets"].items()})
            expected["before"]["template"]["spec"]["volumes"], expected["after"] = (
                expected["after"], expected["before"]["template"]["spec"]["volumes"])
            expected["disks"] = [pair[::-1] for pair in expected["disks"]]
        for attempt in range(46):
            try:
                result, rv = inventory(profile, reversed_map=switched)
                break
            except ValueError as exc:
                if not str(exc).startswith("Wait for all guest disks") or attempt == 45:
                    raise
                time.sleep(2)
        check(result == expected, "VM spec, namespace or disk identities changed")
        return rv

    def discard_worker(self):
        self.remove(self.worker, dict(kind="Pod", metadata=dict(name=worker_name(self.state))))

    def execute(self, pair, write):
        self.fresh()
        manifest = pod(self.state, pair, write)
        obj = self.ensure(self.worker, manifest)
        deadline = time.monotonic() + 86500
        while obj["status"].get("phase") != "Succeeded":
            check(obj["status"].get("phase") != "Failed" and time.monotonic() < deadline,
                  "VM disk worker stopped. Inspect " + worker_name(self.state))
            time.sleep(2)
            obj = raw(self.worker)
            check(uid(obj) == self.state["resources"][self.worker], "Replaced VM disk worker")
        result = kubectl("-n", self.ns, "logs", worker_name(self.state))
        check(result["bytes"] > 0 and re.fullmatch("[0-9a-f]{64}", result["sha256"]), "Bad VM disk receipt")
        self.discard_worker()
        return result

    def switch(self):
        state = self.state
        check(state["phase"] in ("planned", "copy", "committing"), "Switch already committed or cancelled")
        self.hold()
        self.discard_worker()
        if state["phase"] == "committing":
            vm = kubectl("-n", self.ns, "get", "vm", self.profile["vm"], "-o", "json")
            if vm["spec"]["template"]["spec"]["volumes"] == state["plan"]["after"]:
                self.fresh(True)
                self.record(phase="switched")
                return
        self.record(phase="copy", receipts=[])
        for pair in state["plan"]["disks"]:
            receipt = self.execute(pair, True)
            check(self.execute(pair, False) == receipt, "Independent disk verification failed")
            state["receipts"].append(receipt)
            self.record()
        self.hold()
        rv = self.fresh()
        self.record(phase="committing")
        kubectl("-n", self.ns, "patch", "virtualmachines.kubevirt.io", self.profile["vm"], "--type=json",
                "-p", json.dumps(changes(state["plan"], rv)), "-o", "json")
        self.fresh(True)
        self.record(phase="switched")

    def finish(self, cancel):
        phase = self.state["phase"]
        pending, done = ("aborting", "aborted") if cancel else ("releasing", "released")
        if phase != pending:
            check(phase in (("planned", "copy") if cancel else ("switched",)), "Review the recorded phase first")
            self.discard_worker()
            if not cancel:
                self.hold()
            self.fresh(not cancel)
            self.record(phase=pending)
        for path, doc in reversed(self.objects[1:]):
            self.remove(path, doc)
        # API admission caches can lag a successful DELETE. Keep the exclusive
        # namespace probe until the same dry-run requests are accepted again.
        path, doc = self.objects[0]
        live = kubectl("-n", self.ns, "get", "configmap", doc["metadata"]["name"],
                       "--ignore-not-found", "-o", "json", raw=True)
        if live.strip():
            probe = json.loads(live)
            if probe["metadata"].get("annotations", {}).get(RUN) == self.state["run"]:
                prove(self.docs, probe, held=False)
        self.remove(path, doc)
        self.record(phase=done)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action", choices=("plan", "switch", "release", "abort"))
    ap.add_argument("folder", type=Path)
    ap.add_argument("--profile", type=Path)
    ap.add_argument("--clean-shutdown", action="store_true")
    ap.add_argument("--overwrite-targets", action="store_true")
    args = ap.parse_args()
    path = args.folder / "vm.json"
    with exclusive(args.folder):
        if args.action == "plan":
            check(not path.exists() and args.profile, "Provide a profile and unused state folder")
            profile = load(args.profile)
            plan, _ = inventory(profile)
            state = dict(operator=operator(), profile=profile, plan=plan, run=secrets.token_hex(16),
                         resources={}, phase="planned")
            save(path, state)
            print(json.dumps(plan["disks"], indent=2))
        else:
            state = load(path)
            check(operator() == state["operator"] and uid(kubectl("get", "namespace",
                  state["profile"]["namespace"], "-o", "json")) == state["plan"]["namespaceUid"],
                  "Operator or namespace changed")
            session = Session(path, state)
            if args.action == "switch":
                check(args.clean_shutdown and args.overwrite_targets,
                      "Confirm clean guest shutdown and overwrite of all selected targets")
                session.switch()
            else:
                session.finish(args.action == "abort")
        print(state["phase"])


if __name__ == "__main__":
    main()
