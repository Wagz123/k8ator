"""Kubernetes-only protection for static SMB claims. No server ACL or session control."""
import json
import os
import subprocess
import time

from . import handoff_guard, guard_probe
from .nfs4_binding import receipt_digest
from .smb_streams import require

CONTRACT = "k8ator.kubernetes-smb.v1"
SIDES = ("source", "destination")


def require_data_pod():
    # Data workers deliberately do not mount a ServiceAccount token. This is
    # a launch check, not authorization. Bindings and receipts are still required.
    require(os.getenv("KUBERNETES_SERVICE_HOST") and os.getenv("KUBERNETES_SERVICE_PORT")
            and not os.getenv("KUBECONFIG"), "Run SMB data operations in a Kubernetes Pod")


def enabled(site):
    require(site.get("kubernetesOnly") is True, "Only Kubernetes-managed SMB is supported")
    require(site["kubernetesOnly"] is True and not {"control", "status", "nativeAccess"}.intersection(site)
            and not any("cluster" in server for server in site["servers"].values()),
            "Choose exactly one SMB protection policy")
    return True


def pins(binding):
    # Pin Kubernetes identities, never invent a storage fence or server generation.
    return {s: dict(id=binding[s]["pvUid"], generation=receipt_digest(binding[s])) for s in SIDES}


def paths(binding):
    return ["//" + binding[s]["endpoint"]["host"].lower() + "/" +
            binding[s]["endpoint"]["share"].lower() for s in SIDES]


def check_inventory(binding, read, *, stopped):
    """Reject extra CSI mappings even across tenant namespaces. Never log Pod specs."""
    targets = paths(binding)
    handles = {binding[s]["endpoint"]["handle"] for s in SIDES}
    volumes = {binding[s]["pv"]: binding[s]["pvUid"] for s in SIDES}

    def alias(csi):
        if not csi:
            return False
        unc = csi.get("volumeAttributes", {}).get("source", "").replace("\\", "/").lower()
        return csi.get("volumeHandle") in handles or any(unc == t or unc.startswith(t + "/") for t in targets)

    def objects(kind):
        result = read("/api/v1/" + kind)
        require(not result.get("metadata", {}).get("continue"), "Incomplete cluster writer inventory")
        return result["items"]

    seen = set()
    for pv in objects("persistentvolumes"):
        name = pv["metadata"]["name"]
        if name in volumes:
            require(pv["metadata"]["uid"] == volumes[name] and not pv["metadata"].get("deletionTimestamp"),
                    "Selected SMB volume changed")
            seen.add(name)
        else:
            require(not alias(pv["spec"].get("csi")), "Another PV maps this SMB share")
    require(seen == set(volumes), "SMB volumes missing from inventory")
    nodes = set()
    for pod in objects("pods"):
        if pod.get("status", {}).get("phase") in ("Succeeded", "Failed"):
            continue
        for v in pod["spec"].get("volumes", []):
            # Inline CSI volumes can name the share directly from another namespace. Only
            # the PVC name lookup below is scoped to the selected tenant.
            require(not alias(v.get("csi")), "Direct SMB CSI mount in the cluster")
            if pod["metadata"]["namespace"] != binding["namespace"]:
                continue
            claim = v.get("persistentVolumeClaim", {}).get("claimName")
            require(claim != binding["destination"]["claim"], "Another Pod uses the destination")
            if claim == binding["source"]["claim"]:
                require(not stopped, "Source Pod still present")
                node = pod["spec"].get("nodeName")
                if node:
                    nodes.add(node)
    return ready_nodes(nodes, read)


def ready_nodes(nodes, read):
    result = {}
    for name in nodes:
        node = read("/api/v1/nodes/" + name)
        require(not node["metadata"].get("deletionTimestamp") and any(
            c["type"] == "Ready" and c["status"] == "True" for c in node["status"]["conditions"]),
            "Cannot establish that the previous writer stopped on an unavailable node")
        result[name] = node["metadata"]["uid"]
    return result


def guards(binding, namespace, account, *, seed=False):
    """Extend the normal rebind guards to cover direct CSI paths and duplicate mappings."""
    policies = handoff_guard.pair_policies(binding, namespace, account)
    names = [binding[s]["pv"] for s in SIDES]
    handles = [binding[s]["endpoint"]["handle"] for s in SIDES]
    # CEL compares canonical UNC roots and subpaths. Detect aliases even across CSI drivers.
    def source(expr):
        raw = expr + ".volumeAttributes['source']"
        path = raw + r".replace('\\', '/').lowerAscii()"
        matches = " || ".join(f"({path} == {json.dumps(p)} || {path}.startsWith({json.dumps(p + '/')}))"
                              for p in paths(binding))
        return f"(has({expr}.volumeAttributes) && 'source' in {expr}.volumeAttributes && ({matches}))"

    for item in policies:
        spec = item["spec"]
        if seed:
            name = item["metadata"]["name"]
            item["metadata"]["name"] = name.replace("-hold-", "-seed-")
            if "policyName" in spec:
                spec["policyName"] = item["metadata"]["name"]
        if item["kind"] != "ValidatingAdmissionPolicy":
            continue
        condition = spec["matchConditions"][0]
        if item["metadata"]["name"].endswith("-pod"):
            claims = [binding["destination"]["claim"]] if seed else [binding[s]["claim"] for s in SIDES]
            ref = f"(request.namespace == {json.dumps(binding['namespace'])} && has(v.persistentVolumeClaim) && v.persistentVolumeClaim.claimName in {json.dumps(claims)})"
            inline = f"(has(v.csi) && {source('v.csi')})"
            condition["expression"] = f"has(object.spec.volumes) && object.spec.volumes.exists(v, {ref} || {inline})"
            spec["validations"][0]["expression"] = "false"
        elif item["metadata"]["name"].endswith("-pv"):
            csi = "object.spec.csi"
            alias = (f"object != null && !(object.metadata.name in {json.dumps(names)}) && has({csi}) && "
                     f"({csi}.volumeHandle in {json.dumps(handles)} || {source(csi)})")
            condition["expression"] = f"({condition['expression']}) || ({alias})"
            # The enforcement probe also matches a ConfigMap, which has no spec.
            validation = alias.replace("object.spec", "dyn(object).spec")
            spec["validations"][0]["expression"] = f"({spec['validations'][0]['expression']}) && !({validation})"
    return guard_probe.instrument(policies, namespace)


def check_hold(runner, read, *, seed=False):
    docs = guards(runner.binding, runner.ops, runner.p["account"], seed=seed)
    expected = {obj["kind"] + "/" + obj["metadata"]["name"]:
                runner.resources[obj["kind"] + "//" + obj["metadata"]["name"]] for obj in docs}
    return handoff_guard.verify_guard(read, docs, expected)


def install(runner, read, *, seed):
    """Install the guards and prove that each policy denies its own dry-run probe."""
    docs = guards(runner.binding, runner.ops, runner.p["account"], seed=seed)
    probe = guard_probe.config_map(docs, runner.ops)
    runner.create(probe)
    for obj in docs:
        runner.create(obj)
    deadline = time.monotonic() + 45
    while True:
        try:
            check_hold(runner, read, seed=seed)
            break
        except ValueError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.5)
    name = probe["metadata"]["name"]
    obj = runner.read("ConfigMap/" + runner.ops + "/" + name)
    for policy in docs[::2]:
        tag = policy["metadata"]["name"]
        obj["metadata"].setdefault("annotations", {})[guard_probe.ANNOTATION] = tag
        # A generic denial could come from RBAC or another policy. Wait for the expected
        # policy, binding and message together.
        expected = f"ValidatingAdmissionPolicy '{tag}' with binding '{tag}' denied request: k8ator-enforced-{tag}"
        while True:
            out = subprocess.run(["kubectl", "replace", "--raw",
                                  f"/api/v1/namespaces/{runner.ops}/configmaps/{name}?dryRun=All", "-f", "-"],
                                 input=json.dumps(obj), capture_output=True, text=True, timeout=15)
            if out.returncode and expected in out.stderr:
                break
            require(not out.returncode and time.monotonic() < deadline, "SMB admission hold not enforced")
            time.sleep(.5)
    return check_hold(runner, read, seed=seed)


def remove_seed(runner, read):
    check_hold(runner, read, seed=True)
    for obj in reversed(guards(runner.binding, runner.ops, runner.p["account"], seed=True)):
        runner.drop(obj["kind"] + "//" + obj["metadata"]["name"])
