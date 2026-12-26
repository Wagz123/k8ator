"""Stop and restore one Deployment through its Kubernetes scale subresource."""

import argparse
import json
import os
import fcntl
import subprocess
from pathlib import Path

from .group_cutover import binding_metadata_problems, journal_config_name
from .nfs4_binding import receipt_digest
from .smb_binding import endpoint
from .run_state import save
from .smb_handoff import app_login, check_bindings, kubectl_read
from .smb_streams import require
from .cutover_api import k8s_subdomain


def scale(deployment, namespace, current, desired):
    """Scale only if both the observed replica count and object revision still match."""
    meta = deployment["metadata"]
    subprocess.run(
        [
            "kubectl",
            "-n",
            namespace,
            "scale",
            "deployment/" + meta["name"],
            "--current-replicas=" + str(current),
            "--replicas=" + str(desired),
            "--resource-version=" + meta["resourceVersion"],
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def verified_release(stage, journal):
    """Tie all three handoff readbacks to the same staged SMB tree."""
    from . import replica_handoff
    from .smb_binding import CONTRACT

    from .smb_kubernetes import CONTRACT as KUBERNETES_SMB
    if stage.get("contract") == KUBERNETES_SMB and stage.get("kubernetesBinding",{}).get("contract") == CONTRACT:
        replica_handoff.validate_stage(stage)
        return (stage["kubernetesBinding"]["contract"] == CONTRACT
                and all(journal.get(k) == stage["sha256"]
                        for k in ("frozenReadback", "postBindReadback", "releaseReadback")))
    return False


def reconcile(action, binding, directory, name, *, stage=None, ops=None, approved=None):
    require(k8s_subdomain(name), "Invalid Deployment name")
    ns = binding["namespace"]
    path = f"/apis/apps/v1/namespaces/{ns}/deployments/{name}"
    deployment = kubectl_read(path)
    meta = deployment["metadata"]
    spec = deployment["spec"]
    require(
        not meta.get("deletionTimestamp")
        and any(
            v.get("persistentVolumeClaim", {}).get("claimName") == binding["source"]["claim"]
            for v in spec["template"]["spec"].get("volumes", [])
        ),
        "The named Deployment must use the original claim",
    )
    original = spec["replicas"]
    # Scaling intentionally changes replicas. Pin the rest of the spec separately and save
    # the original count before requesting zero so a retry can restore it.
    capture = {
        "binding": receipt_digest(binding),
        "uid": meta["uid"],
        "name": name,
        "template": receipt_digest({k: v for k, v in spec.items() if k != "replicas"}),
    }
    ledger = directory / "workload.json"
    if action == "stop" and approved is not None:
        shape = dict(spec)
        if ledger.exists():
            shape["replicas"] = json.loads(ledger.read_bytes())["replicas"]
        require(approved == dict(uid=meta["uid"], shape=receipt_digest(shape)),
                "The SMB application changed before the stop")
    if action == "stop" and not ledger.exists():
        check_bindings(kubectl_read, binding)
        require(original > 0, "Capture the Deployment replica count before stopping it")
        save(ledger, {**capture, "replicas": original, "phase": "stopping"})
    state = json.loads(ledger.read_bytes())
    require(
        all(state.get(k) == v for k, v in capture.items()),
        "The saved Deployment, application template or SMB binding changed",
    )
    count = state["replicas"]
    if action == "stop":
        require(
            state["phase"] in ("stopping", "stopped") and original in (0, count),
            "Deployment replica count or prior stop intent changed",
        )
        if original:
            scale(deployment, ns, count, 0)
        save(ledger, {**state, "phase": "stopped"})
        return {"phase": "stopped", "deploymentUid": meta["uid"], "previousReplicas": count}
    require(
        stage and stage["kubernetesBinding"] == binding and ops != ns and k8s_subdomain(ops),
        "Choose the trusted executor namespace and verified stage",
    )
    journal = json.loads(
        kubectl_read(f"/api/v1/namespaces/{ops}/configmaps/" + journal_config_name(ns, binding["runId"]))[
            "data"
        ]["journal"]
    )
    require(
        journal.get("fidelity") == "smb-clone"
        and journal.get("phase") == "complete"
        and journal.get("nativeStage") == receipt_digest(stage)
        and verified_release(stage, journal)
        and journal.get("reopenAuthorized") is True
        and journal["restartAudit"]["ok"] is True,
        "Application start requires the completed SMB release and fresh readback",
    )
    # The replacement reuses the source claim name. Verify its new UID against the restart
    # audit and the live destination PV before restoring replicas.
    dst = binding["destination"]
    claim = binding["source"]["claim"]
    uid = journal["restartAudit"]["rebuiltUid"]
    pvc = kubectl_read(f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{claim}")
    pv = kubectl_read("/api/v1/persistentvolumes/" + dst["pv"])
    require(
        uid == pvc["metadata"]["uid"] == pv["spec"]["claimRef"]["uid"]
        and pv["metadata"]["uid"] == dst["pvUid"]
        and pvc["spec"]["volumeName"] == dst["pv"]
        and endpoint(pv) == dst["endpoint"]
        and pvc["status"]["phase"] == pv["status"]["phase"] == "Bound"
        and not any(v["metadata"].get("deletionTimestamp") for v in (pv, pvc)),
        "The verified replacement binding changed",
    )
    member = journal["members"][claim]
    problems = binding_metadata_problems(member, pvc, pv, binding["runId"])
    require(not problems, ", ".join(problems))
    app_login(kubectl_read, dst)
    require(
        (state["phase"] == "stopped" and original == 0)
        or (state["phase"] in ("starting", "started") and original in (0, count)),
        "Workload was scaled outside this handoff",
    )
    if original == 0:
        save(ledger, {**state, "phase": "starting"})
        scale(deployment, ns, 0, count)
    subprocess.run(
        ["kubectl", "-n", ns, "rollout", "status", "deployment/" + name, "--timeout=180s"],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    final = kubectl_read(path)
    require(
        final["metadata"]["uid"] == meta["uid"]
        and final["spec"]["replicas"] == final["status"].get("availableReplicas") == count,
        "Deployment did not restore the captured replica count",
    )
    save(ledger, {**state, "phase": "started"})
    return {"phase": "started", "deploymentUid": meta["uid"], "rebuiltUid": uid, "readyReplicas": count}


def main():
    from .block_cutover import in_cluster_execution
    require(in_cluster_execution(), "Run this operation in a Kubernetes coordinator Pod")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("stop", "start"))
    p.add_argument("--deployment", required=True)
    p.add_argument("--binding", required=True, type=Path)
    p.add_argument("--state-dir", required=True, type=Path)
    p.add_argument("--stage", type=Path)
    p.add_argument("--executor-namespace")
    a = p.parse_args()
    os.umask(0o077)
    a.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (a.state_dir / "workload.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print(
            json.dumps(
                reconcile(
                    a.action,
                    json.loads(a.binding.read_bytes()),
                    a.state_dir,
                    a.deployment,
                    stage=json.loads(a.stage.read_bytes()) if a.stage else None,
                    ops=a.executor_namespace,
                )
            )
        )


if __name__ == "__main__":
    main()
