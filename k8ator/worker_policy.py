"""Portable worker admission checks. Only installer configuration selects worker accounts."""

import json
import os
import re
import uuid
from urllib.parse import quote

from . import mount_gate
from .fidelity import file_access, file_owner_enabled


def configure_nonroot(spec):
    """The tokenless block worker and read-only qualification probes use no capabilities."""
    account = os.environ.get("K8ATOR_PROBE_WORKER_ACCOUNT", "")
    if account:
        _dedicated(spec, account)
    return spec


def configure_device(namespace, spec):
    """An explicit install policy for raw devices exposed as UID 0, mode 0600."""
    approved = os.getenv("K8ATOR_RAW_DEVICE_OWNER_NAMESPACES", "").split(",")
    if not namespace or namespace not in approved:
        return configure_nonroot(spec)
    # Never infer authorization from a permission error, a claim, or a request.
    container, = spec["containers"]
    policy = container["securityContext"]
    if (not container.get("volumeDevices") or spec.get("initContainers")
            or any(not v.get("persistentVolumeClaim") and not v.get("downwardAPI") for v in spec["volumes"])
            or policy.get("allowPrivilegeEscalation") is not False or policy.get("privileged")
            or policy.get("capabilities") != {"drop": ["ALL"]} or policy.get("readOnlyRootFilesystem") is not True
            or spec["securityContext"].get("seccompProfile") != {"type": "RuntimeDefault"}):
        raise ValueError("The device owner requires an isolated raw block worker")
    _dedicated(spec, "k8ator-device-owner")
    spec["securityContext"].update(runAsNonRoot=False, runAsUser=0, runAsGroup=65532)
    policy.update(runAsNonRoot=False, runAsUser=0, runAsGroup=65532)
    return spec


def _dedicated(spec, account):
    if (not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", account)
            or account == "default" or spec.get("automountServiceAccountToken") is not False):
        raise ValueError("Volume workers require a dedicated account without a mounted API token")
    spec["serviceAccountName"] = account


def configure_files(spec):
    account = os.environ.get("K8ATOR_FILE_WORKER_ACCOUNT", "")
    verify = os.environ.get("K8ATOR_VERIFY_VOLUME_LABELS") == "1"
    if not account and not verify:
        return
    _dedicated(spec, account)
    if verify:
        spec["containers"][0].setdefault("env", []).append({"name": "K8ATOR_CHECK_FILE_LABELS", "value": "1"})


def configure_reader(namespace, job, *, startup=False, plan=None):
    if file_owner_enabled(namespace) or plan and plan.get("runFileAccess"):
        from .run_access import label_policy
        spec = job["spec"]["template"]["spec"]
        spec["containers"][0]["securityContext"] = file_access(writing=False)
        configure_files(spec)
        label_policy(spec, plan)
    if os.environ.get("K8ATOR_POD_PREFLIGHT") == "1":
        from .fs_recovery import enable_reader_retry
        mount_gate.arm(job["spec"]["template"])
        enable_reader_retry(job, job["metadata"]["labels"]["k8ator.example/fresh-read"], startup=startup)


def release_reader(kube, token, namespace, job, job_uid, pod):
    """A Job controller creates this pod. Review the actual admission before it mounts."""
    template = job["spec"]["template"]
    if not any(g.get("name") == mount_gate.GATE for g in template["spec"].get("schedulingGates", [])):
        return
    meta = (pod or {}).get("metadata") or {}
    try:
        if not meta.get("uid") or not meta.get("name"):
            raise mount_gate.MountGateRefusal(["No verifier pod was admitted. Check Job events and worker permissions."])
        expected = {"metadata": {"name": meta["name"]}, "spec": template["spec"]}
        mount_gate.review_and_release(mount_gate.GateClient(kube, token), namespace, expected, meta["uid"])
    except mount_gate.MountGateRefusal:
        # A gated Job has no completion TTL until it runs. Remove only this attempt.
        path = f"/apis/batch/v1/namespaces/{quote(namespace)}/jobs/{quote(job['metadata']['name'])}"
        kube("DELETE", path, {"preconditions": {"uid": job_uid}, "propagationPolicy": "Background"}, token)
        raise


def _check_pod(kube, token, namespace, pod, purpose, *, optional=False):
    # Disposable name so a concurrent retry cannot collide with the real pod.
    pod["metadata"]["name"] = "k8ator-check-" + uuid.uuid4().hex
    path = "/api/v1/namespaces/" + quote(namespace, safe="") + "/pods?dryRun=All"
    answer = kube("POST", path, pod, token)
    if not isinstance(answer, dict) or not answer.get("spec") or answer.get("code"):
        code = answer.get("code") if isinstance(answer, dict) else None
        # A policy rejection can be specific to downwardAPI. A timeout,
        # failed authentication, or an unsafe mutation is never a fallback.
        if optional and code in (403, 422):
            return False
        raise ValueError(f"Cluster admission refused the {purpose} pod in {namespace} (HTTP {code or 'unknown'}). "
                         "Check the worker account, allowed user IDs, capabilities and namespace policy before retrying.")
    reasons = mount_gate.admission_mount_reasons(pod, answer)
    if reasons:
        raise ValueError(f"Unsafe admission for the {purpose} pod in {namespace}: " + "; ".join(reasons))
    return True


def _check_copy(kube, token, plan, member):
    """Try the permit only on POSIX workers. Never change process-wide settings."""
    from .group_cutover import helper_pod
    ns, run = plan["namespace"], plan["runId"]
    mode = os.getenv("K8ATOR_FILE_STARTUP_RECOVERY")
    posix = plan["fidelity"] == "posix" and member.get("volumeMode", "Filesystem") == "Filesystem"
    if posix and mode in {"1", "auto"}:
        candidate = helper_pod(ns, run, member, plan, "preflight", startup_recovery=True)
        if _check_pod(kube, token, ns, candidate, "copy with startup recovery", optional=mode == "auto"):
            return True
    ordinary = helper_pod(ns, run, member, plan, "preflight", startup_recovery=False)
    _check_pod(kube, token, ns, ordinary, "copy")
    return False


def select_startup_recovery(engine, stage):
    """Check as the actual Pod creator and pin the decision before any writer stops."""
    from .block_cutover import ApiStatusError, CutoverError
    plan, record = engine.plan, engine.journal
    if plan.get("fidelity") != "posix" or os.getenv("K8ATOR_FILE_STARTUP_RECOVERY") not in {"auto", "1"}:
        return
    if record.get("fileStartupStage") == stage:
        if not isinstance(record.get("filesystemStartupRecovery"), bool):
            raise CutoverError(["Missing saved filesystem startup policy"])
        return
    member = next((m for m in plan["members"] if m.get("volumeMode", "Filesystem") == "Filesystem"), None)
    if not member:
        return

    def dry_run(method, path, pod, token):
        try:
            return engine.api.create(path, pod)
        except ApiStatusError as error:
            return {"code": error.http_code}

    try:
        enabled = _check_copy(dry_run, None, plan, member)
    except ValueError as error:
        raise CutoverError([str(error)]) from error
    engine.journal = engine.save_journal(dict(record, filesystemStartupRecovery=enabled, fileStartupStage=stage))
    print(json.dumps({"filesystemStartupRecovery": enabled, "stage": stage}), flush=True)


def restart_groups(plan, pods):
    sources = {m["sourceClaim"] for m in plan["members"]}
    groups = {}
    for pod in pods:
        if pod.get("kind", "Pod") != "Pod" or (pod.get("status") or {}).get("phase") in ("Failed", "Succeeded"):
            continue
        spec = pod.get("spec") or {}
        security = spec.get("securityContext") or {}
        group = security.get("fsGroup")
        for volume in spec.get("volumes") or []:
            name = (volume.get("persistentVolumeClaim") or {}).get("claimName")
            if name not in sources or group is None:
                continue
            if security.get("fsGroupChangePolicy") != "OnRootMismatch":
                raise ValueError(f"{name}: restarting this app can change file permissions. Set "
                                 "fsGroupChangePolicy to OnRootMismatch in the app pod template, "
                                 "roll it out and check the source permissions before migrating.")
            if groups.setdefault(name, group) != group:
                raise ValueError(f"{name}: apps use different filesystem groups")
    return groups


def pin_restart_groups(plan, kube, token):
    if not plan.get("fileOwners") or (not plan.get("runFileAccess") and os.environ.get("K8ATOR_VERIFY_VOLUME_LABELS") != "1"):
        return
    ns = quote(plan["namespace"], safe="")
    pods = kube("GET", f"/api/v1/namespaces/{ns}/pods", None, token)
    if (not isinstance(pods, dict) or not isinstance(pods.get("items"), list)
            or (pods.get("metadata") or {}).get("continue")):
        raise ValueError("Cannot check the application's filesystem groups")
    plan["restartGroups"] = restart_groups(plan, pods["items"])


# Dry-run admission can catch a denied security context while the application is still
# available. It cannot predict scheduler placement or prove that a CSI mount will work.
def check_admission(rendered, kube, token):
    """Check each worker shape before stopping writers. The real mount gate still applies."""
    if os.environ.get("K8ATOR_POD_PREFLIGHT") != "1":
        return
    from .fresh_read import verifier_job

    config = next(o for o in rendered if o["kind"] == "ConfigMap" and "plan.json" in o["data"])
    plan = json.loads(config["data"]["plan.json"])
    ns, run = plan["namespace"], plan["runId"]
    if plan.get("fileOwners") and plan.get("linkAware") and os.environ.get("K8ATOR_VERIFY_VOLUME_LABELS") == "1":
        raise ValueError("Link-aware copying is not qualified with managed SELinux labels")
    seen = set()
    files = []
    for member in plan["members"]:
        mode = member.get("volumeMode") or "Filesystem"
        if mode == "Filesystem":
            files.append(member["sourceClaim"])
        if mode in seen:
            continue
        seen.add(mode)
        # Real device lengths come from live, UID-bound probes after admission.
        # The dry-run never schedules and only needs the worker's security shape.
        example = dict(member, bytes=0) if mode == "Block" else member
        if mode != "Block":
            _check_copy(kube, token, plan, example)
            continue
        from . import raw_policy
        from .block_ready import reader
        from .group_cutover import helper_pod
        enabled = os.getenv(raw_policy.MODE) in ("1", "auto")
        optional = enabled and os.getenv(raw_policy.MODE) == "auto"
        copy = helper_pod(ns, run, example, plan, "preflight", raw_recovery=enabled)
        if not _check_pod(kube, token, ns, copy, "raw copy", optional=optional):
            enabled = False
            _check_copy(kube, token, plan, example)
        check = reader(plan, member["sourceClaim"], 4096, 4096, 512, 180, raw_recovery=enabled)
        _check_pod(kube, token, ns, check, "post-handoff block reader")
        if os.getenv(raw_policy.MODE) in ("auto", "0"):
            raw_policy.configure(next(o for o in rendered if o["kind"] == "Job"), enabled)
    if files:
        job = verifier_job(ns, run, 1, files, plan["image"])
        if plan.get("unixNfs"):
            job["spec"]["template"]["spec"]["containers"][0]["command"].extend(["--unix-nfs", plan["unixNfs"]])
            if plan.get("unixPosixAcl"):
                job["spec"]["template"]["spec"]["containers"][0]["command"].append("--unix-posix-acl")
            if plan.get("nativeNfs4Acl"):
                job["spec"]["template"]["spec"]["containers"][0]["command"].append("--native-nfs4-acl")
        if plan.get("linkAware"):
            job["spec"]["template"]["spec"]["containers"][0]["command"].append("--link-aware")
        configure_reader(ns, job, plan=plan)
        template = job["spec"]["template"]
        pod = dict(apiVersion="v1", kind="Pod", metadata={"namespace":ns}, spec=template["spec"])
        _check_pod(kube, token, ns, pod, "independent reader")
