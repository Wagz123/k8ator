"""Explicit, single-run data access in an authenticated Quickstart operation.

Data access never grants API rights. A separate inventory approval allows
the server to issue a run identity with read-only cluster-wide PV listing.
Never treat a failed probe,
a writable namespace, a volume annotation or a saved journal alone as consent.
"""
import hashlib
import json
import os

from . import discovery, unix_nfs

FILES = "preserve-file-owners"
RAW = "read-write-device-group"


def available(namespace):
    return (os.getenv("K8ATOR_DISCOVERY") == "quickstart"
            and os.getenv("K8ATOR_CONTROLLER") == "scoped"
            and bool(discovery.operation_uid(namespace)))


def request(payload, mode):
    approval = payload.get("volumeAccess")
    if "volumeAccess" not in payload:
        return None
    ns = payload.get("namespace")
    keys = {"mode", "namespaceUid", "runId"}
    if mode == RAW:
        keys.add("group")
    elif payload.get("unixNfs"):
        keys.add("scratchClass")
        if payload.get("unixNfs") in unix_nfs.SHARED_PAIRS:
            keys.add("sharedFilesystem")
    if (not isinstance(approval, dict) or set(approval) != keys or not available(ns)
            or approval["namespaceUid"] != discovery.operation_uid(ns)
            or not approval["runId"] or approval["runId"] != payload.get("runId")
            or approval["mode"] != mode):
        raise ValueError("Review volume access for this Quickstart namespace and run again.")
    if mode == RAW:
        group = approval["group"]
        if type(group) is not int or not 0 < group < 2**31:
            raise ValueError("Enter the positive numeric group of both raw devices.")
    else:
        for pair in payload["members"]:
            if not all(isinstance(pair.get(side+suffix), str) and pair[side+suffix]
                       for side in ("source", "destination") for suffix in ("Uid", "PvUid")):
                raise ValueError("File owner access requires all four live PVC and PV identities.")
        if payload.get("unixNfs"):
            from .cutover_api import k8s_subdomain
            from .unix_nfs import kernel_type
            if "sharedFilesystem" in approval and not kernel_type(approval["sharedFilesystem"]):
                raise ValueError("Confirm the kernel filesystem type of the shared POSIX storage.")
            if not isinstance(approval["scratchClass"], str) or not k8s_subdomain(approval["scratchClass"]):
                raise ValueError("Choose a scratch StorageClass for the transfer records.")
    return approval


def inventory(payload):
    """No automatic switch to an all-PV read on a large or slow plan."""
    if "inventoryApproval" not in payload:
        return False
    ns = payload.get("namespace")
    approval = payload["inventoryApproval"]
    if (not available(ns) or not payload.get("runId") or len(payload.get("members") or []) < 16
            or approval != {"mode": "list-cluster-volumes", "namespaceUid": discovery.operation_uid(ns),
                            "runId": payload["runId"]}):
        raise ValueError("Approve cluster-wide PV inventory for this namespace and 16 or more pairs.")
    return True


def check_stored(plan, config, get_grant, get_binding=None):
    """An elevated retry must use the exact bytes approved for the original Job."""
    ns = plan["namespace"]
    if not any(plan.get(k) for k in ("runFileAccess", "runDeviceAccess", "runVolumeInventory")):
        # A replacement ConfigMap cannot turn an elevated run into a legacy
        # one by stripping the request flags. The digest lives outside the
        # namespace, where a namespace writer cannot replace it.
        if available(ns):
            meta = (get_grant() or {}).get("metadata") or {}
            if (meta.get("annotations") or {}).get("k8ator.example/plan-sha256"):
                raise ValueError("The run access approval was changed.")
        return
    if not available(ns) or plan.get("namespaceUid") != discovery.operation_uid(ns):
        raise ValueError("The original volume access approval does not apply here.")
    raw = (config.get("data") or {}).get("plan.json")
    grant = get_grant() or {}
    meta = grant.get("metadata") or {}
    digest = (meta.get("annotations") or {}).get("k8ator.example/plan-sha256")
    if meta.get("deletionTimestamp") or not meta.get("uid"):
        raise ValueError("The run access grant has expired.")
    if (config.get("immutable") is not True or not isinstance(raw, str)
            or hashlib.sha256(raw.encode()).hexdigest() != digest):
        raise ValueError("The original volume access approval cannot be verified.")
    if plan.get("runVolumeInventory"):
        from .group_cutover import render_bundle
        from .cutover_api import _require_adoption
        binding = get_binding() if get_binding else None
        bm = (binding or {}).get("metadata") or {}
        if not bm.get("uid") or bm.get("deletionTimestamp"):
            raise ValueError("The run inventory binding has expired.")
        # Rejoin the complete rules, generation owner and subject. A grant
        # with the right annotation but a wider scope is not the same grant.
        for obj in render_bundle(plan, saved=True):
            if obj["kind"] in ("ClusterRole", "ClusterRoleBinding"):
                _require_adoption(grant if obj["kind"] == "ClusterRole" else binding, obj)


def control_plan(journal, get):
    """Check a new control action against the same scoped access as admission."""
    from .group_cutover import plan_config_name, run_object_name
    ns, run = journal["namespace"], journal["runId"]
    config = get(f"/api/v1/namespaces/{ns}/configmaps/{plan_config_name(ns, run)}") or {}
    base = "/apis/rbac.authorization.k8s.io/v1/"
    key = run_object_name(ns, run)
    plan = json.loads(config.get("data", {}).get("plan.json") or "{}")
    if (not isinstance(plan, dict) or plan.get("namespace") != ns or plan.get("runId") != run
            or not discovery.matches_operation(plan) or not discovery.matches_operation(journal)
            or any(plan.get(k) != journal.get(k) for k in
                   ("runVolumeInventory", "runFileAccess", "runDeviceAccess"))):
        raise ValueError("The original run access approval has changed.")
    check_stored(plan, config, lambda: get(base + "clusterroles/" + key),
                 lambda: get(base + "clusterrolebindings/" + key))
    return plan


def allowed(plan):
    ns = plan.get("namespace")
    return (plan.get("runFileAccess") is True and plan.get("fileOwners") is True
            and available(ns) and plan.get("namespaceUid") == discovery.operation_uid(ns))


def reader_plan(journal, image, get):
    """Rejoin the terminal receipt to the original immutable plan and role."""
    if not journal.get("runFileAccess"):
        return None
    from .group_cutover import plan_config_name, run_object_name
    ns, run = journal["namespace"], journal["runId"]
    config = get(f"/api/v1/namespaces/{ns}/configmaps/{plan_config_name(ns, run)}")
    grant = get(f"/apis/rbac.authorization.k8s.io/v1/clusterroles/{run_object_name(ns, run)}")
    raw = config.get("data", {}).get("plan.json")
    if not isinstance(raw, str):
        raise ValueError("Cannot confirm the original file access approval.")
    plan = json.loads(raw)
    check_stored(plan, config, lambda: grant, lambda: get(
        "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/" + run_object_name(ns, run)))
    if (plan.get("runId") != run or plan.get("namespace") != ns or plan.get("image") != image
            or not allowed(plan) or not plan.get("members")
            or len(plan["members"]) != len(journal["members"])):
        raise ValueError("The file access approval is for another run.")
    # Mount roles and the metadata contract are part of the approved plan.
    # A verifier must not accept different settings supplied by a stale journal.
    for option in ("unixNfs", "unixModeOnly", "unixPosixAcl", "nativeNfs4Acl", "linkAware"):
        if plan.get(option) != journal.get(option) or type(plan.get(option)) is not type(journal.get(option)):
            raise ValueError("The verification profile differs from the approved run.")
    for m in plan["members"]:
        row = journal["members"].get(m["sourceClaim"]) or {}
        if (row.get("destinationClaim") != m["destinationClaim"]
                or any(not row.get(side+suffix) or row[side+suffix] != m["expected"][side][key]
                       for side in ("source", "destination")
                       for suffix, key in (("Uid", "claimUid"), ("PvUid", "pvUid")))):
            raise ValueError("The selected volumes no longer match the file access approval.")
    return plan


def shared_policy(spec, plan):
    # Bind only the new Pod's environment. A concurrent plan may have approved
    # a different kernel type. Never mutate the dashboard process environment.
    if plan and plan.get("runSharedType"):
        env = spec["containers"][0].setdefault("env", [])
        name = "K8ATOR_SHARED_FILESYSTEMS"
        if not any(row.get("name") == name for row in env):
            env.append(dict(name=name, value=plan["runSharedType"]))


def label_policy(spec, plan):
    shared_policy(spec, plan)
    # Network profiles perform their own filesystem checks. Auto never
    # suppresses an unrecognized attribute or rewrites an SELinux label.
    if plan and plan.get("runFileAccess") and not plan.get("unixNfs"):
        spec["containers"][0].setdefault("env", []).append(
            {"name": "K8ATOR_CHECK_FILE_LABELS", "value": "auto"})
