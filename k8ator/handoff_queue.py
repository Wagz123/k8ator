"""Explicit approvals for private executors. Only a phase request crosses into the operator process."""
import json
import os
import re
import time

from . import remote_block, smb_binding
from .cutover_api import k8s_subdomain

NAME = "k8ator-handoff-queue"
PROFILES = {
    smb_binding.CONTRACT: "Portable SMB",
    remote_block.CONTRACT: "Two-node raw block",
    remote_block.FILE_CONTRACT: "Two-node filesystem",
}
STEPS = ("stage", "switch", "release")
FIELDS = {"namespace", "runId", "source", "destination", "sourceUid", "destinationUid", "profile",
          "executor", "step", "status", "updated", "deployment"}


PORTABLE = "Portable SMB"
COUNTS = ("outOfServiceRecoveries", "workersReplaced", "reconnects", "verifiedPrefixBytes", "filesReused", "entriesRemoved", "entriesReplaced", "bytes", "files", "directories", "streams", "directoriesWithAuditInheritance",
          "directoriesWithoutFileInheritance", "directoriesWithoutFolderInheritance")
ISSUES = ("expired", "setup", "workload", "freeze", "copy", "audit", "nonempty", "identity", "metadata",
          "seal", "readback", "switch", "release", "restart", "interrupted", "group", "cluster", "worker")


def visible_row(row):
    if row.get("profile") != PORTABLE:
        return set(row) == FIELDS and row["profile"] in (PROFILES[remote_block.CONTRACT], PROFILES[remote_block.FILE_CONTRACT])
    return (FIELDS | {"summary", "issue"} <= set(row) <= FIELDS | {"summary", "issue", "automatic", "twoStage", "notBefore", "canCoordinate", "group", "kubernetesOnly"}
            and row.get("kubernetesOnly") is True and row.get("automatic") is True
            and ("canCoordinate" not in row or row["canCoordinate"] is True and row.get("automatic") is True)
            and ("group" not in row or row.get("canCoordinate") is True and isinstance(row["group"], str)
                 and bool(re.fullmatch(r"[0-9a-f]{64}", row["group"])))
            and ("twoStage" not in row or row["twoStage"] is True and row.get("automatic") is True)
            and ("notBefore" not in row or isinstance(row["notBefore"], str) and len(row["notBefore"]) <= 50)
            and type(row.get("automatic", False)) is bool and row["issue"] in ("", *ISSUES)
            and isinstance(row["summary"], dict) and set(row["summary"]) <= set(COUNTS)
            and all(type(v) is int and v >= 0 for v in row["summary"].values()))


def smb_two_stage(profile):
    """Only site-managed routes have an independent seed readback."""
    return (profile.get("automatic") is True and profile.get("twoStage") is True
            and profile.get("kubernetesOnly") is True)


def approval(profile):
    b = profile["binding"]
    if b.get("contract") not in PROFILES or {"nativeAccess","control","status","operatorConfig","targetVolume","emptyPolicy"} & profile.keys():
        raise ValueError("Only Kubernetes-managed handoffs are supported")
    if b["contract"] == smb_binding.CONTRACT and not (
        all(profile.get(key) is True for key in ("portable","automatic","kubernetesOnly")) and profile.get("siteDigest")
    ):
        raise ValueError("SMB requires a Kubernetes-only approved pair")
    result = dict(namespace=b["namespace"], runId=b["runId"], executor=profile["executor"],
                  profile=PROFILES[b["contract"]], step="stage", status="Ready", deployment=profile.get("deployment", ""))
    if (not k8s_subdomain(result["executor"]) or result["namespace"] == result["executor"]
            or not k8s_subdomain(result["namespace"]) or not k8s_subdomain(result["runId"]) or len(result["runId"])>40):
        raise ValueError("Use a separate trusted executor namespace and a named run")
    if profile.get("portable") is True:
        if b["contract"] != smb_binding.CONTRACT or not k8s_subdomain(result["deployment"]):
            raise ValueError("Portable SMB requires an approved Deployment and claim pair")
        result.update(profile=PORTABLE, summary={}, issue="")
        if profile.get("automatic") is True:
            result["automatic"] = True
            result.update(kubernetesOnly=True, canCoordinate=True)
            if smb_two_stage(profile):
                result["twoStage"] = True
    for side in ("source", "destination"):
        result[side] = b[side]["claim"]
        result[side+"Uid"] = b[side]["claimUid"]
    return result


def request(row, step, when=None, *, now=None, group=None):
    """Only one approved transition. The executor repeats this validation locally."""
    if not row or row["status"] != "Ready":
        raise ValueError("Refresh the approved storage phase before continuing")
    portable = row["profile"] == PORTABLE
    seeding = step == "seed" and portable and row.get("twoStage") is True and row["step"] == "stage"
    if not seeding and (step != row["step"] or
            step not in STEPS and not (portable and step == "final" and row.get("twoStage") is True)):
        raise ValueError("The approved phase changed or is no longer available. Refresh the queue.")
    result = dict(row, step=step, status="Queued")
    if group is not None:
        if (row.get("canCoordinate") is not True or when is not None
                or not isinstance(group, str) or not re.fullmatch(r"[a-f0-9]{64}", group)
                or ("group" in row and row["group"] != group)
                or ("group" not in row and step not in ("stage", "final"))):
            raise ValueError("Start a coordinated stop with all approved applications, without a schedule")
        result["group"] = group
    if when is not None:
        if not portable or step not in ("stage", "seed", "final"):
            raise ValueError("Schedule only a portable SMB application stop")
        from .schedule import group_time
        result["notBefore"] = group_time(when, now)
    return result


# The browser chooses a phase of an existing handoff. Keep executable commands, credentials
# and worker configuration on the executor side of the queue.
def enqueue(kube, token, body):
    ns = body.get("namespace")
    if os.getenv("K8ATOR_HANDOFF_QUEUE") != "enabled":
        raise ValueError("Private executor requests are disabled in this installation")
    path = "/api/v1/namespaces/" + os.environ["K8ATOR_CONSOLE_NAMESPACE"] + "/configmaps/" + NAME
    obj = kube("GET", path, None, token)
    if obj.get("code") or obj.get("metadata",{}).get("deletionTimestamp"):
        raise ValueError("Cannot read the trusted executor queue")
    visible = {}
    for key, raw in (obj.get("data") or {}).items():
        if not re.fullmatch(r"[0-9a-f]{64}",key):
            continue
        row = json.loads(raw)
        if row["namespace"] == ns and visible_row(row):
            visible[key] = row
    if set(body) == {"namespace"}:
        return {"items": [dict(r,id=k) for k,r in visible.items()]}
    batch = "ids" in body
    required = {"namespace", "ids" if batch else "id", "step", "confirm"}
    if "confirmClusterOnly" in body:
        required.add("confirmClusterOnly")
    if "together" in body:
        if not batch or body["together"] is not True or "notBefore" in body:
            raise ValueError("Choose a group of applications to stop together now")
        required.add("together")
    if (set(body) not in (required, required | {"notBefore"}) or body["confirm"] is not True
            or "notBefore" in body and not body["notBefore"]):
        raise ValueError("Confirm the exact approved phase")
    keys = body["ids"] if batch else [body["id"]]
    if (not isinstance(keys, list) or not 1 <= len(keys) <= 200
            or not all(isinstance(k, str) and k in visible for k in keys) or len(set(keys)) != len(keys)):
        raise ValueError("Select distinct approved runs in one namespace")
    modes = {visible[k].get("kubernetesOnly", False) for k in keys}
    if len(modes) != 1:
        raise ValueError("Select SMB runs with the same protection mode")
    if True in modes:
        if body.get("confirmClusterOnly") is not True:
            raise ValueError("Confirm only the selected Kubernetes apps can write to these shares")
    elif "confirmClusterOnly" in body:
        raise ValueError("Refresh the approved storage protection mode")
    group = None
    if body.get("together") or any("group" in visible[k] for k in keys):
        from .smb_group import selection
        group = selection({key: visible[key] for key in keys})
        if not all("group" in visible[key] for key in keys) and not body.get("together"):
            raise ValueError("Approve every member of the existing SMB group")
    queued, claims, apps = {}, set(), set()
    now = time.time()
    for key in keys:
        row = visible[key]
        if batch:
            pair = {row["sourceUid"], row["destinationUid"]}
            if (row["profile"] != PORTABLE or len(pair) != 2 or pair & claims or row["deployment"] in apps):
                raise ValueError("Select independent SMB pairs with different applications and claims")
            claims.update(pair)
            apps.add(row["deployment"])
        queued[key] = request(row, body["step"], body.get("notBefore"), now=now, group=group)
    meta = obj["metadata"]
    patch = dict(metadata=dict(uid=meta["uid"],resourceVersion=meta["resourceVersion"]),
                 data={key:json.dumps(value) for key, value in queued.items()})
    updated = kube("PATCH", path, patch, token)
    if any(updated.get("data",{}).get(k) != v for k,v in patch["data"].items()):
        raise ValueError("The queue changed. Refresh it before trying again.")
    items = [dict(v, id=k) for k,v in queued.items()]
    return {"items": items, "queued": len(items)} if batch else items[0]


def stamp(row, status):
    return dict(row, status=status, updated=int(time.time()))
