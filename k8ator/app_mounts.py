"""Read-only observations of the application's own Pods during selected restart."""
import http.client

from .block_cutover import ApiStatusError, CutoverError, claim_names, q

UNAVAILABLE = (ApiStatusError, CutoverError, OSError, http.client.HTTPException)
MOUNT_ERRORS = {"FailedMount", "FailedMapVolume", "FailedAttachVolume"}


def _owner(obj):
    refs = [r for r in obj["metadata"].get("ownerReferences", ()) if r.get("controller") is True]
    if len(refs) == 1 and refs[0].get("uid"):
        return refs[0].get("kind"), refs[0]["uid"]
    return None


def _list(engine, resource):
    result = engine.api.get(resource)
    if (result.get("metadata") or {}).get("continue") or not isinstance(result.get("items"), list):
        raise CutoverError(["Cannot observe all application mounts. Retry the restart."])
    return result["items"]


def observe(engine, records, *, diagnose=False):
    """Resolve Pods through controller UIDs. A foreign consumer cannot release a restart slot."""
    from .restart_pacing import _mounted
    ns = q(engine.namespace)
    targets = {(r["kind"], r["uid"]): key for key, r in records.items()}
    observed = {key: {"mounted": 0, "pods": 0, "claims": set()} for key in records}
    warnings = set()
    pods = _list(engine, f"/api/v1/namespaces/{ns}/pods")
    if diagnose:
        events = _list(engine, f"/api/v1/namespaces/{ns}/events?fieldSelector=type%3DWarning")
        for event in events:
            ref = event.get("involvedObject") or {}
            if (event.get("reason") in MOUNT_ERRORS and ref.get("kind") == "Pod"
                    and ref.get("namespace") == engine.namespace and ref.get("uid")):
                warnings.add(ref["uid"])
    by_rs = None
    for pod in pods:
        meta = pod["metadata"]
        if meta.get("deletionTimestamp") or not meta.get("uid"):
            continue
        claims = set(claim_names(pod)).intersection(engine.journal["members"])
        if not claims:
            continue
        owner = _owner(pod)
        if owner and owner[0] == "ReplicaSet" and owner not in targets:
            if by_rs is None:
                by_rs = {rs["metadata"]["uid"]: _owner(rs)
                         for rs in _list(engine, f"/apis/apps/v1/namespaces/{ns}/replicasets")
                         if not rs["metadata"].get("deletionTimestamp")}
            owner = by_rs.get(owner[1])
        if owner not in targets:
            continue
        row = observed[targets[owner]]
        row["pods"] += 1
        status = pod.get("status") or {}
        states = [*status.get("initContainerStatuses", ()), *status.get("containerStatuses", ())]
        if any(s.get("restartCount") or s.get("lastState")
               or ((s.get("state") or {}).get("terminated") or {}).get("exitCode") for s in states):
            if not any(c.get("type") == "Ready" and c.get("status") == "True"
                       for c in status.get("conditions", ())):
                row["restart"] = True
        if _mounted(pod):
            row["mounted"] += 1
            row["claims"].update(claims)
            if diagnose:
                row["worker"] = (pod.get("spec") or {}).get("nodeName")
        elif meta["uid"] in warnings:
            row["warning"] = True
    return observed


# Warning events may outlive the Pod at the same name. Correlate the event with the current
# Pod UID before attributing a stalled restart to a volume.
def diagnose(engine, starting, observed):
    """An event can extend observation. It never permits a workload write."""
    try:
        samples = observe(engine, {key: engine.journal["scale"][key] for key in starting}, diagnose=True)
    except UNAVAILABLE:
        return False
    waiting = False
    for key, sample in samples.items():
        if sample.get("restart"):
            observed[key]["startup"] = "container-restarted"
        elif sample.get("warning"):
            observed[key]["startup"] = "mount-wait"
            waiting = True
    return waiting
