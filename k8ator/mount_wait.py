"""Observe an existing, unapproved final copy Pod while Kubernetes retries its mounts."""
from . import fs_recovery, ownership, worker_loss
from .block_cutover import CutoverError, _meta, q

WAIT_SECONDS = 30 * 60
HOLD = "Storage wait stopped. Review the original claims and writers before continuing."


def refuse_replay(journal):
    # A replacement coordinator must never replay quiesce or reset the wait budget.
    if any((row.get("mountWait") or row.get("stageRetry") or row.get("rawWait")) and row.get("step") == "copying"
           for row in journal.get("members", {}).values()):
        raise CutoverError([HOLD])


def _worker(engine, member, pod, issued):
    from .block_ready import PERMIT
    meta = _meta(pod or {})
    if (not pod or not fs_recovery.last_attempt(engine, member)
            or engine.journal.get("phase") != "copying" or engine.journal.get("filesystemStartupRecovery") is not True
            or engine.journal.get("fileStartupStage") != "final" or engine.plan.get("confirmOverwriteDestination") is not True
            or member.get("writePermit") or PERMIT in (meta.get("annotations") or {})
            or meta.get("namespace") != engine.namespace or not meta.get("resourceVersion")
            or pod["spec"].get("restartPolicy") != "Never"
            or not pod["spec"].get("nodeName") or pod["spec"].get("schedulingGates")
            or getattr(engine, "_copy_failed", False) is True or member.get("intent") != "copy"
            or (member.get("progress") or {}).get("mountRetryExhausted")
            or engine.journal.get("writerPodUid") != engine.writer_uid):
        raise CutoverError([HOLD])
    fs_recovery.check_worker(member, pod, issued)


def _pins(engine, member, pod):
    return pins_on_node(engine, member, pod["spec"]["nodeName"])


def pins_on_node(engine, member, node):
    from .group_cutover import workload_blockers
    engine.assert_writer()
    engine.assert_locks()
    engine._require_expected()
    for key, namespace in (("clusterUid", "kube-system"), ("namespaceUid", engine.namespace)):
        meta = _meta(engine.api.get("/api/v1/namespaces/" + q(namespace)))
        if not engine.plan.get(key) or meta.get("uid") != engine.plan[key] or meta.get("deletionTimestamp"):
            raise CutoverError(["The cluster or namespace identity changed"])
    uid, ready, taints = worker_loss._node(engine, node)
    if ready != ["True"] or any(t.get("key") == worker_loss.OUT_OF_SERVICE for t in taints):
        raise CutoverError(["Copy node is unavailable during storage recovery"])
    state = worker_loss._state(engine) if engine.plan.get("stateClaim") else None
    binding = member.get("receiptBinding") or {}
    if any(binding.get(k) != v for k, v in engine.live_binding(member).items() if k != "generation"):
        raise CutoverError(["Copy binding changed during storage recovery"])
    # A CSI path can use an inline network mount without a VolumeAttachment.
    for side in ("source", "destination"):
        volume = engine.pv(member[side + "Pv"]) or {}
        csi = (volume.get("spec") or {}).get("csi") or {}
        if (not csi.get("driver") or not csi.get("volumeHandle")
                or _meta(volume).get("uid") != member[side + "PvUid"]
                or (csi["driver"], csi["volumeHandle"]) != (member.get(side + "Driver"), member.get(side + "Handle"))
                or state and (state["driver"], state["handle"]) == (csi["driver"], csi["volumeHandle"])):
            raise CutoverError(["Cannot confirm the original CSI volumes"])
    generations = stopped_generations(engine)
    ownership.check_hold(engine)
    claims = set(engine.claim_names())
    if state:
        claims.add(engine.plan["stateClaim"])
    reasons = workload_blockers(claims, engine.list_objects(), engine.plan, "write", engine.helper_uids())
    if reasons:
        raise CutoverError(reasons)
    return node, uid, state, generations


# A delayed mount can still succeed in the original Pod. Preserve that Pod's identity while
# waiting and leave recovery after write approval to the replay checks.
def observe(engine, member, pod, issued):
    """Yield cooperatively so independent helpers keep reporting progress."""
    name = member["sourceClaim"]
    _worker(engine, member, pod, issued)
    if member.get("mountWait") or not fs_recovery.unstarted(member, pod, issued):
        raise CutoverError([HOLD])
    started = engine.now()
    wait = dict(state="blocked", podUid=member["helperUid"], passGeneration=engine.journal.get("passGeneration", 0))
    member["mountWait"] = wait
    engine.journal = engine.save_journal(engine.journal)
    pins = _pins(engine, member, pod)
    while True:
        yield
        row = engine.journal["members"][name]
        current = engine.pod(_meta(issued)["name"])
        _worker(engine, row, current, issued)
        elapsed = engine.now() - started
        if (elapsed >= WAIT_SECONDS or row.get("mountWait") != wait or row["helperUid"] != wait["podUid"]
                or current["spec"].get("nodeName") != pins[0] or engine.journal.get("passGeneration", 0) != wait["passGeneration"]):
            raise CutoverError([HOLD])
        status = current.get("status") or {}
        workers = status.get("containerStatuses") or []
        if (any(c.get("restartCount") != 0 or c.get("lastState") or "terminated" in c.get("state", {})
                for c in workers) or status.get("phase") not in ("Pending", "Running")):
            raise CutoverError([HOLD])
        if status["phase"] == "Pending":
            continue
        worker_loss.remember(engine, row, current)
        row = engine.journal["members"][name]
        if (len(workers) != 1 or workers[0].get("name") != "copy" or "running" not in workers[0].get("state", {})
                or _pins(engine, row, current) != pins or engine.now() - started >= WAIT_SECONDS):
            raise CutoverError([HOLD])
        # Use this exact observation for the ordinary resourceVersion-guarded
        # permit. Commit the resume record in the same CAS as the permit.
        row["mountWait"] = dict(wait, state="resumed", seconds=int(elapsed))
        return current


def stopped_generations(engine):
    generations = {}
    for action in engine.plan.get("scale") or []:
        key = f"{action['apiVersion']}/{action['kind']}/{action['name']}"
        record = engine.journal["scale"].get(key) or {}
        obj = engine.workload(action["kind"], action["name"]) or {}
        meta = _meta(obj)
        if (not record.get("uid") or record["uid"] != meta.get("uid") or record.get("restored")
                or not meta.get("generation") or meta.get("deletionTimestamp") or obj["spec"].get("replicas") != 0):
            raise CutoverError(["The selected application changed or restarted during storage recovery"])
        generations[key] = meta["generation"]
    return generations
