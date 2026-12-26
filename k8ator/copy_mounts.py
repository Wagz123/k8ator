"""Serialize cold CSI mounts inside a stopped RWO copy, without approving writes."""
from copy import deepcopy
import http.client

from . import auto_slots, fs_recovery, mount_gate, mount_wait, verification_mounts, worker_loss
from .block_cutover import STARTUP_SECONDS, CutoverError, _meta, delete_options, hashed_name, inventory_items, q
from .fidelity import file_access
from .static_volume import required_hostname

LABEL = "k8ator-copy-mount"
STEPS = ("source", "run-state")


def candidate(plan):
    return (plan.get("parallelCopies") == "auto" and plan.get("fidelity") == "posix"
            and plan.get("quiesce") == "selected" and plan.get("warm") is False
            and plan.get("stateClaim") and not plan.get("copyNode") and not plan.get("unixNfs")
            and auto_slots.eligible(plan))


def names(namespace, run, claim):
    return {k: hashed_name("k8ator-cm", run, k, namespace, run, claim) for k in STEPS}


def observe(engine):
    """A common worker is only a pacing hint. Never increase the slot budget."""
    if not candidate(engine.plan):
        return None
    observed = engine._source_placement or auto_slots.source_placement(engine, mounts_only=True)
    if not observed:
        return None
    if any((m.get("sourceSnapshot") or {}).get("spec", {}).get("accessModes") != ["ReadWriteOnce"]
           for m in engine.journal["members"].values()):
        return None
    return observed


def _progressing(engine):
    """Ordinary publication can resume only on a proven, growing RWO path."""
    journal = engine.journal
    stats = journal.get("transferStats") or {}
    share = stats.get("copyShare") or {}
    if (share.get("reason") not in ("growth", "steady") or stats.get("reason") == "waiting for progress"
            or stats.get("copyPressure", {}).get("holding") or engine.pressure.holding()
            or max(stats.get("limit", 1), stats.get("peak", 1)) < 2
            or auto_slots.file_start_mode(engine.plan, journal) != "ReadWriteOnce"):
        return False
    rows = journal["members"].values()
    if any((r.get("copyMounts") or {}).get("retries") or (r.get("copyMounts") or {}).get("slow")
           for r in rows):
        return False
    return any(r.get("step") == "copied" and r.get("digest") for r in rows)


def _shared_scratch(engine, row):
    """Check for overlap immediately before releasing a gated worker.

    Throughput can stay high across a complete drain. A peer must still be
    scheduled on this worker, and the scratch attachment must be the one
    observed by a running copy. This is never evidence for write approval.
    """
    from .group_cutover import RUN_LABEL, helper_pod_name
    plan = engine.plan
    node, uid = row["copyMounts"]["node"], row["copyMounts"]["nodeUid"]
    if plan.get("releasedNode") != node:
        return False
    rows = engine.journal["members"].values()
    peers = [r for r in rows if r["sourceClaim"] != row["sourceClaim"] and r.get("step") == "copying"
             and r.get("intent") == "copy" and r.get("helperUid") and r.get("helperToken")]
    if not peers:
        return False
    try:
        state = worker_loss._state(engine)
        attachments = inventory_items(engine.api, worker_loss.ATTACHMENTS)
        disk, = [a for a in attachments if a["spec"]["source"].get("persistentVolumeName") == state["pv"]]
        meta, spec, status = _meta(disk), disk["spec"], disk["status"]
        if (not meta.get("uid") or meta.get("deletionTimestamp") or spec.get("nodeName") != node
                or spec.get("attacher") != state["driver"] or status.get("attached") is not True
                or status.get("attachError") or status.get("detachError")):
            return False
        for member in rows:
            pin = member.get("copyPlacement") or {}
            if (member.get("helperUid") and pin.get("podUid") == member["helperUid"]
                    and pin.get("durableSingle") is True and pin.get("state") == state
                    and pin.get("scratchAttachmentUid") == meta["uid"]
                    and pin.get("node") == node and pin.get("nodeUid") == uid):
                break
        else:
            return False
        for peer in peers:
            name = helper_pod_name(engine.namespace, plan["runId"], peer["sourceClaim"])
            pod = engine.pod(name) or {}
            info, ps = _meta(pod), pod.get("spec") or {}
            if (info.get("uid") == peer["helperUid"] and not info.get("deletionTimestamp")
                    and info.get("name") == name and info.get("namespace") == engine.namespace
                    and (info.get("labels") or {}).get(RUN_LABEL) == plan["runId"]
                    and (info.get("annotations") or {}).get("k8ator.example/helper-token") == peer["helperToken"]
                    and ps.get("nodeName") == node and not ps.get("schedulingGates")
                    and (pod.get("status") or {}).get("phase") in ("Pending", "Running")
                    and any(v.get("name") == "run-state" and
                            (v.get("persistentVolumeClaim") or {}).get("claimName") == plan["stateClaim"]
                            for v in ps.get("volumes", []))):
                return True
    except (CutoverError, OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        pass
    return False


def select(engine, row, issued):
    """Prefer pacing from the start on an unadvertised attachment budget."""
    observed = getattr(engine, "_mount_placement", None)
    j, plan = engine.journal, engine.plan
    # observe() admitted the automatic plan before quiesce. The queue now
    # substitutes its numeric grant for parallelCopies, even for a single slot.
    if (not observed or not worker_loss.single_stage(plan, row) or not fs_recovery._stopped_copy(engine)
            or not worker_loss.eligible(plan, row) or j.get("reopenAuthorized") is not False
            or j.get("coordinatorRestarts") or row.get("stageRetry") or row.get("workerFailover")
            or row.get("writePermit") or not j.get("scale") or plan.get("releasedNode", observed.node) != observed.node
            or plan.get("autoNode", observed.node) != observed.node
            or any(row.get(s+"Classification") != "dynamic-csi" or row.get(s+"Driver") != observed.driver
                   for s in ("source", "destination"))
            or not {"--await-mount", "--durable-stage"}.issubset(issued["spec"]["containers"][0]["command"])):
        return None
    # No speculative scheduling of a delayed-binding scratch claim. The real
    # helper must resolve topology for all three volumes together in that case.
    scratch = engine.pvc(plan["stateClaim"]) or {}
    scratch_name = scratch.get("spec", {}).get("volumeName")
    if not scratch_name:
        return None
    for side in ("source", "destination", "scratch"):
        if side == "scratch":
            claim, volume = scratch, engine.pv(scratch_name) or {}
            if not volume.get("spec", {}).get("csi"):
                return None
        else:
            claim = engine.pvc(row[side+"Claim"]) or {}
            volume = engine.pv(row[side+"Pv"]) or {}
        if volume.get("spec", {}).get("nodeAffinity") and required_hostname(volume)[0] != observed.node:
            return None
        if any(o.get("spec", {}).get("accessModes") != ["ReadWriteOnce"] for o in (claim, volume)):
            return None
    try:
        if auto_slots._quota(engine.api, engine.namespace, 3) < 3:
            return None
        if (plan.get("parallelDrivers") and engine._source_placement is None
                and not any(m.get("fileMountRetry") for m in j["members"].values())
                and auto_slots._attachment_count(engine.api, observed.node, observed.driver) is not None):
            return None
        if not auto_slots._healthy(engine.api.get("/api/v1/nodes/" + q(observed.node)), observed.node, observed.uid):
            return None
    except (CutoverError, KeyError, TypeError, ValueError):
        return None
    return dict(node=observed.node, nodeUid=observed.uid, pins={}, retries={})


def requested(engine, row, issued, key):
    """Keep only a single mount and a tokenless, read-only container."""
    from .group_cutover import RUN_LABEL, same_node_affinity
    plan, state = engine.plan, row["copyMounts"]
    run = plan["runId"]
    name = names(engine.namespace, run, row["sourceClaim"])[key]
    spec = deepcopy(issued["spec"])
    spec.pop("initContainers", None)
    spec.update(affinity=same_node_affinity(state["node"]), activeDeadlineSeconds=STARTUP_SECONDS * 5,
                terminationGracePeriodSeconds=2)
    volume, = [v for v in spec["volumes"] if v["name"] == key]
    claim = volume["persistentVolumeClaim"]
    expected = row["sourceClaim"] if key == "source" else plan["stateClaim"]
    if (claim.get("claimName") != expected or (key == "source" and claim.get("readOnly") is not True)
            or spec.get("automountServiceAccountToken") is not False):
        raise CutoverError(["Unexpected copy mount request"])
    # Keep the private scratch PVC's normal publication mode so CSI can
    # initialize a blank disk. The container only gets a read-only mount.
    spec["volumes"] = [volume]
    worker, = spec["containers"]
    mount, = [m for m in worker["volumeMounts"] if m["name"] == key]
    worker.pop("env", None)
    worker.update(name="hold", command=["python", "-m", "k8ator.verification_mounts"],
                  volumeMounts=[dict(mount, readOnly=True)])
    if plan.get("fileOwners"):
        worker["securityContext"] = file_access(writing=False)
    return mount_gate.arm({"apiVersion": "v1", "kind": "Pod", "spec": spec,
                           "metadata": {"namespace": engine.namespace, "name": name,
                                        "labels": {RUN_LABEL: run, "app.kubernetes.io/name": LABEL},
                                        "ownerReferences": [dict(apiVersion="v1", kind="Pod",
                                                                 name=_meta(issued)["name"], uid=row["helperUid"])]}})


def _owned(pod, request, uid):
    meta = _meta(pod or {})
    wanted = _meta(request)
    return (uid and meta.get("uid") == uid and meta.get("resourceVersion")
            and meta.get("namespace") == wanted["namespace"] and meta.get("name") == wanted["name"]
            and meta.get("ownerReferences") == wanted["ownerReferences"]
            and all(meta.get("labels", {}).get(k) == v for k, v in wanted["labels"].items()))


def _save(engine, name, state):
    engine.journal["members"][name]["copyMounts"] = state
    engine.journal = engine.save_journal(engine.journal)


def _check(engine, row, issued, previous=None):
    from .block_ready import PERMIT
    state = row["copyMounts"]
    helper = engine.pod(_meta(issued)["name"])
    meta = _meta(helper or {})
    if (not state.get("helper") or state["helper"] != row.get("helperUid") or state["helper"] != meta.get("uid")
            or meta.get("deletionTimestamp") or row.get("writePermit") or PERMIT in (meta.get("annotations") or {})
            or not row.get("helperToken") or (meta.get("annotations") or {}).get("k8ator.example/helper-token") != row["helperToken"]
            or engine.journal.get("reopenAuthorized") is not False or not fs_recovery._stopped_copy(engine)
            or getattr(engine, "_copy_failed", False) or not helper
            or mount_gate.admission_mount_reasons(issued, helper)):
        raise CutoverError(["The pending copy worker changed before mount preparation"])
    pins = mount_wait.pins_on_node(engine, row, state["node"])
    if pins[1] != state["nodeUid"] or not pins[2] or (previous is not None and previous != pins):
        raise CutoverError(["Worker, scratch storage or stopped application changed during mount preparation"])
    if state.get("scratchUid") and pins[2]["pvUid"] != state["scratchUid"]:
        raise CutoverError(["Scratch storage changed while preparing a copy mount"])
    state["scratchUid"] = pins[2]["pvUid"]
    return pins


def _delete(engine, pod):
    meta = _meta(pod)
    engine.assert_writer()
    engine.api.delete(f"/api/v1/namespaces/{q(engine.namespace)}/pods/{q(meta['name'])}",
                      delete_options(meta["uid"], meta["resourceVersion"]))


def _hold(engine, name, issued, key, pins):
    """Yield between observations so other live copies can make progress."""
    from .block_release import pending
    while True:
        row = engine.journal["members"][name]
        state = row["copyMounts"]
        request = requested(engine, row, issued, key)
        pod_name = _meta(request)["name"]
        uid = state["pins"].get(key)
        if not uid:
            engine.assert_writer()
            result = engine.api.create(f"/api/v1/namespaces/{q(engine.namespace)}/pods", request)
            uid = _meta(result).get("uid")
            if not _owned(result, request, uid):
                raise CutoverError(["Cannot identify the temporary copy mount"])
            state["pins"][key] = uid
            _save(engine, name, state)
        current = engine.pod(pod_name)
        if not _owned(current, request, uid) or _meta(current).get("deletionTimestamp"):
            raise CutoverError(["Temporary copy mount identity changed"])
        if current.get("spec", {}).get("ephemeralContainers"):
            raise CutoverError(["Unexpected temporary copy mount"])
        if current["spec"].get("schedulingGates"):
            _check(engine, engine.journal["members"][name], issued, pins)
            mount_gate.review_and_release(engine.api, engine.namespace, request, uid)
        started = engine.now()
        while True:
            yield
            current = engine.pod(pod_name)
            if not _owned(current, request, uid) or _meta(current).get("deletionTimestamp"):
                raise CutoverError(["Temporary copy mount disappeared or changed"])
            elapsed = engine.now() - started
            if verification_mounts._ready(current, state["node"]):
                if elapsed >= auto_slots.FILE_PROGRESS_SECONDS:
                    engine.journal["members"][name]["copyMounts"]["slow"] = True
                return
            if (current["status"].get("phase") in ("Failed", "Succeeded")
                    or current["spec"].get("nodeName", state["node"]) != state["node"]):
                raise CutoverError(["Cannot establish the copy mount on the selected worker"])
            if (not state["retries"].get(key) and fs_recovery.unstarted_pod(current, "hold", 0)
                    and (elapsed >= STARTUP_SECONDS or (elapsed >= 10 and
                         fs_recovery.repeated_warning(_meta(current), engine.api.get)))):
                break
            if elapsed >= STARTUP_SECONDS:
                raise CutoverError(["A temporary copy mount did not start. Keep the application stopped."])
        # Retry only an exact unstarted Pod, never the copy process or writer.
        _check(engine, engine.journal["members"][name], issued, pins)
        state["retries"][key] = uid
        _save(engine, name, state)
        _delete(engine, current)
        pv = row["sourcePv"] if key == "source" else pins[2]["pv"]
        deadline = engine.now() + engine.idle_wait
        while engine.pod(pod_name) is not None or pending(engine, {pv}):
            if engine.now() >= deadline:
                raise CutoverError(["Previous copy mount has not detached"])
            yield
        state["pins"].pop(key)
        _save(engine, name, state)


# These holders spread out volume publication before the real copy starts. They cannot
# prove that a previous writer exited or authorize a new write.
def start(engine, name, issued):
    row = engine.journal["members"][name]
    state = row.get("copyMounts")
    if not state:
        return
    # A suspended sequence must finish its own holders. Never consume a
    # previous scheduling decision on re-entry or grant a slot from it.
    state.pop("shared", None)
    if (not state.get("pins") and not state.get("retries") and not state.get("mounted")
            and _progressing(engine) and _shared_scratch(engine, row)):
        state["shared"] = True
        return
    pins = _check(engine, row, issued)
    for stage, key in enumerate(STEPS, 1):
        yield from _hold(engine, name, issued, key, pins)
        row = engine.journal["members"][name]
        _check(engine, row, issued, pins)
        for active, uid in row["copyMounts"]["pins"].items():
            request = requested(engine, row, issued, active)
            pod = engine.pod(_meta(request)["name"])
            if (not _owned(pod, request, uid) or _meta(pod).get("deletionTimestamp")
                    or not verification_mounts._ready(pod, state["node"])):
                raise CutoverError(["Temporary copy mount is no longer Ready"])
        # Local to this coordinator and Pod UID. Never replay readiness from
        # the journal, count a Pod creation, or infer it from attachment alone.
        engine._mount_stages[row["helperUid"]] = stage
    if set(row["copyMounts"]["pins"]) != set(STEPS):
        raise CutoverError(["Copy mount sequence is incomplete"])


def remove(engine, row, issued):
    """Only clean the dependents of this particular copy Pod."""
    state = row.get("copyMounts") or {}
    if not state.get("pins"):
        return
    if state.get("helper") != row.get("helperUid"):
        raise CutoverError(["The owner of a temporary copy mount changed"])
    for key, uid in state["pins"].items():
        request = requested(engine, row, issued, key)
        pod = engine.pod(_meta(request)["name"])
        if pod is None:
            continue
        if not _owned(pod, request, uid):
            raise CutoverError(["Unrecognized copy mount left untouched"])
        if not _meta(pod).get("deletionTimestamp"):
            _delete(engine, pod)


def mounted(engine, row, issued, current):
    state = row.get("copyMounts") or {}
    if not state.get("pins"):
        return
    fs_recovery.check_worker(row, current, issued)
    _, uid, scratch, _ = mount_wait.pins_on_node(engine, row, state["node"])
    if (current["spec"].get("nodeName") != state["node"] or _meta(current).get("uid") != state["helper"]
            or uid != state["nodeUid"] or not scratch or scratch["pvUid"] != state["scratchUid"]):
        raise CutoverError(["The copy worker changed during mount preparation"])
    remove(engine, row, issued)
    deadline = engine.now() + engine.idle_wait
    names_by_key = names(engine.namespace, engine.plan["runId"], row["sourceClaim"])
    while any(engine.pod(n) is not None for n in names_by_key.values()):
        if engine.now() >= deadline:
            raise CutoverError(["Temporary copy mounts did not finish releasing"])
        yield
    state["pins"] = {}
    state["mounted"] = True
    _save(engine, row["sourceClaim"], state)
    engine._mount_stages[row["helperUid"]] = len(STEPS) + 1
