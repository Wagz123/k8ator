"""Observe an approved raw writer in place. Silence is never a detach signal."""
from . import block_ready, mount_wait, worker_loss
from .block_cutover import CutoverError, _meta, helper_wait_state

HOLD = "Cannot confirm the original disk writer and storage. Keep applications stopped and inspect the run."
POLL = 5
RECHECK = 30


def _worker(engine, row, pod, issued, *, finishing=False):
    from .group_cutover import helper_trust_reasons
    uid = row.get("helperUid")
    meta, spec, status = _meta(pod or {}), (pod or {}).get("spec") or {}, (pod or {}).get("status") or {}
    states = status.get("containerStatuses") or []
    expected = issued["spec"]
    if (not uid or meta.get("uid") != uid or meta.get("name") != _meta(issued)["name"]
            or meta.get("namespace") != engine.namespace or meta.get("deletionTimestamp")
            or row.get("writePermit") != uid or not row.get("helperToken")
            or (meta.get("annotations") or {}).get(block_ready.PERMIT) != uid
            or meta["annotations"].get("k8ator.example/helper-token") != row["helperToken"]
            or spec.get("restartPolicy") != "Never" or spec.get("automountServiceAccountToken") is not False
            or not row.get("blockNode") or spec.get("nodeName") != row["blockNode"]
            or helper_trust_reasons(pod, issued) or spec.get("volumes") != expected["volumes"]
            or any(spec["containers"][0].get(k) != expected["containers"][0].get(k)
                   for k in ("command", "image", "volumeDevices"))
            or len(states) != 1 or states[0].get("name") != "copy" or states[0].get("restartCount") != 0
            or not states[0].get("containerID")):
        raise CutoverError([HOLD])
    state = states[0].get("state") or {}
    phase = status.get("phase")
    if phase == "Running":
        if finishing:
            exit_info = state.get("terminated") or {}
            if (state.get("running") or exit_info.get("containerID") != states[0]["containerID"]
                    or not exit_info.get("finishedAt") or exit_info.get("reason") != "Completed"
                    or exit_info.get("exitCode") != 0):
                raise CutoverError([HOLD])
        elif not state.get("running"):
            raise CutoverError([HOLD])
    elif (phase not in ("Succeeded", "Failed")
          or (state.get("terminated") or {}).get("containerID") != states[0]["containerID"]):
        raise CutoverError([HOLD])
    return uid, states[0]["containerID"]


def settled_worker(engine, name, pod, issued, identity):
    """Kubelet can publish container exit before it publishes the terminal Pod phase."""
    deadline = None
    while True:
        row = engine.journal["members"][name]
        status = (pod or {}).get("status") or {}
        states = status.get("containerStatuses") or []
        finishing = (status.get("phase") == "Running" and len(states) == 1
                     and bool((states[0].get("state") or {}).get("terminated")))
        if (getattr(engine, "_copy_failed", False)
                or _worker(engine, row, pod, issued, finishing=finishing) != identity):
            raise CutoverError([HOLD])
        if not finishing:
            if deadline is not None and status.get("phase") != "Succeeded":
                raise CutoverError([HOLD])
            return pod
        now = engine.now()
        if deadline is None:
            deadline = now + RECHECK
        if now >= deadline:
            raise CutoverError([HOLD])
        poll = now + 1
        while engine.now() < poll:
            yield
        pod = engine.pod(_meta(issued)["name"])


def _pins(engine, row, pod):
    """Capture the source holder, worker placement and attachments for later comparison."""
    pin = row.get("copyPlacement") or row.get("copyRecovery") or {}
    node = row["blockNode"]
    holder = row.get("sourceHoldUid")
    if (not holder or not block_ready._same_stop(engine, observing=True) or row.get("step") != "copying"
            or row.get("intent") != "copy" or row.get("written") is not False or row.get("workerFailover")
            or not pin.get("nodeUid") or pin.get("node") != node):
        raise CutoverError([HOLD])
    if row.get("copyPlacement"):
        if (pin.get("holder") != holder or pin.get("podUid") != row["helperUid"]
                or pin.get("rawAttempt") != worker_loss.attempt_id(row)):
            raise CutoverError([HOLD])
    elif (not pin.get("restart") or pin.get("waiting") is not False
          or pin.get("uid") == row["helperUid"] or pin.get("holdUid") == holder):
        raise CutoverError([HOLD])
    name = block_ready.pod_name(engine.namespace, engine.plan["runId"], row["sourceClaim"])
    held = engine.pod(name) or {}
    if (_meta(held).get("uid") != holder or _meta(held).get("deletionTimestamp")
            or (held.get("spec") or {}).get("nodeName") != node
            or (held.get("status") or {}).get("phase") != "Running"):
        raise CutoverError([HOLD])
    pins = mount_wait._pins(engine, row, pod)
    if pins[1] != pin["nodeUid"]:
        raise CutoverError([HOLD])
    return holder, pins, block_ready.attachment_ids(engine, row, node)


def observe(engine, row, pod, issued, path, marker):
    """Yield between polls. Only the normal worker exit path can start a retry."""
    from .group_cutover import optional_helper_log
    name = row["sourceClaim"]
    if (not block_ready.gated() or engine.plan.get("copyNode") or engine.plan.get("confirmOverwriteDestination") is not True
            or engine.journal.get("rawBlockRecovery") is not True or engine.journal.get("monitoredReader") is not True
            or row.get("volumeMode") != "Block" or (pod.get("status") or {}).get("phase") != "Running"):
        raise CutoverError([HOLD])
    # Record the handoff prohibition before any remote identity check.
    # A failed check must not let a replacement coordinator adopt this writer.
    wait = dict(state="waiting", podUid=row.get("helperUid"))
    row["rawWait"] = wait
    engine.journal = engine.save_journal(engine.journal)
    row = engine.journal["members"][name]
    identity = _worker(engine, row, pod, issued)
    pins = _pins(engine, row, pod)
    started = engine.now()
    check_at, poll_at = started + RECHECK, started + POLL
    while True:
        yield
        now = engine.now()
        row = engine.journal["members"][name]
        if getattr(engine, "_copy_failed", False) or row.get("rawWait") != wait:
            raise CutoverError([HOLD])
        if now < poll_at:
            continue
        poll_at = now + POLL
        current = engine.pod(_meta(issued)["name"])
        current = yield from settled_worker(engine, name, current, issued, identity)
        row = engine.journal["members"][name]
        if row.get("rawWait") != wait:
            raise CutoverError([HOLD])
        terminal = current["status"]["phase"] != "Running"
        kind, value = helper_wait_state(current, "" if terminal else optional_helper_log(engine.api, path))
        moving = kind == "progress" and value != marker
        # A progress message or container exit can arrive between periodic checks. Recheck
        # the whole pair before leaving the wait in either case.
        if terminal or moving or now >= check_at:
            if _pins(engine, row, current) != pins:
                raise CutoverError([HOLD])
            check_at = now + RECHECK
        if terminal or moving:
            state = "exited" if terminal else "resumed"
            row["rawWait"] = dict(wait, state=state, seconds=int(now - started))
            engine.journal = engine.save_journal(engine.journal)
            return
