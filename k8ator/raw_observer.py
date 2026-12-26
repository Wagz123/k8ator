"""Recover supervision of a running raw Pod. This path cannot issue a write permit."""
import hashlib
import json

from . import block_ready, block_release, mount_wait, raw_wait
from .block_cutover import CutoverError, _meta, helper_wait_state, q

HOLD = "Cannot prove continuity of the original disk writer. Keep the applications stopped and inspect the run."


def digest(plan):
    return hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def remember(engine, row, pod):
    """Save the stop and the original container identity in the permit's own journal write."""
    pin = row["copyPlacement"]
    status = (pod.get("status") or {}).get("containerStatuses") or []
    journal = getattr(engine, "_saved_identity", None)
    if (not journal or not journal[0] or not pin.get("attachmentUids")
            or len(status) != 1 or status[0].get("name") != "copy" or status[0].get("restartCount") != 0
            or not status[0].get("containerID") or not (status[0].get("state") or {}).get("running")
            or engine.journal.get("coordinatorRestarts") or not engine.writer_uid):
        return
    engine.journal["rawOrigin"] = dict(coordinator=engine.writer_uid, journal=journal[0],
                                       plan=engine.raw_plan_digest, stopped=engine._raw_stop)
    pin["container"] = status[0]["containerID"]


def _job(pod, uid, namespace, name, prior):
    """Require evidence of the old coordinator's exit or the successor's live container."""
    meta, spec, status = _meta(pod or {}), (pod or {}).get("spec") or {}, (pod or {}).get("status") or {}
    owners = [o for o in meta.get("ownerReferences") or [] if o.get("controller")]
    states = status.get("containerStatuses") or []
    if (not uid or meta.get("uid") != uid or meta.get("namespace") != namespace or meta.get("deletionTimestamp")
            or len(owners) != 1 or owners[0].get("kind") != "Job" or owners[0].get("apiVersion") != "batch/v1"
            or owners[0].get("name") != name or not owners[0].get("uid")
            or spec.get("restartPolicy") != "Never" or spec.get("serviceAccountName") != name
            or len(states) != 1 or states[0].get("name") != "cutover" or states[0].get("restartCount") != 0):
        raise CutoverError([HOLD])
    state = states[0].get("state") or {}
    if prior:
        exit_info = state.get("terminated") or {}
        if (status.get("phase") != "Failed" or not exit_info.get("finishedAt") or not exit_info.get("containerID")
                or exit_info["containerID"] != states[0].get("containerID")
                or exit_info.get("reason") not in ("Error", "OOMKilled") or not exit_info.get("exitCode")):
            raise CutoverError([HOLD])
    elif status.get("phase") != "Running" or not state.get("running"):
        raise CutoverError([HOLD])
    return owners[0]["uid"]


def active(journal):
    return any(m.get("step") == "copying" and m.get("volumeMode") == "Block"
               and m.get("writePermit") for m in journal.get("members", {}).values())


def resume(engine, config):
    """Take the journal once, without replaying quiesce, admission or device setup."""
    from .group_cutover import run_object_name
    j = engine._accept_journal(config)
    old = j.get("writerPodUid")
    stamp = j.get("rawOrigin") or {}
    rows = j["members"]
    if (not block_ready.gated() or not old or engine.writer_uid == old
            or j.get("phase") != "copying" or j.get("rawRecoveryStage") != "handoff"
            or j.get("coordinatorRestarts") or j.get("rawObserver") or j.get("audit")
            or j.get("rawBlockRecovery") is not True or j.get("monitoredReader") is not True
            or j.get("reopenAuthorized") is not False or engine.plan.get("warm") is not False
            or engine.plan.get("confirmOverwriteDestination") is not True or engine.plan.get("copyNode")
            or set(rows) != set(engine.members_by_source) or not _meta(config).get("uid")
            or stamp.get("journal") != _meta(config)["uid"] or stamp.get("plan") != engine.raw_plan_digest
            or stamp.get("coordinator") != old or stamp.get("stopped") != mount_wait.stopped_generations(engine)):
        raise CutoverError([HOLD])
    # A partial group with pending or unapproved copies needs separate review.
    for row in rows.values():
        if row.get("step") == "copied" and row.get("digest") and row.get("written"):
            continue
        pin = row.get("copyPlacement") or {}
        if (row.get("step") != "copying" or row.get("volumeMode") != "Block" or row.get("copyRecovery")
                or row.get("workerFailover") or row.get("written") is not False or row.get("digest")
                or not row.get("writePermit") or row["writePermit"] != pin.get("podUid")
                or not pin.get("container") or not pin.get("attachmentUids") or not row.get("receiptBinding")):
            raise CutoverError([HOLD])
    job = run_object_name(engine.namespace, engine.plan["runId"])
    owner = _job(engine.find_pod(old), old, engine.journal_namespace, job, True)
    # The replacement process can start before its Running status reaches the API.
    deadline = engine.now() + engine.adopt_wait
    current = engine.find_pod(engine.writer_uid)
    while (current and (current.get("status") or {}).get("phase") == "Pending"
           and not _meta(current).get("deletionTimestamp") and engine.now() < deadline):
        engine.sleep(1)
        current = engine.find_pod(engine.writer_uid)
    if owner != _job(current, engine.writer_uid, engine.journal_namespace, job, False):
        raise CutoverError([HOLD])
    engine._raw_stop = stamp["stopped"]
    engine.generation = j["generation"]
    engine._raw_observing = True
    j.update(coordinatorRestarts=1, rawObserver=engine.writer_uid, writerPodUid=engine.writer_uid)
    engine.journal = engine.save_journal(j)
    engine._require_expected()
    engine.assert_locks()
    engine.copy_all()
    if mount_wait.stopped_generations(engine) != engine._raw_stop:
        raise CutoverError([HOLD])
    engine.before_write()
    engine.swap_all()
    engine._require_expected()
    engine.mark_complete()
    return engine.result()


def observe(engine, name):
    from .group_cutover import (helper_pod, optional_helper_log, helper_log_path, LOG_RESULT_BYTES,
                                consider_helper)
    row = engine.journal["members"][name]
    pin = row["copyPlacement"]
    issued = helper_pod(engine.namespace, engine.plan["runId"], row, engine.plan, row["helperToken"], raw_recovery=True)
    helper = _meta(issued)["name"]
    path = f"/api/v1/namespaces/{q(engine.namespace)}/pods/{q(helper)}"
    start = last = poll = recheck = engine.now()
    marker = None
    while True:
        now = engine.now()
        if now < poll:
            yield
            continue
        poll = now + raw_wait.POLL
        pod = engine.pod(helper)
        pod = yield from raw_wait.settled_worker(engine, name, pod, issued, (pin["podUid"], pin["container"]))
        row = engine.journal["members"][name]
        if engine.writer_uid != engine.journal.get("rawObserver"):
            raise CutoverError([HOLD])
        phase = pod["status"]["phase"]
        waiting = (row.get("rawWait") or {}).get("state") == "waiting"
        if phase == "Failed":
            raise CutoverError([HOLD])
        if phase == "Succeeded":
            # CSI may have released the target since the last poll. No new I/O is issued.
            if not block_ready._same_stop(engine, observing=True):
                raise CutoverError([HOLD])
            mount_wait._pins(engine, row, pod)
            if (pod["status"]["containerStatuses"][0]["state"]["terminated"].get("exitCode") != 0
                    or (pod["status"]["containerStatuses"][0]["state"]["terminated"].get("reason") != "Completed")):
                raise CutoverError([HOLD])
            log = engine.api.get(helper_log_path(path + "/log", limit_bytes=LOG_RESULT_BYTES))
            text = log if isinstance(log, str) else log.get("log") or ""
            report = json.loads(text.strip().splitlines()[-1])
            # Logs are fetched by Pod name. Recheck the Pod and container identities after
            # the read before accepting this report.
            if raw_wait._worker(engine, row, engine.pod(helper), issued) != (pin["podUid"], pin["container"]):
                raise CutoverError([HOLD])
            if waiting:
                row["rawWait"]["state"] = "exited"
            yield from block_release.finish(engine, row, ordered=True)
            return report
        if now >= recheck:
            _, _, attachments = raw_wait._pins(engine, row, pod)
            if dict(attachments) != pin["attachmentUids"]:
                raise CutoverError([HOLD])
            recheck = now + raw_wait.RECHECK
        kind, value = helper_wait_state(pod, optional_helper_log(engine.api, path))
        changed = kind == "progress" and marker is not None and value != marker
        action, last, marker = consider_helper(kind, value, now, start, last, marker)
        if (changed and waiting) or (action == "stall-timeout" and not waiting):
            row["rawWait"] = dict(state="resumed" if changed else "waiting", podUid=pin["podUid"])
            engine.journal = engine.save_journal(engine.journal)
        yield
