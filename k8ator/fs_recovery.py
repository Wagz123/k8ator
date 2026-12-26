"""Recover lost filesystem handles by replacing only K8ator's own Pods."""
import errno
import json
import os
import re
from datetime import datetime, timezone
from urllib.parse import quote

from .block_cutover import CutoverError, _meta, delete_options

EXIT = 75
UNSAFE_MOUNTS = 76
MOUNT_MESSAGE = ("The source and destination mounts overlap or could not be distinguished. "
                 "Copy stopped before writing. Check the volumes and node mounts before retrying.")
LABEL = "k8ator.example/filesystem-reader"
LOST = {errno.ESTALE: "ESTALE", errno.ENOTCONN: "ENOTCONN"}


def stale(error):
    """Use errno from the original syscall, never filenames or log text."""
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        if isinstance(error, OSError):
            return LOST.get(error.errno)
        error = error.__cause__
    return None


def probe(path):
    # Exercise directory lookup and enumeration as well as the cached inode.
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY | os.O_CLOEXEC)
    try:
        os.fstat(fd)
        with os.scandir(fd) as entries:
            next(entries, None)
    finally:
        os.close(fd)


def report_exit(status, body):
    with open("/dev/termination-log", "w") as stream:
        json.dump(body, stream)
    return status


def report(stage, error):
    return report_exit(EXIT, {"lostFilesystem": stale(error), "stage": stage})


def report_unsafe_mounts():
    return report_exit(UNSAFE_MOUNTS, {"unsafeMounts": True, "stage": "before-copy"})


def _termination(pod, worker, code):
    status = pod.get("status") or {}
    states = status.get("containerStatuses") or []
    if (status.get("phase") != "Failed" or len(states) != 1 or states[0].get("name") != worker
            or states[0].get("restartCount") != 0 or states[0].get("lastState")):
        return None
    end = (states[0].get("state") or {}).get("terminated") or {}
    if end.get("exitCode") != code or end.get("signal"):
        return None
    try:
        return json.loads(end.get("message") or "{}")
    except (TypeError, ValueError):
        return None


def unsafe_mounts(pod):
    body = _termination(pod, "copy", UNSAFE_MOUNTS)
    return (isinstance(body, dict) and body.get("unsafeMounts") is True
            and body == {"unsafeMounts": True, "stage": "before-copy"})


def failure(pod, worker, stage):
    body = _termination(pod, worker, EXIT)
    for reason in LOST.values():
        if body == {"lostFilesystem": reason, "stage": stage}:
            return reason
    return None


def unstarted(member, pod, issued):
    """A scheduling delay or slow transfer alone never justifies cancellation."""
    from .block_ready import PERMIT, GATE_VOLUME, GATE_MOUNT
    status, spec = pod.get("status") or {}, pod["spec"]
    return (member.get("volumeMode") == "Filesystem"
            and "--await-mount" in issued["spec"]["containers"][0]["command"]
            and GATE_VOLUME in spec.get("volumes", [])
            and GATE_MOUNT in spec["containers"][0].get("volumeMounts", [])
            and not member.get("writePermit") and not (_meta(pod).get("annotations") or {}).get(PERMIT)
            and status.get("phase") == "Pending" and bool(spec.get("nodeName"))
            and any(c.get("type") == "PodReadyToStartContainers" and c.get("status") == "False"
                    for c in status.get("conditions", []))
            and all("waiting" in s.get("state", {}) and not s.get("lastState") and s.get("restartCount") == 0
                    for k in ("initContainerStatuses", "containerStatuses") for s in status.get(k, [])))


FINAL_RETRIES = 3


def _another_attempt(record, uid):
    count = record.get("attempt")
    return (record.get("reason") == "mount-startup" and type(count) is int and 1 <= count < FINAL_RETRIES
            and record.get("waiting") is False and record.get("podUid") and record["podUid"] != uid)


def _stopped_copy(engine):
    j = engine.journal
    if j.get("stagePass") == "final-quiesced":
        return True
    # Offline plans have no pass generation. Require explicit evidence that
    # startup gating was selected for the offline phase. Never infer it from
    # an absent stage alone, including when reading an interrupted journal.
    return (j.get("stagePass") is None and j.get("passGeneration") is None
            and j.get("phase") == "copying" and j.get("fileStartupStage") == "final"
            and j.get("filesystemStartupRecovery") is True and engine.plan.get("warm") is False)


def last_attempt(engine, member):
    record = member.get("fileMountRetry") or {}
    return (_stopped_copy(engine) and record.get("reason") == "mount-startup"
            and type(record.get("attempt")) is int and record["attempt"] == FINAL_RETRIES
            and record.get("passGeneration") == engine.journal.get("passGeneration", 0)
            and record.get("waiting") is False and bool(record.get("podUid"))
            and record["podUid"] != member.get("helperUid"))


def repeated_mount_failure(engine, member, pod, issued, *, include_last=False):
    """A hint to check eligibility sooner. Events cannot grant or revoke a permit."""
    from .block_ready import pod_warnings
    uid = member.get("helperUid")
    meta = _meta(pod)
    prior = member.get("fileMountRetry") or {}
    if (not _stopped_copy(engine) or not uid
            or meta.get("uid") != uid or meta.get("deletionTimestamp")
            or not unstarted(member, pod, issued)):
        return False
    same_pass = prior.get("passGeneration") == engine.journal.get("passGeneration", 0)
    if same_pass and not _another_attempt(prior, uid) and not (include_last and last_attempt(engine, member)):
        return False
    # Let Kubernetes exhaust more of its own mount backoff before the last recycle.
    threshold = 6 if same_pass and prior["attempt"] == FINAL_RETRIES - 1 else 3
    for event in pod_warnings(engine, pod):
        ref = event["involvedObject"]
        series = event.get("series") or {}
        count = series.get("count") if isinstance(series, dict) and "count" in series else event.get("count")
        if (event.get("reason") == "FailedMount" and ref.get("name") == meta.get("name")
                and ref.get("namespace") == engine.namespace and type(count) is int and count >= threshold):
            return True
    return False


def drain_final_mounts(engine, member):
    """Wait for Kubernetes to remove attachment records, including serial scratch."""
    from .clone_cleanup import Reclaim
    targets = {member["sourcePv"], member["destinationPv"]}
    name = engine.plan.get("stateClaim")
    mode = engine.plan.get("parallelCopies", 1)
    ceiling = (engine.journal.get("transferStats") or {}).get("ceiling")
    # Use the enforced upper bound. A transient one-slot grant does not
    # prove that other workers have released the shared scratch claim.
    serial = mode == 1 or (mode == "auto" and type(ceiling) is int and ceiling == 1)
    if name and serial:
        identity = engine.journal.get("stateClaimIdentity") or {}
        claim = engine.pvc(name) or {}
        volume = (claim.get("spec") or {}).get("volumeName")
        if (not volume or not identity.get("uid") or identity.get("name") != name
                or _meta(claim).get("uid") != identity["uid"]
                or not identity.get("token")
                or (_meta(claim).get("annotations") or {}).get("k8ator.example/state-token") != identity["token"]):
            raise CutoverError(["Cannot verify the run-state claim during filesystem recovery"])
        targets.add(volume)
    Reclaim(engine.api.get, engine.now, engine.sleep).wait_detached(targets, engine.now() + engine.idle_wait)


def check_worker(member, pod, issued):
    from .group_cutover import helper_trust_reasons
    meta, uid = _meta(pod), member.get("helperUid")
    progress = member.get("progress") or {}
    if (not uid or meta.get("uid") != uid or meta.get("deletionTimestamp")
            or meta.get("name") != _meta(issued)["name"] or not member.get("helperToken")
            or (meta.get("annotations") or {}).get("k8ator.example/helper-token") != member["helperToken"]
            or member.get("volumeMode") != "Filesystem" or member.get("step") != "copying"
            or progress.get("writeAttempted") or progress.get("targetCleared") or member.get("digest")
            or helper_trust_reasons(pod, issued)):
        raise CutoverError(["Cannot establish a safe pre-write filesystem retry"])
    worker, = pod["spec"]["containers"]
    wanted, = issued["spec"]["containers"]
    if (pod["spec"].get("volumes") != issued["spec"].get("volumes")
            or any(worker.get(k) != wanted.get(k) for k in ("name", "image", "command", "volumeMounts"))):
        raise CutoverError(["The failed filesystem worker changed"])


# A failed mount and an interrupted write need different proofs. Keep this retry path
# limited to attempts that could not have modified the destination.
def replace_copy(engine, member, pod, issued, path, reason, *, repeated=False):
    """Additional attempts require repeated final mount failures before a write permit."""
    meta, uid = _meta(pod), member.get("helperUid")
    name = member["sourceClaim"]
    previous = member.get("fileMountRetry") or {}
    generation = engine.journal.get("passGeneration", 0)
    attempt = 1
    if previous.get("passGeneration") == generation:
        if previous.get("waiting") and previous.get("podUid") == uid and previous.get("reason") == reason:
            attempt = previous.get("attempt", 1)
        elif (repeated and _stopped_copy(engine)
              and reason == "mount-startup" and _another_attempt(previous, uid)):
            attempt = previous["attempt"] + 1
        else:
            return False
    eligible = (unstarted(member, pod, issued) if reason == "mount-startup" else
                reason in LOST.values() and failure(pod, "copy", "before-copy") == reason)
    if not eligible:
        raise CutoverError(["Cannot establish a safe pre-write filesystem retry"])
    check_worker(member, pod, issued)
    engine.assert_writer()
    engine.assert_locks()
    engine._require_expected()
    member["fileMountRetry"] = dict(podUid=uid, reason=reason, passGeneration=generation, waiting=True, attempt=attempt)
    member["progress"] = dict(beforeWrite=True, writeAttempted=False, failedHelperUid=uid)
    engine.journal = engine.save_journal(engine.journal)
    engine.api.delete(path, delete_options(uid, meta["resourceVersion"]))
    if member.get("copyMounts"):
        from . import copy_mounts
        copy_mounts.remove(engine, member, issued)
    deadline = engine.now() + engine.idle_wait
    while (current := engine.pod(meta["name"])) is not None:
        if _meta(current).get("uid") != uid or engine.now() >= deadline:
            raise CutoverError(["Previous filesystem worker did not drain or was replaced"])
        yield
    finish_drain(engine, name)
    return True


def finish_drain(engine, name):
    # Includes the existing offline attachment barrier, or same-node/clone
    # checks during a live pass. Never detach a running application's mount.
    if _stopped_copy(engine):
        drain_final_mounts(engine, engine.journal["members"][name])
    engine.check_copy_placement(engine.journal["members"][name])
    row = engine.journal["members"][name]
    row["fileMountRetry"]["waiting"] = False
    row.pop("copyMounts", None)
    for key in ("helperUid", "helperToken", "writePermit", "receiptBinding", "progress", "copyPlacement", "nvmePermit"):
        row.pop(key, None)
    engine.journal = engine.save_journal(engine.journal)


def resume_drain(engine, member):
    """Resume after an interrupted delete without issuing another write permit."""
    from .group_cutover import helper_pod, helper_pod_name
    retry = member["fileMountRetry"]
    name = member["sourceClaim"]
    uid = retry["podUid"]
    progress = member.get("progress") or {}
    if (member.get("helperUid") != uid or retry["passGeneration"] != engine.journal.get("passGeneration", 0)
            or progress.get("failedHelperUid") != uid or progress.get("writeAttempted") is not False
            or progress.get("beforeWrite") is not True or progress.get("targetCleared")):
        raise CutoverError(["Interrupted filesystem recovery has no pre-write proof"])
    engine.assert_writer()
    engine.assert_locks()
    engine._require_expected()
    key = helper_pod_name(engine.namespace, engine.plan["runId"], name)
    deadline = engine.now() + engine.idle_wait
    while (current := engine.pod(key)) is not None:
        if _meta(current)["uid"] != uid or engine.now() >= deadline:
            raise CutoverError(["Interrupted filesystem recovery could not confirm the old worker stopped"])
        if not _meta(current).get("deletionTimestamp"):
            issued = helper_pod(engine.namespace, engine.plan["runId"], member, engine.plan, member["helperToken"],
                                startup_recovery=engine.journal.get("filesystemStartupRecovery"))
            path = f"/api/v1/namespaces/{quote(engine.namespace)}/pods/{quote(key)}"
            if not (yield from replace_copy(engine, member, current, issued, path, retry["reason"])):
                raise CutoverError(["Cannot resume filesystem worker replacement"])
            return
        yield
    finish_drain(engine, name)


def _multiple_claims(spec):
    volumes = ((spec.get("template") or {}).get("spec") or {}).get("volumes") or []
    names = {(v.get("persistentVolumeClaim") or {}).get("claimName") for v in volumes if isinstance(v, dict)}
    return len(names - {None, ""}) > 1


def enable_reader_retry(job, run, *, startup=False):
    """Only the managed controller can review a replacement scheduling gate."""
    if (not os.getenv("K8ATOR_CONTROLLER") or os.getenv("K8ATOR_RECONCILE") != "1"
            or os.getenv("K8ATOR_POD_PREFLIGHT") != "1"):
        return
    spec = job["spec"]
    spec["template"]["metadata"]["labels"][LABEL] = run
    # Additional Pods are always gated. Only two proven pre-start failures
    # can authorize release of the last multi-claim reader.
    spec["backoffLimit"] = 2 if startup and _multiple_claims(spec) else 1
    # Kubelet may report 137 for a deleted Pod that never started. This
    # permits creation of a *gated* Pod only. Exit 137 is never evidence
    # that a reader can be replaced or proof that a mount disconnected.
    spec["podFailurePolicy"] = {"rules": [{"action": "FailJob", "onExitCodes": {
        "containerName": "read", "operator": "NotIn", "values": [EXIT, 137] if startup else [EXIT]}}]}


def stalled_reader(pod):
    """The normal startup budget applies only after scheduling, never to a read."""
    from .block_cutover import STARTUP_SECONDS
    return unstarted_pod(pod, "read", STARTUP_SECONDS)


def unstarted_pod(pod, container, seconds):
    meta, spec, status = _meta(pod), pod.get("spec") or {}, pod.get("status") or {}
    if (meta.get("deletionTimestamp") or not meta.get("resourceVersion")
            or not spec.get("nodeName") or spec.get("schedulingGates")
            or status.get("phase") != "Pending" or status.get("initContainerStatuses")
            or status.get("ephemeralContainerStatuses")):
        return False
    states = status.get("containerStatuses") or []
    if len(states) != 1:
        return False
    state = states[0]
    if (state.get("name") != container or state.get("restartCount") != 0 or state.get("lastState")
            or state.get("containerID") or state.get("started") is not False or state.get("ready") is not False
            or state.get("state") != {"waiting": {"reason": "ContainerCreating"}}):
        return False
    for kind, value in (("PodScheduled", "True"), ("PodReadyToStartContainers", "False")):
        conditions = [c for c in status.get("conditions", []) if c.get("type") == kind]
        if len(conditions) != 1 or conditions[0].get("status") != value:
            return False
        cond = conditions[0]
        if (cond.get("observedGeneration", meta.get("generation")) != meta.get("generation")
                or not expired(cond.get("lastTransitionTime"), seconds)):
            return False
    return True


def _reader_matches(pod, job, expected, run):
    spec, meta = pod["spec"], _meta(pod)
    owners = [ref for ref in meta.get("ownerReferences", []) if ref.get("controller") is True]
    return (len(owners) == 1 and owners[0].get("kind") == "Job"
            and owners[0].get("uid") == _meta(job)["uid"] and owners[0].get("name") == _meta(job)["name"]
            and (meta.get("labels") or {}).get(LABEL) == run
            and spec.get("automountServiceAccountToken") is False
            and not spec.get("initContainers") and not spec.get("ephemeralContainers")
            and (spec.get("serviceAccountName") or "default") == (expected.get("serviceAccountName") or "default")
            and spec.get("volumes") == expected["volumes"] and len(spec.get("containers", [])) == 1
            and all(spec["containers"][0].get(k) == expected["containers"][0].get(k)
                    for k in ("name", "image", "command", "args", "volumeMounts", "volumeDevices")))


def reader_warning(pod, namespace, read):
    """Expedite only a proven, still unstarted multi-claim reader."""
    meta = _meta(pod)
    if (not unstarted_pod(pod, "read", 0) or not _multiple_claims({"template": pod})
            or not meta.get("uid") or meta.get("namespace") != namespace):
        return False
    return repeated_warning(meta, read)


def repeated_warning(meta, read):
    path = f"/api/v1/namespaces/{quote(meta['namespace'])}/events?fieldSelector=involvedObject.uid%3D{quote(meta['uid'])}&limit=50"
    for event in read(path).get("items", []):
        ref = event.get("involvedObject") or {}
        count = (event.get("series") or {}).get("count", event.get("count"))
        if (event.get("type") == "Warning" and event.get("reason") in {"FailedMount", "FailedAttachVolume"}
                and ref.get("kind") == "Pod" and all(ref.get(k) == meta[k] for k in ("name", "namespace", "uid"))
                and type(count) is int and count >= 3):
            return True
    return False


def reconcile(api, namespace, collect):
    """Review gated replacements and readers stalled before startup. A closed dashboard cannot strand a retry."""
    from .mount_gate import GATE
    base = f"/api/v1/namespaces/{quote(namespace)}/pods"
    page = api.get(base + "?fieldSelector=status.phase%3DPending&labelSelector=" + quote(LABEL, safe=""))
    for pod in page["items"]:
        meta = _meta(pod)
        run = (meta.get("labels") or {}).get(LABEL, "")
        jobs = [o["name"] for o in meta.get("ownerReferences", [])
                if o.get("controller") and o.get("kind") == "Job"]
        if (len(jobs) == 1 and re.fullmatch(r"k8ator-fr-[0-9a-f]{20}", jobs[0])
                and re.fullmatch(r"[A-Za-z0-9][-A-Za-z0-9_.]{0,39}", run)):
            try:
                if (any(g.get("name") == GATE for g in pod["spec"].get("schedulingGates", []))
                        or stalled_reader(pod) or reader_warning(pod, namespace, api.get)):
                    collect(dict(namespace=namespace, runId=run, jobName=jobs[0], collect=True), meta["uid"])
            except Exception as error:
                print(f"Reader recovery deferred in {namespace} ({type(error).__name__})", flush=True)


def replace_reader(journal, job, pods, candidate_uid, expected_job, read, live, save, kube, token):
    """Bind the replacement UID durably before allowing it to mount anything."""
    from .fresh_read import FreshReadError, verifier_members
    from .mount_gate import GATE, MountGateRefusal
    from .worker_policy import release_reader

    verifier = journal["freshVerifier"]
    ns, run = journal["namespace"], journal["runId"]
    old_uid = verifier.get("retryOf") or verifier["podUid"]
    allow_startup = journal.get("filesystemStartupRecovery") is True
    if (not has_retry(job, allow_startup) or not has_retry(expected_job, allow_startup)
            or _meta(job).get("name") != _meta(expected_job)["name"]
            or _meta(job).get("uid") != verifier["jobUid"] or _meta(job).get("deletionTimestamp")
            or verifier.get("runId") != run or verifier["seq"] != journal["freshSeq"]
            or journal.get("reopenAuthorized") is not False or journal.get("executionStopped")
            or any(s.get("restored") for s in journal.get("scale", {}).values())
            or any(c.get("status") == "True" and c.get("type") in ("Failed", "FailureTarget", "Complete")
                   for c in (job.get("status") or {}).get("conditions", []))):
        return
    expected = expected_job["spec"]["template"]["spec"]
    by_uid = {_meta(p)["uid"]: p for p in pods}
    if (candidate_uid not in by_uid or len(by_uid) != len(pods)
            or not all(_reader_matches(p, job, expected, run) for p in pods)):
        return
    ids = verifier_members(journal)
    if ids != verifier["members"]:
        raise FreshReadError("Filesystem retry identities changed")
    startup = verifier.get("startupRetry")
    if startup and (startup != old_uid or journal.get("filesystemStartupRecovery") is not True):
        return
    from . import verification_mounts as mounts
    candidate = by_uid[candidate_uid]
    staged = (verifier.get("stagger") or {}).get("reader") == candidate_uid
    if staged and candidate["spec"].get("schedulingGates"):
        if (not allow_startup or len(pods) != 1 or candidate_uid != verifier["podUid"]
                or candidate["spec"].get("nodeName") or _meta(candidate).get("deletionTimestamp")):
            return
        if not expired(_meta(candidate).get("creationTimestamp"), mounts.budget(ids)):
            mounts.advance(journal, candidate, expected_job, read, live, save, kube, token)
            return
        _expire_gated(job, verifier, candidate, ns, kube, token)
        return
    first = verifier.get("firstStartupUid")
    if first and (first in by_uid or first == old_uid or not startup or len(ids) < 2
                  or job["spec"].get("backoffLimit") != 2):
        return
    if (startup and verifier.get("retryOf") == startup and not first
            and candidate_uid == verifier["podUid"] and candidate_uid != old_uid
            and len(pods) == 1 and len(ids) > 1 and job["spec"].get("backoffLimit") == 2
            and expected_job["spec"].get("backoffLimit") == 2 and stalled_reader(by_uid[candidate_uid])):
        # Move the existing handshake to the next UID. Persist this together
        # with the new cancellation intent, only after checking every binding.
        verifier = dict(verifier, firstStartupUid=old_uid)
        verifier.pop("retryOf")
        verifier.pop("stagger", None)
        old_uid, startup = candidate_uid, None
    old = by_uid.get(old_uid)
    if candidate_uid == old_uid:
        # Persist intent first. A controller restart can repeat this conditional
        # delete, but cannot delete a replacement or cancel a running reader.
        # A direct first reader has no preparation Pods. Preserve the normal
        # unstarted-reader warning path, then force staging on its replacement.
        unpaced = not staged or mounts.direct(verifier["stagger"], len(ids))
        if (len(pods) != 1 or verifier.get("retryOf") or not allow_startup
                or not (stalled_reader(old) or (unpaced and mounts.plan(journal, old_uid, stalled=True)
                                               and reader_warning(old, ns, read)))):
            return
        for name in ids:
            if live(name, strict=True) != ids[name]:
                raise FreshReadError("Filesystem startup binding changed")
        meta = _meta(old)
        if not startup:
            save(dict(journal, freshVerifier=dict(verifier, startupRetry=old_uid)))
        path = f"/api/v1/namespaces/{quote(ns)}/pods/{quote(meta['name'])}"
        response = kube("DELETE", path, delete_options(old_uid, meta["resourceVersion"]), token)
        if isinstance(response, dict) and response.get("code") not in (None, 200, 202, 404):
            raise FreshReadError("Could not cancel the unstarted reader")
        return
    new = by_uid[candidate_uid]
    if (set(by_uid) - {candidate_uid, old_uid}
            or (verifier.get("retryOf") and verifier["podUid"] != candidate_uid)
            or _meta(new).get("deletionTimestamp") or new["spec"].get("nodeName")
            or not any(g["name"] == GATE for g in new["spec"].get("schedulingGates", []))):
        return
    # A gated Pod keeps the Job alive forever without a completion TTL.
    # Expire only this unscheduled replacement. Never time an active read.
    if expired(_meta(new).get("creationTimestamp")):
        _expire_gated(job, verifier, new, ns, kube, token)
        return
    if startup:
        # A terminating Pod can still hold the old mount. Also check the
        # unfiltered inventory below in case its job label disappeared.
        if old is not None:
            return
    elif old is None or not failure(old, "read", "verify"):
        return
    volumes = {v["pv"] for v in ids.values()}
    for path in ("/apis/storage.k8s.io/v1/volumeattachments", f"/api/v1/namespaces/{quote(ns)}/pods"):
        result = read(path)
        if _meta(result).get("continue"):
            raise FreshReadError("Incomplete attachment or consumer inventory")
        for item in result["items"]:
            if path.endswith("volumeattachments"):
                if item["spec"]["source"].get("persistentVolumeName") in volumes:
                    return
            elif startup and _meta(item)["uid"] == old_uid:
                return
            elif (_meta(item)["uid"] not in {old_uid, candidate_uid}
                  and item["status"].get("phase") not in ("Succeeded", "Failed")
                  and any(v.get("persistentVolumeClaim", {}).get("claimName") in ids
                          for v in item["spec"].get("volumes", []))):
                return
    for name in ids:
        if live(name, strict=True) != ids[name]:
            raise FreshReadError("Filesystem retry binding changed")
    if not verifier.get("retryOf"):
        updated = dict(verifier, retryOf=old_uid, podUid=candidate_uid)
        updated.pop("stagger", None)
        stagger = mounts.plan(journal, candidate_uid, stalled=True)
        if stagger:
            save(dict(journal, freshVerifier=dict(updated, stagger=stagger)))
            return
        save(dict(journal, freshVerifier=updated))
    try:
        release_reader(kube, token, ns, expected_job, verifier["jobUid"], new)
    except MountGateRefusal as error:
        raise FreshReadError(str(error)) from error


def _expire_gated(job, verifier, pod, ns, kube, token):
    # Only retire the pinned, still gated Pod and its dependents. Do not
    # time out a read that another controller has just released.
    meta = _meta(pod)
    result = kube("DELETE", f"/api/v1/namespaces/{quote(ns)}/pods/{quote(meta['name'])}",
                  delete_options(meta["uid"], meta["resourceVersion"]), token)
    if isinstance(result, dict) and result.get("code") in (None, 200, 202):
        path = f"/apis/batch/v1/namespaces/{quote(ns)}/jobs/{quote(_meta(job)['name'])}"
        kube("DELETE", path, {"preconditions": {"uid": verifier["jobUid"],
             "resourceVersion": _meta(job)["resourceVersion"]}, "propagationPolicy": "Background"}, token)


def has_retry(job, startup=None):
    spec = job.get("spec") or {}
    rules = (spec.get("podFailurePolicy") or {}).get("rules", [])
    if startup is None:
        return has_retry(job, False) or has_retry(job, True)
    # Jobs created before the additional startup retry keep their original budget.
    limit = spec.get("backoffLimit")
    permitted = limit == 1 or (limit == 2 and startup and _multiple_claims(spec))
    return (permitted and len(rules) == 1 and rules[0].get("action") == "FailJob"
            and rules[0].get("onExitCodes") == {"containerName": "read", "operator": "NotIn",
                                                 "values": [EXIT, 137] if startup else [EXIT]})


def expired(created, seconds=180):
    if not isinstance(created, str):
        return False
    try:
        then = datetime.fromisoformat(created.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - then).total_seconds() >= seconds
    except (ValueError, TypeError):
        return False
