"""Fresh reads from the rebound raw PVC, independent of the storage provider."""
from contextlib import ExitStack, closing
import errno
import hashlib
import http.client
import json
import mmap
import os
import re
import stat
import sys
import time

from .block_cutover import (ApiStatusError, BlockCopyError, CutoverError, _logical_sector, _meta,
                            _require_block, _size_fd, delete_options, hashed_name, q)
from .bounded_io import poll_delays
from . import auto_slots, control_pressure, copy_pool, reader_diagnostics, restart_pacing
from .raw_policy import gated
from .mount_gate import MountGateRefusal, arm, review_and_release


_SYS_BLOCK = "/sys/dev/block"


def offsets(source, target, sector):
    """Check the source extent and, for larger targets, both ends of the zero tail."""
    if (sector not in (512, 1024, 2048, 4096) or not 0 < source <= target
            or source % sector or target % sector):
        raise BlockCopyError("invalid block readiness geometry")
    points = {0, source // 2 // sector * sector, source - sector, target - sector}
    if source < target:
        points.add(source)
    return sorted(points)


def fingerprint(source, target, sector, read):
    digest = hashlib.sha256()
    for offset in offsets(source, target, sector):
        data = read(offset)
        if len(data) != sector:
            raise BlockCopyError("short device readiness read")
        digest.update(data)
    return digest.hexdigest()


def reference(fd, source, target, sector):
    """Keep only a digest. The mover still verifies the entire disk and zero tail."""
    def read(offset):
        return os.pread(fd, sector, offset) if offset < source else bytes(sector)
    return {"sampleSha256": fingerprint(source, target, sector, read), "logicalSector": sector}


def read_device(path, source, target, sector):
    # Bypass the host page cache. An old attachment can still have cached data.
    offsets(source, target, sector)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECT | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        device = _require_block(fd)
        if _size_fd(fd) != target or _logical_sector(fd) != sector:
            raise BlockCopyError("unexpected device capacity or sector size")
        with mmap.mmap(-1, sector) as buf:
            def read(offset):
                return buf[:os.preadv(fd, [buf], offset)]
            digest = fingerprint(source, target, sector, read)
        if (_require_block(fd) != device or os.stat(path, follow_symlinks=False).st_rdev != device
                or _size_fd(fd) != target or _logical_sector(fd) != sector):
            raise BlockCopyError("device changed during readiness check")
        return digest
    finally:
        os.close(fd)


def missing_device(path):
    try:
        info = os.stat(path, follow_symlinks=False)
        if not stat.S_ISBLK(info.st_mode):
            return None
        device = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
        os.stat(_SYS_BLOCK)
        try:
            os.lstat(f"{_SYS_BLOCK}/{device}")
        except FileNotFoundError:
            return device
    except OSError:
        pass
    return None


def missing_devices(source, dest):
    paths = {"source": source, "destination": dest}
    return {side: dev for side, path in paths.items() if (dev := missing_device(path))}


def missing_at_startup(source, dest, filename):
    """A missing identity attribute alone is not evidence of device loss."""
    missing = missing_devices(source, dest)
    if any(filename == f"{_SYS_BLOCK}/{device}/{field}"
           for device in missing.values() for field in ("uuid", "diskseq")):
        return missing
    return {}


def check_copy_devices(source, dest, size, target):
    """Trigger stale mappings with uncached reads before opening for write."""
    try:
        for path, capacity in ((source, size), (dest, target)):
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                _require_block(fd)
                sector = _logical_sector(fd)
            finally:
                os.close(fd)
            read_device(path, capacity, capacity, sector)
    except (OSError, BlockCopyError) as exc:
        error = BlockCopyError(str(exc))
        error.before_write = True
        error.missing = missing_devices(source, dest)
        raise error from exc


# A tokenless copy pod may be cancelled during attachment only while the
# coordinator has never released its write gate. Pod phase alone cannot
# prove that a container did not start concurrently with cancellation.
PERMIT = "k8ator.example/raw-copy-uid"
REFRESH = "k8ator.example/permit-refresh"
TRANSFER = "k8ator.example/nvme-transfer"
GATE_VOLUME = {"name": "write-permit", "downwardAPI": {"defaultMode": 292, "items": [
    {"path": "uid", "fieldRef": {"apiVersion": "v1", "fieldPath": "metadata.uid"}},
    {"path": "transfer", "fieldRef": {"apiVersion": "v1", "fieldPath": f"metadata.annotations['{TRANSFER}']"}},
    {"path": "permit", "fieldRef": {"apiVersion": "v1", "fieldPath": f"metadata.annotations['{PERMIT}']"}}
]}}
GATE_MOUNT = {"name": "write-permit", "mountPath": "/run/k8ator-permit", "readOnly": True}


def wait_for_permit(*, report_wait=False):
    """Wait for the projected approval to name this exact Pod incarnation."""
    from pathlib import Path
    root = Path(GATE_MOUNT["mountPath"])
    uid = (root / "uid").read_text()
    start = time.monotonic()
    reported = False
    for delay in poll_delays():
        permit = (root / "permit").read_text()
        elapsed = time.monotonic() - start
        if uid and permit == uid:
            if reported:
                print(json.dumps({"permitWaitMs": round(elapsed * 1000)}), flush=True)
            return (root / "transfer").read_text()
        if elapsed >= 180:
            raise BlockCopyError("write approval was not observed")
        if report_wait and not reported and uid and not permit and elapsed >= 3:
            print(json.dumps({"waitingForPermit": uid}), flush=True)
            reported = True
        # The Downward API volume is local. Short early checks do not
        # contact the API server or change who can grant a write. Back
        # off normally if projection is slow and retain the same deadline.
        time.sleep(min(delay, .1) if elapsed < 5 and report_wait else delay)


def refresh_permit(engine, member, pod, path, log):
    """Hint to kubelet to reproject an existing approval. Never issue a permit here."""
    from . import nvme_transfer
    meta, uid = _meta(pod), member.get("helperUid")
    annotations = meta.get("annotations") or {}
    spec = pod.get("spec") or {}
    workers = spec.get("containers") or []
    flag = {"Block": "--detect-missing", "Filesystem": "--await-mount"}.get(member.get("volumeMode"))
    # Either tokenless worker can observe a stale projection. A reminder
    # never grants access, and a filesystem Pod cannot carry device pins.
    if (not uid or not log or not flag
            or (flag == "--await-mount" and (TRANSFER in annotations or (member.get("copyPlacement") or {}).get("nvme")))
            or member.get("step") != "copying" or member.get("writePermit") != uid
            or meta.get("uid") != uid or not meta.get("resourceVersion") or meta.get("deletionTimestamp")
            or annotations.get(PERMIT) != uid or REFRESH in annotations
            or not member.get("helperToken") or annotations.get("k8ator.example/helper-token") != member["helperToken"]
            or (pod.get("status") or {}).get("phase") != "Running"
            or len(workers) != 1 or flag not in workers[0].get("command", [])
            or GATE_MOUNT not in workers[0].get("volumeMounts", [])
            or GATE_VOLUME not in spec.get("volumes", [])
            or log.rstrip().rsplit("\n", 1)[-1] != json.dumps({"waitingForPermit": uid})):
        return False
    placement = nvme_transfer.placement(member)
    pins = placement.get("nvme")
    if ((pins and placement.get("podUid") != uid)
            or annotations.get(TRANSFER) != (nvme_transfer.encode(pins) if pins else None)):
        return False
    engine.assert_writer()
    engine.assert_locks()
    try:
        engine.api.patch(path, {"metadata": {"uid": uid, "resourceVersion": meta["resourceVersion"],
                                            "annotations": {REFRESH: uid}}})
    except (ApiStatusError, OSError, http.client.HTTPException):
        # A conflict, denial or lost response leaves the original wait in force.
        print("Permit refresh unavailable. Waiting for the original approval.", file=sys.stderr)
    return True


def pod_warnings(engine, pod):
    """Best-effort UID-scoped read. Events never authorize data access."""
    uid = _meta(pod).get("uid")
    if not uid:
        return []
    try:
        result = engine.api.get(f"/api/v1/namespaces/{q(engine.namespace)}/events?fieldSelector=involvedObject.uid%3D{q(uid)}&limit=50")
        return [event for event in result.get("items", [])
                if event.get("type") == "Warning" and (event.get("involvedObject") or {}).get("uid") == uid
                and (event.get("involvedObject") or {}).get("kind") == "Pod"]
    except (ApiStatusError, CutoverError, OSError, http.client.HTTPException, AttributeError, ValueError, TypeError, KeyError):
        return []


def startup_diagnostic(engine, pod):
    fallback = "Check Pod events and CSI attachment status before retrying."
    reasons = {event["reason"] for event in pod_warnings(engine, pod) if isinstance(event.get("reason"), str)}
    if reasons & {"FailedMount", "FailedMapVolume", "FailedAttachVolume"}:
        return ("Kubernetes reported a volume attachment or mount failure. Keep writers stopped. "
                "Check the PVC, PV and VolumeAttachment with the CSI administrator. Retry after publication recovers.")
    if "FailedScheduling" in reasons:
        return "Check claim binding, node placement and scheduling events before retrying."
    return fallback


RAW_EXIT = 78
INTERRUPTED = "Raw disk I/O failed. Keep applications stopped until the original source and full rewrite are verified."


def interruption(pod, member):
    """Only a typed termination record can retire a partially written device."""
    from . import fs_recovery, worker_loss
    from .block_cutover import RAW_IO_ERRORS
    signal = fs_recovery._termination(pod, "copy", RAW_EXIT)
    if (not isinstance(signal, dict) or set(signal) != {"rawIO", "attempt", "restart"}
            or signal["rawIO"] not in RAW_IO_ERRORS.values() or not member.get("helperToken")
            or signal["attempt"] != worker_loss.attempt_id(member)):
        return {}
    return dict(signal, blockFailure=INTERRUPTED, beforeWrite=False)


def _same_stop(engine, *, observing=False):
    from .mount_wait import stopped_generations
    j = engine.journal
    return (engine.plan.get("warm") is False and j.get("stagePass") is None
            and j.get("rawRecoveryStage") == "handoff" and j.get("phase") == "copying"
            and j.get("reopenAuthorized") is False and (not j.get("coordinatorRestarts")
                or (observing and getattr(engine, "_raw_observing", False) and j.get("coordinatorRestarts") == 1
                    and j.get("rawObserver") == engine.writer_uid))
            and j.get("writerPodUid") == engine.writer_uid and bool(engine.writer_uid)
            and not getattr(engine, "_copy_failed", False)
            and getattr(engine, "_raw_stop", None) == stopped_generations(engine))


def restart_allowed(engine, member, pod, issued, hold_uid, proof):
    """A terminated, gated writer may restart only under the original stopped copy."""
    from . import worker_loss
    from .block_cutover import valid_restart
    from .group_cutover import helper_trust_reasons
    meta, spec = _meta(pod), pod["spec"]
    placement = member.get("copyPlacement") or {}
    uid = member["helperUid"]
    statuses = (pod.get("status") or {}).get("containerStatuses") or []
    target = (member.get("blockCapacities") or {}).get("target", member.get("bytes"))
    if (not valid_restart(proof, member.get("bytes"), target) or not gated()
            or not _same_stop(engine) or not meta.get("resourceVersion") or meta.get("namespace") != engine.namespace
            or helper_trust_reasons(pod, issued) or placement.get("holder") != hold_uid
            or placement.get("rawAttempt") != worker_loss.attempt_id(member)
            or engine.plan.get("confirmOverwriteDestination") is not True or engine.plan.get("copyNode")
            or engine.journal.get("phase") != "copying" or engine.journal.get("reopenAuthorized") is not False
            or engine.journal.get("rawBlockRecovery") is not True or engine.journal.get("monitoredReader") is not True
            or member.get("step") != "copying" or member.get("intent") != "copy" or member.get("workerFailover")
            or member.get("written") is not False or member.get("copyPass") not in (None, "final-quiesced")
            or not hold_uid or hold_uid == uid or member.get("sourceHoldUid")
            or not placement.get("nodeUid") or placement.get("podUid") != uid
            or placement.get("node") != spec.get("nodeName") or member.get("blockNode") != placement["node"]
            or member.get("writePermit") != uid or meta.get("annotations", {}).get(PERMIT) != uid
            or not member.get("helperToken") or meta["annotations"].get("k8ator.example/helper-token") != member["helperToken"]
            or spec.get("restartPolicy") != "Never" or spec.get("automountServiceAccountToken") is not False
            or spec.get("ephemeralContainers") or spec.get("volumes") != issued["spec"].get("volumes")
            or spec["containers"][0].get("volumeDevices") != issued["spec"]["containers"][0].get("volumeDevices")
            or len(statuses) != 1 or statuses[0].get("name") != "copy" or statuses[0].get("restartCount") != 0):
        return False
    exit_state = (statuses[0].get("state") or {}).get("terminated") or {}
    if (pod["status"]["phase"] != "Failed" or exit_state.get("exitCode") != RAW_EXIT
            or exit_state.get("reason") != "Error" or not exit_state.get("finishedAt")
            or not exit_state.get("containerID") or exit_state["containerID"] != statuses[0].get("containerID")):
        return False
    worker_loss._pair(engine, member)
    check_restart_node(engine, placement)
    return True


def check_restart_node(engine, pin):
    from . import worker_loss
    uid, ready, taints = worker_loss._node(engine, pin["node"])
    if (uid != pin["nodeUid"] or ready != ["True"]
            or any(t.get("key") == worker_loss.OUT_OF_SERVICE for t in taints)):
        raise CutoverError(["Original copy node changed or became unavailable during device recovery"])


def check_restart_gate(engine, member, pod, request):
    from . import worker_loss
    from .group_cutover import workload_blockers
    check_restart_node(engine, request)
    worker_loss._pair(engine, member)
    if (not _same_stop(engine) or request["waiting"] is not False or not member.get("sourceHoldUid")
            or request["attempt"] == worker_loss.attempt_id(member)
            or member["sourceHoldUid"] == request["holdUid"] or member["helperUid"] == request["uid"]
            or pod["spec"].get("nodeName") != request["node"] or not gated()
            or engine.plan.get("warm") or engine.plan.get("confirmOverwriteDestination") is not True):
        raise CutoverError(["Missing fresh source holder or copy identity after device loss"])
    attachment_ids(engine, member, request["node"])
    reasons = workload_blockers(engine.claim_names(), engine.list_objects(), engine.plan, "write", engine.helper_uids())
    if reasons:
        raise CutoverError(reasons)


def attachment_ids(engine, member, node):
    """Pin the two live VolumeAttachment UIDs so a detach and reattach is observable."""
    from . import worker_loss
    attached = worker_loss._attachments(engine, member)
    drivers = {member[k + "Pv"]: member[k + "Driver"] for k in ("source", "destination")}
    if (len(attached) != 2 or {v["spec"]["source"]["persistentVolumeName"] for v in attached} != set(drivers)
            or any(v["spec"].get("nodeName") != node or _meta(v).get("deletionTimestamp")
                   or v["spec"]["attacher"] != drivers[v["spec"]["source"]["persistentVolumeName"]]
                   or not _meta(v).get("uid") or v.get("status", {}).get("detachError")
                   or v.get("status", {}).get("attached") is not True for v in attached)):
        raise CutoverError(["Cannot confirm both disk attachments"])
    return tuple(sorted((v["spec"]["source"]["persistentVolumeName"], _meta(v)["uid"]) for v in attached))


def copy_gate(engine, member, pod, issued, path):
    command = issued["spec"]["containers"][0]["command"]
    filesystem = "--await-mount" in command
    if not filesystem and "--detect-missing" not in command:
        return False
    meta, uid = _meta(pod), member["helperUid"]
    if (meta.get("annotations") or {}).get(PERMIT) == uid:
        if member.get("writePermit") != uid:
            raise CutoverError(["Unexpected write approval on copy worker"])
        return False
    if meta.get("deletionTimestamp") or member.get("writePermit"):
        raise CutoverError(["Copy worker stopped or lost write approval"])
    if pod.get("status", {}).get("phase") == "Running":
        if (member.get("fileMountRetry") or {}).get("waiting"):
            raise CutoverError(["A cancelled filesystem helper cannot receive write approval"])
        engine.assert_writer()
        engine.assert_locks()
        request = member.get("copyRecovery") or {}
        if "restart" in request:
            check_restart_gate(engine, member, pod, request)
        elif "--block-attempt" in command and member.get("copyPlacement") and member.get("sourceHoldUid"):
            from . import worker_loss, mount_wait
            if getattr(engine, "_raw_stop", None) is None:
                engine._raw_stop = mount_wait.stopped_generations(engine)
            member["copyPlacement"].update(holder=member["sourceHoldUid"], rawAttempt=worker_loss.attempt_id(member))
            from . import raw_observer
            raw_observer.remember(engine, member, pod)
        if filesystem and "--durable-stage" in command:
            from . import stage_retry
            stage_retry.before_permit(engine, member, pod, issued)
        annotations = {PERMIT: uid}
        from . import nvme_transfer
        nvme_transfer.pin_local_copy(engine, member, pod)
        nvme_transfer.check_continuity(member)
        placement = nvme_transfer.placement(member)
        if placement.get("nvme"):
            if placement["podUid"] != uid:
                raise CutoverError(["NVMe pins belong to a previous worker"])
            annotations[TRANSFER] = nvme_transfer.encode(placement["nvme"])
        engine.live_binding(member)
        # The patch can reach kubelet even if its response is lost. Record the permit
        # first so recovery never treats a possibly authorized worker as safe to cancel.
        member["writePermit"] = uid
        engine.journal = engine.save_journal(engine.journal)
        engine.api.patch(path, {"metadata": {"uid": uid, "resourceVersion": meta["resourceVersion"],
                                             "annotations": annotations}})
    return False


def retry_copy(engine, member, failure, pod, issued, path, *, hold_uid=None):
    """One stopped retry. An interrupted write requires additional evidence."""
    restart = failure.get("restart")
    before = failure.get("beforeWrite") is True
    missing = failure.get("missingDevices", {})
    if (not gated() or not isinstance(missing, dict) or (before and not missing)
            or (not before and (not restart or failure != interruption(pod, member)))
            or (before and "restart" in failure) or member.get("volumeMode") != "Block"
            or engine.plan.get("warm") or member.get("written") or member.get("copyRecovery")
            or (member.get("progress") or {}).get("writeAttempted") or member.get("digest")
            or not set(missing) <= {"source", "destination"}
            or not all(isinstance(v, str) and re.fullmatch(r"[0-9]{1,7}:[0-9]{1,7}", v)
                       for v in missing.values())):
        return False
    uid = member["helperUid"]
    spec = pod["spec"]
    worker, = issued["spec"]["containers"]
    if (_meta(pod).get("uid") != uid or _meta(pod).get("deletionTimestamp") or not spec.get("nodeName")
            or (pod["status"]["phase"] != "Failed" and not (
                pod["status"]["phase"] == "Pending" and not member.get("writePermit")
                and not (_meta(pod).get("annotations") or {}).get(PERMIT)))
            or len(spec["containers"]) != 1
            or any(spec["containers"][0].get(k) != worker.get(k) for k in ("image", "command"))
            or "--detect-missing" not in worker["command"]):
        raise CutoverError(["Cannot verify failed block worker"])
    if not before and not restart_allowed(engine, member, pod, issued, hold_uid, restart):
        return False
    engine.assert_writer()
    engine.assert_locks()
    member.setdefault("progress", {}).update(failedHelperUid=uid, phase="waiting for device detach",
                                             beforeWrite=before, writeAttempted=not before)
    member["copyRecovery"] = dict(uid=uid, node=spec["nodeName"], devices=missing, waiting=True)
    holder = hold_uid or member.get("sourceHoldUid")
    if not before:
        member["copyRecovery"].update(restart=restart, nodeUid=member["copyPlacement"]["nodeUid"],
                                      rawIO=failure["rawIO"], attempt=failure["attempt"])
    if holder and ("source" in missing or not before) and gated():
        if (holder == uid or member.get("blockNode") != spec["nodeName"]
                or member.get("sourceHoldUid", holder) != holder):
            raise CutoverError(["Cannot verify the source holder for this copy"])
        member["copyRecovery"]["holdUid"] = holder
    if not engine.plan.get("copyNode"):
        member["blockNode"] = spec["nodeName"]
    engine.journal = engine.save_journal(engine.journal)
    engine.api.delete(path, delete_options(uid, _meta(pod)["resourceVersion"]))
    if member.get("sourceHoldUid"):
        from . import block_release
        block_release.remove(engine, member)
        engine.journal["members"][member["sourceClaim"]].pop("sourceHoldUid", None)
        engine.journal = engine.save_journal(engine.journal)
    # Yield while CSI releases this pair. Other copy slots must keep advancing.
    from . import worker_loss
    deadline = engine.now() + engine.idle_wait
    while True:
        row = engine.journal["members"][member["sourceClaim"]]
        old = engine.pod(_meta(pod)["name"])
        held = holder and engine.pod(pod_name(engine.namespace, engine.plan["runId"], member["sourceClaim"]))
        if (engine.now() >= deadline or (old and _meta(old).get("uid") != uid)
                or (held and _meta(held).get("uid") != holder) or getattr(engine, "_copy_failed", False)):
            raise CutoverError(["Unable to prove release of the failed block worker and its attachments"])
        if not old and not held and not worker_loss._attachments(engine, row):
            break
        yield
    engine.check_copy_placement(row)
    if engine.pod(_meta(pod)["name"]) is not None:
        raise CutoverError(["Previous block worker did not terminate"])
    if holder and engine.pod(pod_name(engine.namespace, engine.plan["runId"], member["sourceClaim"])) is not None:
        raise CutoverError(["Previous source holder did not terminate"])
    row = engine.journal["members"][member["sourceClaim"]]
    if not before:
        if not _same_stop(engine):
            raise CutoverError([INTERRUPTED])
        check_restart_node(engine, row["copyRecovery"])
        worker_loss._pair(engine, row)
    row["copyRecovery"]["waiting"] = False
    from .nvme_transfer import placement
    previous = placement(row).get("nvme")
    if previous and row.get("writePermit"):
        row["copyRecovery"]["previousNvme"] = previous
    row.pop("copyPlacement", None)
    row.pop("nvmePermit", None)
    if before:
        row.pop("progress")
    else:
        row["progress"]["phase"] = "rechecking source before full rewrite"
        row.pop("copySample", None)
        row["done"] = 0
    row.pop("helperUid")
    row.pop("helperToken")
    row.pop("writePermit", None)
    engine.journal = engine.save_journal(engine.journal)
    return True


def observe(source, target, sector, timeout, recover=False):
    deadline = time.monotonic() + timeout
    delays = poll_delays()
    while True:
        try:
            return read_device("/dev/volume", source, target, sector)
        except OSError as exc:
            # A disappearing path can also fail an uncached read with
            # EOPNOTSUPP. Only a missing sysfs identity permits recovery.
            disconnected = recover and exc.errno in (
                errno.ENXIO, errno.ENODEV, errno.EIO, errno.EREMOTEIO, errno.EOPNOTSUPP)
            if disconnected:
                exc.missing_device = missing_device("/dev/volume")
                if exc.missing_device:
                    raise
            left = deadline - time.monotonic()
            if left <= 0 or (not disconnected and exc.errno not in (
                    errno.EAGAIN, errno.EBUSY, errno.EIO, errno.ENODEV,
                    errno.ENOENT, errno.ENXIO, errno.ETIMEDOUT)):
                raise
            time.sleep(min(left, next(delays)))


def main(args):
    try:
        recover = args[-1:] == ["--detect-missing"]
        sample = observe(*map(int, args[:-1] if recover else args), recover=recover)
        result = {"sampleSha256": sample}
    except (BlockCopyError, OSError) as exc:
        result = {"error": str(exc)[:240]}
        if getattr(exc, "missing_device", None):
            result["missingDevice"] = exc.missing_device
    with open("/dev/termination-log", "w") as log:
        json.dump(result, log)
    return int("error" in result)


def pod_name(namespace, run, claim):
    return hashed_name("k8ator-rd", run, "rebound-read", namespace, run, claim)


def reader(plan, claim, source, target, sector, timeout, *, raw_recovery=None, node=None):
    from .cutover_api import block_probe_pod
    from .group_cutover import RUN_LABEL, same_node_affinity
    ns, run = plan["namespace"], plan["runId"]
    pod = block_probe_pod(ns, pod_name(ns, run, claim), claim, plan["image"], plan.get("supplementalGroup"))
    pod["metadata"]["labels"] = {RUN_LABEL: run, "app.kubernetes.io/name": "k8ator-device-read"}
    spec = pod["spec"]
    if plan.get("copyNode"):
        spec["nodeSelector"] = {"kubernetes.io/hostname": plan["copyNode"]}
    elif node:
        spec["affinity"] = same_node_affinity(node)
    spec["activeDeadlineSeconds"] = timeout
    spec["containers"][0]["command"] = [
        "python", "-m", "k8ator.block_ready", str(source), str(target), str(sector), str(timeout)]
    if raw_recovery is None:
        raw_recovery = gated()
    if raw_recovery:
        spec["containers"][0]["command"].append("--detect-missing")
    return arm(pod)


class MissingDevice(CutoverError):
    def __init__(self, node, device):
        super().__init__([f"Block device {device} disappeared on {node}"])
        self.node = node
        self.device = device


def checked_result(pod, expected):
    status = pod.get("status") or {}
    containers = status.get("containerStatuses") or []
    if len(containers) != 1 or containers[0].get("name") != "probe":
        raise CutoverError(["No raw device reader result"])
    state = (containers[0].get("state") or {}).get("terminated") or {}
    try:
        data = json.loads(state.get("message") or "{}")
    except (TypeError, ValueError):
        data = None
    if status.get("phase") != "Succeeded" or state.get("exitCode") != 0:
        detail = data.get("error") if isinstance(data, dict) else None
        device = data.get("missingDevice") if isinstance(data, dict) else None
        node = (pod.get("spec") or {}).get("nodeName")
        if (gated()
                and status.get("phase") == "Failed" and state.get("exitCode") == 1
                and detail and node and isinstance(device, str)
                and re.fullmatch(r"[0-9]{1,7}:[0-9]{1,7}", device)):
            raise MissingDevice(node, device)
        raise CutoverError(["Device read failed. " + str(detail or status.get("reason") or "Check pod events")[:240]])
    if data != {"sampleSha256": expected}:
        raise CutoverError(["The rebound device did not return the expected data"])


def check_binding(engine, claim, member):
    engine.assert_writer()
    engine.assert_locks()
    audit = engine.restart_audit(claim, member)
    if not audit["ok"]:
        raise CutoverError(audit["reasons"])


def require_proof(member):
    """Accept a sample as a restart check only after whole-device verification."""
    proof = member.get("blockVerification") or {}
    expected, sector = proof.get("sampleSha256"), proof.get("logicalSector")
    if (not isinstance(expected, str) or not re.fullmatch("[a-f0-9]{64}", expected)
            or sector not in (512, 1024, 2048, 4096) or proof.get("fullDeviceDigest") is not True):
        raise CutoverError(["Missing verified raw device samples"])
    return expected, sector


def _inspect_steps(engine, claim, member, *, starts=None, lead=False):
    # Never attribute a creation failure on a later claim to the previous reader.
    check = engine.journal.get("deviceCheck") or {}
    check["claim"] = claim
    check.pop("readerUid", None)
    check.pop("readerNode", None)
    expected, sector = require_proof(member)
    source = member["bytes"]
    target = (member.get("blockCapacities") or {}).get("target", source)
    timeout = engine.idle_wait
    node = member.get("blockNode") or (member.get("copyPlacement") or {}).get("node")
    request = reader(engine.plan, claim, source, target, sector, max(1, int(timeout)), node=node)
    name = request["metadata"]["name"]
    base = f"/api/v1/namespaces/{q(engine.namespace)}/pods"
    path = base + "/" + q(name)
    check_binding(engine, claim, member)
    created = engine.api.create(base, request)
    uid = _meta(created).get("uid")
    if not uid or _meta(created).get("name") != name:
        raise CutoverError(["Cannot identify the new device reader"])
    try:
        # Persist ownership before the scheduling gate opens. A replacement
        # writer can clean up this reader without trusting a pod name alone.
        check = engine.journal["deviceCheck"]
        check.update(claim=claim, readerUid=uid)
        if "readers" in check:
            check["readers"][claim] = uid
            check["peak"] = max(check.get("peak", 1), len(check["readers"]))
        engine.journal = engine.save_journal(engine.journal)
        check_binding(engine, claim, member)
        review_and_release(engine.api, engine.namespace, request, uid)
        deadline = engine.now() + timeout
        delays = poll_delays()
        attachment = auto_slots.reader_attachment(engine.api, member) if lead else None
        while True:
            check = engine.journal["deviceCheck"]
            check.update(claim=claim, readerUid=uid)
            check.pop("readerNode", None)
            pod = engine.pod(name)
            if not pod or _meta(pod).get("uid") != uid or _meta(pod).get("deletionTimestamp"):
                raise CutoverError(["Device reader disappeared or changed identity"])
            assigned = (pod.get("spec") or {}).get("nodeName")
            finished = (pod.get("status") or {}).get("phase") in ("Failed", "Succeeded")
            if assigned:
                engine.journal["deviceCheck"]["readerNode"] = assigned
            if node and (assigned or finished) and assigned != node:
                raise CutoverError(["Device reader was scheduled outside the copy worker"])
            if finished:
                checked_result(pod, expected)
                check_binding(engine, claim, member)
                if starts is not None:
                    state = pod["status"]["containerStatuses"][0]["state"]["terminated"]
                    stamp = state.get("startedAt")
                    same_worker = assigned and assigned == (engine.journal.get("transferStats") or {}).get("slotNode")
                    # Compare whole seconds from the same kubelet. Never retain per-pod times.
                    valid = isinstance(stamp, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z", stamp)
                    starts.append(stamp[:19] if same_worker and valid else None)
                return {"podUid": uid, "claimUid": member["rebuiltUid"], "pvUid": member["destinationPvUid"],
                        "bytes": target, "matched": True}
            # Only the first reader polls for attachment, before siblings exist.
            # Charge these reads to the original deadline and keep checking the Pod.
            if attachment is not None and assigned and engine.now() < deadline and next(attachment, False):
                attachment = None
            left = deadline - engine.now()
            if left <= 0:
                raise CutoverError(["Timed out waiting for a readable device. " + startup_diagnostic(engine, pod)])
            delay = min(left, next(delays))
            if attachment is not None:
                engine.sleep(delay)
            else:
                yield delay
    except MountGateRefusal as error:
        raise CutoverError(error.reasons) from error
    finally:
        current = engine.pod(name)
        if current and _meta(current).get("uid") == uid and not _meta(current).get("deletionTimestamp"):
            engine.api.delete(path, delete_options(uid, _meta(current)["resourceVersion"]))


def _reader_width(engine, proposed):
    # Each batch starts from a fresh capacity estimate. Keep an active API
    # pressure reduction across batches and while admitting sibling readers.
    state = engine.journal["transferStats"]
    width, held = engine.pressure.constrain(proposed, state, "switch")
    return min(width, state["switchPressure"]["low"]) if held else width


def _readers(engine, names, *, share=None):
    """One writer schedules and polls the batch. All leases close before any drain."""
    check = engine.journal["deviceCheck"]
    check["readers"] = {}
    done = {}
    starts = []
    fast_until = engine.now() + 20
    with ExitStack() as stack:
        tasks = {}
        for name in names:
            if tasks:
                width = _reader_width(engine, len(names))
                if share:
                    width = share.limit(width, len(tasks), len(names))
                if len(tasks) >= width:
                    break
            lead = not tasks and len(names) > 1
            # A deliberately staggered first mount is not evidence that the
            # worker naturally spreads concurrent starts during app restart.
            steps = stack.enter_context(closing(_inspect_steps(
                engine, name, engine.journal["members"][name], starts=None if lead else starts, lead=lead)))
            try:
                delay = next(steps)
            except StopIteration as result:
                done[name] = result.value
                if lead:
                    # Already finished without a live attachment signal.
                    # Drain and recheck capacity before choosing another lead.
                    break
            else:
                tasks[name] = steps, engine.now() + delay
        while tasks:
            due = min(t for _, t in tasks.values())
            if due > engine.now():
                engine.sleep(max(0, due - engine.now()))
            for name, (steps, when) in list(tasks.items()):
                if when > engine.now():
                    continue
                try:
                    delay = next(steps)
                except StopIteration as result:
                    done[name] = result.value
                    del tasks[name]
                else:
                    # A lone reader cannot share its class with another probe.
                    # Bound the quicker status checks to a healthy startup.
                    if (len(names) == 1 and engine.now() < fast_until
                            and not engine.pressure.holding()):
                        delay = min(delay, .5)
                    tasks[name] = steps, engine.now() + delay
    restart_pacing.record_batch(engine.journal["deviceCheck"], starts)
    return done


def inspect(engine, claim, member):
    steps = _inspect_steps(engine, claim, member)
    with closing(steps):
        while True:
            try:
                delay = next(steps)
            except StopIteration as result:
                return result.value
            engine.sleep(delay)


def cleanup_previous(engine):
    check = (engine.journal or {}).get("deviceCheck") or {}
    if check.get("state") != "checking":
        return
    readers = dict(check.get("readers") or {})
    if check.get("claim") and check.get("readerUid"):
        readers.setdefault(check["claim"], check["readerUid"])
    for claim, uid in readers.items():
        if not uid or claim not in claims(engine):
            continue
        name = pod_name(engine.namespace, engine.plan["runId"], claim)
        pod = engine.pod(name)
        if not pod or _meta(pod).get("deletionTimestamp"):
            continue
        if _meta(pod).get("uid") != uid:
            raise CutoverError(["A replacement device reader was found and left untouched"])
        path = f"/api/v1/namespaces/{q(engine.namespace)}/pods/{q(name)}"
        engine.api.delete(path, delete_options(uid, _meta(pod)["resourceVersion"]))


def claims(engine):
    return sorted(name for name, member in engine.journal["members"].items()
                  if member.get("volumeMode") == "Block")


def _recover_reader(engine, name, stage, error):
    # The whole batch has requested UID-guarded deletion. Authorize recovery
    # of only the failed reader during the normal drain, never a peer.
    member = engine.journal["members"][name]
    check_binding(engine, name, member)
    attempts = member.setdefault("deviceRetries", {})
    if stage in attempts:
        raise error
    check = engine.journal["deviceCheck"]
    reader_diagnostics.remember(engine.journal, name, "rechecking")
    previous = attempts[stage] = check["readerUid"]
    check["recovery"] = {"node": error.node, "device": error.device}
    engine.journal = engine.save_journal(engine.journal)
    engine.before_write(detach_wait=engine.idle_wait)
    check = engine.journal["deviceCheck"]
    check.pop("recovery")
    check.pop("readers", None)
    evidence = inspect(engine, name, engine.journal["members"][name])
    if evidence["podUid"] == previous:
        raise CutoverError(["Device recheck requires a new reader"])
    return evidence


def _reader_batch(members, pending, limit):
    """Keep devices from one destination class out of the same attach/detach wave."""
    by_class = {}
    for name in pending:
        storage = members[name].get("targetStorageClass")
        if not storage or not isinstance(storage, str):
            return pending[:1]
        by_class.setdefault(storage, []).append(name)
    # Start the longest queues first to avoid stranding a serial tail.
    queues = sorted(by_class.values(), key=len, reverse=True)
    return [queue[0] for queue in queues[:limit]]


@control_pressure.monitor
def _parallel_checks(engine, pending, limit):
    share = copy_pool.Share(engine, "switch", limit) if engine.plan.get("copyPool") else None
    try:
        while pending:
            batch = _reader_batch(engine.journal["members"], pending, limit)
            width = _reader_width(engine, len(batch))
            if share:
                while not (granted := share.limit(width, 0, len(pending))):
                    engine.sleep(1)
                    engine.assert_writer()
                width = granted
            result = _readers(engine, batch[:width], share=share)
            engine.before_write(reader_drain=len(result) == 1)
            engine.journal["deviceCheck"].pop("readers")
            for name, proof in result.items():
                engine.journal["members"][name]["deviceReadiness"] = proof
                pending.remove(name)
            if len(pending) > 1 and limit > 1:
                # Recalculating parallel capacity cannot make a one-class
                # remainder parallel. Keep checking each binding and device.
                if len(_reader_batch(engine.journal["members"], pending, 2)) == 1:
                    limit = 1
                else:
                    limit = min(limit, auto_slots.raw_window(engine))
    finally:
        if share:
            share.close()


def verify_group(engine):
    names = claims(engine)
    if not names:
        return
    for name in names:
        engine.journal["members"][name].pop("deviceReadiness", None)
    stage = "restart" if engine.journal.get("phase") == "complete" else "handoff"
    engine.journal.pop("failedWriter", None)
    engine.journal["deviceCheck"] = {"state": "checking", "stage": stage}
    engine.journal = engine.save_journal(engine.journal)
    try:
        pending = list(names)
        width = auto_slots.raw_window(engine)
        if width > 1:
            try:
                _parallel_checks(engine, pending, width)
            except MissingDevice as error:
                # A recovery discards all uncommitted results and makes the
                # rest of the pass serial. Each peer must prove its data again.
                name = engine.journal["deviceCheck"]["claim"]
                evidence = _recover_reader(engine, name, stage, error)
                engine.before_write()
                engine.journal["members"][name]["deviceReadiness"] = evidence
                pending.remove(name)
        for name in pending:
            try:
                evidence = inspect(engine, name, engine.journal["members"][name])
            except MissingDevice as error:
                evidence = _recover_reader(engine, name, stage, error)
            engine.before_write()
            engine.journal["members"][name]["deviceReadiness"] = evidence
        for name in names:
            engine.journal["deviceCheck"]["claim"] = name
            check_binding(engine, name, engine.journal["members"][name])
    except CutoverError as exc:
        name = engine.journal["deviceCheck"].get("claim", name)
        reason = f"{name} is not ready. Keep writers stopped. {exc}"[:500]
        reader_diagnostics.remember(engine.journal, name, "failed")
        writer = reader_diagnostics.failed_writer(engine)
        if writer:
            engine.journal["failedWriter"] = writer
        engine.journal["deviceCheck"] = {"state": "failed", "stage": stage, "claim": name, "reason": reason}
        engine.journal = engine.save_journal(engine.journal)
        raise CutoverError([reason]) from exc
    # Commit readiness together with completion or restart authorization.
    peak = engine.journal["deviceCheck"].get("peak", 1)
    timing = engine.journal["deviceCheck"].get("mountTiming")
    retries = sum(stage in engine.journal["members"][n].get("deviceRetries", {}) for n in names)
    engine.journal["deviceCheck"] = {"state": "ready", "stage": stage, "count": len(names),
                                     **({"peak": peak} if peak > 1 else {}),
                                     **({"mountTiming": timing} if timing else {}),
                                     **({"retries": retries} if retries else {})}


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
