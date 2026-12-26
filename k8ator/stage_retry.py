"""One proved retry after a data I/O failure in a frozen CSI filesystem pass."""
import errno
import re

from . import block_ready, fs_recovery, mount_wait, worker_loss
from .block_cutover import CutoverError, _meta, delete_options

EXIT = 77
ERRORS = {n: errno.errorcode[n] for n in (errno.EIO, errno.ENODEV, errno.ESTALE, errno.ENOTCONN)}
HOLD = "Cannot prove a safe final copy retry. Keep applications stopped and inspect both original bindings."


class Interrupted(Exception):
    """Only a file data syscall after durable checkpoint publication can raise this."""
    def report(self):
        number, attempt, proof = self.args
        return fs_recovery.report_exit(EXIT, dict(finalIO=ERRORS[number], attempt=attempt, proof=proof))


def _final(engine, row):
    j = engine.journal
    offline = (worker_loss.single_stage(engine.plan, row) and fs_recovery._stopped_copy(engine)
               and j.get("stagePass") is None and j.get("finalRequested") is None
               and (row.get("copyPlacement") or {}).get("durableSingle") is True)
    staged = (worker_loss.staged_copy(engine.plan) and not engine.plan.get("unixNfs")
              and j.get("stagePass") == "final-quiesced" and row.get("copyPass") == j["stagePass"]
              and type(j.get("passGeneration")) is int and j.get("finalRequested") is True)
    return ((offline or staged)
            and j.get("filesystemStartupRecovery") is True and j.get("fileStartupStage") == "final"
            and j.get("phase") == "copying" and j.get("reopenAuthorized") is False
            and j.get("writerPodUid") == engine.writer_uid and bool(engine.writer_uid)
            and not j.get("coordinatorRestarts")
            and engine.plan.get("confirmOverwriteDestination") is True
            and row.get("volumeMode") == "Filesystem"
            and row.get("step") == "copying" and row.get("intent") == "copy"
            and not any(row.get(k) for k in ("written", "digest", "workerFailover", "copyRecovery"))
            and not getattr(engine, "_copy_failed", False))


def _check(engine, row, pod):
    """Compare the private scratch disk and stopped controllers with their pre-write pins."""
    pin = row.get("copyPlacement") or {}
    worker_loss._pair(engine, row)
    node, uid, state, generations = mount_wait._pins(engine, row, pod)
    if (not _final(engine, row) or not state or pin.get("state") != state
            or pin.get("node") != node or pin.get("nodeUid") != uid
            or pin.get("passGeneration") != engine.journal.get("passGeneration") or pin.get("seed")
            or pin.get("podUid") != row.get("helperUid") or not row.get("helperToken")
            or pin.get("issuedAttempt") != worker_loss.attempt_id(row)
            or getattr(engine, "_stopped_stage", None) != (pin.get("passGeneration"), generations)):
        raise CutoverError([HOLD])
    return state


# Bind the evidence to this pass before allowing writes. A replacement coordinator cannot
# turn an ambiguous previous permit into a clean first attempt.
def before_permit(engine, row, pod, issued):
    retry = row.get("stageRetry")
    if not retry:
        # Read each controller once for the entire pass. A new coordinator has
        # no authority to reconstruct a previously issued permit.
        if (_final(engine, row) and row.get("copyPlacement")
                and getattr(engine, "_stopped_stage", None) is None):
            engine._stopped_stage = (engine.journal.get("passGeneration"), mount_wait.stopped_generations(engine))
        return
    fs_recovery.check_worker(row, pod, issued)
    command = issued["spec"]["containers"][0]["command"]
    flags = ["--recover-files", retry["attempt"], "--stage-proof", retry["proof"]]
    if (not any(command[i:i+4] == flags for i in range(len(command)))
            or retry.get("state") != "rechecking" or row["helperUid"] == retry["oldUid"]
            or retry["attempt"] == worker_loss.attempt_id(row)
            or retry["passGeneration"] != engine.journal.get("passGeneration")
            or _check(engine, row, pod) != retry["storage"]):
        raise CutoverError([HOLD])
    block_ready.check_restart_node(engine, retry)
    retry.update(state="checking-data", newUid=row["helperUid"])


def replace(engine, claim, pod, issued, path):
    """No inference from logs or silence. Only retire an exited, approved copy."""
    signal = fs_recovery._termination(pod, "copy", EXIT)
    if not isinstance(signal, dict):
        return False
    row = engine.journal["members"][claim]
    meta = _meta(pod)
    uid = row.get("helperUid")
    worker, = pod["status"]["containerStatuses"]
    end = worker["state"]["terminated"]
    command = issued["spec"]["containers"][0]["command"]
    if (set(signal) != {"finalIO", "attempt", "proof"} or signal["finalIO"] not in ERRORS.values()
            or not isinstance(signal["proof"], str) or not re.fullmatch("[0-9a-f]{64}", signal["proof"])
            or not _final(engine, row) or row.get("stageRetry") or not uid
            or meta.get("namespace") != engine.namespace or not meta.get("resourceVersion")
            or not end.get("finishedAt") or not end.get("containerID") or end["containerID"] != worker.get("containerID")
            or end.get("reason") != "Error" or pod["spec"].get("restartPolicy") != "Never"
            or row.get("writePermit") != uid or meta["annotations"].get(block_ready.PERMIT) != uid
            or not all(flag in command for flag in ("--await-mount", "--durable-stage", "--file-attempt"))
            or ("--single-phase" in command) != (engine.plan.get("warm") is False)
            or not row.get("helperToken") or signal["attempt"] != worker_loss.attempt_id(row)
            or (row.get("copyPlacement") or {}).get("fileAttempt") != signal["attempt"]):
        raise CutoverError([HOLD])
    fs_recovery.check_worker(row, pod, issued)
    state = _check(engine, row, pod)
    pin = row["copyPlacement"]
    retry = dict(signal, oldUid=uid, storage=state, node=pin["node"], nodeUid=pin["nodeUid"],
                 state="draining", passGeneration=pin.get("passGeneration"))
    row["stageRetry"] = retry
    engine.journal = engine.save_journal(engine.journal)
    engine.api.delete(path, delete_options(uid, meta["resourceVersion"]))
    deadline = engine.now() + engine.idle_wait
    while True:
        old = engine.pod(meta["name"])
        row = engine.journal["members"][claim]
        if (engine.now() >= deadline or (old and _meta(old).get("uid") != uid)
                or row.get("stageRetry") != retry or not _final(engine, row)):
            raise CutoverError([HOLD])
        if not old and not worker_loss._attachments(engine, row, state):
            break
        yield
    worker_loss._idle_state(engine, pin)
    if (_check(engine, row, pod) != state or engine.pod(meta["name"]) is not None
            or worker_loss._attachments(engine, row, state)):
        raise CutoverError([HOLD])
    # Preserve the pass and private proof, retire the old grant atomically.
    for key in ("helperUid", "helperToken", "writePermit", "copyPlacement", "receiptBinding",
                "copySample", "fileMountRetry", "mountWait", "nvmePermit"):
        row.pop(key, None)
    row["done"] = 0
    row["stageRetry"]["state"] = "rechecking"
    engine.journal = engine.save_journal(engine.journal)
    return True


def require_receipt(row, report):
    retry = row["stageRetry"]
    proof = (report.get("fidelity") or {}).get("metadata") or {}
    size = proof.get("partialBytesChecked")
    if (retry.get("state") != "checking-data" or retry.get("newUid") != row.get("helperUid")
            or row.get("writePermit") != row.get("helperUid") or not row.get("helperUid")
            or proof.get("stageProof") != retry["proof"] or type(size) is not int or size < 0):
        raise CutoverError([HOLD])
    retry.update(state="verified", checkedBytes=size)
