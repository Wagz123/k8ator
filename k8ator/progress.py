"""One durable, atomically replaced JSON record per copy or sync pass."""
import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from contextlib import contextmanager
from pathlib import Path


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def private_handoff_status(journal):
    profile = {"nfs4-frozen":"Native NFSv4.2", "block":"Two-node raw block", "smb-clone":"Active Directory SMB"}.get(journal.get("fidelity"))
    if journal.get("fidelity") == "posix" and journal.get("transferContract") == "k8ator.remote-files.v1":
        profile = "Two-node filesystem"
    members = journal.get("members") or {}
    if not profile or len(members) != 1:
        raise ValueError("Expected a private single-pair journal")
    member = next(iter(members.values()))
    audit = journal.get("restartAudit") or {}
    bound = audit.get("ok") is True and journal.get("reopenAuthorized") is True
    return {"kind":"PrivateHandoffStatus", "namespace":journal["namespace"], "runId":journal["runId"],
            "profile":profile, "phase":journal.get("phase","pending"), "claim":member["sourceClaim"],
            "targetPv":audit.get("pv") if bound else None,
            "frozenReadback":bool(journal.get("frozenReadback")), "postBindReadback":bool(journal.get("postBindReadback")),
            "releaseReadback":bool(journal.get("releaseReadback")), "bindingVerified":bound,
            "released":bool(bound and journal.get("phase")=="complete" and journal.get("destinationWritten") is True)}


def _claim_progress(journal, complete, aborted, phase_name):
    rows = []
    in_flight = False
    all_written_members = True
    all_copied = True
    for name, member in journal["members"].items():
        if not isinstance(member, dict):
            raise ValueError("group member is not an object")
        if (member.get("step") or "") in {"", "pending", "copying"}:
            in_flight = True
        if (member.get("step") or "") != "copied":
            all_copied = False
        if member.get("written") is not True:
            all_written_members = False
        total = member.get("total") if type(member.get("total")) is int and member.get("total") > 0 else member.get("bytes")
        total = total if type(total) is int and total > 0 else None
        done = member.get("done") if type(member.get("done")) is int and member.get("done") >= 0 else None
        step = member.get("step") or ""
        if step == "rebound" and complete and total is not None:
            phase, done = "Verified", total
        elif step == "copied" and total is not None:
            phase, done = "Verifying", done if done is not None else total
        elif total is not None:
            phase = "Copying"
            done = 0 if done is None else min(done, total)
        else:
            phase, done = "Copying", None
        if aborted:
            phase = "Failed"
        row = {"namespace": journal.get("namespace") or "", "name": name, "phase": phase, "done": done, "total": total, "step": step}
        if aborted and member.get("stageRetry") and step == "copying":
            row["error"] = "The interrupted final copy could not be verified. Keep applications stopped and inspect both volumes."
        elif aborted and (member.get("mountWait") or {}).get("state") == "blocked":
            row["error"] = "Storage wait ended without write approval. Check the original claims and stopped applications."
        elif phase_name == "identity-check-failed":
            row["error"] = "The original PVC and PV identities could not be confirmed before finalization"
        elif phase_name == "copy-blocked" and (member.get("progress") or {}).get("error"):
            row["error"] = member["progress"]["error"]
        rows.append(row)
    rows.sort(key=lambda row: row["name"])
    return rows, in_flight, all_written_members, all_copied


def can_cancel_originals(journal, *, waiting=False):
    """Only consider an explicit cancellation before any binding work began."""
    owner = journal.get("ownership") or {}
    members = journal.get("members") or {}
    phase = journal.get("phase")
    stopped = waiting or phase in {"copy-blocked", "aborting", "aborted"} or (
        journal.get("executionStopped") is True and not journal.get("destinationWritten")
    )
    unmanaged = (not owner and journal.get("fidelity") == "posix"
                 and journal.get("quiesce") in ("manual", "selected") and not journal.get("cancelled"))
    return bool(stopped and members and (owner.get("paused") or unmanaged) and not owner.get("resumed")
                and not any(owner.get(k) for k in ("commit", "archiveUid", "replacementUid"))
                and all(m.get("step") in {"pending","identified","copying","copied"}
                        and (not m.get("intent") or (m.get("intent") == "copy" and m.get("step") == "copying"))
                        and not m.get("rebuiltUid")
                        and all(m.get(k) for k in ("sourceUid","destinationUid","sourcePvUid","destinationPvUid"))
                        for m in members.values()))


def online_ready(journal):
    seeds = journal.get("onlineSeeds") or {}
    return (journal.get("phase") == "warm" and journal.get("destinationWritten") is True
            and not journal.get("finalRequested")
            and all(seed.get("pass") == journal.get("passGeneration") and seed.get("deleted") is True
                    for seed in seeds.values()))


def can_cancel_seed(journal):
    """A completed online pass has no outstanding writes or handoff intent."""
    return bool(online_ready(journal) and journal.get("scheduleKind") == "final"
                and journal.get("stagePass") in ("initial", "warm")
                and not journal.get("scale") and not journal.get("podShutdown")
                and not journal.get("reopenAuthorized") and not journal.get("cancelled")
                and journal.get("fidelity") == "posix"
                and can_cancel_originals(journal, waiting=True)
                and all(m.get("step") == "copied" and m.get("written") is True
                        and m.get("digest") and not m.get("intent") and not m.get("finalPass")
                        for m in journal["members"].values()))


def group_status(journal):
    """Per-member bytes from a stored group journal, weighted by the UI.

    destinationWritten is verify, not handoff. Handoff requires phase complete and
    every member at rebound. A missing total stays unknown instead of a fake percent.
    A warm or finalizing journal that has been written is pending final cutover, not
    a verified pass. Refreshing is a warm resync. A copying journal is the same warm
    resync when every member was already written and one is copying again. It is the
    initial copy while any member is still unwritten, even after destinationWritten
    is set. Once every member is copied and the phase is still copying, the run is
    pending final cutover. Swapping, and a complete journal that is not fully
    rebound, are in progress. They are not a verified pass and not a final cutover.
    Aborted and failed journals stay failed attempts. The operation name is never
    Verify. None of these projections is a fresh-client readback.
    """
    if not isinstance(journal, dict) or not isinstance(journal.get("members"), dict) or not journal["members"]:
        raise ValueError("group journal has no members")
    written = journal.get("destinationWritten") is True
    phase_name = journal.get("phase") if isinstance(journal.get("phase"), str) else ""
    device_check = journal.get("deviceCheck") or {}
    checking = device_check.get("state") in {"checking", "failed"}
    complete = phase_name == "complete" and not checking
    setup_stopped = phase_name == "identified" and journal.get("managerSetupStopped") is True
    preflight_stopped = phase_name == "identified" and journal.get("preflightStopped") is True
    aborted = setup_stopped or preflight_stopped or journal.get("executionStopped") is True or phase_name in {"aborting", "aborted", "failed", "copy-blocked", "identity-check-failed"}
    aborted = aborted or device_check.get("state") == "failed"
    refreshing = phase_name == "refreshing"
    waiting = phase_name in {"warm", "finalizing"} and written
    rows, in_flight, all_written_members, all_copied = _claim_progress(journal, complete, aborted, phase_name)
    handed = complete and not aborted and all(row["step"] == "rebound" and row["total"] for row in rows)
    refresh_copy = phase_name == "copying" and all_written_members and in_flight
    staged_copy = phase_name == "copying" and written and all_copied
    if checking:
        projection, operation, status, pending = "verify", "Check raw device access", "Failed" if aborted else "Running", False
        if device_check.get("recovery"):
            operation = "Waiting for stale device removal before a fresh read"
        for row in rows:
            if row["step"] == "rebound":
                row["phase"] = "Failed" if aborted else "Verifying"
            if row["name"] == device_check.get("claim"):
                row["error"] = device_check.get("reason")
    elif handed:
        projection, operation, status, pending = "handoff", "Final cutover", "Complete", False
    elif aborted:
        projection, operation, status, pending = "verify", "copy", "Failed", False
    elif refreshing or refresh_copy:
        projection, operation, status, pending = "verify", "sync", "Running", False
    elif waiting or staged_copy:
        projection, operation, status, pending = "verify", "copy", "Staged", True
    elif phase_name == "swapping" or (complete and not handed):
        projection, operation, status, pending = "verify", "swap", "Running", False
    else:
        projection, operation, status, pending = "verify", "copy", "Running", False
    parents = []
    scale = journal.get("scale") or {}
    if isinstance(scale, dict):
        for key, value in scale.items():
            if isinstance(value, dict):
                parents.append({"key": key, "kind": value.get("kind") or "", "name": value.get("name") or "", "quiesce": journal.get("quiesce") or ""})
    result = {
        "kind": "GroupStatus", "namespace": journal.get("namespace") or "", "runId": journal.get("runId") or "",
        "phase": projection, "operation": operation,
        "status": status, "cutover": bool(handed), "pendingFinal": pending, "quiesce": journal.get("quiesce") or "",
        "parents": parents, "claims": rows,
    }
    if isinstance(journal.get("rawBlockRecovery"), bool):
        result["rawBlockRecovery"] = journal["rawBlockRecovery"]
    if journal.get("monitoredReader") is True:
        result["monitoredReader"] = True
    if isinstance(journal.get("filesystemStartupRecovery"), bool):
        result["filesystemStartupRecovery"] = journal["filesystemStartupRecovery"]
    if journal.get("coordinatorRestarts"):
        result["coordinatorRestarts"] = journal["coordinatorRestarts"]
    failovers = [m for m in journal["members"].values() if m.get("workerFailover")]
    replacements = sum(m.get("replacementCount", int(bool(m.get("workerFailover"))))
                       for m in journal["members"].values())
    if replacements:
        result["workerFailovers"] = replacements
        if phase_name == "copying" and any(m.get("step") == "copying" for m in failovers):
            result["recoveringWorker"] = True
    if not aborted and (device_check.get("recovery") or (phase_name == "copying" and any(
            (row.get("copyRecovery") or {}).get("waiting") for row in journal["members"].values()))):
        result["recoveringDevice"] = True
    if not aborted and any((m.get("fileMountRetry") or {}).get("waiting") for m in journal["members"].values()):
        result["recoveringFilesystem"] = True
    if not aborted and phase_name == "copying":
        disks = sorted(name for name, row in journal["members"].items()
                       if (row.get("copyRecovery") or {}).get("restart") and row.get("step") == "copying")
        if disks:
            result.update(recheckingRawCopy=disks, operation="Recovering the interrupted disk copy")
        retries = sorted(name for name, row in journal["members"].items()
                         if row.get("stageRetry") and row.get("step") == "copying")
        if retries:
            mode = "final" if journal.get("stagePass") == "final-quiesced" else "one-pass"
            result.update(recheckingFinalCopy=retries, operation=f"Checking the interrupted {mode} copy")
        waiting = sorted(name for name, member in journal["members"].items()
                         if (member.get("mountWait") or {}).get("state") == "blocked")
        if waiting:
            result.update(waitingForMount=waiting, operation="Waiting for Kubernetes to mount storage")
        queued = sorted(name for name, row in journal["members"].items()
                        if row.get("step") == "copying" and (row.get("rawWait") or {}).get("state") == "waiting")
        if queued:
            result.update(waitingForDiskIO=queued, operation="Waiting for disk I/O")
    from .reader_diagnostics import reader_history
    history = reader_history(journal)
    if history:
        result["readerHistory"] = history
    if device_check:
        result["deviceCheck"] = {k: device_check[k] for k in ("state", "stage", "claim", "count", "retries", "reason")
                                 if k in device_check}
        if device_check.get("reason"):
            result["reason"] = device_check["reason"]
    from . import coordinator_timing
    timings = coordinator_timing.display(journal)
    if timings:
        result["coordinatorTimings"] = timings
    from .copy_control import display
    if preflight_stopped:
        result["preflightStopped"] = True
        result["operation"] = "Check before stopping apps"
        if journal.get("destinationProblem"):
            result["reason"] = journal["destinationProblem"]
    if setup_stopped:
        result["managerSetupStopped"] = True
    metrics = display(journal)
    if metrics:
        result["performance"] = metrics
    if isinstance(journal.get("ownership"), dict):
        result["ownership"] = {k:v for k,v in journal["ownership"].items()
                               if k in {"manager","workload","phase","base","commit","resumed","changes"}}
    if phase_name == "copy-blocked" and any((m.get("progress") or {}).get("writeAttempted")
                                           for m in journal["members"].values()):
        result["partialWrite"] = True
    if phase_name=="aborted" and (journal.get("cancelled") or journal.get("ownership",{}).get("resumed")):
        result.update(status="Cancelled",operation="Original claims retained")
    elif can_cancel_originals(journal):
        result["canCancel"]=True
    if (journal.get("groupSnapshot") or {}).get("ready"):
        result["groupSnapshot"] = journal["groupSnapshot"]["name"]
    if journal.get("podShutdown"):
        result["stoppedPods"] = sorted(journal["podShutdown"])
    if journal.get("onlineSeeds"):
        result["snapshotDeletes"] = len(journal.get("snapshotCleanup",{}))
        result["temporaryClones"] = sum(1 for seed in journal["onlineSeeds"].values() if not seed.get("deleted"))
    from .unix_nfs import DIRECTIONS
    if journal.get("unixNfs") in DIRECTIONS:
        result["unixNfs"] = journal["unixNfs"]
    if journal.get("linkAware"):
        result["linkAware"] = True
    if online_ready(journal) and pending:
        result["canFinalize"] = True
    if handed and not parents and journal.get("ownership", {}).get("resumed"):
        result["restored"] = True
    if handed and parents and all(value.get("restored") for value in scale.values() if isinstance(value, dict)):
        result["restored"] = True
    hooks = journal.get("applicationHooks") or {}
    if isinstance(hooks, dict):
        observed = {phase: {k: value[k] for k in ("name", "state", "completedAt") if k in value}
                    for phase, value in hooks.items() if phase in {"flush", "health"} and isinstance(value, dict)}
        if observed:
            result["applicationHooks"] = observed
    readiness = journal.get("controllerReadiness") or {}
    observations = (readiness.get("controllers") or {}) if isinstance(readiness, dict) else {}
    for parent in parents:
        retry = scale[parent["key"]].get("mountRetry")
        if retry in ("requested", "draining", "restarted", "unconfirmed"):
            parent["mountRetry"] = retry
        observation = observations.get(parent["key"]) if isinstance(observations, dict) else None
        if not isinstance(observation, dict):
            continue
        state = observation.get("state")
        if state in {"ready", "starting", "unavailable", "identity-changed", "replicas-changed", "zero-requested"}:
            parent["readiness"] = {"state": state, "checkedAt": readiness.get("checkedAt"),
                                   **{k: observation[k] for k in ("ready", "desired") if type(observation.get(k)) is int}}
            if observation.get("startup") in {"mount-wait", "container-restarted"}:
                parent["readiness"]["startup"] = observation["startup"]
    from .fresh_read import displayed_fresh_client
    fresh = displayed_fresh_client(journal)
    if fresh:
        result["freshClient"] = fresh
    return result


# Readers poll concurrently with the copy. Publish a whole snapshot so a reader cannot
# combine a new phase with counters from the previous pass.
def atomic_json(path, value):
    tmp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with tmp.open("x", encoding="utf-8") as out:
            json.dump(value, out, ensure_ascii=False, separators=(",", ":"))
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _claim_rows(claims):
    return {c["namespace"] + "/" + c["name"]: {
        "namespace": c["namespace"], "name": c["name"], "mode": c["mode"],
        "phase": "Queued", "done": 0, "total": None,
        "fidelity": c.get("fidelity", "whole-device bytes" if c["mode"] == "Block" else "unspecified"),
    } for c in claims}


def _same_claim_set(rows, claims):
    left = sorted((row.get("namespace"), row.get("name"), row.get("mode")) for row in rows or [])
    right = sorted((claim["namespace"], claim["name"], claim["mode"]) for claim in claims)
    return left == right and len(left) == len(rows or [])


def _running_match(state, name, operation, claims):
    """Find one Running record for this pass. Do not rewrite unrelated files."""
    found = None
    for path in Path(state).glob("*.json"):
        if path.name.endswith(".tmp"):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict) or data.get("status") != "Running":
            continue
        if data.get("name") != name or data.get("operation") != operation:
            continue
        if not _same_claim_set(data.get("claims"), claims):
            continue
        if found is None or str(data.get("started") or "") >= str(found[1].get("started") or ""):
            found = (path, data)
    return found


class Pass:
    def __init__(self, state, name, operation, claims):
        state.mkdir(parents=True, exist_ok=True)
        self.path = state / (uuid.uuid4().hex + ".json")
        self.lock = threading.Lock()
        self.last_save = 0.0
        self.rows = _claim_rows(claims)
        self.run = {"id": self.path.stem, "name": name, "operation": operation,
                    "started": now(), "updated": now(), "status": "Running", "attempt": 1,
                    "restarted": False, "claims": list(self.rows.values()),
                    "consistency": "read-compare",
                    "consistencyNote": "Verified contents match bytes read during this pass and the staging readback. This is not a point-in-time application-consistent view. Copy and sync passes do not switch workloads."}
        self.save()

    @classmethod
    def continue_running(cls, state, name, operation, claims):
        """Resume the same Running file after a process restart, or start attempt 1."""
        state = Path(state)
        state.mkdir(parents=True, exist_ok=True)
        match = _running_match(state, name, operation, claims)
        if match is None:
            return cls(state, name, operation, claims)
        path, data = match
        return cls._resume(path, data)

    @classmethod
    def _resume(cls, path, data):
        self = cls.__new__(cls)
        self.path = Path(path)
        self.lock = threading.Lock()
        self.last_save = 0.0
        prior_claims = []
        rows = {}
        for row in data.get("claims") or []:
            if not isinstance(row, dict):
                continue
            prior_claims.append({
                "namespace": row.get("namespace"), "name": row.get("name"),
                "done": row.get("done"), "total": row.get("total"), "phase": row.get("phase"),
            })
            current = dict(row)
            current["done"] = 0
            current["phase"] = "Queued"
            current.pop("error", None)
            rows[row.get("namespace", "") + "/" + row.get("name", "")] = current
        prior = {"updated": data.get("updated"), "claims": prior_claims}
        if isinstance(data.get("attempt"), int) and not isinstance(data.get("attempt"), bool) and data["attempt"] >= 1:
            prior["attempt"] = data["attempt"]
            attempt = data["attempt"] + 1
        else:
            attempt = None
        attempts = [item for item in data.get("attempts") or [] if isinstance(item, dict)]
        attempts.append(prior)
        self.rows = rows
        self.run = dict(data)
        self.run["claims"] = list(rows.values())
        self.run["attempts"] = attempts
        self.run["restarted"] = True
        self.run["status"] = "Running"
        self.run.pop("cutover", None)
        if attempt is None:
            self.run.pop("attempt", None)
        else:
            self.run["attempt"] = attempt
        observed = data.get("restartCount")
        self.run["restartCount"] = observed + 1 if isinstance(observed, int) and not isinstance(observed, bool) and observed >= 0 else 1
        self.save()
        return self

    def save(self):
        self.run["updated"] = now()
        atomic_json(self.path, self.run)
        self.last_save = time.monotonic()

    def update(self, key, **values):
        with self.lock:
            row = self.rows[key]
            transition = row["phase"] != values.get("phase", row["phase"])
            row.update(values)
            if transition or time.monotonic() - self.last_save >= 0.35:
                self.save()

    def fail_all(self, message):
        """Record a preflight rejection in this new run file. Older run files are not rewritten."""
        with self.lock:
            for row in self.rows.values():
                row.update(phase="Failed", error=message)
            self.run["status"] = "Failed"
            self.run["error"] = message
            self.run["preflight"] = True
            self.save()

    def finish(self):
        with self.lock:
            self.run["status"] = "Complete" if all(r["phase"] == "Verified" for r in self.rows.values()) else "Failed"
            self.save()

    @contextmanager
    def heartbeat(self):
        stop = threading.Event()
        def pulse():
            while not stop.wait(10):
                with self.lock:
                    self.save()
        thread = threading.Thread(target=pulse, daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join()


def read_runs(state):
    """Readable history plus a diagnostic for each corrupt file. One bad record does not hide the others."""
    runs, unreadable = [], []
    state = Path(state)
    if not state.exists():
        return runs, unreadable
    for path in state.glob("*.json"):
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(value, dict) or not isinstance(value.get("id"), str) or not isinstance(value.get("started"), str):
                raise ValueError("not a run record")
            runs.append(value)
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
            unreadable.append({"file": path.name, "error": type(error).__name__ + ": unreadable run record"})
    runs.sort(key=lambda run: (run["started"], run["id"]), reverse=True)
    return runs, unreadable


def records(state):
    return read_runs(state)[0]
