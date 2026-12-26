"""Read-only diagnostics. Nothing here authorizes access, deletion or restart."""
import re
import time
from urllib.parse import quote

HISTORY = 8
RUN = "k8ator.example/group-cutover-run"


def _identifier(value, length=253):
    return (isinstance(value, str) and len(value) <= length
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", value))


def reader_history(journal):
    rows = journal.get("readerHistory")
    if not isinstance(rows, list):
        return []
    result = []
    for row in rows[-HISTORY:]:
        if (not isinstance(row, dict) or row.get("stage") not in ("handoff", "restart")
                or row.get("result") not in ("failed", "rechecking")
                or not _identifier(row.get("readerUid"), 128) or not _identifier(row.get("claim"))
                or type(row.get("at")) is not int or not 0 < row["at"] < 253402300800):
            continue
        result.append({k: row[k] for k in ("stage", "claim", "readerUid", "at", "result")})
        if _identifier(row.get("node")):
            result[-1]["node"] = row["node"]
    return result


def remember(journal, claim, result):
    check = journal["deviceCheck"]
    uid = check.get("readerUid")
    if check.get("claim") != claim or not _identifier(uid, 128):
        return
    row = dict(readerUid=uid, stage=check["stage"], claim=claim, at=int(time.time()), result=result)
    if _identifier(check.get("readerNode")):
        row["node"] = check["readerNode"]
    rows = [r for r in reader_history(journal) if r["readerUid"] != uid]
    journal["readerHistory"] = (rows + [row])[-HISTORY:]


def _owner(meta):
    owners = [o for o in meta.get("ownerReferences", []) if o.get("controller") is True]
    if len(owners) == 1 and owners[0].get("kind") == "Job" and owners[0].get("apiVersion") == "batch/v1":
        return owners[0]
    return {}


def failed_writer(engine):
    """Pin the failed attempt to its Job before the old Pod is collected."""
    uid = engine.journal.get("writerPodUid")
    if not _identifier(uid, 128):
        return None
    try:
        meta = engine.find_pod(uid)["metadata"]
        ref = _owner(meta)
        if (meta.get("uid") == uid and meta.get("namespace") == engine.namespace
                and meta.get("labels", {}).get(RUN) == engine.plan["runId"]
                and _identifier(ref.get("name"), 63) and _identifier(ref.get("uid"), 128)):
            return dict(podUid=uid, job=ref["name"], jobUid=ref["uid"])
    except (KeyError, AttributeError, TypeError, ValueError, OSError, RuntimeError):
        pass  # Even an unavailable API must not mask the original reader failure.
    return None


# Observations explain why a verifier is waiting. Never use absence of warnings as proof
# that the replacement has mounted the intended volume.
def retry_state(journal, get):
    """Look only in the run namespace using the same credential as the caller."""
    try:
        if not get or not isinstance(journal.get("failedWriter"), dict):
            return "unknown"
        ref = journal["failedWriter"]
        name, uid, original = ref["job"], ref["jobUid"], ref["podUid"]
        ns, run = journal["namespace"], journal["runId"]
        if (not _identifier(ns, 63) or not _identifier(run, 40) or not _identifier(name, 63)
                or not _identifier(uid, 128) or not _identifier(original, 128)):
            return "unknown"
        job = get(f"/apis/batch/v1/namespaces/{ns}/jobs/{name}")
        meta = job["metadata"]
        if (meta.get("uid") != uid or meta.get("name") != name or meta.get("namespace") != ns
                or meta.get("labels", {}).get(RUN) != run or meta.get("deletionTimestamp")):
            return "unknown"
        state = job["status"]
        if any(c.get("status") == "True" and c.get("type") in ("Complete", "Failed", "FailureTarget",
                                                                "SuccessCriteriaMet")
               for c in state.get("conditions", [])):
            return "ended"
        if (job["spec"].get("parallelism", 1) != 1 or job["spec"].get("suspend")
                or state.get("active", 0) > 1):
            return "unknown"
        labels = quote(f"batch.kubernetes.io/controller-uid={uid}", safe="")
        page = get(f"/api/v1/namespaces/{ns}/pods?labelSelector={labels}&limit=32")
        if page.get("metadata", {}).get("continue"):
            return "unknown"
        live = []
        for pod in page["items"]:
            pm = pod["metadata"]
            if pm.get("deletionTimestamp") or pod["status"].get("phase") in ("Failed", "Succeeded"):
                continue
            owner = _owner(pm)
            if (pm.get("namespace") != ns or pm.get("labels", {}).get(RUN) != run
                    or pm["labels"].get("batch.kubernetes.io/controller-uid") != uid
                    or owner.get("uid") != uid or owner.get("name") != name
                    or not _identifier(pm.get("uid"), 128)):
                return "unknown"
            live.append(pod)
        if len(live) > 1:
            return "unknown"
        if not live or live[0]["metadata"]["uid"] == original:
            return "waiting"
        pod = live[0]
        if journal.get("writerPodUid") not in (original, pod["metadata"]["uid"]):
            return "unknown"
        if pod["status"].get("phase") == "Pending":
            return "waiting"
        if (pod["status"].get("phase") == "Running" and state.get("active") == 1
                and any("running" in c.get("state", {}) and c.get("name") == "cutover"
                        for c in pod["status"].get("containerStatuses", []))):
            return "active"
    except (KeyError, TypeError, AttributeError, ValueError, OSError, RuntimeError):
        pass
    return "unknown"
