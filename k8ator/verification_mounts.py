"""Pace CSI publication for a gated filesystem verifier. Only its full read counts."""
from copy import deepcopy
from datetime import datetime
import http.client
import time
from types import SimpleNamespace
from urllib.parse import quote

from . import mount_gate
from .block_cutover import _meta, delete_options
from .fresh_read import FreshReadError, copy_worker, resolved_mount_retry

LABEL = "k8ator.example/verification-mount"
# Limit the cold request even if a much larger group mounted successfully
# over the lifetime of a copy. This has no effect on the transfer slot budget.
DIRECT_LIMIT = 8
REQUIRED = "requiredDuringSchedulingIgnoredDuringExecution"


def _initial_batch(journal, worker, api):
    """Avoid a cold burst larger than the copy workers could have issued.

    A copy uses two data disks. Reuse that size only if overlapping copies
    actually shared an attached scratch disk. A slot is not a mount permit.
    """
    from . import auto_slots
    rows = journal["members"].values()
    stats = journal["transferStats"]
    peak = stats.get("peak")
    if (api is None or journal.get("stagePass") or stats.get("copyLimit") is not None
            or type(peak) is not int or peak < 1 or len(rows) <= 2 * peak):
        return None
    shared = paced = trouble = False
    for row in rows:
        state = row.get("copyMounts") or {}
        placement = row["copyPlacement"]
        if (state.get("helper") != row["helperUid"] or state.get("pins") != {}
                or (state.get("node"), state.get("nodeUid")) != worker
                or placement.get("durableSingle") is not True or not placement.get("scratchAttachmentUid")
                or (state.get("mounted") is True) == (state.get("shared") is True)):
            return None
        shared |= state.get("shared") is True
        paced |= state.get("mounted") is True
        trouble |= bool(state.get("slow") or state.get("retries"))
    if not paced:
        return None
    width = 2 if shared and peak > 1 and not trouble else 1
    needed = (len(rows) - 1) // width + 1
    try:
        node = api.get("/api/v1/nodes/" + quote(worker[0]))
        if (not auto_slots._healthy(node, *worker)
                or int(node["status"]["allocatable"]["pods"]) < needed
                or auto_slots._quota(api, journal["namespace"], needed) < needed):
            return None
    except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError, KeyError):
        return None
    return width


def plan(journal, reader_uid, *, stalled=False, api=None):
    if (journal.get("filesystemStartupRecovery") is not True or journal.get("executionStopped")
            or journal.get("reopenAuthorized") is not False or not journal.get("scale")
            or any(v.get("restored") for v in journal["scale"].values())):
        return None
    worker = copy_worker(journal, allow_mount_retry=True)
    if not worker:
        return None
    state = {"reader": reader_uid, "node": worker[0], "nodeUid": worker[1], "pins": []}
    if stalled or any(resolved_mount_retry(journal, m) for m in journal["members"].values()):
        return state
    width = _initial_batch(journal, worker, api)
    if width:
        if width == 2:
            # The first pair is a probe. Never widen an in-flight legacy plan.
            state["batches"] = [width]
            if (len(journal["members"]) <= DIRECT_LIMIT and not journal.get("freshVerifier")
                    and all(m["copyPlacement"].get("mountReadyAt") for m in journal["members"].values())):
                state["checkDirect"] = True
        return dict(state, batchSize=width)
    return None


def batch_size(state):
    # Existing journals and recovery readers always use one claim per Pod.
    width = state.get("batchSize", 1)
    if type(width) is not int or width not in (1, 2):
        raise FreshReadError("Invalid verification mount batch size")
    return width


def batches(state, count):
    """Widths committed for each pinned Pod and at most one upcoming batch."""
    width, pins = batch_size(state), state["pins"]
    sizes = state.get("batches", [width] * len(pins))
    if (not isinstance(sizes, list) or len(set(pins)) != len(pins)
            or not len(pins) <= len(sizes) <= len(pins) + 1
            or ("batches" in state and (width != 2 or not sizes or sizes[0] != 2))
            or any(type(n) is not int or n not in {width, 4, 6} for n in sizes)
            or (2 in sizes[1:] and any(n > 2 for n in sizes[sizes.index(2, 1):]))
            or sum(sizes[:len(pins)]) >= count):
        raise FreshReadError("Invalid verification mount sequence")
    return sizes


def _prompt_time(pod):
    from .auto_slots import FILE_PROGRESS_SECONDS
    times = {}
    for c in pod["status"]["conditions"]:
        if c.get("status") == "True" and c.get("type") in ("Ready", "PodScheduled"):
            key = c["type"]
            if key in times:
                return False
            times[key] = datetime.fromisoformat(c["lastTransitionTime"].replace("Z", "+00:00"))
    start, end = times["PodScheduled"], times["Ready"]
    if start.tzinfo and end.tzinfo and 0 <= (end - start).total_seconds() < FILE_PROGRESS_SECONDS:
        return end.timestamp()
    return None


def copy_ready_at(pod, member, attachments):
    """Optional observation from the existing worker placement check. Never a write permit."""
    try:
        driver = member["destinationDriver"]
        if (not driver or member["sourceDriver"] != driver or not member.get("copyMounts")
                or not _ready(pod, member["copyMounts"]["node"])
                or pod["status"]["containerStatuses"][0]["name"] != "copy"
                or _meta(pod).get("uid") != member["helperUid"] or _meta(pod).get("deletionTimestamp")
                or len(attachments) != 3 or len({_meta(a)["uid"] for a in attachments}) != 3
                or any(not _meta(a)["uid"] or a["spec"]["attacher"] != driver
                       or _meta(a).get("deletionTimestamp") or a["status"].get("attached") is not True
                       or a["status"].get("attachError") or a["status"].get("detachError") for a in attachments)):
            return None
        return _prompt_time(pod)
    except (ValueError, TypeError, AttributeError, KeyError, IndexError, OverflowError, OSError):
        return None


# Skipping mount staging removes only the publication delay. Even on a healthy path the
# independent reader must mount the rebound claims and verify their contents.
def _direct_ok(journal, state, worker, attachments, read):
    """Require recent clean evidence on the exact path, including the retired copy Pods."""
    from . import auto_slots, copy_mounts
    from .block_cutover import STARTUP_SECONDS
    rows = journal["members"].values()
    stats = journal["transferStats"]
    node = state["node"]
    try:
        if (not 2 <= len(rows) <= DIRECT_LIMIT or stats.get("selection") != "released"
                or stats["copyShare"]["plans"] != 1 or stats["copyShare"]["reason"] not in ("growth", "steady")
                or any((stats.get(k) or {}).get("holding") for k in ("copyPressure", "switchPressure"))
                or not auto_slots._healthy(worker, node, state["nodeUid"])):
            return False
        driver, = {r[k] for r in rows for k in ("sourceDriver", "destinationDriver")}
        target, = {r["targetStorageClass"] for r in rows}
        copies = {r["helperUid"] for r in rows}
        now = time.time()
        if (not driver or not target or len(copies) != len(rows)
                or sum(r["copyMounts"].get("shared") is True for r in rows) < 2
                or any(r.get("mountWait") or r.get("fileMountRetry") or r["copyMounts"].get("slow")
                       or r["copyMounts"].get("retries")
                       or not 0 <= now - r["copyPlacement"]["mountReadyAt"] < STARTUP_SECONDS
                       for r in rows)):
            return False
        # The released placement already proved this many distinct live
        # source attachments here. A newly advertised limit can only reduce it.
        limit = auto_slots._attachment_count(SimpleNamespace(get=read), node, driver)
        busy = [a for a in attachments if a["spec"]["nodeName"] == node and a["spec"]["attacher"] == driver]
        if (limit is not None and (type(limit) is not int or len(busy) + len(rows) > limit)):
            return False
        if any(_meta(a).get("deletionTimestamp") or not _meta(a).get("uid")
               or a["status"].get("attached") is not True or a["status"].get("attachError")
               or a["status"].get("detachError") for a in busy):
            return False
        ns = journal["namespace"]
        holders = {n for claim in journal["members"] for n in copy_mounts.names(ns, journal["runId"], claim).values()}
        path = f"/api/v1/namespaces/{quote(ns)}/events?fieldSelector=involvedObject.kind%3DPod&limit=500"
        seen = set()
        for event in _items(read, path):
            ref = event["involvedObject"]
            if ref.get("uid") not in copies and ref.get("name") not in holders:
                continue
            if ref["kind"] != "Pod" or ref["namespace"] != ns or event["type"] != "Normal":
                return False
            if ref["uid"] in copies:
                seen.add(ref["uid"])
        return seen == copies
    except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError, KeyError):
        return False


def direct(state, count):
    if "direct" not in state:
        return False
    if (state["direct"] is not True or state.get("pins") != [] or state.get("batches") != [2]
            or state.get("retried") or state.get("cancel") or "checkDirect" in state
            or not 2 <= count <= DIRECT_LIMIT or batch_size(state) != 2):
        raise FreshReadError("Invalid direct verification sequence")
    return True


def _window(journal, state, worker, pod, attached, read):
    """Pacing hint only. A slow, retried or ambiguous sample ends growth."""
    from .auto_slots import _healthy
    stats = journal["transferStats"]
    peak = stats.get("peak")
    try:
        if (not attached or state.get("retried") or type(peak) is not int or peak < 2
                or (stats.get("copyPressure") or {}).get("holding")
                or not _healthy(worker, state["node"], state["nodeUid"]) or not _prompt_time(pod)):
            return 2
        meta = _meta(pod)
        path = (f"/api/v1/namespaces/{quote(meta['namespace'])}/events?"
                f"fieldSelector=involvedObject.uid%3D{quote(meta['uid'])}&limit=50")
        if any(e.get("type") != "Normal" for e in _items(read, path)):
            return 2
    except (OSError, http.client.HTTPException, ValueError, TypeError, AttributeError, KeyError, OverflowError):
        return 2
    # No more cold mounts than two data disks per concurrent copy. Never
    # reproduce a large all-at-once request, even with a high copy peak.
    return min(6, peak * 2)


def budget(ids):
    # No deadline on the actual read. Bound only the time spent behind its gate.
    return min(1800, 240 + 45 * len(ids))


def required(node):
    return {"nodeSelectorTerms": [{"matchFields": [
        {"key": "metadata.name", "operator": "In", "values": [node]}]}]}


def helper(reader, expected, index, node, width=1, *, offset=None):
    """Use the reviewed reader policy, read-only claims and no credentials."""
    meta = _meta(reader)
    spec = deepcopy(expected)
    spec.update(affinity={"nodeAffinity": {REQUIRED: required(node)}},
                activeDeadlineSeconds=budget(spec["volumes"]) + 60, terminationGracePeriodSeconds=2)
    start = index * width if offset is None else offset
    volumes = spec["volumes"][start:start + width]
    container, = spec["containers"]
    names = {v["name"] for v in volumes}
    mounts = [m for m in container["volumeMounts"] if m["name"] in names]
    if (len(names) != width or len(mounts) != width or {m["name"] for m in mounts} != names
            or any(v.get("persistentVolumeClaim", {}).get("readOnly") is not True for v in volumes)
            or any(m.get("readOnly") is not True for m in mounts)):
        raise FreshReadError("Verification requires read-only mounts")
    spec["volumes"] = volumes
    container.update(name="hold", command=["python", "-m", "k8ator.verification_mounts"], volumeMounts=mounts)
    return {"apiVersion": "v1", "kind": "Pod", "spec": spec,
            "metadata": {"namespace": meta["namespace"], "name": f"k8ator-vm-{meta['uid']}-{index}",
                         "labels": {LABEL: meta["uid"]},
                         "ownerReferences": [{"apiVersion": "v1", "kind": "Pod",
                                              "name": meta["name"], "uid": meta["uid"]}]}}


def _owned(pod, requested):
    meta, want = _meta(pod), _meta(requested)
    return (meta.get("name") == want["name"] and meta.get("namespace") == want["namespace"]
            and meta.get("ownerReferences") == want["ownerReferences"]
            and (meta.get("labels") or {}).get(LABEL) == want["labels"][LABEL]
            and meta.get("resourceVersion"))


def _items(read, path):
    page = read(path)
    if _meta(page).get("continue") or _meta(page).get("remainingItemCount") or not isinstance(page.get("items"), list):
        raise FreshReadError("Incomplete verification mount inventory")
    return page["items"]


def _stopped(journal, read):
    inventory = {}
    for record in journal["scale"].values():
        resource = {"Deployment": "deployments", "StatefulSet": "statefulsets"}.get(record["kind"])
        if not resource:
            return False
        if resource not in inventory:
            path = f"/apis/apps/v1/namespaces/{quote(journal['namespace'])}/{resource}"
            inventory[resource] = {_meta(obj)["name"]: obj for obj in _items(read, path)}
        obj = inventory[resource].get(record["name"])
        if (not obj or not record.get("uid") or _meta(obj).get("uid") != record["uid"] or _meta(obj).get("deletionTimestamp")
                or obj["spec"].get("replicas") != 0 or obj.get("status", {}).get("replicas", 0) != 0):
            return False
    return True


def _inventory(read, base, state, ids):
    pods = _items(read, base)
    pins = state["pins"]
    sizes = batches(state, len(ids))[:len(pins)]
    allowed = {state["reader"], *pins}
    if any(_meta(p)["uid"] not in allowed and p["status"].get("phase") not in ("Succeeded", "Failed")
           and any(v.get("persistentVolumeClaim", {}).get("claimName") in ids
                   for v in p["spec"].get("volumes", [])) for p in pods):
        return None
    ordered = [ids[key]["pv"] for key in sorted(ids)[:sum(sizes)]]
    mounted = set(ordered)
    latest = set(ordered[-sizes[-1]:]) if sizes else set()
    healthy = set()
    clean = len(mounted) == len(ordered)
    volumes = {v["pv"] for v in ids.values()}
    attachments = _items(read, "/apis/storage.k8s.io/v1/volumeattachments")
    for va in attachments:
        pv = va["spec"]["source"].get("persistentVolumeName")
        if pv in volumes and (pv not in mounted or va["spec"].get("nodeName") != state["node"]
                              or _meta(va).get("deletionTimestamp")
                              or (pv not in latest and va.get("status", {}).get("attached") is not True)):
            return None
        if pv in mounted:
            status = va.get("status") or {}
            if (pv in healthy or not _meta(va).get("uid") or status.get("attached") is not True
                    or status.get("attachError") or status.get("detachError")):
                clean = False
            healthy.add(pv)
    return {_meta(p)["uid"]: p for p in pods}, clean and healthy == mounted, attachments


def _ready(pod, node):
    spec, status = pod["spec"], pod["status"]
    containers = status.get("containerStatuses") or []
    return (not spec.get("schedulingGates") and spec.get("nodeName") == node and status.get("phase") == "Running"
            and len(containers) == 1 and containers[0].get("ready") is True and containers[0].get("restartCount") == 0
            and containers[0].get("state", {}).get("running") is not None
            and any(c.get("type") == "Ready" and c.get("status") == "True" for c in status.get("conditions", [])))


def _retry(journal, pod, state, base, read, save, kube, token):
    """One retry per blocked helper. Never recycle a holder that started."""
    from .block_cutover import STARTUP_SECONDS
    from .fs_recovery import repeated_warning, unstarted_pod
    meta = _meta(pod)
    if not unstarted_pod(pod, "hold", 0):
        return
    if not state.get("cancel"):
        if state.get("retried") == len(state["pins"]):
            return
        if (not unstarted_pod(pod, "hold", STARTUP_SECONDS)
                and not repeated_warning(meta, read)):
            return
        state = dict(state, cancel=meta["uid"], retried=len(state["pins"]))
        save(dict(journal, freshVerifier=dict(journal["freshVerifier"], stagger=state)))
    if state["cancel"] == meta["uid"]:
        kube("DELETE", base + "/" + quote(meta["name"]), delete_options(meta["uid"], meta["resourceVersion"]), token)


def advance(journal, reader, expected_job, read, live, save, kube, token):
    """One nonblocking step. Leave the final batch to the actual verifier."""
    from .worker_policy import release_reader
    verifier = journal["freshVerifier"]
    ids, state = verifier["members"], verifier["stagger"]
    meta, ns, node = _meta(reader), journal["namespace"], state["node"]
    base = f"/api/v1/namespaces/{quote(ns)}/pods"
    if (state["reader"] != verifier["podUid"] or meta["uid"] != state["reader"] or meta.get("deletionTimestamp")
            or meta["namespace"] != ns or reader["spec"].get("nodeName")
            or reader["spec"].get("schedulingGates") != [{"name": mount_gate.GATE}]
            or (node, state["nodeUid"]) != copy_worker(journal, allow_mount_retry=True)):
        return
    worker = read("/api/v1/nodes/" + quote(node))
    if (_meta(worker).get("uid") != state["nodeUid"] or _meta(worker).get("deletionTimestamp")
            or worker["spec"].get("unschedulable")
            or not any(c["type"] == "Ready" and c["status"] == "True" for c in worker["status"]["conditions"])):
        return
    # Narrow the unscheduled Pod only. Keep all admission and scheduler constraints.
    affinity = (reader["spec"].get("affinity") or {}).get("nodeAffinity") or {}
    if REQUIRED not in affinity:
        kube("PATCH", base + "/" + quote(meta["name"]), {
            "metadata": {key: meta[key] for key in ("uid", "resourceVersion")},
            "spec": {"affinity": {"nodeAffinity": {REQUIRED: required(node)}}}}, token)
        return
    if affinity[REQUIRED] != required(node):
        return
    inventory = _inventory(read, base, state, ids)
    if inventory is None:
        return
    pods, attached, attachments = inventory
    if state["reader"] not in pods:
        return
    pins = state["pins"]
    expected = expected_job["spec"]["template"]["spec"]
    sizes = batches(state, len(ids))
    waiting = None
    index = 0
    for i, uid in enumerate(pins):
        wanted = helper(reader, expected, i, node, sizes[i], offset=index)
        pod = pods.get(uid)
        if not pod and state.get("cancel") == uid and i == len(pins) - 1:
            # The next reconcile sees an unpinned claim and requires detach.
            updated = dict(state, pins=pins[:-1])
            updated.pop("cancel")
            if "batches" in state:
                updated["batches"] = [*sizes[:-1], 2]
            save(dict(journal, freshVerifier=dict(verifier, stagger=updated)))
            return
        if not pod or not _owned(pod, wanted) or _meta(pod).get("deletionTimestamp"):
            return
        if pod["spec"].get("schedulingGates") and i == len(pins) - 1:
            waiting = wanted
        elif not _ready(pod, node):
            if i == len(pins) - 1 and pod["spec"].get("nodeName") == node:
                _retry(journal, pod, state, base, read, save, kube, token)
            return
        else:
            index += sizes[i]
    if not _stopped(journal, read) or _meta(pods[state["reader"]]).get("resourceVersion") != meta["resourceVersion"]:
        return
    # Check each new binding before admission and again before release. Only
    # the final gate needs a fresh check of the entire group.
    width = batch_size(state)
    decision = None
    if direct(state, len(ids)):
        width = len(ids)
    elif state.get("checkDirect"):
        if pins or sizes != [2] or state.get("retried"):
            raise FreshReadError("Invalid verification mount probe")
        decision = dict(state)
        decision.pop("checkDirect")
        if _direct_ok(journal, state, worker, attachments, read):
            decision["direct"] = True
            width = len(ids)
    elif waiting or len(sizes) > len(pins):
        width = sizes[-1]
    elif ("batches" in state and len(ids) - index > width and not state.get("retried")
          and (len(sizes) == 1 or sizes[-1] > width)):
        width = _window(journal, state, worker, pods[pins[-1]], attached, read)
        decision = dict(state, batches=[*sizes, width])
    claims = sorted(ids)[index:index + width] if index + width < len(ids) else ids
    for name in claims:
        if live(name, strict=True) != ids[name]:
            raise FreshReadError("Verification mount binding changed")
    if decision:
        # Commit before either action. Concurrent reconcilers cannot choose
        # different widths and race a holder creation against reader release.
        save(dict(journal, freshVerifier=dict(verifier, stagger=decision)))
        if index + width < len(ids):
            return
    if waiting:
        mount_gate.review_and_release(mount_gate.GateClient(kube, token), ns, waiting, pins[-1])
    elif index + width < len(ids):
        wanted = helper(reader, expected, len(pins), node, width, offset=index)
        pod = kube("POST", base, wanted, token)
        uid = _meta(pod).get("uid")
        # Never adopt by name. A lost response leaves an unscheduled dependent
        # for garbage collection when its reader expires.
        if not uid or not _owned(pod, wanted) or mount_gate.admission_mount_reasons(wanted, pod):
            raise FreshReadError("Could not admit a read-only verification mount")
        updated_state = dict(state, pins=[*pins, uid])
        if "batches" in state:
            updated_state["batches"] = [*sizes[:len(pins)], width]
        updated = dict(verifier, stagger=updated_state)
        save(dict(journal, freshVerifier=updated))
    else:
        expected["affinity"] = {"nodeAffinity": {REQUIRED: required(node)}}
        release_reader(kube, token, ns, expected_job, verifier["jobUid"], reader)


def draining(verifier, reader, expected_job, read, kube, token):
    """Remove only issued dependents. Never use them for a readback result."""
    state = verifier["stagger"]
    meta = _meta(reader)
    count, prepared = len(verifier["members"]), len(state["pins"])
    sizes = batches(state, count)
    tail = sizes[-1] if len(sizes) > prepared else batch_size(state)
    if direct(state, count):
        tail = count
    if (state["reader"] != meta["uid"] or meta["uid"] != verifier["podUid"]
            or reader["spec"].get("nodeName") != state["node"]
            or count - sum(sizes[:prepared]) > tail):
        raise FreshReadError("Incomplete verification mount sequence")
    if not prepared:
        return False
    base = f"/api/v1/namespaces/{quote(meta['namespace'])}/pods"
    pods = {_meta(p)["uid"]: p for p in _items(read, base)}
    pending = False
    offset = 0
    for i, uid in enumerate(state["pins"]):
        start, offset = offset, offset + sizes[i]
        if uid not in pods:
            continue
        pod = pods[uid]
        wanted = helper(reader, expected_job["spec"]["template"]["spec"], i, state["node"], sizes[i], offset=start)
        if not _owned(pod, wanted):
            raise FreshReadError("Verification mount ownership changed")
        pending = True
        if not _meta(pod).get("deletionTimestamp"):
            kube("DELETE", base + "/" + quote(_meta(pod)["name"]),
                 delete_options(uid, _meta(pod)["resourceVersion"]), token)
    return pending


if __name__ == "__main__":
    # Container start is the kubelet's mount barrier. No filesystem access,
    # storage management, credentials, or evidence from this process.
    import signal
    import sys
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.pause()
