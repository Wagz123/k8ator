"""Read-only admission for automatic group copy and claim-switch windows."""
from dataclasses import dataclass
import http.client
import re

from . import copy_control
from .block_cutover import CutoverError, q
from .quantity import quantity_bytes
from .static_volume import required_hostname

MAX_SWITCHES = 8
REQUESTS = {"cpu": "100m", "memory": "128Mi"}
STORAGE = "/apis/storage.k8s.io/v1/"
# Only these fixed messages may reach the UI, never raw errors or API objects.
REASONS = {
    "storage": "Storage independence or common placement could not be verified",
    "mobile": "The scheduler chooses placement for each copy",
    "unavailable": "Worker or quota information is incomplete",
    "worker": "Worker is unavailable or under pressure",
    "capacity": "Based on group size and worker capacity",
    "quota": "Limited by namespace quota",
    "attachments": "Limited by available volume attachments",
    "released": "Reusing verified filesystem attachments after application shutdown",
    "raw": "Using the raw source disks released on the same worker",
}


@dataclass(frozen=True)
class Selection:
    copies: int = 1
    bindings: int = 1
    reason: str = "storage"
    node: str = ""


def eligible(plan):
    raw = plan["fidelity"] == "block"
    mode = "Block" if raw else "Filesystem"
    return ((plan["fidelity"] == "posix" or raw and not plan.get("warm")) and len(plan["members"]) > 1
            and not any(plan.get(k) for k in ("cloneSeed", "pauseBetweenClaims", "groupSnapshot"))
            and all(m.get("volumeMode") == mode and m.get("expected")
                    and m.get("sourcePv") and m.get("destinationPv") for m in plan["members"]))


def _cpu(value):
    # Floor capacity rather than rounding fractional CPUs up to whole cores.
    match = re.fullmatch(r"([0-9]+)([mun]?)", str(value))
    if not match:
        raise ValueError("unrecognized CPU quantity")
    return int(match[1]) * 1000 // {"": 1, "m": 1000, "u": 10**6, "n": 10**9}[match[2]]


def _items(api, path):
    result = api.get(path)
    meta = result.get("metadata") or {}
    if meta.get("continue") or meta.get("remainingItemCount") or not isinstance(result["items"], list):
        raise ValueError("incomplete inventory")
    return result["items"]


def _quota(api, namespace, limit, *, pods=1):
    for quota in _items(api, f"/api/v1/namespaces/{q(namespace)}/resourcequotas"):
        hard, used = quota["status"]["hard"], quota["status"]["used"]
        if quota["spec"]["hard"] != hard:
            raise ValueError("quota not reconciled")
        for key, cap in hard.items():
            if key in ("pods", "count/pods"):
                room = int(cap) - int(used[key])
            elif key in ("cpu", "requests.cpu"):
                room = (_cpu(cap) - _cpu(used[key])) // _cpu(REQUESTS["cpu"])
            elif key in ("memory", "requests.memory"):
                room = (quantity_bytes(cap) - quantity_bytes(used[key])) // quantity_bytes(REQUESTS["memory"])
            elif key.startswith(("limits.", "requests.")):
                # No guaranteed limit defaults for arbitrary admission policies.
                if key == "requests.storage":
                    continue
                return 1
            else:
                continue
            limit = min(room // pods, limit)
    return max(1, limit)


def _attachment_count(api, node, driver):
    info = api.get(STORAGE + "csinodes/" + q(node))
    entry, = [d for d in info["spec"]["drivers"] if d["name"] == driver]
    if info["metadata"]["name"] != node or info["metadata"].get("deletionTimestamp"):
        raise ValueError("CSI node unavailable")
    return (entry.get("allocatable") or {}).get("count")


def _attachments(api, node, driver):
    count = _attachment_count(api, node, driver)
    if type(count) is not int or count <= 0:
        return 1
    rows = _items(api, STORAGE + "volumeattachments")
    occupied = sum(a["spec"]["nodeName"] == node and a["spec"]["attacher"] == driver for a in rows)
    return max(1, (count - occupied - 1) // 2)


@dataclass(frozen=True)
class SourcePlacement:
    node: str
    uid: str
    driver: str
    attached: int


def source_placement(engine, *, mounts_only=False):
    """Capture live source placement before scale-down. Never infer it from a preferred host."""
    plan = engine.plan
    raw = plan.get("fidelity") == "block"
    if (plan.get("parallelCopies") != "auto" or not eligible(plan)
            or (not plan.get("parallelDrivers") and not mounts_only)):
        return None
    # Two filesystem helpers need four data attachments and one scratch claim.
    if not raw and (plan.get("quiesce") != "selected"
                    or (not mounts_only and (plan.get("copyLimit") == 1 or len(plan["members"]) < 5))):
        return None
    try:
        rows = [engine.journal["members"][m["sourceClaim"]] for m in plan["members"]]
        sources = {r["sourcePv"] for r in rows}
        if len(sources) != len(rows):
            return None
        steps = ("pending", "identified")
        if not raw and plan.get("warm") and engine.journal.get("stagePass") in ("initial", "warm"):
            steps = ("copied",)
        driver, = {r[side+"Driver"] for r in rows for side in ("source", "destination")}
        if (not driver or (not mounts_only and driver not in plan["parallelDrivers"])
                or any(r.get("workerFailover") or r.get("copyRecovery") or (r.get("helperUid") and r.get("step") != "copied")
                       or r.get("step") not in steps
                       or any(r.get(s+"Classification") != "dynamic-csi" for s in ("source", "destination"))
                       for r in rows)):
            return None
        attached, ids, nodes = set(), set(), set()
        for a in _items(engine.api, STORAGE + "volumeattachments"):
            spec = a["spec"]
            pv = spec["source"].get("persistentVolumeName")
            if pv not in sources:
                continue
            status = a["status"]
            nodes.add(spec["nodeName"])
            uid = a["metadata"].get("uid")
            if (not uid or uid in ids or spec["attacher"] != driver or pv in attached
                    or a["metadata"].get("deletionTimestamp") or status.get("attachError")
                    or status.get("attached") is not True or status.get("detachError")):
                return None
            attached.add(pv)
            ids.add(uid)
        node, = nodes
        if (not node or attached != sources or plan.get("autoNode", node) != node
                or raw and any(r.get("blockNode") != node for r in rows)):
            return None
        identity = engine.api.get("/api/v1/nodes/" + q(node))["metadata"]
        if not identity.get("uid") or identity["name"] != node or identity.get("deletionTimestamp"):
            return None
        if not raw and not mounts_only and _attachment_count(engine.api, node, driver) is not None:
            return None
        return SourcePlacement(node, identity["uid"], driver, len(attached))
    except (CutoverError, OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


def _released_slots(api, source, volumes, *, scratch=0, count=None, active=None, retiring=()):
    node, driver = source.node, source.driver
    disks = {v["metadata"]["name"] for v in volumes}
    awaiting = set(active or ())
    draining = set(retiring)
    if draining & awaiting or draining - disks:
        return 1
    ids = set()
    occupied = 0
    for a in _items(api, STORAGE + "volumeattachments"):
        spec = a["spec"]
        name = spec["source"].get("persistentVolumeName")
        if name in disks:
            uid = a["metadata"].get("uid")
            if (not uid or uid in ids or spec["nodeName"] != node or spec["attacher"] != driver
                    or a.get("status", {}).get("attached") is not True
                    or a["status"].get("attachError") or a["status"].get("detachError")):
                return 1
            ids.add(uid)
            if name in draining:
                # Leave the retiring generator in the queue and count each
                # lingering disk against spare capacity as well.
                draining.remove(name)
                occupied += 1
            elif name in awaiting and not a["metadata"].get("deletionTimestamp"):
                awaiting.remove(name)
            else:
                return 1  # Unexpected, repeated or actively detaching input.
            continue
        if spec["nodeName"] == node and spec["attacher"] == driver:
            occupied += 1
    # An empty inventory immediately after scheduling is not a positive
    # attachment signal. Let the first pair establish its storage path.
    if awaiting:
        return 1
    if count is None:
        count = source.attached
    if type(count) is not int or count <= 0:
        return 1
    if scratch:
        count = min(count, source.attached)
    return max(1, (count - occupied - scratch) // 2)


def _block_slots(api, source, volumes):
    count = _attachment_count(api, source.node, source.driver)
    return _released_slots(api, source, volumes, count=count), "raw" if count is None else "attachments"


# Bound concurrent publications separately from copies that are already running.
FILE_STARTS = {"ReadWriteMany": 4, "ReadWriteOnce": 2}
FILE_PROGRESS_SECONDS = 20


def file_start_mode(plan, journal):
    """Only homogeneous, quiesced filesystems on the measured CSI path."""
    if plan.get("unixNfs") in ("both", "shared"):
        mode = "ReadWriteMany"
    elif not plan.get("unixNfs"):
        mode = "ReadWriteOnce"
    else:
        return None
    stats = journal.get("transferStats") or {}
    rows = journal.get("members") or {}
    if (plan.get("fidelity") == "posix"
            and plan.get("quiesce") == "selected" and not plan.get("warm") and not plan.get("copyLimit")
            and stats.get("selection") == "released" and stats.get("slotNodeUid")
            and stats.get("slotNode") and not journal.get("coordinatorRestarts")
            and len(rows) == len(plan["members"]) and len(rows) > 1
            and all(m.get("volumeMode") == "Filesystem"
                    and m.get("sourceClassification") == m.get("destinationClassification") == "dynamic-csi"
                    and ((m.get("sourceSnapshot") or {}).get("spec") or {}).get("accessModes") == [mode]
                    and not any(m.get(k) for k in ("workerFailover", "fileMountRetry", "copyRecovery", "stageRetry"))
                    for m in rows.values())):
        return mode
    return None


def _file_start(engine, volumes, waiting):
    # An attachment is not proof of a mount. A previously verified pair proves
    # the path, and only the usual per-Pod checks can authorize a write.
    mode = file_start_mode(engine.plan, engine.journal)
    if (not mode or len(waiting) >= FILE_STARTS[mode] or not engine.plan.get("automaticRequests")
            or not any(m.get("step") == "copied" and m.get("digest") for m in engine.journal["members"].values())
            or not all(v["spec"].get("accessModes") == [mode] for v in volumes)
            or engine.pressure.holding()):
        return False
    now = engine.now()
    return all(uid in engine._publishing_helpers
               and 0 <= now - engine._publishing_helpers[uid] < FILE_PROGRESS_SECONDS for uid in waiting)


def file_window(engine, volumes):
    """Recheck spare room at admission, without counting active pairs twice."""
    source = engine._source_placement
    copying = [m for m in engine.journal["members"].values() if m.get("step") == "copying"]
    try:
        helpers = {m.get("helperUid") for m in copying}
        if len(helpers) != len(copying) or not all(helpers):
            return 1
        waiting = helpers - engine._running_helpers
        if any(m.get("copyMounts", {}).get("pins") for m in copying):
            return 1
        if waiting and not _file_start(engine, volumes, waiting):
            return 1
        obj = engine.api.get("/api/v1/nodes/" + q(source.node))
        if not _healthy(obj, source.node, source.uid):
            return 1
        count = _attachment_count(engine.api, source.node, source.driver)
        if count is not None and (type(count) is not int or count <= 0):
            return 1
        active = {m[k] for m in copying for k in ("sourcePv", "destinationPv")}
        retiring = set()
        if waiting:
            for name, (uid, started) in engine._retiring_helpers.items():
                row = engine.journal["members"][name]
                if (not uid or row.get("helperUid") != uid or row.get("step") != "copied" or not row.get("digest")
                        or not 0 <= engine.now() - started < FILE_PROGRESS_SECONDS):
                    return 1
                retiring.update((row["sourcePv"], row["destinationPv"]))
        width = _released_slots(engine.api, source, volumes, scratch=1, count=count, active=active,
                                retiring=retiring)
        if waiting and width > len(copying):
            from .app_mounts import MOUNT_ERRORS
            events = _items(engine.api, f"/api/v1/namespaces/{q(engine.namespace)}/events?fieldSelector=type%3DWarning")
            if any(e.get("reason") in MOUNT_ERRORS and (e.get("involvedObject") or {}).get("uid") in waiting
                   for e in events) or engine.pressure.holding():
                return 1
        return width
    except (CutoverError, OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        return 1


def reader_attachment(api, member):
    """Poll the first reader's attachment. An exhausted probe means finish this reader alone."""
    path = STORAGE + "volumeattachments"
    try:
        # The scheduler can assign the Pod before the attach controller acts.
        # Allow one more inventory on the next Pod poll, then use point reads only.
        for attempt in range(2):
            matches = [a for a in _items(api, path)
                       if a["spec"]["source"].get("persistentVolumeName") == member["destinationPv"]]
            if matches:
                break
            if not attempt:
                yield False
        item, = matches
        name, uid = item["metadata"]["name"], item["metadata"]["uid"]
        if not name or not uid:
            return
        while True:
            meta, spec, status = item["metadata"], item["spec"], item.get("status") or {}
            if (meta["name"] != name or meta["uid"] != uid or meta.get("deletionTimestamp")
                    or spec["source"].get("persistentVolumeName") != member["destinationPv"]
                    or spec["nodeName"] != member["blockNode"] or spec["attacher"] != member["destinationDriver"]
                    or status.get("detachError")):
                return
            if status.get("attached") is True and not status.get("attachError"):
                yield True
                return
            yield False
            item = api.get(path + "/" + q(name))
    except (CutoverError, OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        # This is only an admission hint. Never accept an incomplete inventory
        # or let an observation failure replace the actual device check.
        return


def raw_window(engine):
    """Revalidate the original worker and every disk before overlapping raw operations."""
    plan = engine.plan
    if plan.get("fidelity") != "block" or plan.get("parallelCopies") != "auto" or not eligible(plan):
        return 1
    state = engine.journal.get("transferStats") or {}
    node, uid = state.get("slotNode"), state.get("slotNodeUid")
    limit = state.get("bindingCeiling")
    if not node or not uid or type(limit) is not int or not 1 < limit <= MAX_SWITCHES:
        return 1
    members = engine.journal["members"]
    if set(members) != {m["sourceClaim"] for m in plan["members"]}:
        return 1
    driver = next(iter(members.values())).get("sourceDriver")
    if not driver or driver not in plan.get("parallelDrivers", []):
        return 1
    for row in members.values():
        if (row.get("blockNode") != node or row.get("workerFailover") or row.get("copyRecovery")
                or row.get("deviceRetries") or row.get("step") not in ("copied", "rebound")
                or not row.get("digest") or (row.get("blockVerification") or {}).get("fullDeviceDigest") is not True
                or any(row.get(s+"Driver") != driver or row.get(s+"Classification") != "dynamic-csi"
                       for s in ("source", "destination"))):
            return 1
    with engine._validation_view():
        volumes = engine._pinned_volumes()
    placement = SourcePlacement(node, uid, driver, len(members))
    live = select(plan, volumes, engine.api, source=placement)
    return min(limit, live.bindings, plan.get("copyLimit", MAX_SWITCHES))


def _healthy(obj, node, uid):
    meta, spec, status = obj["metadata"], obj["spec"], obj["status"]
    health = {c["type"]: c["status"] for c in status["conditions"]}
    return not ((uid and meta.get("uid") != uid)
            or meta["name"] != node or meta["labels"].get("kubernetes.io/hostname") != node
            or meta.get("deletionTimestamp") or spec.get("unschedulable") or health.get("Ready") != "True"
            or any(health.get(k) != "False" for k in ("DiskPressure", "MemoryPressure", "PIDPressure"))
            or health.get("NetworkUnavailable", "False") != "False"
            or any(t["effect"] in ("NoSchedule", "NoExecute") for t in spec.get("taints", [])))


# Work out capacity only for pairs already proved safe. A conservative slot count can
# compensate for missing capacity signals, but it cannot make ambiguous volume identities
# safe.
def select(plan, volumes, api, *, source=None):
    """Caller has already verified all PV UIDs. Never mask an identity failure."""
    raw = plan.get("fidelity") == "block"
    mode = "Block" if raw else "Filesystem"
    if (not eligible(plan) or len(volumes) != 2 * len(plan["members"])
            or any(not v.get("spec") or v["spec"].get("volumeMode", "Filesystem") != mode for v in volumes)):
        return Selection()
    limit = len(plan["members"])
    drivers = plan.get("parallelDrivers", [])
    hosts = {required_hostname(v)[0] for v in volumes if v["spec"].get("nodeAffinity")}
    node = plan.get("autoNode") or (next(iter(hosts)) if len(hosts) == 1 else None)
    if raw or source:
        if (not source or (node and node != source.node) or source.attached != limit
                or any((v["spec"].get("csi") or {}).get("driver") != source.driver for v in volumes)):
            return Selection()
        node = source.node
    if not node and not hosts and copy_control.independent(volumes, None, drivers, binding_only=True):
        # Preserve normal scheduling and fenced failover for movable CSI volumes.
        # Binding a name never mounts a volume or consumes a worker slot.
        return Selection(1, min(MAX_SWITCHES, limit), "mobile")
    if (not node or not re.fullmatch(r"[a-z0-9][-a-z0-9.]{0,252}", node)
            or not copy_control.independent(volumes, node, drivers)):
        return Selection()
    try:
        obj = api.get("/api/v1/nodes/" + q(node))
        if not _healthy(obj, node, source.uid if source else None):
            return Selection(reason="worker")
        capacity = obj["status"]["allocatable"]
        # Budget twice the scheduled requests. The scheduler checks actual fit.
        ceiling = max(1, min(limit, _cpu(capacity["cpu"]) // (2 * _cpu(REQUESTS["cpu"])),
                             quantity_bytes(capacity["memory"]) // (2 * quantity_bytes(REQUESTS["memory"])),
                             int(capacity["pods"]) // 2))
        # A raw slot also keeps a read-only source holder during detach.
        if raw:
            ceiling = min(ceiling, max(1, int(capacity["pods"]) // 4))
        width = _quota(api, plan["namespace"], ceiling, pods=2 if raw else 1)
        reason = "quota" if width < ceiling else "capacity"
        driver = next((v["spec"]["csi"]["driver"] for v in volumes if v["spec"].get("csi")), None)
        if raw:
            available, why = _block_slots(api, source, volumes)
            if available <= width:
                width, reason = available, why
            return Selection(width, min(MAX_SWITCHES, width), reason, node if width > 1 else "")
        if source:
            # Reuse only the observed footprint. An advertised limit that
            # appears during shutdown must never increase this allowance.
            count = _attachment_count(api, node, driver)
            available = _released_slots(api, source, volumes, scratch=1, count=count)
            width = min(width, available)
            return Selection(width, min(MAX_SWITCHES, limit if not hosts and not plan.get("autoNode") else width),
                             "released" if width > 1 else "attachments", node if width > 1 else "")
        if driver:
            available = _attachments(api, node, driver)
            if available < width:
                width, reason = available, "attachments"
        return Selection(width, min(MAX_SWITCHES, width), reason, node if width > 1 else "")
    except (CutoverError, OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        return Selection(reason="unavailable")
