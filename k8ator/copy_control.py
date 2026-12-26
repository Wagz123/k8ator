"""Admission, adaptive concurrency and durable observations for one journal owner."""
import math
import os
import time

from .control_pressure import REASONS as PRESSURE_REASONS
from .static_volume import required_hostname


def allowed_drivers():
    return set(filter(None, os.getenv("K8ATOR_PARALLEL_DRIVERS", "").split(",")))


# A handle identifies a volume within a driver. Different drivers can expose the same
# backing store, so unrelated handle strings alone cannot justify parallel writes.
def independent(volumes, node, drivers, *, binding_only=False):
    """Require provisioner evidence or disjoint, pinned local directories."""
    if not node and not binding_only:
        return False
    handles, paths, pools, uids = set(), [], set(), set()
    for pv in volumes:
        spec = pv.get("spec") or {}
        meta = pv.get("metadata") or {}
        if meta.get("deletionTimestamp") or not meta.get("uid") or meta["uid"] in uids:
            return False
        uids.add(meta["uid"])
        if spec.get("nodeAffinity") and required_hostname(pv) != (node, None):
            return False
        csi = spec.get("csi") or {}
        if csi:
            driver = csi.get("driver")
            handle = csi.get("volumeHandle")
            if (driver not in drivers or not handle or handle in handles or
                    meta.get("annotations", {}).get("pv.kubernetes.io/provisioned-by") != driver):
                return False
            handles.add(handle)
            pools.add(driver)
        else:
            if not node:
                return False
            path = spec.get("local", {}).get("path", "")
            if (required_hostname(pv) != (node, None) or spec.get("volumeMode","Filesystem") != "Filesystem"
                    or not path.startswith("/var/lib/k8ator-local/")
                    or os.path.normpath(path) != path or any(os.path.commonpath([path,p]) in (path,p) for p in paths)):
                return False
            paths.append(path)
    # No portable identity proof for two different CSI drivers presenting the same backing device.
    return len(pools) <= 1 and bool(handles or paths)


class Window:
    """Reduce admission on slow control requests or stalled helpers. Never cancel running work."""
    def __init__(self, maximum, clock=time.monotonic):
        self.maximum = maximum
        self.limit = min(2,maximum)
        self.clock = clock
        self.since = clock()
        self.reason = "starting"
        self.completed = 0
        self.previous = {}
        self.peak = 0

    def adjust(self, active, polled, markers, *, completed=0, held=False, mounts=None):
        now = self.clock()
        self.peak = max(self.peak, active)
        advancing = completed > self.completed
        self.completed = completed
        stale = False
        current = {}
        for name, marker in markers.items():
            prior, changed, stage = self.previous.get(name, (None, now, 0))
            advancing |= prior is not None and marker is not None and prior != marker
            # Mounts show liveness only. Repeated polls, a restart of the same
            # sequence or progress on another claim cannot refresh this timer.
            ready = mounts.get(name, 0) if mounts else 0
            if marker != prior or (marker is None and ready > stage):
                changed = now
            current[name] = (marker, changed, max(stage, ready))
            stale |= now-changed >= 30
        self.previous = current
        if held:
            # The pressure controller already adjusted the limit for this burst.
            self.since = now
            self.reason = "slow API responses"
        elif stale or (active and polled / active > 2):
            self.reason = "waiting for progress" if stale else "slow API responses"
            self.limit = max(1, self.limit//2)
            self.since = now
        elif now-self.since >= 12 and active >= self.limit and advancing:
            self.limit = min(self.maximum, self.limit+1)
            self.reason = "steady progress"
            self.since = now
        return self.limit


def start(journal, maximum):
    key = str(journal.get("passGeneration",0))
    state = journal.setdefault("transferStats", {})
    if state.get("key") != key:
        for m in journal["members"].values():
            m.pop("copySample",None)
        state.update(key=key,started=time.time(),ceiling=maximum,peak=0,limit=min(maximum,2))
        for k in ("finished","reason","sampled","logicalBytes","switchLimit","copyPressure","switchPressure","copyShare","switchShare","copyLimit"):
            state.pop(k,None)
    return state


def observe(engine, name, marker, now=None):
    now = time.time() if now is None else now
    state = engine.journal.get("transferStats")
    if not state or not isinstance(marker,tuple) or len(marker) < 2 or type(marker[1]) is not int:
        return
    if marker[0] not in {"copy","hash","fsync","scan","traverse","inventory","verify","block"}:
        return
    member = engine.journal["members"][name]
    old = member.get("copySample") or {}
    value = max(0,marker[1])
    if old.get("phase") == marker[0] and old.get("value") == value:
        return
    sample = dict(phase=marker[0],value=value,at=now)
    if marker[0] in ("copy","hash","fsync","block"):
        sample["bytes"] = max(old.get("bytes",0),value)
    elif old.get("bytes"):
        sample["bytes"] = old["bytes"]
    member["copySample"] = sample
    if now-state.get("sampled",state["started"]) >= 10:
        state["sampled"] = now
        engine.assert_writer()
        engine.journal = engine.save_journal(engine.journal)


def finish(journal):
    state = journal["transferStats"]
    if state.get("finished"):
        return
    now = time.time()
    total = sum(m.get("bytes") or 0 for m in journal["members"].values())
    state.update(finished=now,logicalBytes=total,peak=max(1,state.get("peak",0)))
    elapsed = max(.001,now-state["started"])
    if journal.get("stagePass") in ("warm","initial"):
        state["baseline"] = {"seconds":elapsed,"bytes":total,"pass":journal["stagePass"]}


def _count(value):
    return type(value) in (int,float) and 0 <= value < 2**63 and math.isfinite(value)


def display(journal, now=None):
    """Expose aggregate numeric observations only. A pass rate includes scan and verification."""
    now = time.time() if now is None else now
    state = journal.get("transferStats")
    if not isinstance(state,dict) or not _count(state.get("started")):
        return {}
    end = state.get("finished",now)
    if not _count(end) or end < state["started"]:
        return {}
    elapsed = max(end-state["started"],.001)
    members = list(journal["members"].values())
    completed = "finished" in state
    # Older journals could refresh member capacities while replaying the swap.
    # The aggregate was frozen when the copy pass finished, before any rebind.
    if completed and _count(state.get("logicalBytes")):
        visible = state["logicalBytes"]
    else:
        visible = sum(v for m in members if _count(v := (m.get("bytes") if m.get("step") in
                      {"copied","source-released","rebuilt-created","destination-released","rebound"}
                      else (m.get("copySample") or {}).get("bytes"))))
    data = dict(seconds=round(elapsed,2),logicalBytes=visible,finished=completed)
    for key in ("peak","ceiling","limit","switchLimit"):
        if _count(state.get(key)):
            data[key] = min(8 if key == "switchLimit" else 200, int(state[key]))
    if state.get("reason") in ("slow API responses","waiting for progress","steady progress"):
        data["reason"] = state["reason"]
    from .copy_pool import REASONS as pool_reasons
    if type(state.get("copyLimit")) is int and 1 <= state["copyLimit"] <= 200:
        data["copyLimit"] = state["copyLimit"]
    for phase in ("copy", "switch"):
        share = state.get(phase+"Share")
        if (isinstance(share, dict) and isinstance(share.get("reason"), str) and share["reason"] in pool_reasons
                and type(share.get("plans")) is int and 0 <= share["plans"] <= 100000
                and type(share.get("slots")) is int and 0 <= share["slots"] <= (8 if phase == "switch" else 200)):
            data[phase+"Share"] = dict(reason=pool_reasons[share["reason"]], plans=share["plans"], slots=share["slots"])
        key = phase + "Pressure"
        report = state.get(key)
        if not isinstance(report, dict):
            continue
        cause = report.get("cause")
        low, cuts = report.get("low"), report.get("cuts")
        if (isinstance(cause, str) and cause in PRESSURE_REASONS
                and type(low) is int and 1 <= low <= (8 if phase == "switch" else 200) and type(cuts) is int and _count(cuts)):
            data[key] = dict(reason=PRESSURE_REASONS[cause], low=low, cuts=cuts,
                             holding=report.get("holding") is True)
    if state.get("selection"):
        from .auto_slots import REASONS
        selection = state["selection"]
        if isinstance(selection, str) and selection in REASONS and _count(state.get("bindingCeiling")):
            data.update(slotReason=REASONS[selection], bindingCeiling=min(8, int(state["bindingCeiling"])))
    if visible:
        data["bytesPerSecond"] = round(visible/elapsed,2)
    base = state.get("baseline") or {}
    if _count(base.get("seconds")) and base["seconds"] > 0 and base.get("pass") in ("initial","warm"):
        data.update(priorSeconds=math.ceil(base["seconds"]),priorPass=base["pass"])
        if not completed and elapsed < base["seconds"]:
            data["remainingSeconds"] = math.ceil(base["seconds"]-elapsed)
    if not completed and visible and "remainingSeconds" not in data and all(_count(m.get("total")) for m in members):
        cap = sum(m["total"] for m in members)
        if cap > visible and elapsed >= 5:
            data.update(remainingSeconds=math.ceil(elapsed*(cap-visible)/visible),capacityEstimate=True)
    for key in ("bound","ready"):
        if _count(state.get(key)) and _count(state.get("quiescing")) and state[key]>=state["quiescing"]:
            data[key+"Seconds"] = round(state[key]-state["quiescing"],2)
    return data
