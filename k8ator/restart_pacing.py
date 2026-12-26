"""Pace application mounts after the separate restart authorization."""
from collections import Counter
import http.client

from .auto_slots import MAX_SWITCHES, FILE_PROGRESS_SECONDS, FILE_STARTS, file_start_mode
from .block_cutover import ApiStatusError, CutoverError, q
from .bounded_io import poll_delays


# This only bounds a lack of progress. A workload may need a peer, the
# scheduler or an image before the first usable pod observation is available.
NO_PROGRESS_SECONDS = 20


def record_batch(check, starts):
    """Count only same-worker cohorts of successful, concurrent verification readers."""
    if check.get("stage") != "restart" or len(starts) < 3 or not all(starts):
        return
    sample = check.setdefault("mountTiming", {"readers": 0, "together": 0, "batches": 0})
    sample["readers"] += len(starts)
    sample["together"] += max(Counter(starts).values())
    sample["batches"] += 1


def _profile(check):
    if check.get("stage") != "restart" or check.get("state") != "ready" or check.get("retries"):
        return "unknown"
    sample = check.get("mountTiming")
    if not isinstance(sample, dict):
        return "unknown"
    total, peak, batches = (sample.get(k) for k in ("readers", "together", "batches"))
    if (not all(type(n) is int for n in (total, peak, batches)) or not 2 <= batches <= peak <= total
            or total < max(MAX_SWITCHES, 3 * batches)):
        return "unknown"
    # A highly concentrated batch may turn even staggered requests into a burst.
    return "grouped" if 4 * peak >= 3 * total else "spread"


def _mounted(pod):
    status = pod.get("status") or {}
    if (pod.get("metadata", {}).get("deletionTimestamp")
            or status.get("phase") not in ("Running", "Pending")):
        return False
    for condition in status.get("conditions") or ():
        if condition.get("type") == "PodReadyToStartContainers":
            return condition.get("status") == "True"
    # Older kubelets may omit the sandbox condition. Never wait for app health.
    return status["phase"] == "Running" or any(
        (c.get("state") or {}).get("running") for c in status.get("initContainerStatuses") or ())


def _observations(engine, active, node):
    try:
        pods = engine.api.get(f"/api/v1/namespaces/{q(engine.namespace)}/pods?limit=500")
    except (ApiStatusError, OSError, http.client.HTTPException):
        return None
    if (pods.get("metadata") or {}).get("continue") or not isinstance(pods.get("items"), list):
        return None
    seen, mounted = set(), set()
    reliable = True
    for pod in pods["items"]:
        spec = pod.get("spec") or {}
        claims = active.keys() & {(v.get("persistentVolumeClaim") or {}).get("claimName")
                                  for v in spec.get("volumes") or ()}
        if not claims:
            continue
        status = pod.get("status") or {}
        if (claims & seen or len(claims) != 1 or pod.get("metadata", {}).get("deletionTimestamp")
                or status.get("phase") not in ("Running", "Pending")):
            reliable = False
        seen.update(claims)
        if _mounted(pod):
            mounted.update(claims)
            # Running is enough to release a slot, never to justify an extra one.
            if (spec.get("nodeName") != node
                    or not any(c.get("type") == "PodReadyToStartContainers" and c.get("status") == "True"
                               for c in status.get("conditions") or ())):
                reliable = False
    return mounted, reliable


class _Window:
    """One coordinator, one restart. Count claims from scale request to observed mount."""

    def __init__(self, base, adaptive, restored, profile):
        self.base = self.width = base
        self.adaptive = adaptive and profile == "spread"
        self.active = dict.fromkeys(restored)
        self.samples = 0
        self.longest = 0
        # Initially spread a full window over a quarter of the progress
        # budget. Measure intervals between requests, including API time.
        self.gap = NO_PROGRESS_SECONDS / (4 * base) if adaptive else 0
        self.last = None
        self.report = {"window": base, "polls": 0}
        if adaptive:
            self.report["readerStarts"] = profile
            if profile != "spread":
                self.backoff("grouped-readers" if profile == "grouped" else "insufficient-data")

    def backoff(self, reason):
        self.adaptive = False
        # With no trustworthy spread, stay within a half window. A single
        # slow application on a previously spread path calls for a smaller cut.
        self.width = self.base * 3 // 4 if reason == "slow-mount" else self.base // 2
        self.gap = NO_PROGRESS_SECONDS / (4 * self.width)
        self.report.update(window=self.width, backoff=reason, spacingMillis=round(self.gap * 1000))

    def full(self, new):
        return bool(self.active and new) and len(self.active.keys() | new) > self.width

    def pace(self, engine):
        if self.last is not None and self.gap:
            remaining = self.gap - (engine.now() - self.last)
            if remaining > 0:
                engine.sleep(remaining)
        self.last = engine.now()

    def observe(self, mounted, reliable, now):
        if self.adaptive:
            oldest = now - min(self.active.values())
            slow = oldest >= NO_PROGRESS_SECONDS * .75
            if not reliable or oldest < 0 or slow:
                # A slow or ambiguous sample cancels the probe for this restart.
                self.backoff("slow-mount" if slow else "uncertain")
            elif mounted:
                self.samples += len(mounted)
                self.longest = max(self.longest, *(now - self.active[n] for n in mounted))
                if self.samples >= self.base and self.longest > 0:
                    self.width = self.base + 1
                    # Stagger each refill over half a measured mount cycle.
                    self.gap = self.longest / (2 * self.base)
                    self.report["probe"] = True
                    self.report["spacingMillis"] = round(self.gap * 1000)
                    self.samples = 0
                    self.longest = 0
            self.report["window"] = self.width
        for name in mounted:
            del self.active[name]


def _file_limit(engine, controllers, templates):
    """Bound an independent restart wave by the observed automatic copy peak."""
    stats = engine.journal.get("transferStats") or {}
    peak, ceiling = stats.get("peak"), stats.get("ceiling")
    mode = file_start_mode(engine.plan, engine.journal)
    if (not mode or engine.plan.get("parallelCopies") != "auto"
            or type(peak) is not int or type(ceiling) is not int or not 2 <= peak <= ceiling
            or any((stats.get(k) or {}).get("holding") for k in ("copyPressure", "switchPressure"))):
        return 1
    members = engine.journal["members"]
    if mode == "ReadWriteOnce":
        # Preserve verifier detachment and per-claim restart audits. Do not
        # overlap a retry, an unverified target or a previously applied scale.
        receipt = engine.journal.get("freshClient") or {}
        if (receipt.get("matched") is not True or receipt.get("metadata") != "complete"
                or receipt.get("claims") != {k:m.get("digest") for k,m in members.items()}
                or any(m.get("step") != "rebound" or not m.get("digest") for m in members.values())):
            return 1
    seen = set()
    for key, row, claims in controllers:
        if (row.get("kind") != "Deployment" or row.get("replicas") != 1 or row.get("restored")
                or key not in templates or len(claims) != 1 or seen.intersection(claims)):
            return 1
        name, = claims
        spec = (members[name].get("rebuiltIntent") or {}).get("spec") or {}
        if spec.get("accessModes") != [mode]:
            return 1
        seen.add(name)
    if seen != set(members):
        return 1
    return min(FILE_STARTS[mode], peak)


def _file_steps(engine, scale, guard):
    """Wait for verifier release and pace independent filesystem publications."""
    from . import app_mounts, block_release
    from .group_cutover import claims_referenced
    members = engine.journal["members"]
    report = {"window": 1, "polls": 0}
    controllers = []
    templates = {}
    released = set()
    resuming = {}
    for key, row in scale:
        claims = set()
        if row.get("replicas"):
            current = engine.workload(row["kind"], row["name"])
            if current.get("metadata", {}).get("uid") != row["uid"]:
                raise CutoverError(["The application identity changed during filesystem restart"])
            claims = claims_referenced(current, members)
            spec = current["spec"]
            template = spec.get("template") or {}
            volumes = (template.get("spec") or {}).get("volumes") or []
            if (spec.get("replicas") == 0 and not current["metadata"].get("deletionTimestamp")
                    and sum("persistentVolumeClaim" in v or "ephemeral" in v for v in volumes) == 1):
                templates[key] = template
            if guard and not row.get("restored") and current["spec"].get("replicas", 1) == row["replicas"]:
                # The prior scale may have committed immediately before writer loss.
                # Require current, owned Pod evidence to distinguish its mounts.
                resuming[key] = row
        controllers.append((key, row, claims))
        if row.get("restored"):
            released.update(claims)

    if resuming:
        samples = app_mounts.observe(engine, resuming)
        for key, row, claims in controllers:
            if key not in resuming:
                continue
            sample = samples[key]
            if (not claims or sample.get("restart") or sample["pods"] != row["replicas"]
                    or sample["mounted"] != row["replicas"] or not claims <= sample["claims"]):
                raise CutoverError(["Waiting for a previously started application. Check its Pods before retrying restart."])
            released.update(claims)

    # Include still-stopped groups on resume. Never require a live application to detach.
    targets = {m["destinationPv"] for name, m in members.items() if name not in released}
    if not released or guard:
        deadline = engine.now() + engine.idle_wait
        delays = poll_delays()
        while targets and block_release.pending(engine, targets):
            engine.assert_writer()
            if engine.now() >= deadline:
                raise CutoverError(["Waiting for the filesystem verifier to detach. Retry the restart."])
            engine.sleep(next(delays))

    limit = _file_limit(engine, controllers, templates)
    parallel = limit > 1
    active = {}
    wave_start = None
    for key, row, claims in controllers:
        if not row.get("restored"):
            deadline = engine.now() + engine.idle_wait
            delays = poll_delays()
            # A workload is indivisible. One Pod must not release another
            # replica's slot. Application readiness can depend on peers.
            # First prove one application mount, then drain each complete wave
            # before opening another. Never count readiness of a sibling as proof.
            drain = len(active) >= report["window"]
            while drain and active and claims - set().union(*(c for _, c in active.values())):
                engine.assert_writer()
                report["polls"] += 1
                try:
                    samples = app_mounts.observe(engine, {k: r for k, (r, _) in active.items()},
                                                 diagnose=limit > 1)
                except app_mounts.UNAVAILABLE as error:
                    if limit > 1:
                        # Optional warning visibility must not be a new restart prerequisite.
                        limit = report["window"] = 1
                        report["backoff"] = "observation"
                        continue
                    raise CutoverError(["Cannot observe application mounts. Retry the filesystem restart."]) from error
                if limit > 1 and (engine.now() - wave_start >= FILE_PROGRESS_SECONDS
                                 or any(s.get("warning") for s in samples.values())):
                    limit = report["window"] = 1
                    report["backoff"] = "mount-wait"
                if guard and limit > 1 and any(
                        s["mounted"] and s.get("worker") != engine.journal["transferStats"]["slotNode"]
                        for s in samples.values()):
                    limit = report["window"] = 1
                    report["backoff"] = "placement"
                for k, sample in samples.items():
                    prior, needed = active[k]
                    if sample.get("restart"):
                        raise CutoverError(["An earlier application container restarted. Check its data and events before continuing."])
                    if sample["pods"] == sample["mounted"] == prior["replicas"] and needed <= sample["claims"]:
                        del active[k]
                if not active:
                    report["window"] = min(limit, report["window"] + 1)
                    break
                if engine.now() >= deadline:
                    raise CutoverError(["Waiting for an earlier application to mount its filesystem. Check Pod events and retry restart."])
                engine.sleep(next(delays))
            if guard or parallel:
                for name in sorted(claims):
                    audit = engine.restart_audit(name, members[name])
                    if not audit["ok"]:
                        raise CutoverError([f"{name} binding changed before restart. Check the PVC and PV."])
            engine.journal.setdefault("transferStats", {})["restartPacing"] = dict(report)
            if key in resuming:
                live = engine.workload(row["kind"], row["name"])
                if ((live.get("metadata") or {}).get("uid") != row["uid"]
                        or (live.get("metadata") or {}).get("deletionTimestamp")
                        or live["spec"].get("replicas", 1) != row["replicas"]):
                    raise CutoverError(["Previously started workload changed. Check its replica count."])
                engine.assert_writer()
                engine.journal["scale"][key]["restored"] = True
                engine.journal = engine.save_journal(engine.journal)
            else:
                if parallel:
                    if not active:
                        wave_start = engine.now()
                    # Only the transient scale request carries the snapshot.
                    row = dict(row, _restartTemplate=templates[key])
                yield key, row
        if claims:
            active[key] = (row, claims)


# Restore authorization is a separate decision. This window can delay the next authorized
# scale action when mounts slow down, but cannot authorize a new application.
def steps(engine):
    """Yield scale actions in journal order. Pod status only affects timing."""
    journal = engine.journal
    scale = list(journal["scale"].items())
    todo = [(key, row) for key, row in scale if not row.get("restored")]
    stats = journal.get("transferStats") or {}
    # Do not start several disk publications at once just because the copy
    # ran serially and did not collect placement statistics. A completed
    # verifier proves only what was mounted at verification time.
    disks = [m for m in (journal.get("members") or {}).values()
             if m.get("volumeMode") == "Filesystem"
             and m.get("destinationClassification") in ("manual-csi", "dynamic-csi")
             and ((m.get("rebuiltIntent") or {}).get("spec") or {}).get("accessModes")
             in (["ReadWriteOnce"], ["ReadWriteOncePod"])]
    if (todo and journal.get("reopenAuthorized") and engine.plan.get("fidelity") == "posix"
            and (disks or (len(scale) > 1 and stats.get("slotNodeUid") and stats.get("selection")))):
        yield from _file_steps(engine, scale, bool(disks))
        return
    ceiling = stats.get("bindingCeiling")
    if (not todo or not journal.get("reopenAuthorized") or engine.plan.get("fidelity") != "block"
            or not stats.get("slotNodeUid") or type(ceiling) is not int or ceiling < 2):
        yield from todo
        return
    width = min(MAX_SWITCHES, ceiling)
    active = {name for _, row in scale if row.get("restored") for name in row.get("rawClaims", ())}
    remaining = {name for _, row in todo for name in row.get("rawClaims", ())}
    if len(active | remaining) <= width:
        yield from todo
        return

    # Reconstruct outstanding requests on a retry. A single controller is
    # indivisible, including multi-volume pods and StatefulSets.
    # A pair slot budgets two disks. Only a full automatic window with a
    # larger original single-disk population may try one extra application.
    node = stats.get("slotNode")
    adaptive = (width == MAX_SWITCHES and node and len(todo) == len(scale)
                and len(remaining) == len(scale)
                and engine.plan.get("parallelCopies") == "auto" and not engine.plan.get("copyLimit")
                and all(row.get("replicas") == 1 and len(row.get("rawClaims", ())) == 1
                        for _, row in scale))
    window = _Window(width, adaptive, active, _profile(journal.get("deviceCheck") or {}))
    enabled = True
    for key, row in todo:
        new = set(row.get("rawClaims", ()))
        if enabled and window.full(new):
            deadline = engine.now() + NO_PROGRESS_SECONDS
            delays = poll_delays()
            while window.full(new):
                engine.assert_writer()
                observed = _observations(engine, window.active, node)
                window.report["polls"] += 1
                if observed is None:
                    window.report["fallback"] = "observation-unavailable"
                    enabled = False
                    break
                mounted, reliable = observed
                now = engine.now()
                window.observe(mounted, reliable, now)
                if mounted:
                    deadline = now + NO_PROGRESS_SECONDS
                    continue
                left = deadline - now
                if left <= 0:
                    window.report["fallback"] = "no-progress"
                    enabled = False
                    break
                engine.sleep(min(left, next(delays)))
        if enabled and window.width > width and len(window.active.keys() | new) > width:
            window.report["expanded"] = True
        window.pace(engine)
        # save_journal can replace the document between scale actions.
        engine.journal["transferStats"]["restartPacing"] = dict(window.report)
        yield key, row
        window.active.update(dict.fromkeys(new, window.last))
