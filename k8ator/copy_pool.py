"""Shared admission for managed group runs. No data-plane or binding authority.

A coordinator updates only metadata on its existing plan ConfigMap. The
controller observes every watched namespace before offering more work. Grants
are scoped to one writer and pass. They never unlock a volume or stop a Pod.
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
import re
import threading
import time
from urllib.parse import quote
from uuid import uuid4

LABEL = "k8ator.example/copy-pool"
REQUEST = "k8ator.example/copy-demand"
GRANT = "k8ator.example/copy-share"
SWITCH_MAX = 8
LIFETIME = 18
REASONS = {
    "starting": "Measuring initial progress",
    "growth": "More transfers are finishing or moving data",
    "steady": "Throughput has levelled off",
    "slower": "Throughput fell on this storage path",
    "stall": "Waiting for storage progress",
    "api": "Kubernetes requested slower admission",
    "fair": "Sharing capacity with other plans",
    "priority": "Giving stopped applications priority",
    "hours": "Business hours limit",
    "admin": "Administrator limit",
    "manual": "Using the requested plan maximum",
    "capacity": "Worker or storage capacity",
    "waiting": "Waiting for the controller to renew this plan’s share",
}


def key(*parts):
    return sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:24]


def pool_id():
    if os.getenv("K8ATOR_CONTROLLER") and os.getenv("K8ATOR_RECONCILE") == "1":
        return key(os.environ["K8ATOR_EXECUTOR"])


def policy(config, now):
    """UTC weekdays use ISO numbering. A window can cross midnight."""
    def bound(value, minimum=1, maximum=100000):
        if type(value) is not int or not minimum <= value <= maximum:
            raise ValueError("Invalid admission budget")
        return value

    if not isinstance(config, dict) or set(config) - {"maxCopies", "maxSwitches", "businessHours"}:
        raise ValueError("Unknown admission budget")
    copies = bound(config["maxCopies"]) if "maxCopies" in config else None
    switches = bound(config["maxSwitches"]) if "maxSwitches" in config else None
    hours = config.get("businessHours")
    if hours is not None:
        if not isinstance(hours, dict) or set(hours) != {"days", "startUTC", "endUTC", "maxCopies"}:
            raise ValueError("Invalid business hours")
        days = hours["days"]
        if not isinstance(days, list) or not days or not all(bound(x, 1, 7) for x in days):
            raise ValueError("Invalid days")
        def minutes(value):
            if not isinstance(value, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", value):
                raise ValueError("Use UTC time HH:MM")
            return int(value[:2])*60 + int(value[3:])
        start, end = minutes(hours["startUTC"]), minutes(hours["endUTC"])
        if start == end:
            raise ValueError("Empty business hours")
        maximum = bound(hours["maxCopies"])
        day, current = now.isoweekday(), now.hour*60 + now.minute
        # The part after midnight belongs to the weekday on which the window began.
        if end < start:
            end += 1440
            if current < start:
                current += 1440
                day = (day-2) % 7 + 1
        if day in days and start <= current < end and (copies is None or maximum < copies):
            return maximum, switches, "hours"
    return copies, switches, "admin"


class Feedback:
    """Compare progress over intervals with stable membership, never across passes."""
    def __init__(self):
        self.width = 2
        self.reason = "starting"
        self.previous = None
        self.rate = None
        self.completion_rate = None
        self.flat = 0
        self.hold = 0
        self.confirm_drop = False
        self.turnover = 0
        self.backoff_start = self.last_backoff = None
        self.blocked = {}

    @staticmethod
    def _responsive(group):
        """One automatic phase only. Binding progress means a verified pair.

        No change to manual work, raw devices, replay, seeds or mixed paths.
        Only the feedback target changes. Allocation still applies reservations,
        node capacity, administrator limits and fairness.
        """
        if any(r["manual"] or not r["urgent"] for r in group):
            return False
        return (all(r["phase"] == "copy" and r.get("finalFiles") is True for r in group)
                or all(r["phase"] == "switch" and r.get("bulkSwitch") is True for r in group))

    @staticmethod
    def _fresh(row, now):
        # A maintenance heartbeat may retain an outstanding reservation while
        # its foreground owner is blocked. It must not renew progress evidence.
        stamp = row.get("progressAt", row["at"])
        return type(stamp) is int and 0 <= now - stamp <= 5 and 0 <= now - row["at"] <= 5

    def _probe_after_progress(self, group, now, stable):
        """Avoid paying two complete backoffs for the same pressure event.

        A coordinator already waits for local recovery. The controller must
        still cut immediately and respect a full ten seconds from the first
        observation. Only current, verified completions from *each* affected
        plan may shorten the second hold. Nothing here renews a grant.
        """
        eligible = stable and self._responsive(group)
        if not eligible or now >= self.hold:
            self.blocked.clear()
            self.backoff_start = None
        if not eligible:
            return False
        slow = [r for r in group if r["slow"]]
        if slow:
            if self.backoff_start is None:
                self.backoff_start = now
            self.last_backoff = now
            for r in slow:
                self.blocked[r["id"]] = (r["at"], r["done"])
            return False
        if (self.backoff_start is None or now - self.backoff_start < 10
                or self.reason not in ("api", "stall") or now - self.last_backoff < 3):
            return False
        for r in group:
            if not self._fresh(r, now):
                return False
            prev = self.blocked.get(r["id"])
            if prev and (r["at"] <= prev[0] or r["done"] <= prev[1]):
                return False
        self.backoff_start = None
        self.blocked.clear()
        return True

    def update(self, group, now, *, switch_limit=None):
        self.turnover = 0
        members = frozenset(r["id"] for r in group)
        volume = sum(r["bytes"] for r in group)
        finished = sum(r["done"] for r in group)
        active = sum(r["active"] for r in group)
        manual = sum(r["want"] for r in group if r["manual"])
        # Short binding passes can finish before the first throughput interval.
        # A configured switch budget can admit the verified demand immediately.
        # Do not reset backoff or boost a continuing plan when peers join.
        if (switch_limit and now >= self.hold and all(r["phase"] == "switch" for r in group)
                and (self.previous is None or self.previous[0].isdisjoint(members))):
            self.width = max(self.width, min(SWITCH_MAX, switch_limit))
        stable = self.previous is not None and self.previous[0] == members
        if self._probe_after_progress(group, now, stable):
            self.hold = now
            self.reason = "growth"
            self.width = min(self.width + 1, sum(r["want"] for r in group))
            self.previous = (members, now, volume, finished)
            return self.width
        if not stable:
            self.previous = (members, now, volume, finished)
            self.rate = self.completion_rate = None
            self.flat = 0
            self.confirm_drop = False
            if now >= self.hold:
                self.width = max(self.width, manual)
                if manual:
                    self.reason = "manual"
        if any(r["slow"] for r in group):
            if now >= self.hold:
                self.width = max(1, min(self.width, active or 1)//2)
            self.hold = now + 10
            self.reason = "api" if any(r["slow"] == "api" for r in group) else "stall"
            self.previous = (members, now, volume, finished)
            self.rate = self.completion_rate = None
            self.flat = 0
            self.confirm_drop = False
        _, start, amount, done = self.previous
        elapsed = now-start
        # Short, stopped filesystem transfers can finish a whole window
        # before a normal six-second throughput sample. At a small width,
        # use one earlier observation only when all reports are recent and
        # an entire window of verified receipts arrived. The original
        # pressure, rate regression and capacity limits still apply.
        # A stopped application's claim switches use a separate pool. A
        # successful rebind is its own completion, even with no copy bytes.
        recent = (stable and self._responsive(group) and all(
            not r["slow"] and self._fresh(r, now) for r in group))
        quick = (recent and self.width <= 4 and 4 <= elapsed < 6
                 and finished - done >= max(2, self.width))
        # Very short final copies often complete between reports. Keep the
        # immediate throughput cut, but distinguish a recovered small window
        # from continuing slow I/O. This never shortens a throttle or stall
        # hold, never compares different peer sets, and never spends a slot.
        if (recent and self.reason == "slower" and now < self.hold
                and 6 <= elapsed < 12 and self.width <= 4
                and all(r["phase"] == "copy" for r in group)
                and self.completion_rate and self.rate
                and finished - done >= max(2, self.width)
                and (finished - done) / elapsed > self.completion_rate
                and (volume - amount) / elapsed >= self.rate):
            self.hold = now
            self.reason = "growth"
            self.width = min(self.width + 1, sum(r["want"] for r in group))
            self.previous = (members, now, volume, finished)
            self.rate = (volume - amount) / elapsed
            self.completion_rate = (finished - done) / elapsed
            return self.width
        if (elapsed >= 6 or quick) and now >= self.hold and (volume > amount or finished > done):
            # Small files and verification can complete with zero copied bytes.
            rate = (volume-amount)/elapsed if volume > amount else None
            # Bytes per interval conflate storage speed with the size of
            # whichever claims happened to finish. For urgent automatic work,
            # also compare confirmed completions per second. No new receipts
            # means we still use the normal streaming throughput signal.
            urgent = not manual and all(r["urgent"] and r["phase"] == "copy" for r in group)
            completions = (finished-done)/elapsed if urgent and finished > done else None
            sustained = (completions and self.completion_rate
                         and completions >= self.completion_rate * .75)
            confirming = self.confirm_drop
            self.confirm_drop = False
            if rate and self.rate and rate < self.rate * .75 and active >= self.width and not sustained:
                # A receipt can straddle the reporting interval. Hold steady
                # once on a moderate dip in a short automatic sample. Keep the
                # original baseline so a second poor interval really cuts the
                # grant. A stall, a severe fall, or API pressure never waits.
                if (not confirming and completions and self.completion_rate
                        and completions >= self.completion_rate * .4
                        and rate >= self.rate * .4 and finished - done <= 4):
                    self.confirm_drop = True
                    self.reason = "steady"
                    self.previous = (members, now, volume, finished)
                    self.width = min(self.width, sum(r["want"] for r in group))
                    return self.width
                self.width = max(1, self.width * 3 // 4)
                self.reason = "slower"
                self.hold = now + 12
                self.flat = 0
            elif active >= self.width or finished > done:
                if finished - done >= self.width and active >= self.width and 6 <= elapsed <= 12:
                    self.turnover = self.width
                # If enough claims finish to replace half the current window
                # or a waiting peer still lacks a slot, probe for headroom.
                turnover = completions and (2*(finished-done) >= self.width or self.width < len(group))
                flat = rate and self.rate and rate < self.rate*1.04
                self.flat = self.flat+1 if flat and not (turnover and sustained) else 0
                if 2 <= self.flat <= 4:
                    self.reason = "steady"
                else:
                    # A whole window of confirmed exits is stronger evidence
                    # than a byte sample. Accelerate only automatic, urgent
                    # copies, still bounded by placement, quotas and grants.
                    full = urgent and finished - done >= self.width
                    # Give a waiting peer a chance when every slot has
                    # turned over. The allocator still deducts outstanding
                    # grants and applies node and administrative limits.
                    gain = 2 if full and 1 < self.width < len(group) else 1
                    # After a contraction only probe one extra seat when the
                    # entire small window turned over twice. One delayed or
                    # duplicate report must never grant repeated increases.
                    doubled = (recent and 2 <= self.width <= 4 and 4 <= elapsed <= 8
                               and finished - done >= 2 * self.width)
                    increment = max(gain, self.width // (2 if full else 3))
                    self.width += (2 if doubled else 1) if quick or doubled else increment
                    self.reason = "growth"
                    if self.flat > 4:
                        self.flat = 0
            self.previous = (members, now, volume, finished)
            self.rate = rate
            self.completion_rate = completions
        self.width = min(self.width, sum(r["want"] for r in group))
        return self.width


class Allocator:
    def __init__(self):
        self.paths = {}
        self.since = {}
        self.turn_until = {}
        # In-memory observations only. A hint is never an allocation and
        # cannot preserve a slot, authorization or reservation across passes.
        self.recent_seeds = {}
        self.join_until = {}

    def _join_window(self, path, rows, feedback, now):
        """One chance for a measured seed owner to join a simultaneous cutover.

        Peers publish independently. The first report can be a different
        plan on the same path, one poll ahead of the plan that actually
        completed the seed. Keep the hint only until the first feedback
        interval, never after pressure, a peer exit or a completed window.
        The allocator still subtracts every outstanding reservation.
        """
        hint = self.recent_seeds.get(path)
        if hint is None:
            return
        _, owner, _ = hint
        arrived = any(r.get("plan_uid") == owner for r in rows)
        if feedback.previous is None:
            feedback.width = self._start_window(path, rows, now)
            if feedback.width > 2:
                feedback.reason = "growth"
            if arrived or not any(r["urgent"] for r in rows):
                self.join_until.pop(path, None)
                return
            self.join_until[path] = now + 6
        deadline = self.join_until.get(path)
        if deadline is None:
            return
        if (not deadline - 6 <= now < deadline or feedback.hold > now
                or feedback.reason not in ("starting", "growth")
                or any(r["slow"] or r["manual"] or not r["urgent"]
                       or r["phase"] != "copy" or not feedback._fresh(r, now)
                       or r["done"] for r in rows)
                or feedback.previous is not None and not feedback.previous[0].issubset(
                    r["id"] for r in rows)):
            self.join_until.pop(path, None)
        elif arrived:
            self.join_until.pop(path, None)
            if any(r.get("plan_uid") == owner and r.get("finalFiles") is True for r in rows):
                feedback.width = max(feedback.width, self._start_window(path, rows, now))
                if feedback.width > 2:
                    feedback.reason = "growth"

    def _start_window(self, path, rows, now):
        """Use recent confirmed turnover, not the previous pass's byte count."""
        hint = self.recent_seeds.get(path)
        if hint is None or any(r["slow"] or r["manual"] or not r["urgent"]
                               or r["phase"] != "copy" for r in rows):
            return 2
        when, plan, width = hint
        if not 0 <= now - when <= 180 or not any(r.get("plan_uid") == plan for r in rows):
            return 2
        return min(6, width)

    def _record_seed(self, path, rows, feedback, now):
        # Require a complete window of verified exits in one stable seed
        # interval. Never infer throughput from capacity, starts or retries.
        if any(r["slow"] or r["manual"] for r in rows) or feedback.reason in ("slower", "api", "stall"):
            self.recent_seeds.pop(path, None)
            return
        if len(rows) != 1 or not feedback.turnover:
            return
        row = rows[0]
        if row["phase"] == "copy" and not row["urgent"] and row.get("plan_uid") and feedback.turnover > 2:
            self.recent_seeds[path] = (now, row["plan_uid"], feedback.turnover)

    # Track waiting time across reconciliations. Rebuilding the wait order from each
    # Kubernetes LIST would let a busy plan repeatedly move ahead of the same smaller
    # plans.
    def divide(self, requests, config, now):
        copies, switches, label = policy(config, datetime.fromtimestamp(now, timezone.utc))
        groups = defaultdict(list)
        self.turn_until = {k: t for k,t in self.turn_until.items() if k in requests and t > now}
        self.since = {k: self.since.get(k, now) for k in requests}
        totals = Counter(r["phase"] for r in requests.values())
        urgent = {r["phase"] for r in requests.values() if r["urgent"]}
        for r in requests.values():
            groups[r["path"]].append(r)
        self.recent_seeds = {k: v for k, v in self.recent_seeds.items() if 0 <= now-v[0] <= 180}
        # A gap in demand ends the join interval. Do not reuse it for
        # unrelated later requests or extend its absolute deadline.
        for path in list(self.join_until):
            if path not in groups or path not in self.recent_seeds:
                self.join_until.pop(path)
                self.recent_seeds.pop(path, None)
        self.paths = {k: self.paths.get(k) or Feedback() for k in groups}
        budgets = {}
        reasons = {}
        needs = {}
        for path, rows in groups.items():
            feedback = self.paths[path]
            self._join_window(path, rows, feedback, now)
            budgets[path] = feedback.update(rows, now, switch_limit=switches)
            self._record_seed(path, rows, feedback, now)
            if path not in self.join_until and any(r["urgent"] for r in rows):
                self.recent_seeds.pop(path, None)
            reasons[path] = feedback.reason
        for k, r in requests.items():
            phase = r["phase"]
            budgets[phase] = (copies if phase == "copy" else switches)
            reasons[phase] = label if phase == "copy" else "admin"
            needs[k] = [phase, r["path"]]
            if r["node"]:
                host_budget = "worker-" + r["node"]
                budgets[host_budget] = max(budgets.get(host_budget, 0), r["capacity"])
                reasons[host_budget] = "capacity"
                needs[k].append(host_budget)

        # Weighted max-min allocation. A plan waiting for its first slot
        # eventually outranks new arrivals, including newly stopped apps.
        def priority(k):
            r = requests[k]
            waited = now-self.since[k] >= 30
            return (k not in self.turn_until, not waited, self.since[k] if waited else now,
                    not r["urgent"], k)
        order = sorted(requests, key=priority)
        free = dict(budgets)
        desired = dict.fromkeys(order, 0)
        def fits(k):
            return all(free[b] is None or free[b] > 0 for b in needs[k])
        def take(k, n):
            for b in needs[k]:
                if free[b] is not None:
                    free[b] -= n
        for turn in range(max((r["want"] for r in requests.values()), default=0)):
            changed = False
            for k in order:
                r = requests[k]
                extra = int(r["urgent"] and turn > 0)
                for _ in range(1+extra):
                    if desired[k] >= r["want"] or not fits(k):
                        break
                    desired[k] += 1
                    take(k, 1)
                    changed = True
            if not changed:
                break
        # A smaller grant cannot free slots until its recipient has seen it
        # and previously admitted work has drained. Include grants in flight.
        free = dict(budgets)
        for k, r in requests.items():
            take(k, r["reserved"])
        result = {}
        for k in order:
            r = requests[k]
            count = min(desired[k], r["reserved"])
            while count < desired[k] and fits(k):
                take(k, 1)
                count += 1
            reason = reasons[r["path"]]
            peers = totals[r["phase"]]
            if count < r["want"]:
                if free[r["phase"]] is not None and free[r["phase"]] <= 0:
                    reason = reasons[r["phase"]]
                elif peers > 1 and reason not in ("stall","api","slower") and free[r["path"]] > 0:
                    reason = "priority" if not r["urgent"] and r["phase"] in urgent else "fair"
            result[k] = dict(id=k, count=count, peers=peers, reason=reason)
            if count:
                if now-self.since[k] >= 30:
                    # Keep the aged turn long enough for a heartbeat and launch.
                    self.turn_until[k] = now+12
                self.since.pop(k, None)
        return result


def _decode(meta, now):
    ann = meta.get("annotations", {})
    raw = ann[REQUEST]
    if len(raw) > 2048:
        raise ValueError("oversized request")
    r = json.loads(raw)
    if (not isinstance(r, dict) or r["phase"] not in ("copy", "switch")
            or type(r["at"]) is not int or not -3 <= now-r["at"] <= LIFETIME
            or r["slow"] not in ("", "api", "stall")
            or any(type(r[k]) is not bool for k in ("manual", "urgent"))
            or any(type(r[k]) is not int or not 0 <= r[k] <= 200
                   for k in ("maximum", "capacity", "active", "done", "want"))
            or type(r["bytes"]) is not int or not 0 <= r["bytes"] < 2**80
            or not 1 <= r["want"] <= r["maximum"] <= (200 if r["phase"] == "copy" else SWITCH_MAX)
            or not r["capacity"]
            or not all(re.fullmatch("[a-f0-9]{24}", r[k]) for k in ("path", "id"))
            or r["node"] != "" and not re.fullmatch("[a-f0-9]{24}", r["node"])):
        raise ValueError("inactive or malformed demand")
    prior = json.loads(ann.get(GRANT, "{}"))
    if not isinstance(prior, dict) or prior.get("id") != r["id"]:
        prior = {}
    reserve = prior.get("reserved", 0) if r.get("ack") != prior.get("ticket") else prior.get("count", 0)
    if type(reserve) is not int or not 0 <= reserve <= 200:
        raise ValueError("bad reservation")
    r["reserved"] = max(r["active"], reserve)
    return r, prior


def reconcile(allocator, namespaces, pool, config, read, patch, now, queue=None):
    from .group_cutover import RUN_LABEL, plan_config_name
    requests, targets = {}, {}
    for ns in namespaces:
        base = "/api/v1/namespaces/" + quote(ns, safe="") + "/configmaps"
        path = base + "?labelSelector=" + quote(LABEL+"="+pool, safe="") + "&limit=100"
        cursor = ""
        while True:
            page = read(path + cursor)
            for obj in page["items"] or []:
                meta = obj["metadata"]
                try:
                    run = meta["labels"][RUN_LABEL]
                    if (meta["namespace"] != ns or meta["name"] != plan_config_name(ns, run)
                            or meta["labels"].get(LABEL) != pool or meta.get("deletionTimestamp")):
                        continue
                    r, prior = _decode(meta, now)
                    if r["id"] in requests:
                        raise ValueError("duplicate demand")
                except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
                    continue
                # Only the controller supplies this correlation. A demand
                # annotation cannot claim a previous ConfigMap's history.
                r["plan_uid"] = meta.get("uid")
                requests[r["id"]] = r
                targets[r["id"]] = (base+"/"+meta["name"], meta, prior)
            marker = (page.get("metadata") or {}).get("continue")
            if not marker:
                break
            cursor = "&continue=" + quote(marker, safe="")
    private = {}
    if queue:
        from . import handoff_slots
        url, get = queue
        queue_meta = get(url)["metadata"]
        private, changes = handoff_slots.requests(queue_meta, now, requests)
    for k, grant in allocator.divide(requests, config, now).items():
        if k in private:
            prior = private[k]
        else:
            path, meta, prior = targets[k]
        if (all(prior.get(field) == value for field, value in grant.items())
                and type(prior.get("at")) is int and 0 <= now-prior["at"] < 5):
            continue
        grant.update(at=int(now), ticket=uuid4().hex, reserved=max(requests[k]["reserved"], grant["count"]))
        # A delayed controller cannot replace an update from a new pass or writer.
        if k in private:
            changes[handoff_slots.SHARE+k] = json.dumps(grant, separators=(",", ":"))
        else:
            patch(path, {"metadata": {"uid": meta["uid"], "resourceVersion": meta["resourceVersion"],
                                     "annotations": {GRANT: json.dumps(grant)}}})
    if queue and changes:
        patch(url, {"metadata": {"uid": queue_meta["uid"], "resourceVersion": queue_meta["resourceVersion"],
                                 "annotations": changes}})


def run(namespaces, read, patch, pool, config, queue=None, *, discover=None):
    allocator = Allocator()
    while True:
        try:
            # Keep one allocator across namespace additions. Bind writes to the
            # identities observed at the start of this complete allocation pass.
            watched, publish = discover() if discover else (namespaces, patch)
            reconcile(allocator, watched, pool, config, read, publish, time.time(), queue)
        except Exception as exc:
            print("Shared admission deferred:", type(exc).__name__, flush=True)
        time.sleep(2)


def moved_bytes(members):
    # Before a verified receipt, member.bytes can hold the full *capacity*
    # or the previous pass size. Only current progress indicates new work.
    return sum((m.get("bytes") or 0) if m.get("digest")
               else (m.get("copySample") or {}).get("bytes", 0) for m in members)


def storage_key(volumes, node):
    # Use the pair of observed storage classes/provisioners, never object names
    # or vendor identifiers. Pinned local directories share their worker’s path.
    def origin(pv):
        spec = pv["spec"]
        return ("local", node) if "local" in spec else (
            (spec.get("csi") or {}).get("driver", ""), spec.get("storageClassName", ""))
    return key("copy", sorted(set(map(origin, volumes))))


class Share:
    """Read grants from the response to our own demand update. No grant is transferable."""
    def __init__(self, engine, phase, maximum):
        from .group_cutover import plan_config_name
        ns, plan = engine.namespace, engine.plan
        self.engine, self.phase, self.maximum = engine, phase, maximum
        self.pool = plan.get("copyPool")
        self.id = key(engine.writer_uid, phase, uuid4().hex)
        self.url = f"/api/v1/namespaces/{ns}/configmaps/{plan_config_name(ns, plan['runId'])}"
        self.next = self.expiry = 0
        self.count = 0
        self.ticket = ""
        self.reason, self.peers = "waiting", 0
        self._stop = threading.Event()
        self._heartbeat = None
        self._reported = 0

    def _refresh(self):
        """Keep an issued reservation while the writer waits for storage or binding.

        Do not acknowledge a reduction here. Only the foreground poll knows
        which helpers or claim changes are still in flight. The resource
        version fences a delayed update against a new report or a new writer.
        """
        meta = self.engine.api.get(self.url)["metadata"]
        report = json.loads((meta.get("annotations") or {}).get(REQUEST, "{}"))
        if (self._stop.is_set() or meta.get("deletionTimestamp")
                or (meta.get("labels") or {}).get(LABEL) != self.pool
                or report.get("id") != self.id):
            return
        report["at"] = int(time.time())
        self.engine.api.patch(self.url, {"metadata": {
            "uid": meta["uid"], "resourceVersion": meta["resourceVersion"],
            "annotations": {REQUEST: json.dumps(report)}}})

    def _renew(self):
        # Ordinary foreground reports are sufficient during short polls.
        # A separate API connection covers blocking provision, attach and
        # detach calls. It cannot publish a grant or extend our local right
        # to launch another helper.
        while not self._stop.wait(LIFETIME / 6):
            if time.monotonic() - self._reported < LIFETIME / 3:
                continue
            try:
                self._refresh()
            except (RuntimeError, OSError, ValueError, TypeError, KeyError, AttributeError):
                continue

    def _patch(self, report):
        changes = {"labels": {LABEL: self.pool if report else None},
                   "annotations": {REQUEST: json.dumps(report) if report else None}}
        if not report:
            meta = self.engine.api.get(self.url)["metadata"]
            prior = json.loads(meta.get("annotations", {}).get(REQUEST,"{}"))
            if prior.get("id") != self.id:
                return {}
            changes.update(uid=meta["uid"], resourceVersion=meta["resourceVersion"])
            changes["annotations"][GRANT] = None
        return self.engine.api.patch(self.url, {"metadata": changes})["metadata"].get("annotations", {})

    # A reduced grant controls the next admission. Already running workers keep their own
    # write and verification obligations until they finish.
    def limit(self, desired, active, left, stalled=False):
        if not self.pool:
            return desired
        if not left:
            return min(desired, self.count)
        engine, phase = self.engine, self.phase
        state = engine.journal.setdefault("transferStats", {})
        now = engine.now()
        if now >= self.next:
            self.next = now + (3 if self.count else 1)
            if not active:
                engine.assert_writer()
            plan = engine.plan
            switch = phase == "switch"
            samples = engine.journal["members"].values()
            held = state.get(phase+"Pressure", {}).get("holding")
            node = plan.get("copyNode") or (state.get("slotNode") if plan.get("fidelity") == "block" else None)
            report = dict(id=self.id, at=int(time.time()), ack=self.ticket,
                          phase=phase, active=active, want=max(1, min(left, desired)), maximum=self.maximum,
                          urgent=switch or not plan.get("warm") or engine.journal.get("finalRequested") is True,
                          manual=not switch and "copyLimit" in plan,
                          slow="api" if held else "stall" if stalled else "",
                          node=key(node) if not switch and node else "",
                          capacity=1 if switch else getattr(engine, "_copy_capacity", self.maximum),
                          path=key("switch") if switch else getattr(engine, "_storage_key", key("serial", self.id)),
                          done=len(plan["members"])-left,
                          bytes=moved_bytes(samples) if not switch else 0)
            # A performance hint only. A manual selection, a first pass or
            # a block-device group must retain its ordinary pacing policy.
            if (not switch and not report["manual"] and plan.get("fidelity") == "posix"
                    and len(plan["members"]) >= 16 and engine.journal.get("finalRequested") is True):
                report["finalFiles"] = True
                report["progressAt"] = report["at"]
            if (switch and plan.get("fidelity") == "posix" and plan.get("runVolumeInventory") is True
                    and plan.get("parallelCopies") == "auto" and "copyLimit" not in plan
                    and len(plan["members"]) >= 16):
                report["bulkSwitch"] = True
                report["progressAt"] = report["at"]
            try:
                sent = time.monotonic()
                annotations = self._patch(report)
                self._reported = sent
                if self._heartbeat is None:
                    worker = threading.Thread(target=self._renew, daemon=True, name="k8ator-admission")
                    worker.start()
                    self._heartbeat = worker
                reply = json.loads(annotations.get(GRANT, "{}"))
                age = time.time()-reply["at"]
                if (reply["id"] == self.id and -3 <= age < LIFETIME-4
                        and type(reply["count"]) is int and 0 <= reply["count"] <= self.maximum
                        and type(reply["peers"]) is int and 1 <= reply["peers"] <= 100000
                        and reply["reason"] in REASONS and re.fullmatch("[a-f0-9]{32}",reply["ticket"])):
                    self.expiry = now + LIFETIME-4-max(0,age)
                    self.ticket = reply["ticket"]
                    self.count, self.reason, self.peers = reply["count"], reply["reason"], reply["peers"]
            except (RuntimeError, OSError, ValueError, KeyError, TypeError, AttributeError):
                # A temporarily unreachable broker holds new work, never running helpers.
                pass
        if engine.now() >= self.expiry:
            self.count, self.reason = 0, "waiting"
        share = {"reason": self.reason, "plans": self.peers, "slots": self.count}
        previous = state.get(phase+"Share")
        state[phase+"Share"] = share
        if not self.count and not active and previous != share:
            # A plan queuing before its first helper otherwise has no journal
            # writes to tell the operator why it is waiting.
            engine.journal = engine.save_journal(engine.journal)
        return min(desired, self.count)

    def close(self):
        self._stop.set()
        if self._heartbeat is not None:
            self._heartbeat.join()
        if self.pool:
            try:
                self.engine.assert_writer()
                self._patch(None)
            except (RuntimeError, OSError, ValueError, KeyError, TypeError, AttributeError):
                pass  # Entries expire. Coordination never authorizes a migration write.
