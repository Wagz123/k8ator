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
        self.flat = 0
        self.hold = 0

    def update(self, group, now, *, switch_limit=None):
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
        if self.previous is None or self.previous[0] != members:
            self.previous = (members, now, volume, finished)
            self.rate = None
            self.flat = 0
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
            self.rate = None
        _, start, amount, done = self.previous
        elapsed = now-start
        if elapsed >= 6 and now >= self.hold and (volume > amount or finished > done):
            # Small files and verification can complete with zero copied bytes.
            rate = (volume-amount)/elapsed if volume > amount else None
            if rate and self.rate and rate < self.rate * .75 and active >= self.width:
                self.width = max(1, self.width * 3 // 4)
                self.reason = "slower"
                self.hold = now + 12
                self.flat = 0
            elif active >= self.width or finished > done:
                self.flat = self.flat+1 if rate and self.rate and rate < self.rate*1.04 else 0
                if 2 <= self.flat <= 4:
                    self.reason = "steady"
                else:
                    self.width += max(1, self.width//3)
                    self.reason = "growth"
                    if self.flat > 4:
                        self.flat = 0
            self.previous = (members, now, volume, finished)
            self.rate = rate
        self.width = min(self.width, sum(r["want"] for r in group))
        return self.width


class Allocator:
    def __init__(self):
        self.paths = {}
        self.since = {}
        self.turn_until = {}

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
        self.paths = {k: self.paths.get(k) or Feedback() for k in groups}
        budgets = {}
        reasons = {}
        needs = {}
        for path, rows in groups.items():
            feedback = self.paths[path]
            budgets[path] = feedback.update(rows, now, switch_limit=switches)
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
