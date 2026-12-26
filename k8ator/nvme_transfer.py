"""Hold the original copy at safe boundaries during Linux NVMe reconnect.

Only read sysfs. Never connect, redirect, replace or unmount a writer.
"""
import hashlib
import json
import re
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar


CURRENT = ContextVar("transfer_guard", default=None)
SIDES = ("source", "destination")
INTERVAL = 0.25
MAX_WAIT = 120


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def attachment_pins(member, items, seed=None):
    """Use only the coordinator's already validated local attachment set."""
    from . import nvme_discovery as discovery
    result = {}
    for side in SIDES:
        try:
            if member[side + "Classification"] != "dynamic-csi":
                return {}
            # The online Pod mounts a new clone, never the writable original.
            pv = seed["pv"] if seed and side == "source" else member[side + "Pv"]
            item, = [a for a in items if a["spec"]["source"]["persistentVolumeName"] == pv]
            status = item["status"]
            # A successful attachment can retain the last attachError. These
            # pins only restrict IO, and the worker verifies both real disks.
            if (item["spec"]["attacher"] != member[side + "Driver"] or not item["metadata"]["uid"]
                    or item["metadata"].get("deletionTimestamp") or status.get("attached") is not True
                    or status.get("detachError")):
                return {}
            nqn, uid = discovery.identity(status["attachmentMetadata"])
            result[side] = [digest(nqn), digest(uid)]
        except discovery.INVALID:
            return {}
    return result if result["source"][1] != result["destination"][1] else {}


def enabled(plan):
    return not plan.get("unixNfs")


def pin_local_copy(engine, member, pod):
    """Observe local copies and same-node retries without granting relocation."""
    from . import worker_loss
    recovery = member.get("copyRecovery") or {}
    retry = (member.get("volumeMode") == "Block" and recovery.get("waiting") is False
             and recovery.get("uid") and recovery["uid"] != member.get("helperUid")
             and recovery.get("node") == pod["spec"].get("nodeName") == member.get("blockNode"))
    if (not enabled(engine.plan) or not (engine.plan.get("warm") or engine.plan.get("copyNode") or retry)
            or engine.plan.get("cloneSeed") or member.get("copyPlacement") or member.get("nvmePermit")
            or member.get("writePermit") or member.get("written") or member.get("digest")
            or not engine.plan.get("confirmOverwriteDestination")
            or any(member.get(side + "Classification") != "dynamic-csi" for side in SIDES)):
        return
    node = pod["spec"].get("nodeName")
    if not node or pod["metadata"].get("uid") != member.get("helperUid"):
        return
    items = worker_loss._attachments(engine, member)
    if len(items) != 2 or any(a["spec"].get("nodeName") != node or a["metadata"].get("deletionTimestamp")
                              or (a.get("status") or {}).get("attached") is not True for a in items):
        return
    pins = attachment_pins(member, items)
    if pins:
        member["nvmePermit"] = dict(podUid=member["helperUid"], nvme=pins)


def placement(member):
    return member.get("copyPlacement") or member.get("nvmePermit") or {}


# A retry must retain the original destination even if an earlier pass already wrote bytes.
# Check both sides when the interrupted attempt recorded them.
def check_continuity(member):
    """A new pass needs its own proof, even if the copy pod has changed."""
    current = placement(member).get("nvme")
    previous = (member.get("copyRecovery") or {}).get("previousNvme")
    if previous and current != previous:
        from .block_cutover import CutoverError
        raise CutoverError(["Cannot confirm the original NVMe source and destination after reattachment"])
    expected = member.get("nvmeTarget")
    if expected and (not current or current["destination"][1] != expected):
        from .block_cutover import CutoverError
        raise CutoverError(["The original NVMe destination could not be confirmed for this pass"])


def seal(receipt):
    guard = CURRENT.get()
    if guard:
        receipt["nvmeTransfer"] = guard.finish()
    return receipt


def retire_pass(member):
    """Retain bounded statistics. A prior pass can never approve another writer."""
    proof = member.pop("nvmeTransfer", None)
    if proof:
        member["nvmeTarget"] = placement(member)["nvme"]["destination"][1]
    member.pop("nvmePermit", None)
    if proof:
        key = member["copyPass"]
        history = member.setdefault("nvmeHistory", {})
        stats = history.setdefault(key, dict(passes=0, pauses=0, waitMs=0))
        stats["passes"] += 1
        for field in ("pauses", "waitMs"):
            stats[field] += proof[field]


class TransferGuard:
    """Observe even when the foreground thread is blocked inside an IO syscall."""
    def __init__(self, args, payload):
        pins = json.loads(payload)
        if (not isinstance(pins, dict) or set(pins) != set(SIDES)
                or any(not isinstance(pair, list) or len(pair) != 2
                       or not all(isinstance(v, str) and re.fullmatch("[a-f0-9]{64}", v) for v in pair)
                       for pair in pins.values()) or pins["source"][1] == pins["destination"][1]):
            raise ValueError("Invalid NVMe transfer pins")
        self.token = digest(payload)
        self.controllers = {entry[0] for entry in pins.values()}
        self.expected = json.dumps({k: v[1] for k, v in pins.items()})
        # Only an approved raw attempt (or its one approved rewrite) can
        # wait in place. Keep the existing deadline for all other copies.
        self.queued = (args.mode == "Block" and getattr(args, "detect_missing", False)
                       and bool(getattr(args, "block_attempt", None) or getattr(args, "restart_prefix", None)))
        self.volumes = args.source, args.destination, args.mode
        self.original = self.identities()
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.failed = False
        self.since = None
        self.count = 0
        self.seconds = 0
        self.completed = 0
        self.first = None
        self.thread = threading.Thread(target=self.watch, daemon=True)

    def identities(self):
        from . import nvme_discovery as discovery
        return discovery.verify_disks(self.expected, *self.volumes, sequence=True)

    def sample(self):
        # Only the watcher calls this while copying. A live alternate path
        # suffices. Never assume a missing/unknown path authorizes new IO.
        from . import nvme_discovery as discovery
        online = {digest(nqn) for nqn, _, _ in discovery.live().values()}
        now = time.monotonic()
        if not self.queued and self.since is not None and now - self.since >= MAX_WAIT:
            raise ValueError("NVMe reconnect deadline expired")
        if not self.controllers <= online:
            self.ready.clear()
            if self.since is None:
                self.since = now
                if self.first is None:
                    self.first = self.completed
            return
        if self.identities() != self.original:
            raise ValueError("NVMe device incarnation changed")
        if self.since is not None:
            self.count += 1
            self.seconds += now - self.since
            self.since = None
        self.ready.set()

    def watch(self):
        try:
            while not self.stop.wait(INTERVAL):
                self.sample()
        except Exception:
            self.failed = True
            self.ready.set()

    def checkpoint(self, completed=None):
        while not self.ready.is_set() and not self.ready.wait(MAX_WAIT + 1):
            if not self.queued or not self.thread.is_alive() or self.stop.is_set():
                raise ValueError("NVMe controller still unavailable")
        if self.failed:
            raise ValueError("NVMe reconnect timed out or disk identity could not be confirmed")
        if completed is not None:
            self.completed = completed

    def advance(self, count):
        self.checkpoint(self.completed + count)

    def finish(self):
        # Join before the last observation. A reconnect during final reads
        # cannot race receipt publication or hide a watch failure.
        self.checkpoint()
        self.close()
        self.sample()
        if not self.ready.is_set():
            raise ValueError("NVMe controller unavailable at final verification")
        return dict(pins=self.token, pauses=self.count, waitMs=round(self.seconds * 1000),
                    firstPauseBytes=self.first or 0)

    def close(self):
        self.stop.set()
        self.thread.join(timeout=2)
        if self.thread.is_alive() or self.failed:
            raise ValueError("NVMe controller observation failed")


@contextmanager
def monitor(args, payload):
    guard = TransferGuard(args, payload)
    guard.sample()
    guard.thread.start()
    token = CURRENT.set(guard)
    try:
        guard.checkpoint()
        yield guard
    finally:
        CURRENT.reset(token)
        guard.close()


def validate(member, report):
    """A worker must acknowledge the exact pins granted for this Pod."""
    pin = placement(member)
    pins = pin.get("nvme")
    result = report.get("nvmeTransfer")
    if pins is None:
        return result is None
    return (isinstance(result, dict) and set(result) == {"pins", "pauses", "waitMs", "firstPauseBytes"}
            and result["pins"] == digest(encode(pins))
            and all(type(result[k]) is int and result[k] >= 0 for k in ("pauses", "waitMs", "firstPauseBytes"))
            and member.get("writePermit") == pin["podUid"] == member["helperUid"])


def encode(pins):
    return json.dumps(pins, separators=(",", ":"), sort_keys=True)
