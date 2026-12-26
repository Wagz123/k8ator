"""Admission for one portable SMB pair using the existing private queue.

The controller sees opaque storage keys and counts. A grant never authorizes
storage access. Peer barriers and the independent readback run outside it.
"""
from contextlib import contextmanager
import json
import re
import subprocess
import threading
import time
from uuid import uuid4

from . import copy_pool as pool

ENABLED = "k8ator.example/shared-admission"
DEMAND = "k8ator.example/demand-"
SHARE = "k8ator.example/share-"


def requests(meta, now, active):
    """Use the same allocator and in-flight accounting as grouped plans."""
    ann = meta.get("annotations") or {}
    prior, changes = {}, {}
    if ann.get(ENABLED) != "v1" or meta.get("deletionTimestamp"):
        return prior, changes
    for name, raw in ann.items():
        if not name.startswith(DEMAND):
            continue
        ident = name[len(DEMAND):]
        if not re.fullmatch("[a-f0-9]{24}", ident) or ident in active:
            continue
        try:
            report = {pool.REQUEST: raw, pool.GRANT: ann.get(SHARE+ident, "{}")}
            r, grant = pool._decode({"annotations": report}, now)
            if r["id"] != ident or r["maximum"] != 1 or r["active"] > 1:
                continue
        except (TypeError, KeyError, ValueError, AttributeError, RecursionError):
            # A crashed executor cannot leave a permanent reservation.
            changes.update({name: None, SHARE+ident: None})
            continue
        active[ident], prior[ident] = r, grant
    return prior, changes


# Track a single handoff's demand through the shared allocator. A slot limits resource use
# only, so each executor still has to verify its own pair and authority.
class Ticket:
    def __init__(self, runner, phase, live):
        self.runner = runner
        self.uid = runner.pool_queue
        self.ident = pool.key(uuid4().hex)
        self.phase = phase
        self.live = live
        self.path = pool.key("switch") if phase == "switch" else pool.key("smb", sorted(
            runner.binding[side]["endpoint"]["host"] for side in ("source", "destination")))
        self.ack = ""
        self.stop = threading.Event()

    def patch(self, annotations):
        from .handoff_queue import NAME
        from .private_executor import kubectl
        change = {"metadata": {"uid": self.uid, "annotations": annotations}}
        cm = kubectl("-n", self.runner.namespace, "patch", "configmap", NAME,
                     "--type=merge", "--patch-file=/dev/stdin", "-o", "json", body=change)
        meta = cm["metadata"]
        if meta["uid"] != self.uid or meta.get("deletionTimestamp"):
            raise ValueError("The SMB queue was replaced")
        return meta.get("annotations") or {}

    def report(self, running):
        demand = dict(id=self.ident, phase=self.phase, path=self.path, node="", maximum=1,
                      active=int(running), want=1, capacity=1, urgent=not self.live, manual=False,
                      bytes=0, done=0, slow="", ack=self.ack, at=int(time.time()))
        ann = self.patch({DEMAND+self.ident: json.dumps(demand, separators=(",", ":"))})
        grant = json.loads(ann.get(SHARE+self.ident, "{}"))
        if (ann.get(ENABLED) != "v1" or not isinstance(grant, dict) or grant.get("id") != self.ident
                or type(grant.get("at")) is not int or not -3 <= time.time()-grant["at"] < pool.LIFETIME-4
                or not re.fullmatch("[a-f0-9]{32}", grant.get("ticket", ""))):
            return False
        self.ack = grant["ticket"]
        return type(grant.get("count")) is int and grant["count"] == 1

    def renew(self):
        while not self.stop.wait(3):
            try:
                self.report(True)
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                # Already-issued jobs must finish and still pass verification.
                continue


@contextmanager
def admission(runner, phase, *, live=False):
    if not getattr(runner, "pool_queue", None):
        yield
        return
    ticket = Ticket(runner, phase, live)
    worker = None
    try:
        deadline = time.monotonic()+1800
        while not ticket.report(False):
            if time.monotonic() >= deadline:
                raise TimeoutError("No free SMB slot from the managed controller")
            time.sleep(2)
        worker = threading.Thread(target=ticket.renew, daemon=True)
        worker.start()
        yield
    finally:
        ticket.stop.set()
        if worker is not None:
            worker.join()
        try:
            ticket.patch({DEMAND+ticket.ident: None, SHARE+ticket.ident: None})
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            pass  # Stale requests and grants expire at the controller.
