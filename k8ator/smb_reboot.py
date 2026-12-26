"""One replacement after a verified reboot or trusted shutdown declaration. No storage administrator access."""
import json
from pathlib import Path
import re
import secrets
import time

from . import smb_replacement as replacement
from .nfs4_binding import receipt_digest
from .smb_resume import Recovery
from .smb_streams import require


def boot_id(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value) and value.strip("0-"):
        return value
    return ""


def node_boot(node):
    return boot_id(node.get("status", {}).get("nodeInfo", {}).get("bootID"))


def attempt(settings, request, *, operator=False):
    """Single-threaded verifier. Only the operator can arm a pass and seal its last record."""
    require(settings.get("kubernetesOnly") is True and settings.get("checkpointToken")
            and not settings.get("resumeToken"), "Expected Kubernetes-only checkpoints")
    phase = request["phase"]
    require(phase in ("seed", "freeze") and request["binding"] == settings["binding"]
            and all(re.fullmatch("[0-9a-f]{64}", request[k]) for k in ("grant", "challenge")),
            "Invalid checkpoint scope")
    slots = settings.setdefault("_attempts", {})
    if operator and request.get("arm") is True:
        require(phase not in slots, "Pass already started")
        slots[phase] = dict(grant=request["grant"])
        return dict(request, armed=True)
    state = slots[phase]
    require(request["grant"] == state["grant"], "Worker grant changed")
    if operator:
        require(request["worker"] == state["first"] and not state.get("sealed"),
                "Unexpected worker or repeated lookup")
        reply = replacement.recall(settings, request)
        # Seal the record before returning it. Late reports from the original worker can
        # no longer move the resume point, and only one successor can claim this digest.
        state["sealed"] = receipt_digest(reply["record"])
        return dict(reply, boot=state["boot"])
    worker = replacement.scope(request, settings)["worker"]
    if "record" in request:
        require(worker == state["first"] and not state.get("sealed"), "Expired worker")
        return replacement.remember(settings, request)
    if "take" in request:
        require(state.get("sealed") and state["sealed"] == request["take"] and worker != state["first"]
                and "second" not in state, "No verified worker replacement")
        state["second"] = worker
    else:
        require("first" not in state and "boot" in request, "Repeated SMB worker start")
        state.update(first=worker, boot=boot_id(request["boot"]))
    return dict(request, accepted=True)


def session_identity(value):
    from uuid import UUID
    require(isinstance(value, list) and len(value) == 3 and
            all(isinstance(g, str) and re.fullmatch("[0-9a-f]{32}", g) and int(g, 16) for g in value[:2])
            and type(value[2]) is int and 0 < value[2] < 2**64 - 1, "Invalid SMB session identity")
    return UUID(value[0]), UUID(value[1]), value[2]


class Checkpoint(Recovery):
    """The data plane has no permission to issue a storage grant or reconnect."""
    def check_target(self, destination, path, marker):
        """Require an exclusive, non-creating open of the pinned file after worker isolation."""
        from smbprotocol.exceptions import SharingViolation
        from smbprotocol.open import CreateDisposition
        from .smb_resume import identity
        from .smb_streams import session, READ
        pin = marker["targetId"]
        previous = session_identity(marker["targetSession"])
        end = time.monotonic() + 180
        requested = False
        with session(destination) as (client, unc):
            require(client.session_identity()[0] == previous[0].hex, "SMB server changed")
            while True:
                try:
                    fd = client._open(unc, path, READ, directory=False, reparse=True,
                                      disposition=CreateDisposition.FILE_OPEN, share_access=0)
                    break
                except SharingViolation:
                    require(time.monotonic() < end, "Previous SMB handle still open")
                    if not requested:
                        # The original worker is isolated. Ask the server to close only
                        # its previous mover session, never an enumerated or guessed ID.
                        probe = client._open(unc, path, READ, directory=False, reparse=True,
                                             disposition=CreateDisposition.FILE_OPEN)
                        try:
                            require(identity(probe).hex() == pin, "Checkpoint file replaced")
                        finally:
                            probe.close()
                        with session(destination, previous=previous):
                            self.previous_session_requested = requested = True
                        continue
                    time.sleep(3)
            try:
                require(identity(fd).hex() == pin, "Checkpoint file replaced")
            finally:
                fd.close()

    def authorize(self):
        raise ValueError("Kubernetes-only SMB cannot reopen an interrupted session")

    def start(self, worker, marker):
        require(worker, "Missing SMB worker identity")
        request = dict(self.scope, worker=worker, challenge=secrets.token_hex(32))
        if marker is None:
            self.worker = worker
            try:
                request["boot"] = boot_id(Path("/proc/sys/kernel/random/boot_id").read_text().strip())
            except OSError:
                request["boot"] = ""  # Normal copies still work. Replacement needs a boot ID.
        else:
            self.restore = marker
            request["take"] = receipt_digest(marker)
        require(self.client.post(request, timeout=20) == dict(request, accepted=True),
                "Unapproved SMB worker start")


def rebooted(worker, node):
    """A deleted Pod, node name reuse or a return to Ready on the same boot proves nothing."""
    meta = node["metadata"]
    require(meta["uid"] == worker["nodeUid"] and meta["name"] == worker["node"]
            and not meta.get("deletionTimestamp") and boot_id(worker["boot"]), "Lost worker identity")
    current = node_boot(node)
    return bool(current and current != worker["boot"] and replacement.available(node))


OUT_OF_SERVICE = "node.kubernetes.io/out-of-service"


def shutdown_marks(node):
    return [t for t in node.get("spec", {}).get("taints", []) if t["key"] == OUT_OF_SERVICE]


def isolation(worker, node, trust_shutdown):
    """Only a trusted administrator or infrastructure controller can attest power-off.

    The original worker must first have been observed Ready without this taint.
    Neither an eviction, a missing Node nor elapsed time establishes isolation.
    """
    if rebooted(worker, node):
        return {"boot": node_boot(node)}
    if trust_shutdown is not True or node_boot(node) != worker["boot"]:
        return None
    ready = [c["status"] for c in node["status"]["conditions"] if c["type"] == "Ready"]
    marks = shutdown_marks(node)
    if ready in (["False"], ["Unknown"]) and len(marks) == 1 and marks[0].get("effect") == "NoExecute":
        return {"outOfService": receipt_digest(marks[0])}
    return None


def wait_isolation(worker, get_node, timeout=900, *, trust_shutdown=False):
    end = time.monotonic() + timeout
    while True:
        evidence = isolation(worker, get_node(), trust_shutdown)
        if evidence:
            return evidence
        require(time.monotonic() < end, "Old SMB writer may still be running")
        time.sleep(3)


def retire(runner, name, worker, *, wait_only=False):
    """Let Kubernetes evict an out-of-service Pod. Never force-delete a writer."""
    from .private_executor import kubectl
    def pod():
        return kubectl("-n", runner.ops, "get", "pod", name, "--ignore-not-found", "-o", "json", raw=True)

    obj = pod()
    if obj:
        old = json.loads(obj)
        meta = old["metadata"]
        require(meta["uid"] == worker["uid"] and not meta.get("ownerReferences")
                and old["spec"]["nodeName"] == worker["node"], "Different old worker")
        if not wait_only and not meta.get("deletionTimestamp"):
            path = f"/api/v1/namespaces/{runner.ops}/pods/{name}"
            kubectl("delete", "--raw", path, "-f", "-", body=dict(apiVersion="v1", kind="DeleteOptions",
                    preconditions=dict(uid=worker["uid"])))
        end = time.monotonic() + 120
        while pod():
            require(time.monotonic() < end, "Old SMB worker still present")
            time.sleep(1)


def run(portable, live, seed):
    """Keep normal completion and one isolated worker replacement under the same grant."""
    from .smb_dashboard import copy_job, read
    from .run_state import save
    from .smb_handoff import check_bindings, kubectl_read
    runner, folder = portable.runner, portable.folder
    scope = dict(binding=receipt_digest(portable.b), phase="seed" if live else "freeze",
                 grant=secrets.token_hex(32))
    arm = dict(scope, arm=True, challenge=secrets.token_hex(32))
    require(portable.observer.post(arm, timeout=20) == dict(arm, armed=True), "Cannot arm SMB verifier")

    def objects():
        return copy_job(portable.p, live=live, seed=seed, checkpoint=scope["grant"])

    docs = objects()
    result, worker = replacement.monitor(runner, docs, reboot=True)
    if worker is None:
        return result
    portable.issue = "worker"
    path = "/api/v1/nodes/" + worker["node"]
    evidence = wait_isolation(worker, lambda: kubectl_read(path), trust_shutdown=portable.trust_shutdown)
    shutdown = "outOfService" in evidence
    retire(runner, docs[1]["metadata"]["name"], worker, wait_only=shutdown)
    portable.check_cluster(seed=live)
    portable.issue = "worker"
    require(portable.credentials() == read(folder/"storage.json")["keys"], "SMB credentials changed")
    check_bindings(kubectl_read, portable.b)
    approved = read(folder/"approved-deployment.json")
    require(portable.workload(stopped=not live) == approved, "Application changed during SMB worker loss")
    portable.check_consumers(approved["uid"])
    lookup = dict(scope, worker=worker["uid"], lookup=True, challenge=secrets.token_hex(32))
    proof = portable.observer.post(lookup, timeout=30)
    record = proof["record"]
    require(proof == dict(lookup, record=record, boot=worker["boot"]) and
            record["seed"] == receipt_digest(seed), "Cannot prove which boot owned this checkpoint")
    retry = replacement.replacement(objects(), record, worker["node"])
    # Isolation may change during approval checks. Require the same boot or shutdown
    # evidence immediately before starting the replacement elsewhere.
    require(isolation(worker, kubectl_read(path), portable.trust_shutdown) == evidence,
            "Worker isolation changed before SMB replacement")
    prefix = "out-of-service-" if shutdown else "reboot-"
    save(folder/(prefix+scope["phase"]+".json"), dict(worker=worker, checkpoint=record, **evidence))
    result, lost = replacement.monitor(runner, retry, exclude=worker["node"])
    require(lost is None and result.get("workersReplaced") == 1, "Second SMB worker failed")
    if shutdown:
        result["outOfServiceRecoveries"] = 1
    portable.issue = "copy"
    return result
