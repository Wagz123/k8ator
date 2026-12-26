"""Switch Kubernetes-managed SMB claims under verified admission guards."""
import argparse
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import time
from pathlib import Path
from urllib.parse import urlsplit

from .block_cutover import CutoverError, _meta, in_cluster_execution, kubernetes_client
from .guarded_pair import GuardedPair
from . import smb_kubernetes as cluster
from .guard_probe import prove_enforcement
from .handoff_guard import verify_guard
from .nfs4_binding import receipt_digest
from .smb_binding import CONTRACT as SMB, endpoint

SIDES = ("source", "destination")


def require(ok, reason):
    if not ok:
        raise CutoverError([reason])


# A reusable stage digest identifies the approved pair. The fresh challenge also binds the
# observation to this attempt to reopen access.
def verify_proof(stage, proof, challenge, *, opened=False, full=True):
    """Only accept a new observation for this exact pair and fence generation."""
    require(isinstance(proof, dict) and proof.get("challenge") == challenge
            and proof.get("stage") == receipt_digest(stage), "Missing or stale storage observation")
    validate_stage(stage)
    require(proof.get("kubernetesOnly") is True and proof.get("binding") == receipt_digest(stage["kubernetesBinding"])
            and proof.get("full") is full, "Wrong Kubernetes-only SMB receipt")
    for side in SIDES:
        pin = stage["replicas"][side]
        observed = proof.get(side)
        require(isinstance(observed, dict) and observed.get("id") == pin["id"]
                and observed.get("generation") == pin["generation"]
                and "state" not in observed,
                f"{side} changed identity, generation or writer exclusion")
        if full:
            require(observed.get("sha256") == stage["sha256"] and observed.get("complete") is True
                    and observed.get("accessVerified") is True,
                    f"{side} data, native metadata or application access did not match")
    return stage["sha256"]


def validate_stage(stage):
    require(stage.get("contract") == cluster.CONTRACT and stage["kubernetesBinding"]["contract"] == SMB
            and re.fullmatch("[a-f0-9]{64}", stage.get("sha256", "")), "Expected a complete replica stage")
    pair = stage["replicas"]
    if stage["contract"] == cluster.CONTRACT:
        binding = stage["kubernetesBinding"]
        require(binding["contract"] == SMB and isinstance(stage.get("guardUids"), dict)
                and len(stage["guardUids"]) == 6 and all(stage["guardUids"].values()),
                "Kubernetes-only SMB admission guards required")
        for side, fields in cluster.pins(binding).items():
            require(all(pair[side][k] == v for k, v in fields.items()), "SMB volume identity changed")
    for key in SIDES:
        require(re.fullmatch("[a-f0-9]{64}", pair[key].get("mountDigest", "")), "Expected pinned mount options")
        require(all(isinstance(pair[key].get(k), str) and pair[key][k].strip() for k in ("id","generation")),
                "Expected fixed storage identities and fence generations")
    require(pair["source"]["id"] != pair["destination"]["id"], "Refusing the same backing share")


def prepare(read, binding, replicas, sha256):
    """Build a private stage only from the administrator's reciprocal binding capture."""
    pins = {}
    for side in SIDES:
        capture = binding[side]
        pv = read("/api/v1/persistentvolumes/" + capture["pv"])
        meta = _meta(pv)
        spec = pv["spec"]
        ref = spec.get("claimRef") or {}
        require(meta.get("uid") == capture["pvUid"] and not meta.get("deletionTimestamp")
                and spec.get("persistentVolumeReclaimPolicy") == "Retain"
                and (ref.get("namespace"), ref.get("name"), ref.get("uid")) ==
                    (binding["namespace"], capture["claim"], capture["claimUid"]),
                "Replica must still be retained and bound to its selected claim")
        pins[side] = dict(id=replicas[side]["id"], generation=replicas[side]["generation"],
                          mountDigest=receipt_digest(spec.get("mountOptions", [])))
    stage = dict(contract=cluster.CONTRACT, kubernetesBinding=binding, replicas=pins, sha256=sha256)
    return stage


class Observer:
    """Only talk to a Kubernetes verifier Service with a pinned TLS certificate."""
    def __init__(self, config):
        url = urlsplit(config["url"])
        require(re.fullmatch(r"https://smb-verify\.[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\.svc:8443/(verify|checkpoint)",config["url"])
                and re.fullmatch(r"[A-Za-z0-9._~-]{32,512}", config["token"]), "Invalid private observer configuration")
        self.url = url
        self.context = ssl.create_default_context(cadata=config["ca"])
        self.headers = {"Authorization": "Bearer " + config["token"], "Content-Type": "application/json"}

    def post(self, payload, *, timeout):
        data = json.dumps(payload)
        conn = http.client.HTTPSConnection(self.url.hostname, self.url.port, context=self.context,
                                           timeout=timeout)
        try:
            # A new Pod can see a temporary negative DNS answer for a live Service.
            # Retry only name resolution during connect. A POST can consume a
            # single-use checkpoint, so never replay a request or a lost response.
            deadline = time.monotonic() + timeout
            for attempt in range(3):
                try:
                    conn.connect()
                    break
                except socket.gaierror as error:
                    delay = 0.25 * (2 ** attempt)
                    if (error.errno not in (socket.EAI_AGAIN, socket.EAI_NONAME)
                            or attempt == 2 or time.monotonic() + delay >= deadline):
                        raise
                    time.sleep(delay)
                    conn.timeout = deadline - time.monotonic()
                    if conn.timeout <= 0:
                        raise
            conn.request("POST", self.url.path or "/", data, self.headers)
            response = conn.getresponse()
            raw = response.read(16385)
            require(response.status == 200 and len(raw) <= 16384, "Storage observer failed")
            return json.loads(raw)
        finally:
            conn.close()

    def check(self, stage, *, opened=False, full=False):
        challenge = secrets.token_hex(32)
        proof = self.post(dict(stage=receipt_digest(stage), challenge=challenge, full=full),
                          timeout=3600 if full else 20)
        return verify_proof(stage, proof, challenge, opened=opened, full=full)


class ReplicaHandoff(GuardedPair):
    # Both share identities remain observable after the staging PVC is gone.
    named_prebinding = True

    def __init__(self, api, stage, observer, namespace, account, pod, uid):
        validate_stage(stage)
        self.binding = b = stage["kubernetesBinding"]
        self.stage = stage
        self.observer = observer
        self.actor_namespace = namespace
        self.frozen_smb = b["contract"] == SMB
        self.frozen_nfs = not self.frozen_smb
        self.guard = cluster.guards(b, namespace, account)
        worker = api.get(f"/api/v1/namespaces/{namespace}/pods/{pod}")
        require(uid and _meta(worker)["uid"] == uid and worker["spec"]["serviceAccountName"] == account
                and not _meta(worker).get("deletionTimestamp"), "Trusted worker identity changed")
        member = {"targetStorageClass": b["destination"]["storageClass"], "volumeMode": "Filesystem",
                  "expected": {s: {k: b[s][k] for k in ("claimUid", "pvUid")} for s in SIDES}}
        for s in SIDES:
            member[s+"Claim"] = b[s]["claim"]
            member[s+"Pv"] = b[s]["pv"]
        super().__init__(api, {"fidelity": "smb-clone" if self.frozen_smb else "nfs4-frozen",
                               "namespace": b["namespace"], "runId": b["runId"],
                               "quiesce": "manual", "members": [member]}, uid)

    def verify_volumes(self):
        ns = _meta(self.api.get("/api/v1/namespaces/" + self.namespace))
        require(ns.get("uid") == self.binding["namespaceUid"] and not ns.get("deletionTimestamp"),
                "Share namespace changed")
        for side in SIDES:
            pin = self.binding[side]
            pv = self.pv(pin["pv"])
            require(pv and _meta(pv).get("uid") == pin["pvUid"] and not _meta(pv).get("deletionTimestamp")
                    and pv["spec"]["persistentVolumeReclaimPolicy"] == "Retain"
                    and receipt_digest(pv["spec"].get("mountOptions", [])) == self.stage["replicas"][side]["mountDigest"],
                    "Share PV, mount options or retention changed")
            ep = endpoint(pv)
            require(ep == pin["endpoint"] and ep["login"]["namespace"] == self.namespace, "SMB endpoint changed")
            secret = self.api.get(f"/api/v1/namespaces/{self.namespace}/secrets/" + ep["login"]["name"])
            require(secret.get("immutable") is True and _meta(secret)["uid"] == pin["loginUid"]
                    and not _meta(secret).get("deletionTimestamp"), "SMB application Secret changed")

    def verify_fence(self):
        self.verify_volumes()
        self.ids = verify_guard(self.api.get, self.guard, self.ids)
        prove_enforcement(self.api, self.guard, self.actor_namespace)
        self.observer.check(self.stage)

    def run(self):
        current = self.read_config()
        saved = json.loads(current["data"]["journal"]) if current else {}
        stamp = receipt_digest(self.stage)
        require(not saved or (saved.get("fidelity") == self.plan["fidelity"] and
                (saved.get("nativeStage") == stamp or (not saved.get("nativeStage")
                 and not any(m.get("sourceUid") for m in saved.get("members", {}).values())))),
                "Journal belongs to a different replica generation")
        self.ids = saved.get("guardUids")
        if self.stage["contract"] == cluster.CONTRACT:
            require(self.ids is None or self.ids == self.stage["guardUids"], "SMB guard identity changed")
            self.ids = self.stage["guardUids"]
        if saved.get("reopenAuthorized"):
            self.journal = saved
            self.verify_volumes()
            return {"phase": saved["phase"], "binding": self.audit_bindings()}
        self.verify_fence()
        reasons = self.read_only_preflight()
        if reasons:
            raise CutoverError(reasons)
        self.adopt_writer()
        name = self.binding["source"]["claim"]
        self.reconcile_request(self.journal["members"][name])
        member = self.journal["members"][name]
        if member.get("sourcePvUid"):
            require(self.journal.get("nativeStage") == stamp and self.journal.get("frozenReadback") == self.stage["sha256"],
                    "Missing verified pre-swap generation")
        verified = self.observer.check(self.stage, full=True)
        self.verify_fence()
        self.journal.update(nativeStage=stamp, guardUids=self.ids, frozenReadback=verified)
        self.journal = self.save_journal(self.journal)
        if not member.get("sourcePvUid"):
            self.ensure_identified()
        self.acquire_locks()
        self.ensure_retain()
        self.quiesce_and_wait()
        self.before_write()
        self.swap_all()
        self.before_write()
        audit = self.audit_bindings()
        verified = self.observer.check(self.stage, full=True)
        self.verify_fence()
        self.journal.update(phase="ready-to-reopen", reopenAuthorized=True, restartAudit=audit,
                            postBindReadback=verified)
        self.journal = self.save_journal(self.journal)
        return {"phase": "ready-to-reopen", "binding": audit}

    def finish(self):
        self.journal = self.read_journal()
        if self.stage["contract"] == cluster.CONTRACT:
            require(self.journal.get("guardUids") == self.stage["guardUids"], "SMB guard identity changed")
        require(self.journal.get("nativeStage") == receipt_digest(self.stage) and self.journal.get("reopenAuthorized")
                and self.journal.get("postBindReadback") == self.stage["sha256"], "Missing protected rebind")
        self.verify_volumes()
        audit = self.audit_bindings()
        phase = self.journal["phase"]
        if phase == "complete":
            return {"phase": phase, "binding": audit}
        require(phase in ("ready-to-reopen", "releasing"), "Unexpected release phase")
        self.adopt_writer()
        if phase == "ready-to-reopen":
            verify_guard(self.api.get, self.guard, self.journal["guardUids"])
            prove_enforcement(self.api, self.guard, self.actor_namespace)
            self.journal["releaseReadback"] = self.observer.check(self.stage, opened=True, full=True)
            self.journal = self.save_journal(self.journal)
        require(self.journal.get("releaseReadback") == self.stage["sha256"], "Missing release verification")
        self.observer.check(self.stage, opened=True)
        return self.release_guards(audit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("rebind", "finish"))
    parser.add_argument("--executor-account", required=True)
    args = parser.parse_args()
    if not in_cluster_execution():
        parser.error("Run inside the private executor Pod")
    ns = Path("/var/run/secrets/kubernetes.io/serviceaccount/namespace").read_text().strip()
    stage = json.loads(Path("/plan/stage.json").read_text())
    observer = Observer(json.loads(Path("/observer/observer.json").read_text()))
    engine = ReplicaHandoff(kubernetes_client(), stage, observer, ns, args.executor_account,
                             os.environ["POD_NAME"], os.environ["POD_UID"])
    print(json.dumps(engine.run() if args.action == "rebind" else engine.finish()))


if __name__ == "__main__":
    main()