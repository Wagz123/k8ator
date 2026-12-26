"""Resume a proved copy only after Kubernetes node fencing and attachment release.

The cluster supplies the fence. This module can only *read* the Node. Loss of
heartbeats, eviction, a deleted Pod or an absent attachment alone is unsafe.
"""
import hashlib

from .block_cutover import CutoverError, _meta, inventory_items, q

ATTACHMENTS = "/apis/storage.k8s.io/v1/volumeattachments"
OUT_OF_SERVICE = "node.kubernetes.io/out-of-service"


MAX_REPLACEMENTS = 3


def staged_copy(plan):
    # An online pass must have its own frozen volume. Never chase a live writer.
    return (plan.get("warm") and plan.get("cloneSeed") is True and not plan.get("copyNode")
            and plan.get("fidelity") == "posix" and bool(plan.get("stateClaim")))


def network_plan(plan):
    from .unix_nfs import DIRECTIONS, archive_policy
    return (plan.get("unixNfs") in DIRECTIONS and plan.get("fileOwners") is True
            and plan.get("externalWriterExclusion") == "operator-asserted"
            and not plan.get("cloneSeed") and archive_policy(plan))


def network_stage(plan):
    # Record a durable baseline during a live pass. Only the stopped pass may replay.
    return (plan.get("warm") and network_plan(plan) and bool(plan.get("stateClaim"))
            and not plan.get("copyNode") and plan.get("fidelity") == "posix")


def single_stage(plan, member):
    """Only new, gated, single-stage CSI filesystem attempts start this protocol."""
    prior = member.get("workerFailover")
    return (plan.get("warm") is False and not plan.get("cloneSeed") and not plan.get("unixNfs")
            and not plan.get("copyNode") and bool(plan.get("stateClaim")) and plan.get("fidelity") == "posix"
            and member.get("volumeMode") == "Filesystem" and member.get("copyPass") is None
            and all(member.get(side + key) for side in ("source", "destination") for key in ("Driver", "Handle"))
            and (not prior or prior.get("durableSingle") is True))


def file_copy(plan, member):
    step = member.get("copyPass", "final-quiesced")
    supported = (step in ("initial", "warm", "final-quiesced") if staged_copy(plan) or network_stage(plan)
                 else not plan.get("warm") and step == "final-quiesced")
    return ((not plan.get("unixNfs") or network_plan(plan)) and member.get("volumeMode") == "Filesystem" and plan.get("fidelity") == "posix"
            and bool(plan.get("stateClaim")) and not plan.get("copyNode") and supported)


def attempt_id(member):
    return hashlib.sha256(member["helperToken"].encode()).hexdigest()


def excluded(member):
    pin = member.get("workerFailover")
    return (pin.get("earlierNodes", []) + [pin["node"]]) if pin else []


def eligible(plan, member):
    if plan.get("unixNfs") and member.get("copyPass", "final-quiesced") != "final-quiesced":
        return False
    prior = member.get("workerFailover")
    if prior and (not prior.get("nodeUid") or not prior.get("podUid")
                  or prior["podUid"] == member.get("helperUid") or len(excluded(member)) >= MAX_REPLACEMENTS):
        return False
    return (((member.get("volumeMode") == "Block" and not plan.get("warm")) or file_copy(plan, member))
            and not plan.get("copyNode") and plan.get("confirmOverwriteDestination") is True
            and member.get("step") == "copying" and member.get("intent") == "copy"
            and not member.get("written") and not member.get("digest")
            and not member.get("copyRecovery") and not (member.get("progress") or {}).get("writeAttempted"))


def _seed(engine, member):
    from . import clone_seed
    if not clone_seed.active(engine.plan, member):
        return None
    clone_seed.check(engine, member)
    record = engine.journal["onlineSeeds"][member["sourceClaim"]]
    return {k: record[k] for k in ("uid", "pv", "pvUid", "pass", "handleDigest")}


def _check_pass(engine, member, pin):
    if pin.get("passGeneration") != engine.journal.get("passGeneration") or _seed(engine, member) != pin.get("seed"):
        raise CutoverError(["The copy pass or temporary source volume changed during recovery"])


def staging_released(engine):
    journal = engine.journal
    state = _state(engine)
    if not state:
        return False
    for row in journal["members"].values():
        if row.get("copyPass") != journal.get("stagePass"):
            return False
        seed = journal.get("onlineSeeds", {}).get(row["sourceClaim"])
        if seed and seed.get("deleted"):
            if not row.get("digest") or row.get("step") != "copied":
                return False
        elif seed:
            _seed(engine, row)
        if not seed or not seed.get("pv") or _attachments(engine, row, state, seed):
            return False
    return True


def _node(engine, name):
    obj = engine.api.get("/api/v1/nodes/" + q(name))
    meta = _meta(obj)
    if meta.get("name") != name or not meta.get("uid") or meta.get("deletionTimestamp"):
        raise CutoverError(["Cannot establish the copy node identity"])
    ready = [c.get("status") for c in (obj.get("status") or {}).get("conditions", [])
             if c.get("type") == "Ready"]
    taints = (obj.get("spec") or {}).get("taints") or []
    return meta["uid"], ready, taints


def _state(engine):
    """The per-run scratch claim is a third volume and must follow the same fence."""
    ident = engine.journal.get("stateClaimIdentity") or {}
    name = engine.plan["stateClaim"]
    claim = engine.pvc(name) or {}
    volume = claim.get("spec", {}).get("volumeName")
    pv = (engine.pv(volume) or {}) if volume else {}
    spec = pv.get("spec", {})
    ref = spec.get("claimRef") or {}
    csi = spec.get("csi") or {}
    if (not ident.get("uid") or not ident.get("token") or ident.get("name") != name
            or _meta(claim).get("uid") != ident["uid"] or not _meta(pv).get("uid")
            or (_meta(claim).get("annotations") or {}).get("k8ator.example/state-token") != ident["token"]
            or ref.get("uid") != ident["uid"] or ref.get("name") != name or ref.get("namespace") != engine.namespace
            or not csi.get("driver") or not csi.get("volumeHandle")
            or any(_meta(x).get("deletionTimestamp") or x.get("status", {}).get("phase") != "Bound"
                   or x["spec"].get("volumeMode", "Filesystem") != "Filesystem"
                   or x["spec"].get("accessModes") != ["ReadWriteOnce"] for x in (claim, pv))):
        raise CutoverError(["Cannot confirm the original filesystem run-state volume"])
    return dict(pv=volume, pvUid=_meta(pv)["uid"], uid=ident["uid"],
                driver=csi["driver"], handle=csi["volumeHandle"])


def _attachments(engine, member, state=None, seed=None):
    attachments = inventory_items(engine.api, ATTACHMENTS)
    names = {seed["pv"] if seed else member["sourcePv"], member["destinationPv"]}
    if state:
        names.add(state["pv"])
    return [item for item in attachments if
            item["spec"]["source"].get("persistentVolumeName") in names]


def remember(engine, member, pod):
    """Bind a live worker to a Ready node incarnation and all attached PVs."""
    name = pod["spec"].get("nodeName")
    if not name or name in excluded(member) or not eligible(engine.plan, member) or member.get("copyPlacement"):
        return
    if _meta(pod).get("uid") != member.get("helperUid") or _meta(pod).get("deletionTimestamp"):
        return
    try:
        uid, ready, taints = _node(engine, name)
        if ready != ["True"] or any(t.get("key") == OUT_OF_SERVICE for t in taints):
            return
        state = _state(engine) if file_copy(engine.plan, member) else None
        if state and (not member.get("helperToken") or any(
                (member.get(side+"Driver"), member.get(side+"Handle")) == (state["driver"], state["handle"])
                for side in ("source", "destination"))):
            return
        seed = _seed(engine, member)
        if seed and (state["pv"] == seed["pv"] or (state["driver"] == engine.plan.get("cloneDriver")
                and hashlib.sha256(state["handle"].encode()).hexdigest() == seed["handleDigest"])):
            return
        items = _attachments(engine, member, state, seed)
    except CutoverError:
        # Legacy accounts without node reads can still copy, never fail over.
        return
    expected = {seed["pv"] if seed else member["sourcePv"], member["destinationPv"]}
    if state:
        expected.add(state["pv"])
    if len(expected) != (3 if state else 2):
        return
    if network_plan(engine.plan):
        # File shares need not publish a VolumeAttachment. Never relax the disk
        # or run-state requirement. Check every attachment that does exist.
        from .unix_nfs import network_side
        for side in ("source", "destination"):
            if network_side(engine.plan["unixNfs"], side):
                expected.discard(member[side+"Pv"])
    observed = {a["spec"]["source"]["persistentVolumeName"] for a in items}
    if (len(observed) != len(items) or not expected.issubset(observed)
            or any(a["spec"].get("nodeName") != name or _meta(a).get("deletionTimestamp")
                   or (a.get("status") or {}).get("attached") is not True for a in items)):
        return
    member["copyPlacement"] = dict(node=name, nodeUid=uid, podUid=member["helperUid"])
    if member.get("volumeMode") == "Block" and len(items) == 2 and all(_meta(a).get("uid") for a in items):
        member["copyPlacement"]["attachmentUids"] = {
            a["spec"]["source"]["persistentVolumeName"]: _meta(a)["uid"] for a in items}
    from . import nvme_transfer
    if nvme_transfer.enabled(engine.plan) and any(
            flag in ((pod["spec"].get("containers") or [{}])[0].get("command") or []) for flag in ("--detect-missing", "--await-mount")):
        pins = nvme_transfer.attachment_pins(member, items, seed)
        if pins:
            member["copyPlacement"]["nvme"] = pins
    if state:
        original = (member.get("workerFailover") or {}).get("fileAttempt") or attempt_id(member)
        member["copyPlacement"].update(state=state, fileAttempt=original, issuedAttempt=attempt_id(member))
        if engine.plan.get("warm"):
            member["copyPlacement"].update(passGeneration=engine.journal["passGeneration"], seed=seed)
        elif single_stage(engine.plan, member) and "--durable-stage" in pod["spec"]["containers"][0]["command"]:
            member["copyPlacement"]["durableSingle"] = True
            # Reuse this inventory for copy pacing only. A later attachment of
            # the same scratch PV is a different publication, even on this node.
            scratch, = [a for a in items if a["spec"]["source"]["persistentVolumeName"] == state["pv"]]
            if (_meta(scratch).get("uid") and scratch["spec"].get("attacher") == state["driver"]
                    and not scratch["status"].get("attachError") and not scratch["status"].get("detachError")):
                member["copyPlacement"]["scratchAttachmentUid"] = _meta(scratch)["uid"]
                if member.get("copyMounts"):
                    from . import verification_mounts
                    ready_at = verification_mounts.copy_ready_at(pod, member, items)
                    if ready_at:
                        member["copyPlacement"]["mountReadyAt"] = ready_at
    engine.assert_writer()
    engine.journal = engine.save_journal(engine.journal)


# A missed heartbeat cannot exclude a partitioned writer. Require the out-of-service signal
# on the original Node UID and keep attachment release as a separate check.
def fenced(engine, pin):
    uid, ready, taints = _node(engine, pin["node"])
    return (uid == pin["nodeUid"] and ready in (["Unknown"], ["False"]) and any(
        t.get("key") == OUT_OF_SERVICE and t.get("effect") == "NoExecute" for t in taints))


def _pair(engine, member):
    binding = member["receiptBinding"]
    current = engine.live_binding(member)
    if any(current.get(k) != v for k, v in binding.items() if k != "generation"):
        raise CutoverError(["Copy binding changed during worker loss"])
    for side in ("source", "destination"):
        claim = engine.pvc(member[side + "Claim"])
        pv = engine.pv(member[side + "Pv"])
        if not (claim and pv):
            raise CutoverError(["Missing volume during worker recovery"])
        ref = pv["spec"].get("claimRef") or {}
        csi = pv["spec"].get("csi") or {}
        if network_plan(engine.plan):
            from .unix_nfs import network_side, NETWORK, LOCAL
            kinds = NETWORK if network_side(engine.plan["unixNfs"], side) else LOCAL
            if csi.get("fsType") not in kinds:
                raise CutoverError(["The filesystem type changed during worker loss"])
        if (any(_meta(obj).get("deletionTimestamp") or obj["status"]["phase"] != "Bound"
                or obj["spec"].get("volumeMode", "Filesystem") != member["volumeMode"]
                or (member["volumeMode"] == "Filesystem" and obj["spec"].get("accessModes")
                    not in (["ReadWriteOnce"], ["ReadWriteOncePod"])) for obj in (claim, pv))
                or _meta(claim)["uid"] != member[side+"Uid"] or _meta(pv)["uid"] != member[side+"PvUid"]
                or claim["spec"]["volumeName"] != member[side+"Pv"] or ref.get("uid") != _meta(claim)["uid"]
                or ref.get("name") != member[side+"Claim"] or ref.get("namespace") != engine.namespace
                or not csi.get("volumeHandle") or csi["volumeHandle"] != member[side+"Handle"]
                or not csi.get("driver") or csi["driver"] != member[side+"Driver"]):
            raise CutoverError(["Cannot confirm both original PVC and PV bindings after worker loss"])


def _idle_state(engine, pin):
    if not pin.get("fileAttempt") or _state(engine) != pin.get("state"):
        raise CutoverError(["The run-state volume changed during recovery"])
    pods = inventory_items(engine.api, "/api/v1/namespaces/" + q(engine.namespace) + "/pods")
    if any((v.get("persistentVolumeClaim") or {}).get("claimName") == engine.plan["stateClaim"]
           for pod in pods for v in pod["spec"].get("volumes", [])):
        raise CutoverError(["Cannot confirm exclusive access to the filesystem run state"])


def check_replacement(engine, member):
    pin = member.get("workerFailover")
    if not pin:
        return
    _check_pass(engine, member, pin)
    if pin.get("state"):
        _idle_state(engine, pin)
    _pair(engine, member)
    if not fenced(engine, pin) or _attachments(engine, member, pin.get("state"), pin.get("seed")):
        raise CutoverError(["Filesystem isolation changed before the replacement could start"])


def replace(engine, claim, pod_name):
    """Wait for normal Kubernetes cleanup. Never force-delete or detach."""
    row = engine.journal["members"][claim]
    pin = row.get("copyPlacement")
    if (row.get("stageRetry") or not pin or not eligible(engine.plan, row) or pin["podUid"] != row.get("helperUid")
            or not row.get("receiptBinding") or engine.journal.get("reopenAuthorized") is not False
            or not fenced(engine, pin)):
        return False
    files = file_copy(engine.plan, row)
    if files and (not pin.get("state") or not row.get("helperToken") or not pin.get("fileAttempt")
                  or pin.get("issuedAttempt", pin["fileAttempt"]) != attempt_id(row)
                  or pin["fileAttempt"] != (row.get("workerFailover") or {}).get("fileAttempt", attempt_id(row))):
        return False
    _check_pass(engine, row, pin)
    deadline = engine.now() + engine.idle_wait
    while True:
        pod = engine.pod(pod_name)
        if pod and _meta(pod).get("uid") != pin["podUid"]:
            raise CutoverError(["Unexpected copy Pod while waiting for worker isolation"])
        if pod is None and not _attachments(engine, row, pin.get("state"), pin.get("seed")):
            break
        if engine.now() >= deadline:
            raise CutoverError(["Waiting for the fenced worker Pod and all attachments to disappear"])
        yield
    engine.check_copy_placement(row)
    _pair(engine, row)
    _check_pass(engine, row, pin)
    if files:
        _idle_state(engine, pin)
    if (engine.pod(pod_name) is not None or _attachments(engine, row, pin.get("state"), pin.get("seed")) or not fenced(engine, pin)):
        raise CutoverError(["Worker fencing or volume release changed before replacement"])
    engine.assert_writer()
    engine.assert_locks()
    # Persist exclusions and retire the old write permit in the same journal CAS.
    row = engine.journal["members"][claim]
    row["workerFailover"] = dict(pin, earlierNodes=excluded(row), previousBytes=(row.get("copySample") or {}).get("bytes", 0))
    row["replacementCount"] = row.get("replacementCount", 0) + 1
    for key in ("blockNode", "copyPlacement", "helperUid", "helperToken", "writePermit", "receiptBinding", "copySample"):
        row.pop(key, None)
    engine.journal = engine.save_journal(engine.journal)
    return True


def exclude_previous(spec, member):
    previous = member.get("workerFailover")
    if previous:
        affinity = spec.setdefault("affinity", {}).setdefault("nodeAffinity", {})
        required = affinity.setdefault("requiredDuringSchedulingIgnoredDuringExecution", {"nodeSelectorTerms": [{}]})
        for term in required["nodeSelectorTerms"]:
            # Kubernetes field selectors require exactly one value. Requirements
            # within a term are ANDed, while terms are ORed.
            for node in dict.fromkeys(excluded(member)):
                term.setdefault("matchFields", []).append(
                    dict(key="metadata.name", operator="NotIn", values=[node]))
