"""Same-name cutover for a group of claims. Experimental.

The rendered Job is the only writer. Host execute and host deletes are disabled.
Copies land on the target PVC. This module does not stage a directory image.

Locks are annotations on the PersistentVolumes, acquired in sorted PV UID order
and read again before any copy or claim change. A conflicting holder drops only
the locks this run still owns and stops. That recheck is the same shape as
restic's repository lock. It does not use restic's stale-lock expiry.

Kubernetes client-go leader election is not a fencing primitive: two processes
can believe they hold a lease. This executor does not use that election. A
timestamp, including one already in the past, does not admit a new writer.
The previous coordinator must terminate. A replacement may observe an
approved raw copy in place, without admitting a new writer. Ownership is read from the API before
every write. A stale process does not get a write by trusting its memory.
"""
import argparse
from collections import deque, namedtuple
from itertools import islice
import contextlib
import threading
from contextvars import ContextVar
from . import coordinator_timing as timing, unix_nfs
from .bounded_io import changed_ranges, io_pool, poll_delays
import errno
import fcntl
import hashlib
import heapq
import http.client
import json
from .image_pull import worker_spec
from . import block_ready, block_release, file_replay, fs_recovery, journal_codec, mount_wait, nvme_transfer, stage_retry, worker_loss
import os
import re
import stat
import struct
import sys
import time
import uuid
from pathlib import Path

from . import application_hooks, clone_seed, ownership, pod_shutdown, group_snapshot
from .private_state import publish_json
from .mount_gate import GATE, MountGateRefusal, arm, review_and_release
from .block_cutover import (
    Api, ApiStatusError, CutoverError, delete_options, dump_documents, hashed_name, inventory_items,
    consider_helper, csi_identity, emit_copy_progress, flush_copy_progress, ordinal_claim,
    helper_delete_uid, helper_log_path, helper_wait_state, in_cluster_execution, kubernetes_client,
    check_source_metadata, handoff_volume, handoff_pv_metadata, pv_metadata_digest, rebuild_mismatches, LOG_RESULT_BYTES,
    bound_block_bytes, observed_drivers, parse_quantity, portable_metadata, q, volume_attached, with_claim_ref,
    _conflict, _meta, _missing, _pv_handle,
)
from .fidelity import POSIX_ACLS, application_values, apply_security, capture, check_profile, sync_xattr_values
from . import app_mounts, auto_slots, control_pressure, copy_control, copy_mounts, copy_pool, restart_pacing
from .scan_walk import ScanMovement, Scratch, SpillPaths, WalkStats, scratch_limit, hash_regular_at, manifest_summary, manifest_tree, unescape_path
from .transfer import lost_found_disposition
from .static_volume import (
    BETA_STORAGE_CLASS, claim_ref_body, claim_ref_uid_body, claim_storage_class,
    class_conflict_record, evidence, external_writer_status, mount_identity_problems,
    mount_identity_required, pair_problems, release_policy_problems, reservation_confirmed,
    reservation_record_proves, reserve_decision, source_access_qualification, source_fingerprint, without_beta_storage_class,
    inventory_class, effective_storage_class, mount_option_list, mount_option_report,
)

CONTRACT = "k8ator.group-cutover.v1"
MAX_SOURCE_CLAIMS = 200
RECOVERY_COMMANDS = frozenset({"restore", "rollback", "cancel"})
ELIGIBILITY_CONTRACT = "k8ator.cutover-eligibility.v1"
STS_POLICY_URL = "https://kubernetes.io/docs/reference/kubernetes-api/apps/stateful-set-v1/"
FILESYSTEM_METADATA = ("mode", "uid", "gid", "posixAcl")
BLOCK_METADATA = ("geometry", "fullDeviceDigest")
OPT_IN = "k8ator.example/group-cutover"
OPT_IN_VALUE = "opt-in"
RUN_LABEL = "k8ator.example/group-cutover-run"
REBUILD_MARK = "k8ator.example/group-cutover-rebuild"
STAGING_MARK = "k8ator.example/group-cutover-staging"
RESERVATION_MARK = "k8ator.example/reservation-id"
LOCK = "k8ator.example/group-lock"
RELEASE = "k8ator.example/group-cutover-release"
MANUAL_RESET = "manual deletion of a partial target is not an automatic resume"
PROTECTED_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "default"}
UNQUALIFIED_KINDS = {"VirtualMachine", "VirtualMachineInstance", "VirtualMachineInstanceReplicaSet", "DataVolume"}
UNSUPPORTED_CLAIM_FIELDS = ("selector", "dataSource", "dataSourceRef", "volumeAttributesClassName")
FENCE_WARNINGS = [
    "Kubernetes client-go leader election is not a fencing primitive and was not used.",
    "A Pod list does not prove that every writer has stopped. Controller reconciliation can create a Pod that the list omitted.",
    "External clients of an RWX, NFS, or SMB export are not visible to the Kubernetes API. There is no fencing primitive.",
]


class GroupInterrupt(RuntimeError):
    """The lab or a contract test stopped between claims. This is not a refusal."""


_SWAP_STEPS = ("copied", "source-released", "rebuilt-created", "destination-released", "rebound")


def _step_reached(step, target):
    try:
        return _SWAP_STEPS.index(step) >= _SWAP_STEPS.index(target)
    except ValueError:
        return False


BINDING_PENDING = "k8ator.example/binding-pending"


def _awaiting_reservation(intent):
    """Only the create request carries this marker. Preserve all saved application keys."""
    annotations = intent["metadata"]["annotations"]
    if BINDING_PENDING in annotations:
        return intent
    marked = {**annotations, BINDING_PENDING: annotations["k8ator.example/handoff-creation-id"]}
    return {**intent, "metadata": {**intent["metadata"], "annotations": marked}}


def _rebuilt_shape_problems(claim, intent, run_id):
    reasons = rebuild_mismatches(claim, intent, run_id, run_label=RUN_LABEL, rebuild_mark=REBUILD_MARK)
    marker = "k8ator.example/handoff-creation-id"
    expected = (_meta(intent or {}).get("annotations") or {}).get(marker)
    if expected and (_meta(claim or {}).get("annotations") or {}).get(marker) != expected:
        reasons.append("rebuilt creation identity differs from the protected intent")
    return reasons


def binding_metadata_problems(member, claim, pv, run_id):
    """Older journals may predate intent or PV fingerprint recording."""
    intent = member.get("rebuiltIntent")
    problems = _rebuilt_shape_problems(claim, intent, run_id) if intent else []
    expected = member.get("pvMetadataDigest")
    if expected and pv_metadata_digest(pv or {}, member["metadataDrivers"]) != expected:
        problems.append("destination PV labels or annotations differ from the saved source")
    return problems


def _nofollow():
    return getattr(os, "O_NOFOLLOW", 0)


def lock_token(namespace, run_id):
    return f"{namespace}/{run_id}"


def lock_holder(pv):
    return (_meta(pv).get("annotations") or {}).get(LOCK)


def journal_config_name(namespace, run_id):
    return hashed_name("k8ator-gjr", run_id, "group-journal", namespace, run_id)


def plan_config_name(namespace, run_id):
    return hashed_name("k8ator-gpl", run_id, "group-plan", namespace, run_id)


def run_object_name(namespace, run_id):
    return hashed_name("k8ator-gcut", run_id, "group-account", namespace, run_id)


def coordinator_account(plan):
    # Never reuse the bulk subject when a namespace is deleted and recreated.
    # ClusterRoleBinding subjects name an account, not its UID.
    if plan.get("runVolumeInventory"):
        return hashed_name("k8ator-inv", plan["runId"], "inventory-account",
                           plan["namespace"], plan["namespaceUid"], plan["runId"])
    return run_object_name(plan["namespace"], plan["runId"])


def optional_helper_log(api, path):
    """Polling can lose a kubelet. Never use this for a success receipt."""
    try:
        raw = api.get(helper_log_path(path + "/log"))
    except (CutoverError, OSError, http.client.HTTPException):
        return ""
    return raw if isinstance(raw, str) else (raw.get("log") or "")


def helper_pod_name(namespace, run_id, claim):
    return hashed_name("k8ator-gh", run_id, "group-helper", namespace, run_id, claim)


# A claim name can play only one role in the group. Reusing a destination as another source
# would let an earlier copy destroy input needed by a later one.
def _normalize_members(members, fidelity, reasons):
    seen = set()
    canonical_members = []
    filesystem = False
    for member in members:
        source = member.get("sourceClaim")
        destination = member.get("destinationClaim")
        target = member.get("targetStorageClass")
        if not source or not destination or source == destination:
            reasons.append("each member needs distinct sourceClaim and destinationClaim")
            continue
        if source in seen or destination in seen:
            reasons.append(f"claim {source if source in seen else destination} is repeated")
        seen.add(source)
        seen.add(destination)
        classless = member.get("classless") is True
        binding = member.get("destinationBinding") or "staging-pvc"
        if binding not in {"staging-pvc", "available-pv"}:
            reasons.append(f"{source} destinationBinding is not staging-pvc or available-pv")
        if classless:
            if target not in {None, ""}:
                reasons.append(f"{source} classless claim cannot name a StorageClass")
            target = ""
        elif not isinstance(target, str):
            reasons.append(f"{source} needs targetStorageClass")
        for leaked in ("path", "server", "hostPath", "volumeHandle", "mountOptions", "nodeAffinity"):
            if leaked in member:
                reasons.append(f"{source} cannot carry {leaked}; it is read from the volume")
        mode = member.get("volumeMode")
        if mode not in {None, "Filesystem", "Block"}:
            reasons.append(f"{source} volumeMode {mode} is not supported")
        if mode != "Block":
            filesystem = True
        canonical = {
            "sourceClaim": source,
            "destinationClaim": destination,
            "targetStorageClass": target if isinstance(target, str) else "",
            "volumeMode": mode,
            "classless": classless or target == "",
            "destinationBinding": binding,
        }
        if member.get("blockGeometry","exact") != "exact" or "blockCapacities" in member:
            sizes = member.get("blockCapacities")
            if (member.get("blockGeometry") != "zero-tail" or mode != "Block" or fidelity != "block"
                    or not isinstance(sizes, dict) or set(sizes) != {"source","target"}
                    or any(type(v) is not int for v in sizes.values()) or not 0 < sizes["source"] < sizes["target"]):
                reasons.append(f"{source} needs pinned source and larger destination capacities for zero-tail")
            else:
                canonical.update(blockGeometry="zero-tail", blockCapacities=dict(sizes))
        expected = member.get("expected")
        if expected is not None:
            if type(expected) is not dict or set(expected) != {"source", "destination"}:
                reasons.append(f"{source} expected must name source and destination identities")
                expected = None
            else:
                for side in ("source", "destination"):
                    identity = expected[side]
                    if type(identity) is not dict or set(identity) != {"claimUid", "pvUid"} or any(type(value) is not str or not value for value in identity.values()):
                        reasons.append(f"{source} expected {side} must contain claimUid and pvUid")
                        expected = None
                        break
        if "batchReservation" in member:
            batch = member["batchReservation"]
            if (not expected or not isinstance(batch,dict) or set(batch)!={"uid","runId"} or
                    not re.fullmatch("batch-[a-f0-9]{28}",str(batch.get("runId"))) or not batch.get("uid")):
                reasons.append(f"{source} needs a pinned batch reservation")
            else:
                canonical["batchReservation"] = dict(batch)
        source_pv, destination_pv = member.get("sourcePv"), member.get("destinationPv")
        if binding == "available-pv":
            if "sourceIdentity" in member:
                identity = member["sourceIdentity"]
                if (not isinstance(identity, dict) or set(identity) != {"claimUid", "pvUid"}
                        or not all(isinstance(v, str) and v for v in identity.values())):
                    reasons.append(f"{source} sourceIdentity needs source claimUid and pvUid")
                else:
                    canonical["sourceIdentity"] = dict(identity)
            uid = member.get("destinationPvUid")
            version = member.get("destinationPvResourceVersion")
            if not isinstance(destination_pv, str) or not destination_pv or not isinstance(uid, str) or not uid or not isinstance(version, str) or not version:
                reasons.append(f"{source} available PV reservation needs destinationPv, destinationPvUid, and destinationPvResourceVersion")
            elif source_pv == destination_pv:
                reasons.append(f"{source} captured PV names must differ")
            else:
                canonical["destinationPv"] = destination_pv
                canonical["destinationPvUid"] = uid
                canonical["destinationPvResourceVersion"] = version
                if isinstance(source_pv, str) and source_pv:
                    canonical["sourcePv"] = source_pv
        elif source_pv or destination_pv:
            if not isinstance(source_pv, str) or not source_pv or not isinstance(destination_pv, str) or not destination_pv:
                reasons.append(f"{source} needs both captured PV names or neither")
            elif source_pv == destination_pv:
                reasons.append(f"{source} captured PV names must differ")
            else:
                canonical["sourcePv"] = source_pv
                canonical["destinationPv"] = destination_pv
        if isinstance(expected, dict) and set(expected) == {"source", "destination"}:
            canonical["expected"] = {
                side: {"claimUid": expected[side]["claimUid"], "pvUid": expected[side]["pvUid"]}
                for side in ("source", "destination")
            }
        canonical_members.append(canonical)
    return canonical_members, filesystem


def normalize_plan(plan, *, frozen_nfs=False, frozen_smb=False, saved=False):
    """Validate before API access. Only saved access reconstruction and recovery
    may decode an older over-limit plan. No field in the plan selects this mode.
    """
    if not isinstance(plan, dict):
        raise CutoverError(["plan must be a JSON object"])
    reasons = []
    if plan.get("contract") not in {None, CONTRACT}:
        reasons.append(f"unsupported contract {plan.get('contract')}")
    namespace = plan.get("namespace")
    run_id = plan.get("runId")
    if not isinstance(namespace, str) or not namespace or namespace in PROTECTED_NAMESPACES:
        reasons.append("namespace is missing or protected")
    if not isinstance(run_id, str) or not run_id or "/" in run_id or len(run_id) > 40:
        reasons.append("runId must be one token of at most 40 characters")
    fidelity = plan.get("fidelity")
    if fidelity in {"nfs4", "smb"}:
        reasons.append(f"{fidelity} preservation is unqualified and is refused; a byte match would not be faithful security preservation")
    if fidelity not in {"posix", "block"} and not (frozen_nfs and fidelity == "nfs4-frozen") and not (frozen_smb and fidelity == "smb-clone"):
        reasons.append("fidelity must be posix or block")
    quiesce = plan.get("quiesce")
    if quiesce not in {"manual", "selected"}:
        reasons.append("quiesce must be manual or selected")
    members = plan.get("members")
    if not isinstance(members, list) or not members:
        reasons.append("members must name at least one claim")
        members = []
    elif not saved and len(members) > MAX_SOURCE_CLAIMS:
        raise CutoverError([f"A plan can contain at most {MAX_SOURCE_CLAIMS} source PVCs. Split it into smaller plans."])
    elif not all(isinstance(member, dict) for member in members):
        raise CutoverError(["Each member must be a JSON object"])
    scale = plan.get("scale") or []
    for option in ("allowSetRetain", "confirmOverwriteDestination", "warm", "pauseBetweenClaims"):
        if option in plan and type(plan[option]) is not bool:
            reasons.append(f"{option} must be a boolean")
    selected_pods = pod_shutdown.normalize(plan)
    if quiesce == "manual" and selected_pods:
        reasons.append("Manual shutdown cannot request pod eviction")
    if quiesce == "manual" and scale:
        reasons.append("manual quiesce does not accept scale actions")
    if quiesce == "selected" and not (scale or selected_pods):
        reasons.append("selected quiesce needs at least one scale action")
    canonical_members, filesystem = _normalize_members(members, fidelity, reasons)
    if fidelity == "posix" and members and not filesystem and all(item.get("volumeMode") == "Block" for item in members):
        reasons.append("a block-only group uses fidelity block")
    if fidelity == "block" and filesystem:
        reasons.append("filesystem members require fidelity posix")
    if plan.get("externalWriterExclusion") not in {None, "none", "operator-asserted"}:
        reasons.append("externalWriterExclusion must be none or operator-asserted")
    for forbidden in ("haltAfter", "fixtureHalt", "K8ATOR_FIXTURE_HALT_AFTER"):
        if forbidden in plan:
            reasons.append(f"{forbidden} cannot be selected in a plan or by the web API")
    if not isinstance(scale,list):
        raise CutoverError(["Scale actions must be a list"])
    seen_workloads=set()
    for action in scale:
        if (not isinstance(action,dict) or not ownership.object_name(action.get("name"))
                or not isinstance(action.get("kind"),str)):
            raise CutoverError(["Select a named workload in the migration namespace"])
        key=(action["kind"],action["name"])
        if key in seen_workloads:
            reasons.append("Each scale action must be unique")
        seen_workloads.add(key)
        if (action.get("kind"), action.get("apiVersion")) not in {("Deployment", "apps/v1"), ("StatefulSet", "apps/v1"), ("ReplicaSet", "apps/v1")}:
            reasons.append("scale actions must name a Deployment or StatefulSet or a standalone ReplicaSet")
    selinux_decision = None
    if isinstance(plan.get("selinux"), dict):
        from .selinux_fidelity import block_security_note, strict_cutover_decision
        if fidelity == "block":
            reasons.append(block_security_note()["detail"])
        else:
            selinux_decision = strict_cutover_decision(plan["selinux"])
            if selinux_decision.get("refused"):
                reasons.extend(selinux_decision["reasons"])
    scratch_bytes = plan.get("scanScratchBytes")
    if scratch_bytes is not None and (type(scratch_bytes) is not int or not 1048576 <= scratch_bytes <= (2**63-1)//4
                                      or fidelity != "posix"):
        reasons.append("scanScratchBytes needs a POSIX plan and a byte count between 1 MiB and one quarter of an int64")
    state_class = plan.get("stateStorageClass")
    if state_class is not None and (not isinstance(state_class, str) or not state_class or len(state_class) > 253
            or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?", state_class) or fidelity != "posix"):
        reasons.append("stateStorageClass must name a StorageClass for POSIX run state")
    if reasons:
        raise CutoverError(reasons)
    result = {
        "contract": CONTRACT,
        "namespace": namespace,
        "runId": run_id,
        "image": plan.get("image") or "k8ator:group-cutover",
        "fidelity": fidelity,
        "quiesce": quiesce,
        "confirmOverwriteDestination": bool(plan.get("confirmOverwriteDestination")),
        "allowSetRetain": bool(plan.get("allowSetRetain")),
        "pauseBetweenClaims": bool(plan.get("pauseBetweenClaims")),
        "externalWriterExclusion": plan.get("externalWriterExclusion") or "none",
        "warm": bool(plan.get("warm")),
        "supplementalGroup": plan.get("supplementalGroup"),
        "scale": [{"apiVersion": item["apiVersion"], "kind": item["kind"], "name": item["name"]} for item in scale],
        "members": canonical_members,
    }
    if selected_pods:
        result["evictPods"] = selected_pods
    point = group_snapshot.normalize({**plan, "members": canonical_members})
    if point:
        result["groupSnapshot"] = point
    if "notBefore" in plan:
        from .schedule import ScheduleError, group_time
        try:
            result["notBefore"] = group_time(plan["notBefore"])
        except ScheduleError as error:
            raise CutoverError([str(error)]) from error
    if plan.get("cloneSeed") is not None and type(plan["cloneSeed"]) is not bool:
        raise CutoverError(["cloneSeed must be a boolean"])
    if plan.get("cloneSeed"):
        names = {m[key] for m in canonical_members for key in ("sourceClaim", "destinationClaim")}
        seeds = {clone_seed.name_for(result, m["sourceClaim"]) for m in canonical_members}
        if (not result["warm"] or fidelity != "posix" or len(seeds) != len(canonical_members)
                or seeds.intersection(names) or plan.get("stateClaim") in seeds
                or any(m.get("volumeMode") != "Filesystem" or not m.get("expected")
                       or not m.get("sourcePv") or not m.get("destinationPv") for m in canonical_members)):
            raise CutoverError(["Online clones require staged, identity-pinned filesystem pairs"])
        result["cloneSeed"] = True
        if "cloneDriver" not in plan:
            raise CutoverError(["An online clone requires an explicitly approved CSI driver"])
        driver=plan["cloneDriver"]
        if not isinstance(driver,str) or not re.fullmatch(r"[a-z0-9][-a-z0-9.]{0,252}",driver):
            raise CutoverError(["Invalid approved CSI clone driver"])
        result["cloneDriver"]=driver
        if "snapshotClass" in plan:
            if not result.get("cloneDriver") or not all(isinstance(plan.get(k),str) and re.fullmatch(
                    r"[a-z0-9][-a-z0-9.]{0,252}",plan[k]) for k in ("snapshotClass","snapshotClassUid")):
                raise CutoverError(["A pinned VolumeSnapshotClass and CSI driver are required"])
            result.update(snapshotClass=plan["snapshotClass"],snapshotClassUid=plan["snapshotClassUid"])
    elif any(k in plan for k in ("snapshotClass","cloneDriver","snapshotClassUid")):
        raise CutoverError(["Snapshot seeding requires an online clone pass"])
    if {"unixNfs", "unixModeOnly", "unixPosixAcl", "nativeNfs4Acl"}.intersection(plan):
        from .unix_nfs import plan_side
        side = plan_side(plan, canonical_members)
        if not side:
            raise CutoverError(["Shared filesystems require distinct pinned matching filesystem pairs, separate scratch, file ownership access, explicit Unix permissions and external writer exclusion"])
        result.update(unixNfs=side, unixModeOnly=plan["unixModeOnly"])
        if plan.get("nativeNfs4Acl"):
            result["nativeNfs4Acl"] = True
        if plan.get("unixPosixAcl"):
            result["unixPosixAcl"] = True
    if "linkAware" in plan:
        if (plan.get("linkAware") is not True or fidelity != "posix"
                or any(m["volumeMode"] != "Filesystem" for m in canonical_members)):
            raise CutoverError(["Link preservation requires a POSIX filesystem group"])
        result["linkAware"] = True
    if "fileOwners" in plan:
        if plan["fileOwners"] is not True or fidelity != "posix" or any(m.get("volumeMode") == "Block" for m in canonical_members):
            raise CutoverError(["File ownership access requires a POSIX filesystem group"])
        result["fileOwners"] = True
    for option in ("runDeviceAccess", "runVolumeInventory"):
        if option not in plan:
            continue
        if (plan[option] is not True or not plan.get("namespaceUid")
                or not all(m.get("expected") and m.get("sourcePv") and m.get("destinationPv")
                           for m in canonical_members)):
            raise CutoverError(["One-run access requires the original namespace and pinned volumes"])
        if option == "runDeviceAccess":
            gid = plan.get("supplementalGroup")
            if (fidelity != "block" or len(canonical_members) != 1
                    or type(gid) is not int or not 0 < gid < 2**31):
                raise CutoverError(["Device access requires a single raw pair and a positive device group"])
        elif len(canonical_members) < 16 or fidelity != "posix":
            raise CutoverError(["Inventory approval requires at least 16 file pairs"])
        result[option] = True
    if "runFileAccess" in plan:
        if (plan["runFileAccess"] is not True or not result.get("fileOwners")
                or not plan.get("namespaceUid") or not plan.get("clusterUid")
                or not all(m.get("expected") and m.get("sourcePv") and m.get("destinationPv")
                           for m in canonical_members)):
            raise CutoverError(["Run-only owner access requires a pinned filesystem plan"])
        result["runFileAccess"] = True
    if "runSharedType" in plan:
        from .unix_nfs import kernel_type
        if (not result.get("runFileAccess") or result.get("unixNfs") not in unix_nfs.SHARED_PAIRS
                or not kernel_type(plan["runSharedType"])):
            raise CutoverError(["A shared mount approval requires a pinned Unix ACL migration"])
        result["runSharedType"] = plan["runSharedType"]
    if "restartGroups" in plan:
        groups = plan["restartGroups"]
        if (not result.get("fileOwners") or not isinstance(groups, dict)
                or set(groups) - {m["sourceClaim"] for m in canonical_members}
                or any(type(g) is not int or not 0 <= g < 2**32 - 1 for g in groups.values())):
            raise CutoverError(["Invalid filesystem group in the restart check"])
        result["restartGroups"] = dict(groups)
    if "ownership" in plan:
        rule = ownership.validate(plan["ownership"])
        manual_owner = rule.get("manualWriters") is True and rule.get("manager") and quiesce == "manual"
        expected_scale = [] if manual_owner else [(rule["kind"], rule["name"])]
        if (rule["namespace"] != namespace or bool(rule.get("manualWriters")) != bool(manual_owner)
                or [(s["kind"], s["name"]) for s in scale] != expected_scale):
            raise CutoverError(["Ownership policy differs from selected workload"])
        result["ownership"] = rule
    if "observedOwners" in plan:
        watched = plan["observedOwners"]
        if not isinstance(watched, list):
            raise CutoverError(["Expected a list of external workload managers"])
        for rule in watched:
            ownership.validate_observation(rule, namespace)
        result["observedOwners"] = watched
    if "parallelCopies" in plan:
        limit = plan["parallelCopies"]
        if limit == "auto":
            if auto_slots.eligible(result):
                result["parallelCopies"] = "auto"
                node = plan.get("autoNode")
                if node is not None:
                    if not isinstance(node, str) or not re.fullmatch(r"[a-z0-9][-a-z0-9.]{0,252}", node):
                        raise CutoverError(["Invalid automatic copy node"])
                    result["autoNode"] = node
        elif type(limit) is not int or not 1 <= limit <= 200:
            raise CutoverError(["parallelCopies must be auto or between 1 and 200"])
        elif limit == 1:
            result["parallelCopies"] = 1
        else:
            node = plan.get("copyNode")
            if (not isinstance(node, str) or len(node) > 253
                    or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9.-]*[a-z0-9])?", node)
                    or any(not m.get("expected") or not m.get("sourcePv") or not m.get("destinationPv")
                           for m in canonical_members)):
                raise CutoverError(["parallel copies require a common copyNode and pinned PVC/PV pairs"])
            if limit > 8 or fidelity == "block":  # Fixed raw values must also prove device independence.
                # Large explicit values from a directly rendered group must
                # pass the same capacity checks as a dashboard selection.
                if not auto_slots.eligible(result) or "copyLimit" in plan:
                    raise CutoverError(["Use automatic placement and one copy maximum for an eligible group"])
                result.update(parallelCopies="auto", autoNode=node, copyLimit=limit)
            else:
                result.update(parallelCopies=limit, copyNode=node)
        if result.get("parallelCopies", 1) != 1:
            drivers = plan.get("parallelDrivers", [])
            if (not isinstance(drivers,list) or len(drivers)>32 or
                    not all(isinstance(d,str) and re.fullmatch(r"[a-z0-9][-a-z0-9.]{0,252}",d) for d in drivers)):
                raise CutoverError(["Expected an explicit CSI driver list for concurrent copies"])
            if "parallelDrivers" in plan:
                result["parallelDrivers"] = sorted(set(drivers))
    if "copyLimit" in plan:
        cap = plan["copyLimit"]
        if type(cap) is not int or not 1 <= cap <= 200:
            raise CutoverError(["Manual copy maximum must be an integer from 1 to 200"])
        result["copyLimit"] = cap
    if "copyPool" in plan:
        if not isinstance(plan["copyPool"], str) or not re.fullmatch("[a-f0-9]{24}", plan["copyPool"]):
            raise CutoverError(["Invalid controller copy pool"])
        result["copyPool"] = plan["copyPool"]
    if "applicationHooks" in plan:
        result["applicationHooks"] = application_hooks.normalize(plan["applicationHooks"])
        if "health" in result["applicationHooks"] and quiesce != "selected":
            raise CutoverError(["a health hook requires selected workload restore and readiness"])

    if state_class is not None:
        result["stateStorageClass"] = state_class
    if scratch_bytes is not None:
        result["scanScratchBytes"] = scratch_bytes
    for key in ("clusterUid", "namespaceUid", "stateClaim"):
        value = plan.get(key)
        if isinstance(value, str) and value:
            result[key] = value
    if selinux_decision and not selinux_decision.get("refused"):
        result["selinux"] = {
            "refused": False,
            "distinctFromFsGroup": True,
            "persistentLabelsObservable": bool(selinux_decision.get("persistentLabelsObservable")),
            "unsafeSourceMutation": False,
            "enforcingObserved": bool(selinux_decision.get("enforcingObserved")),
        }
    return result


def _pod_spec(obj):
    spec = obj.get("spec") or {}
    if obj.get("kind") == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
    return (spec.get("template") or {}).get("spec") or {}


def claims_referenced(obj, claim_names):
    found = set()
    claim_names = set(claim_names)
    if obj.get("kind") == "StatefulSet":
        for template in (obj.get("spec") or {}).get("volumeClaimTemplates") or []:
            base = _meta(template).get("name") or ""
            sts = _meta(obj).get("name")
            for claim in claim_names:
                if ordinal_claim(claim, base, sts):
                    found.add(claim)
    for volume in (_pod_spec(obj).get("volumes") or []):
        claim = (volume.get("persistentVolumeClaim") or {}).get("claimName")
        if claim in claim_names:
            found.add(claim)
    if obj.get("kind") == "Pod":
        for volume in (obj.get("spec") or {}).get("volumes") or []:
            claim = (volume.get("persistentVolumeClaim") or {}).get("claimName")
            if claim in claim_names:
                found.add(claim)
    return found


def operator_reason(obj):
    kind = obj.get("kind")
    for owner in _meta(obj).get("ownerReferences") or []:
        owner_kind = owner.get("kind")
        if kind == "ReplicaSet" and owner_kind == "Deployment":
            continue
        if kind == "Pod" and owner_kind in {"ReplicaSet", "StatefulSet", "DaemonSet", "Job"}:
            continue
        if kind == "Job" and owner_kind == "CronJob":
            continue
        if owner_kind in UNQUALIFIED_KINDS:
            return f"{kind}/{_meta(obj).get('name')} is owned by unqualified {owner_kind}/{owner.get('name')}"
        return f"{kind}/{_meta(obj).get('name')} is owned by {owner_kind}/{owner.get('name')}; operator-managed objects are not supported"
    return None


def workload_blockers(claim_names, objects, plan, phase, helper_uids=()):
    """HPA, operators, StatefulSet retention, and writers a Pod list can omit."""
    reasons = []
    claim_names = set(claim_names)
    selected = {(item["kind"], item["name"]) for item in plan.get("scale") or []}
    implicated = set()
    for obj in objects or []:
        kind = obj.get("kind")
        if kind in {None, "HorizontalPodAutoscaler", "PersistentVolumeClaim", "ConfigMap"}:
            continue
        name = _meta(obj).get("name")
        used = claims_referenced(obj, claim_names)
        if not used:
            continue
        implicated.add((kind, name))
        if kind == "Pod":
            labels = _meta(obj).get("labels") or {}
            if (_meta(obj).get("uid") in helper_uids and labels.get(RUN_LABEL) == plan.get("runId")
                    and labels.get("app.kubernetes.io/name") in ("k8ator-group-cutover-helper", "k8ator-block-hold", copy_mounts.LABEL)):
                continue
            if obj.get("status", {}).get("phase") in ("Succeeded", "Failed"):
                if phase == "write" and _meta(obj).get("deletionTimestamp"):
                    # The kubelet can report a terminal phase before the API
                    # removes the pod. Keep waiting for PVC protection to clear.
                    reasons.append(f"Pod/{name} still consumes a group claim while terminating")
                    continue
                reasons.append(f"Exited Pod/{name} still references a claim. Wait for cleanup before migration to avoid PVC protection.")
                continue
            if phase in ("stage", "plan") and plan.get("evictPods"):
                chosen = {ref["name"]: ref["uid"] for ref in plan["evictPods"]}
                if name in chosen:
                    try:
                        pod_shutdown.check(obj, chosen[name], {m["sourceClaim"] for m in plan["members"]})
                    except CutoverError as exc:
                        reasons.extend(exc.reasons)
                elif not _meta(obj).get("ownerReferences") and phase == "plan":
                    reasons.append(f"Pod/{name} still uses a claim. Select it for shutdown or stop it first")
            if phase == "write" or (phase != "stage" and plan.get("quiesce") == "manual"):
                reasons.append(f"Pod/{name} still consumes a group claim")
            if any(owner.get("kind") in UNQUALIFIED_KINDS for owner in _meta(obj).get("ownerReferences") or []):
                reasons.append(f"Pod/{name} belongs to an unqualified virtualization API")
            continue
        if kind == "Job":
            status = obj.get("status") or {}
            if (not status.get("active") and not status.get("terminating")
                    and not _meta(obj).get("deletionTimestamp") and any(
                    c.get("type") in ("Complete", "Failed") and c.get("status") == "True"
                    for c in status.get("conditions", []))):
                continue
        owner = operator_reason(obj)
        policy = next((rule for rule in plan.get("observedOwners", [])
                       if (rule["kind"], rule["name"]) == (kind, name)), plan.get("ownership") or {})
        manager = policy.get("manager") or {}
        refs = _meta(obj).get("ownerReferences") or []
        if kind in {"Deployment", "StatefulSet"}:
            reasons.extend(ownership.tracking_errors(obj, policy))
        if (owner and policy.get("uid") and policy["uid"] == _meta(obj).get("uid") and len(refs) == 1
                and manager.get("kind") == refs[0].get("kind") and manager.get("name") == refs[0].get("name")
                and policy.get("managerUid") == refs[0].get("uid") and policy.get("managerUid")):
            owner = None
        if owner:
            reasons.append(owner)
        if kind == "StatefulSet" and plan.get("quiesce") != "manual" and when_scaled(obj) == "Delete" and ("StatefulSet", name) in selected:
            reasons.extend(scale_refusal(plan, [obj], []))
        if kind == "ReplicaSet" and (kind, name) in selected and refs:
            reasons.append(f"ReplicaSet/{name} is managed. Select the owning workload instead")
        if kind == "DaemonSet":
            reasons.append(f"DaemonSet/{name} cannot be quiesced by a scale action")
        if kind in {"Job", "CronJob"}:
            reasons.append(f"{kind}/{name} still templates {sorted(used)}; this run does not delete Jobs or CronJobs")
        if kind not in {"Deployment", "ReplicaSet", "StatefulSet"}:
            continue
        replicas = (obj.get("spec") or {}).get("replicas", 1)
        if phase == "write" and replicas not in (0, None):
            reasons.append(f"{kind}/{name} replicas are {replicas}; reconciliation can recreate a writer the Pod list omitted")
        elif phase != "stage" and plan.get("quiesce") == "manual" and replicas not in (0, None):
            reasons.append(f"{kind}/{name} still has {replicas} replicas; manual quiesce does not scale it")
        elif phase == "plan" and replicas not in (0, None):
            owners = _meta(obj).get("ownerReferences") or []
            parent = next(((item.get("kind"), item.get("name")) for item in owners if item.get("kind") == "Deployment"), None)
            if kind == "ReplicaSet" and parent in selected:
                continue
            if (kind, name) not in selected:
                reasons.append(f"{kind}/{name} templates {sorted(used)} and was not selected for scale-down")
    for obj in objects or []:
        if obj.get("kind") != "HorizontalPodAutoscaler":
            continue
        target = (obj.get("spec") or {}).get("scaleTargetRef") or {}
        key = (target.get("kind"), target.get("name"))
        if key in implicated or key in selected:
            reasons.append(f"HorizontalPodAutoscaler/{_meta(obj).get('name')} targets {key[0]}/{key[1]}; HPA conflicts are not supported")
    return reasons


def when_scaled(stateful_set):
    policy = (stateful_set.get("spec") or {}).get("persistentVolumeClaimRetentionPolicy") or {}
    return policy.get("whenScaled") or "Retain"


def sts_controlled_claims(stateful_set, pvcs):
    """Ordinal claims this StatefulSet can delete, selected or not."""
    uid = _meta(stateful_set).get("uid")
    found = []
    for pvc in pvcs or []:
        name = _meta(pvc).get("name")
        if not name:
            continue
        owned = any(
            owner.get("kind") == "StatefulSet" and owner.get("uid") == uid
            for owner in (_meta(pvc).get("ownerReferences") or [])
        )
        named = name in claims_referenced(stateful_set, {name})
        if owned or named:
            found.append(pvc)
    return found


# Scaling a StatefulSet can trigger claim deletion through its retention policy. Evaluate
# that side effect while the original replica count and owner references are still visible.
def scale_refusal(plan, objects, pvcs):
    """Refuse automatic scale-to-zero when whenScaled=Delete can drop unselected ordinals.

    apps/v1 StatefulSetPersistentVolumeClaimRetentionPolicy.whenScaled=Delete
    garbage-collects every excess ordinal claim for the StatefulSet, not only the
    claim named in this plan. Retain on a selected PV does not cover the others.
    """
    if plan.get("quiesce") != "selected":
        return []
    targets = {(item.get("kind"), item.get("name")) for item in plan.get("scale") or []}
    reasons = []
    selected_names = {member["sourceClaim"] for member in plan.get("members") or []}
    for obj in objects or []:
        if obj.get("kind") != "StatefulSet" or ("StatefulSet", _meta(obj).get("name")) not in targets:
            continue
        if when_scaled(obj) != "Delete":
            continue
        controlled = sts_controlled_claims(obj, pvcs)
        chosen = [claim for claim in controlled if _meta(claim).get("name") in selected_names]
        others = [claim for claim in controlled if _meta(claim).get("name") not in selected_names]
        chosen_text = ", ".join(_meta(claim).get("name") for claim in chosen) or "(none matched)"
        other_text = ", ".join(_meta(claim).get("name") for claim in others) or "any excess ordinal not named in this plan"
        templates = ", ".join(_meta(item).get("name") or "" for item in (obj.get("spec") or {}).get("volumeClaimTemplates") or []) or "(none)"
        reasons.append(
            f"StatefulSet/{_meta(obj).get('name')} uid {_meta(obj).get('uid')} "
            f"volumeClaimTemplates [{templates}] persistentVolumeClaimRetentionPolicy.whenScaled=Delete "
            f"can garbage-collect every excess ordinal claim, including unselected PVCs ({other_text}), "
            f"not only the selected claim ({chosen_text}). "
            "Setting Retain on the selected PVs does not protect that unselected data. "
            "This version refuses automatic scale-to-zero and does not evict. "
            "Manual safe orchestration: set whenScaled to Retain in the owning manifest, "
            "confirm every ordinal PVC and PV identity, stop writers without this scale action, "
            f"then use quiesce=manual. See {STS_POLICY_URL}"
        )
    return reasons


def observe_stateful_families(objects, pvcs, pvs):
    volumes = {_meta(pv).get("name"): pv for pv in pvs or []}
    families = []
    for obj in objects or []:
        if obj.get("kind") != "StatefulSet":
            continue
        claims = []
        for pvc in sts_controlled_claims(obj, pvcs):
            pv = volumes.get((pvc.get("spec") or {}).get("volumeName"))
            owner_uid = next((owner.get("uid") for owner in (_meta(pvc).get("ownerReferences") or []) if owner.get("kind") == "StatefulSet"), None)
            claims.append({
                "name": _meta(pvc).get("name"),
                "uid": _meta(pvc).get("uid"),
                "pv": _meta(pv).get("name") if pv else None,
                "pvUid": _meta(pv).get("uid") if pv else None,
                "ownerUid": owner_uid,
                "claimRefUid": ((pv or {}).get("spec") or {}).get("claimRef", {}).get("uid") if pv else None,
            })
        families.append({
            "name": _meta(obj).get("name"),
            "uid": _meta(obj).get("uid"),
            "whenScaled": when_scaled(obj),
            "claimTemplates": [_meta(item).get("name") for item in (obj.get("spec") or {}).get("volumeClaimTemplates") or []],
            "claims": claims,
        })
    return families


def family_identity_problems(plan, families, recorded):
    """Manual and resume paths both re-read every ordinal the StatefulSet can delete."""
    selected = {member["sourceClaim"] for member in plan.get("members") or []}
    problems = []
    for family in families:
        if not any(claim["name"] in selected for claim in family["claims"]):
            continue
        if plan.get("quiesce") == "manual" or recorded:
            for claim in family["claims"]:
                if claim["ownerUid"] not in {None, family["uid"]}:
                    problems.append(f"{claim['name']} owner UID does not match StatefulSet/{family['name']} uid {family['uid']}")
                if claim["claimRefUid"] != claim["uid"] or not claim["pvUid"]:
                    problems.append(f"{claim['name']} PVC UID and PV UID do not identify the same volume")
        if recorded:
            previous = next((item for item in recorded if item.get("uid") == family["uid"] and item.get("name") == family["name"]), None)
            if previous is None:
                problems.append(f"StatefulSet/{family['name']} uid {family['uid']} does not match the journaled family")
            elif previous.get("claims") != family["claims"] or previous.get("whenScaled") != family["whenScaled"]:
                problems.append(f"StatefulSet/{family['name']} ordinal identities changed; refusing to scale or evict")
    if recorded and plan.get("quiesce") == "manual":
        for previous in recorded:
            if not any(family.get("uid") == previous.get("uid") for family in families):
                problems.append(f"journaled StatefulSet/{previous.get('name')} uid {previous.get('uid')} is no longer present")
    return problems


def evaluate_cutover_receipt(receipt, binding):
    """A mover phase of Verified is not cutover eligibility. Missing and unknown fail closed."""
    if not isinstance(receipt, dict):
        return ["cutover receipt is missing; a Verified phase and matching bytes are not eligibility"]
    reasons = []
    if receipt.get("contract") != ELIGIBILITY_CONTRACT:
        reasons.append("cutover receipt contract is missing or unknown; a Verified phase and matching bytes are not eligibility")
    if receipt.get("cutoverEligible") is not True:
        reasons.append("cutoverEligible is not true")
    if receipt.get("pass") != "final-quiesced":
        reasons.append("pass is not the quiesced final pass")
    if receipt.get("consistency") != "quiesced-final":
        reasons.append("consistency is not quiesced-final")
    if receipt.get("quiesced") is not True or receipt.get("writersStopped") is not True:
        reasons.append("receipt is not bound to a quiesced final pass")
    if receipt.get("runId") != binding.get("runId") or receipt.get("generation") != binding.get("generation"):
        reasons.append("receipt is not bound to this run and journal generation")
    if receipt.get("namespace") != binding.get("namespace"):
        reasons.append("receipt namespace does not match")
    for side in ("source", "destination"):
        got = receipt.get(side) if isinstance(receipt.get(side), dict) else {}
        want = binding.get(side) or {}
        if got.get("claimUid") != want.get("claimUid") or got.get("pvUid") != want.get("pvUid"):
            reasons.append(f"receipt {side} PVC UID or PV UID does not match the current objects")
    fidelity = receipt.get("fidelity") if isinstance(receipt.get("fidelity"), dict) else {}
    metadata = fidelity.get("metadata") if isinstance(fidelity.get("metadata"), dict) else None
    mode = receipt.get("volumeMode")
    if fidelity.get("qualified") is not True:
        reasons.append("fidelity is missing or not qualified")
    if mode == "Filesystem":
        if fidelity.get("profile") != "posix" or metadata is None or any(metadata.get(key) in {None, ""} for key in FILESYSTEM_METADATA):
            reasons.append("filesystem receipt is missing required metadata fields")
    elif mode == "Block":
        capacity = binding.get("blockCapacities")
        geometry = "zero-tail" if capacity else "equal"
        if capacity and (not metadata or metadata.get("zeroTailBytes") != capacity["target"] - capacity["source"]
                         or binding.get("bytes") != capacity["source"]):
            reasons.append("block receipt does not verify the complete target tail")
        if fidelity.get("profile") != "block" or metadata is None or metadata.get("geometry") != geometry or metadata.get("fullDeviceDigest") is not True:
            reasons.append("block receipt is missing required metadata fields")
    else:
        reasons.append("receipt volumeMode is missing or unknown")
    digest = receipt.get("sha256")
    if not isinstance(digest, str) or len(digest) != 64:
        reasons.append("receipt digest is missing")
    if mode == "Block" and receipt.get("bytes") != binding.get("bytes"):
        reasons.append("block receipt bytes do not match the source size")
    return reasons


def access_reasons(pvc, *, frozen_nfs=False, unix_shared=False):
    reasons = []
    spec = pvc.get("spec") or {}
    modes = spec.get("accessModes") or []
    if modes != ["ReadWriteOnce"] and not ((frozen_nfs or unix_shared) and modes == ["ReadWriteMany"]) and not (
            modes == ["ReadWriteOncePod"] and not frozen_nfs and spec.get("volumeMode", "Filesystem") == "Filesystem"):
        reasons.append(
            f"{_meta(pvc).get('name')} accessModes {modes} are refused. "
            "ReadWriteMany writers need not be Pods, and Kubernetes has no fencing primitive"
        )
    for field in UNSUPPORTED_CLAIM_FIELDS:
        if spec.get(field):
            reasons.append(f"{_meta(pvc).get('name')} spec.{field} is not supported")
    if _meta(pvc).get("ownerReferences"):
        reasons.append(f"{_meta(pvc).get('name')} has an owner; refusing the ownership conflict")
    from .inventory import replacement_risk
    risk = replacement_risk(_meta(pvc))
    if risk:
        reasons.append(f"{_meta(pvc).get('name')} · {risk}")
    if (_meta(pvc).get("annotations") or {}).get(OPT_IN) != OPT_IN_VALUE:
        reasons.append(f"{_meta(pvc).get('name')} is missing {OPT_IN}=opt-in")
    if not ((spec.get("resources") or {}).get("requests") or {}).get("storage"):
        reasons.append(f"{_meta(pvc).get('name')} has no storage request")
    return reasons


def warm_access_plan(source, destination, *, snapshot_supported, consumers, source_capacity, dest_capacity, final_source_capacity, final_dest_capacity):
    """Plan a warm copy from access mode and bound capacity. This does not mount a volume."""
    reasons = []
    mode = ((source or {}).get("accessModes") or [None])[0]
    in_use = bool(consumers)
    nodes = {item.get("node") for item in consumers or [] if item.get("node")}
    if mode == "ReadWriteOncePod":
        route = "snapshot-clone" if snapshot_supported else "downtime"
        if not snapshot_supported:
            reasons.append("RWOP requires exclusive access; snapshot/clone is not supported; downtime is required")
    elif mode == "ReadWriteOnce":
        if not in_use:
            route = "direct"
        elif len(nodes) == 1:
            route = "same-node"
        elif snapshot_supported:
            route = "snapshot-clone"
        else:
            route = "downtime"
            reasons.append("RWO consumers are not on one node and snapshot/clone is not supported; downtime is required")
    else:
        route = "refused"
        reasons.append(f"access mode {mode} is not a planned warm path")
    if source_capacity != dest_capacity:
        reasons.append("bound capacities differ before copy")
    if final_source_capacity != source_capacity or final_dest_capacity != dest_capacity:
        reasons.append("bound capacity changed before the final pass")
    return {"route": route, "reasons": reasons}


def _apply_target_root(src, dst, profile):
    """A dedicated owner worker may initialize an empty, root-owned staging mount."""
    desired, current = capture(src, profile), capture(dst, profile)
    if desired == current:
        return
    if (_posix_acls(current) and _posix_acls(current) != _posix_acls(desired)):
        raise ValueError("Destination root has a different pre-existing ACL")
    if current[:2] != (0,0) and current[:3] != desired[:3]:
        raise ValueError("Destination root has existing ownership that differs from the source")
    if any(_application_attrs(desired).get(k) != v for k,v in _application_attrs(current).items()):
        raise ValueError("Destination root has different application attributes")
    apply_security(dst, profile, desired)
    if capture(dst, profile) != desired:
        raise ValueError("Destination root metadata did not survive readback")
    os.fsync(dst)


def _prepare_ext4_target(source, target, mountinfo):
    """Remove only the empty recovery directory of a freshly formatted ext4 target."""
    if (os.getenv("K8ATOR_FILE_OWNER_WORKER") != "1" or target != Path("/dst")
            or not any(len(parts)>5 and parts[3:5]==["/", "/dst"] and " - ext4 " in line
                       for line in mountinfo.splitlines() for parts in [line.split()])):
        return
    try:
        os.lstat(source / "lost+found")
        return  # An application entry must always take part in copy and verification.
    except FileNotFoundError:
        pass
    root = os.open(target, os.O_RDONLY | os.O_DIRECTORY | _nofollow())
    try:
        if os.listdir(root) != ["lost+found"]:
            return
        folder = os.open("lost+found", os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=root)
        try:
            from . import worker_labels
            attrs = set(os.listxattr(folder))
            if worker_labels.check_inode(folder, attrs) is not None:
                attrs.remove(worker_labels.LABEL)
            base, info = os.fstat(root), os.fstat(folder)
            if (base.st_ino != 2 or info.st_dev != base.st_dev or info.st_ino != 11
                    or info.st_uid or info.st_gid or stat.S_IMODE(info.st_mode) != 0o700
                    or info.st_nlink != 2 or attrs or os.listdir(folder)):
                raise ValueError("Destination lost+found is not an empty ext4 recovery directory")
            if os.lstat("lost+found",dir_fd=root).st_ino != info.st_ino:
                raise ValueError("Destination recovery directory changed")
            os.rmdir("lost+found", dir_fd=root)
            os.fsync(root)
        finally:
            os.close(folder)
    finally:
        os.close(root)


def copy_tree(source, destination, profile, mountinfo_text=None, *, live_seed=False, _proof=None):
    """Copy a real tree onto a target mount. Refuse unqualified metadata before writing.

    The real mount table is read unless a test passes a reconstructed one. An empty
    string does not skip the check; it means no mount record was available.
    Verification is a streamed manifest digest, not an in-memory listing.
    """
    source_path, dest_path = Path(source), Path(destination)
    if mountinfo_text is None:
        try:
            mountinfo_text = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
        except OSError:
            mountinfo_text = ""
    identity_problems = mount_identity_problems(source_path, dest_path, mountinfo_text)
    if identity_problems:
        raise ValueError("; ".join(identity_problems))
    check_profile(profile, source_path, dest_path)
    unexpected = _unexpected_destination_names(dest_path)
    if unexpected:
        raise ValueError("destination is not an empty target volume: " + ", ".join(unexpected))
    # Inspect both mounted roots before creating any destination entry.
    for root in (source_path, dest_path):
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | _nofollow())
        try:
            capture(fd, profile)
        finally:
            os.close(fd)
    if profile == "posix":
        _prepare_ext4_target(source_path, dest_path, mountinfo_text)
    # Only an online seed may bridge two source versions. The digest of the
    # earlier read is independent of the target. Never infer drift from a
    # changed timestamp alone, or accept a mixture of two observed trees.
    movement = _LiveSeedMovement(_proof) if live_seed else None
    baseline = movement.measure(source_path) if movement else None
    _copy_directory(source_path, dest_path, profile, batch=_can_batch_sync(dest_path, profile, mountinfo_text),
                    movement=movement)
    if profile == "posix" and os.getenv("K8ATOR_FILE_OWNER_WORKER") == "1" and dest_path == Path("/dst"):
        src_fd = os.open(source_path, os.O_RDONLY | os.O_DIRECTORY | _nofollow())
        try:
            dst_fd = os.open(dest_path, os.O_RDONLY | os.O_DIRECTORY | _nofollow())
            try:
                _apply_target_root(src_fd, dst_fd, profile)
            finally:
                os.close(dst_fd)
        finally:
            os.close(src_fd)
    source_digest = movement.measure(source_path, after_copy=True) if movement else manifest_summary(source_path)["sha256"]
    summary = manifest_summary(dest_path)
    if movement and movement.used:
        # The interruption consumes the one live movement allowance.
        # A failure in the first post-copy source scan is special: the
        # earlier whole tree may already have been copied intact.
        if _proof and _proof.settled:
            movement.check_root(source_path)
            _proof.require(source_path)
            movement.check_root(source_path)
        elif movement.measure(source_path) != source_digest:
            raise ValueError("source kept changing during online seed verification")
    if source_digest != summary["sha256"]:
        if not movement or baseline != summary["sha256"] or (movement.used and not (_proof and _proof.settled)):
            # Distinguish the two failed proofs without logging paths or digests.
            reason = "earlier manifest mismatch" if baseline != summary["sha256"] else "prior movement"
            raise ValueError(f"target readback does not match the copied tree ({reason})")
        summary["sourceAdvanced"] = True
    flush_copy_progress()
    return {"mode":"Filesystem", **summary}


def _skip_empty_lost_found(dir_fd, name):
    """A lost+found name is not reserved. Unreadable evidence still fails closed."""
    if name == "lost+found":
        lost_found_disposition(dir_fd)
    return False


def _unexpected_destination_names(dest_path):
    """Stream the target. Do not sort it, and do not ignore an application lost+found."""
    found = []
    with os.scandir(dest_path) as entries:
        for entry in entries:
            if entry.name == "lost+found" and entry.is_dir(follow_symlinks=False):
                fd = os.open(entry.path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    with os.scandir(fd) as children:
                        if next(children, None) is None:
                            continue
                finally:
                    os.close(fd)
            found.append(entry.name)
            if len(found) == 5:
                break
    return found


class _PathFrontier:
    """Directory worklist. Width spills to scratch; one chain is reopened from the root."""

    def __init__(self, scratch, limit=64):
        self.scratch = scratch
        self.limit = limit
        self.memory = []
        self.disk = []

    def push(self, relative):
        self.memory.append(relative)
        if len(self.memory) <= self.limit:
            return
        blob = bytearray()
        for item in self.memory:
            raw = os.fsencode(item)
            blob += struct.pack(">I", len(raw)) + raw
        self.disk.append(self.scratch.write_bytes(bytes(blob)))
        self.memory.clear()

    def pop(self):
        if self.memory:
            return self.memory.pop()
        if not self.disk:
            return None
        path = self.disk.pop()
        with open(path, "rb") as handle:
            view = memoryview(handle.read())
        self.scratch.drop(path)
        offset = 0
        loaded = []
        while offset < len(view):
            (nlen,) = struct.unpack_from(">I", view, offset)
            offset += 4
            loaded.append(os.fsdecode(bytes(view[offset:offset + nlen])))
            offset += nlen
        self.memory.extend(loaded)
        return self.memory.pop()


# A path can sit in the worklist after its parent descriptor closes. Resolve each component
# from the trusted root again so a newly substituted link cannot redirect the walk.
def _open_relative(root_fd, relative):
    fd = os.dup(root_fd)
    if relative == "":
        return fd
    try:
        for part in relative.split("/"):
            if part in {"", ".", ".."}:
                raise ValueError("Invalid manifest path component")
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except Exception:
        os.close(fd)
        raise



_file_workers = ContextVar("file_workers", default=8)


class _CopyProgress:
    """Serialize counters and the rate-limited stream shared by this helper."""
    def __init__(self):
        self.lock = threading.Lock()
        self.copied = 0
        self.guard = nvme_transfer.CURRENT.get()

    def report(self, phase, amount=0):
        with self.lock:
            self.copied += amount
            if self.guard:
                self.guard.checkpoint(self.copied)
            emit_copy_progress(self.copied, phase=phase)


def _can_batch_sync(destination, profile, mountinfo):
    # Only flush a full, dedicated worker filesystem. Linux 5.8 introduced
    # reporting of writeback failures through the open syncfs descriptor.
    if profile != "posix" or destination != Path("/dst") or not hasattr(os, "uname"):
        return False
    kernel = os.uname()
    version = re.match(r"(\d+)\.(\d+)", kernel.release)
    if kernel.sysname != "Linux" or not version or tuple(map(int, version.groups())) < (5, 8):
        return False
    matches = [line for line in mountinfo.splitlines() if line.split()[4:5] == ["/dst"]]
    if len(matches) != 1 or matches[0].split()[3] != "/":
        return False
    return matches[0].partition(" - ")[2].split()[:1] in (["ext4"], ["xfs"])


class _LiveSeedMovement:
    """One allowance per live tree, shared by the scanner and copy threads."""

    def __init__(self, proof=None):
        self.lock = threading.Lock()
        self.used = False
        self.identity = None
        self.proof = proof

    def check_root(self, root):
        info = os.stat(root, follow_symlinks=False)
        identity = (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)
        if not stat.S_ISDIR(info.st_mode) or self.identity not in (None, identity):
            raise ValueError("source root changed during online enumeration")
        self.identity = identity

    def measure(self, root, *, after_copy=False):
        # Only this caller knows the tree is the live source. Discard every
        # partial range and restart at the root, never from a saved cursor.
        self.check_root(root)
        try:
            digest = manifest_summary(root)["sha256"]
        except ScanMovement as failure:
            with self.lock:
                self.consume(failure)
            self.check_root(root)
            if after_copy and self.proof:
                digest = self.proof.pin(root)
            else:
                digest = manifest_summary(root)["sha256"]
        self.check_root(root)
        return digest

    def consume(self, failure):
        # Called under the same lock by the reader and all copy threads.
        if self.used:
            raise ValueError("source changed repeatedly during online enumeration") from failure
        self.used = True

    def confirm_missing(self, parent, name, relative, failure):
        # Only a missing source name at lookup is eligible. Destination
        # errors, failed reads, staging damage and lost+found are never
        # treated as churn. Do not depend on application naming patterns.
        if failure.errno != errno.ENOENT or name == "lost+found":
            raise failure
        with self.lock:
            self.consume(failure)
            try:
                os.stat(name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError as check:
                if check.errno != errno.ENOENT:
                    raise
                return
            raise ValueError("a vanished source name reappeared during online enumeration") from failure


def _copy_directory(source, destination, profile, prefix="", manifest=None, *, batch=False, movement=None):
    del prefix, manifest
    with contextlib.ExitStack() as stack:
        def root(path):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | _nofollow())
            stack.callback(os.close, fd)
            return fd

        source_fd, dest_fd = root(source), root(destination)
        scratch = stack.enter_context(Scratch(scratch_limit(32 * 1024 * 1024)))
        ordered = stack.enter_context(io_pool(_file_workers.get()))
        frontier = _PathFrontier(scratch)
        frontier.push("")
        progress = _CopyProgress()
        pending = count = 0
        if batch:
            from .tree_index import flush_volume

        def completed(size):
            # Called in scan order only by the owner, never by a pool thread.
            nonlocal pending, count
            if batch and size < 1024 * 1024:
                pending += size
                count += 1
                if pending >= 32 * 1024**2 or count >= 512:
                    flush_volume(dest_fd)
                    progress.report("fsync")
                    pending = count = 0

        while (relative := frontier.pop()) is not None:
            src = _open_relative(source_fd, relative)
            try:
                dst = _open_relative(dest_fd, relative)
                try:
                    _copy_children(src, dst, relative, profile, frontier, progress, ordered, batch, completed, movement)
                    if movement and movement.proof:
                        movement.proof.record(relative, dst, capture(src, profile))
                finally:
                    os.close(dst)
            finally:
                os.close(src)

        if count:
            flush_volume(dest_fd)
            progress.report("fsync")


def _copy_children(src, dst, relative, profile, frontier, progress, ordered, batch, completed, movement=None):
    device = os.fstat(src).st_dev
    progress.report("traverse")

    def files(scanned):
        for entry in scanned:
            name = entry.name
            if name in {".", ".."} or (not relative and _skip_empty_lost_found(src, name)):
                continue
            path = f"{relative}/{name}" if relative else name
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError as failure:
                if movement is None or entry.is_symlink() or entry.is_dir(follow_symlinks=False):
                    raise
                movement.confirm_missing(src, name, path, failure)
                continue
            if stat.S_ISDIR(info.st_mode):
                _copy_one(src, dst, name, path, device, profile, frontier, progress)
            else:
                yield name, path, info.st_size

    def write(item):
        # No worker ever touches the owner's directory frontier.
        name, path, _ = item
        return _copy_one(src, dst, name, path, device, profile, None, progress, batch=batch, movement=movement)

    with os.scandir(f"/proc/self/fd/{src}") as scanned:
        for size in ordered(write, files(scanned), limit=lambda item: 4 if item[2] >= 1048576 else 8):
            if size is not None:
                completed(size)

def _copy_new_contents(source, target, advance=None):
    """Copy into a newly created regular file; holes stay holes on extent-aware filesystems."""
    before = os.fstat(source)
    target_info = os.fstat(target)
    if not stat.S_ISREG(before.st_mode) or not stat.S_ISREG(target_info.st_mode) or target_info.st_size:
        raise ValueError("Expected a regular source and an empty new target")
    size = before.st_size
    offset = 0
    extents = True
    offload = hasattr(os, "copy_file_range")
    fallback = {errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP, errno.EXDEV}
    while offset < size:
        start, end = offset, size
        if extents:
            try:
                start = os.lseek(source, offset, os.SEEK_DATA)
                end = min(size, os.lseek(source, start, os.SEEK_HOLE))
            except OSError as error:
                if error.errno == errno.ENXIO:
                    start = end = size
                elif error.errno in fallback:
                    extents = False
                    start, end = offset, size
                else:
                    raise
        if not offset <= start <= end <= size or start == end < size:
            raise OSError("Invalid source extent during file copy")
        if advance and start > offset:
            advance(start - offset)
        offset = start
        while offset < end:
            length = min(4 * 1024 * 1024, end - offset)
            if offload:
                try:
                    copied = os.copy_file_range(source, target, length, offset, offset)
                except OSError as error:
                    if error.errno not in fallback:
                        raise
                    offload = False
                    continue
                if copied == 0:
                    offload = False
                    continue
            else:
                block = os.pread(source, length, offset)
                if not block:
                    raise OSError("Source ended during file copy")
                copied = os.pwrite(target, block, offset)
                if copied != len(block):
                    raise OSError("Short destination write")
            offset += copied
            if advance:
                advance(copied)
    os.ftruncate(target, size)
    after = os.fstat(source)
    if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (size, before.st_mtime_ns, before.st_ctime_ns):
        raise ValueError("Source changed during file copy")
    return size


# Keep per-entry handling separate from traversal. Following a link while classifying it
# would copy its referent and could leave the selected tree.
def _open_source_child(src, name, child_relative):
    try:
        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=src)
        is_dir = True
    except NotADirectoryError:
        try:
            child = os.open(name, os.O_RDONLY | os.O_NONBLOCK | _nofollow(), dir_fd=src)
        except OSError as error:
            if error.errno in {errno.ELOOP, errno.ENOTDIR}:
                raise ValueError(f"{child_relative} is a symlink; refusing") from error
            raise
        is_dir = False
    except OSError as error:
        if error.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise ValueError(f"{child_relative} is a symlink; refusing") from error
        raise
    return child, is_dir


def _copy_one(src, dst, name, child_relative, parent_dev, profile, frontier, progress, *, batch=False, movement=None):
    try:
        child, is_dir = _open_source_child(src, name, child_relative)
    except FileNotFoundError as failure:
        if movement is None or frontier is not None:
            raise
        movement.confirm_missing(src, name, child_relative, failure)
        return None
    try:
        info = os.fstat(child)
        if not stat.S_ISDIR(info.st_mode) and not stat.S_ISREG(info.st_mode):
            raise ValueError(f"{child_relative} is not a regular file or directory; refusing")
        if is_dir != stat.S_ISDIR(info.st_mode) or is_dir != (frontier is not None):
            raise ValueError(f"{child_relative} changed kind during traversal")
        if info.st_dev != parent_dev:
            raise ValueError(f"{child_relative} is a nested mount; refusing")
        snapshot = capture(child, profile)
        if is_dir:
            try:
                os.mkdir(name, stat.S_IMODE(info.st_mode), dir_fd=dst)
            except FileExistsError:
                probe = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=dst)
                os.close(probe)
            copied = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=dst)
            try:
                apply_security(copied, profile, snapshot)
            finally:
                os.close(copied)
            frontier.push(child_relative)
            return
        copied = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow(), stat.S_IMODE(info.st_mode), dir_fd=dst)
        try:
            def advance(length):
                progress.report("copy", length)
            size = _copy_new_contents(child, copied, advance)
            apply_security(copied, profile, snapshot)
            if not batch or size >= 1024 * 1024:
                os.fsync(copied)
                progress.report("fsync")
            if movement and movement.proof:
                movement.proof.record(child_relative, copied, snapshot)
            return size
        finally:
            os.close(copied)
    finally:
        os.close(child)

def _record_fds(root_fd, prefix, manifest, skip_root=()):
    for name in os.listdir(root_fd):
        if prefix == "" and (name in skip_root or _skip_empty_lost_found(root_fd, name)):
            continue
        relative = name if not prefix else f"{prefix}/{name}"
        try:
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | _nofollow(), dir_fd=root_fd)
            is_dir = True
        except NotADirectoryError:
            child = os.open(name, os.O_RDONLY | _nofollow(), dir_fd=root_fd)
            is_dir = False
        try:
            info = os.fstat(child)
            if is_dir:
                manifest.append(f"d\t{relative}\t{stat.S_IMODE(info.st_mode):o}\t{info.st_uid}\t{info.st_gid}")
                _record_fds(child, relative, manifest, skip_root)
            else:
                digest = hashlib.sha256()
                while block := os.read(child, 1024 * 1024):
                    digest.update(block)
                manifest.append(f"f\t{relative}\t{info.st_size}\t{digest.hexdigest()}\t{stat.S_IMODE(info.st_mode):o}\t{info.st_uid}\t{info.st_gid}")
        finally:
            os.close(child)


def _require_current_size(plan):
    if len(plan["members"]) > MAX_SOURCE_CLAIMS:
        raise CutoverError(["An oversized saved plan permits only cancellation, rollback or restore"])


def _recovery_journal(plan, current):
    record = journal_codec.decode(current["data"]["journal"])
    if len(plan["members"]) > MAX_SOURCE_CLAIMS:
        # Older offline plans could exceed the dashboard limit. Never let
        # recovery create a run or attach an unrelated plan to its journal.
        by_source = {m["sourceClaim"]: m for m in plan["members"]}
        rows = record.get("members")
        mismatch = "Saved journal does not match the original oversized plan"
        if (not _meta(current).get("uid") or type(record.get("generation")) is not int
                or any(record.get(key) != plan[key] for key in ("contract", "namespace", "runId", "fidelity"))
                or not isinstance(rows, dict) or rows.keys() != by_source.keys()):
            raise CutoverError([mismatch])
        for name, row in rows.items():
            planned = by_source[name]
            if not isinstance(row, dict) or any(row.get(key) != planned[key]
                    for key in ("sourceClaim", "destinationClaim", "targetStorageClass")):
                raise CutoverError([mismatch])
            for side in ("source", "destination"):
                pins = (planned.get("expected") or {}).get(side, {})
                for suffix, pin in (("Pv", planned.get(side + "Pv")), ("Uid", pins.get("claimUid")),
                                    ("PvUid", pins.get("pvUid"))):
                    if pin and side + suffix in row and row[side + suffix] != pin:
                        raise CutoverError([mismatch])
    return record


# Journal entries follow the application-facing name through deletion and recreation. The
# UIDs distinguish the two incarnations of that name during recovery.
def blank_journal(plan, writer_uid):
    members = {}
    for member in plan["members"]:
        members[member["sourceClaim"]] = {
            "sourceClaim": member["sourceClaim"],
            "destinationClaim": member["destinationClaim"],
            "targetStorageClass": member["targetStorageClass"],
            "step": "pending",
            "written": False,
        }
    return {
        "contract": CONTRACT,
        "namespace": plan["namespace"],
        "runId": plan["runId"],
        "fidelity": plan["fidelity"],
        "quiesce": plan["quiesce"],
        "writerPodUid": writer_uid,
        **{key: True for key in ("runFileAccess", "runDeviceAccess", "runVolumeInventory") if plan.get(key)},
        **({"namespaceUid": plan["namespaceUid"]} if any(plan.get(key) for key in
            ("runFileAccess", "runDeviceAccess", "runVolumeInventory")) else {}),
        **({"linkAware": True} if plan.get("linkAware") else {}),
        **{k: plan[k] for k in ("unixNfs", "unixModeOnly", "unixPosixAcl", "nativeNfs4Acl") if k in plan},
        **({"scheduleKind": "final" if plan["warm"] else "offline"}
           if plan.get("warm") or plan.get("notBefore") else {}),
        "fencing": "none",
        "destinationWritten": False,
        "reopenAuthorized": False,
        "phase": "adopted",
        "generation": None,
        "scale": {},
        "members": members,
    }


def helper_command(member, plan, binding=None, *, startup_recovery=None, raw_recovery=None):
    mode = member.get("volumeMode") or "Filesystem"
    command = ["python", "-m", "k8ator.group_cutover", "copy", "--member", member["sourceClaim"], "--mode", mode, "--pass", member.get("copyPass", "final-quiesced")]
    if binding:
        command.extend([
            "--run-id", str(binding["runId"]), "--generation", str(binding["generation"]), "--namespace", str(binding["namespace"]),
            "--source-uid", binding["source"]["claimUid"], "--source-pv-uid", binding["source"]["pvUid"],
            "--destination-uid", binding["destination"]["claimUid"], "--destination-pv-uid", binding["destination"]["pvUid"],
        ])
        if binding.get("clusterUid") and binding.get("namespaceUid"):
            command.extend(["--cluster-uid", str(binding["clusterUid"]), "--namespace-uid", str(binding["namespaceUid"])])
    if mode == "Filesystem":
        command.extend(["--source", "/src", "--destination", "/dst", "--profile", plan["fidelity"]])
        if startup_recovery is None:
            startup_recovery = os.getenv("K8ATOR_FILE_STARTUP_RECOVERY") == "1"
        if plan["fidelity"] == "posix" and startup_recovery is True:
            command.append("--await-mount")
        if plan.get("fileOwners") is True:
            command.append("--file-owners")
        if plan.get("unixNfs"):
            command.extend(["--unix-nfs", plan["unixNfs"]])
            if plan.get("unixPosixAcl"):
                command.append("--unix-posix-acl")
            if plan.get("nativeNfs4Acl"):
                command.append("--native-nfs4-acl")
        if plan.get("linkAware"):
            command.append("--link-aware")
        elif plan.get("parallelCopies", 1) not in (1, "auto"):
            command.extend(["--file-workers", str(max(1, 8 // plan["parallelCopies"]))])
        if not plan.get("warm"):
            command.append("--single-phase")
        if worker_loss.file_copy(plan, member) and member.get("helperToken"):
            if (worker_loss.staged_copy(plan) or worker_loss.network_stage(plan)
                    or (startup_recovery is True and worker_loss.single_stage(plan, member))):
                command.append("--durable-stage")
            if member.get("stageRetry"):
                retry = member["stageRetry"]
                command.extend(["--recover-files", retry["attempt"], "--stage-proof", retry["proof"]])
            elif member.get("workerFailover"):
                command.extend(["--recover-files", member["workerFailover"]["fileAttempt"]])
            else:
                command.extend(["--file-attempt", worker_loss.attempt_id(member)])
        if plan.get("stateClaim"):
            command.extend(["--state", "/run-state/owned/" + member["sourceClaim"]])
            if (member.get("preparedStateUid") and plan.get("warm") and startup_recovery is True
                    and member.get("copyPass") == "final-quiesced" and plan["fidelity"] == "posix"
                    and not plan.get("fileOwners") and not plan.get("unixNfs") and not plan.get("cloneSeed")):
                command.append("--require-prepared-state")
    else:
        command.extend(["--source", "/dev/source", "--destination", "/dev/dest", "--bytes", str(member["bytes"])])
        if raw_recovery is None:
            raw_recovery = os.getenv("K8ATOR_RAW_COPY_GATE") == "1"
        if raw_recovery:
            command.append("--detect-missing")
        request = member.get("copyRecovery") or {}
        if (raw_recovery and not request and plan.get("warm") is False and not plan.get("copyNode")
                and member.get("blockNode") and member.get("helperToken") and not member.get("workerFailover")
                and all(member.get(k + "Classification") in ("dynamic-csi", "manual-csi")
                        for k in ("source", "destination"))):
            command.extend(["--block-attempt", worker_loss.attempt_id(member)])
        if "restart" in request:
            if not raw_recovery or request.get("waiting") is not False or not request["restart"]:
                raise CutoverError(["Interrupted write has no approved recovery"])
            command.extend(["--restart-prefix", json.dumps(request["restart"], sort_keys=True, separators=(",", ":"))])
        if member.get("blockGeometry") == "zero-tail":
            command.extend(["--zero-tail-to", str(member["blockCapacities"]["target"])])
    return command


def source_worker(pods, claim):
    """Return the one assigned source node, or None if the claim is idle."""
    nodes = {(pod.get("spec") or {}).get("nodeName") for pod in pods
             if (pod.get("status") or {}).get("phase") not in {"Succeeded", "Failed"}
             and any((v.get("persistentVolumeClaim") or {}).get("claimName") == claim
                     for v in (pod.get("spec") or {}).get("volumes") or [])}
    if len(nodes) > 1 or not all(nodes):
        raise CutoverError([f"Source Pods for {claim} do not have a single assigned node. Wait for scheduling to settle."])
    return next(iter(nodes), None)


def place_block_pairs(engine, objects):
    """Capture the live source before scale-down. Never re-pin an in-flight or fenced copy."""
    if engine.plan.get("copyNode") or not any(m.get("volumeMode") == "Block" for m in engine.plan["members"]):
        return
    issued = engine.helper_uids()
    pods = [obj for obj in objects if obj.get("kind") == "Pod" and _meta(obj).get("uid") not in issued]
    members = engine.journal["members"]
    probe = os.environ.get("K8ATOR_BLOCK_PROBE_NODE") if len(members) == 1 else None
    changed = False
    for claim, row in members.items():
        if (row.get("volumeMode") != "Block" or row.get("step") not in ("pending", "identified")
                or row.get("workerFailover") or row.get("helperUid")):
            continue
        node = source_worker(pods, claim) or row.get("blockNode") or probe
        if node and node != row.get("blockNode"):
            row["blockNode"] = node
            changed = True
    if changed:
        engine.journal = engine.save_journal(engine.journal)


def same_node_affinity(node):
    """Leave scheduling and volume topology checks to Kubernetes."""
    return {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
        {"matchFields": [{"key": "metadata.name", "operator": "In", "values": [node]}]}
    ]}}}


def helper_pod(namespace, run_id, member, plan, token, *, startup_recovery=None, raw_recovery=None):
    name = helper_pod_name(namespace, run_id, member["sourceClaim"])
    mode = member.get("volumeMode") or "Filesystem"
    security = {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}}
    container = {
        "name": "copy",
        "image": plan["image"],
        "imagePullPolicy": "IfNotPresent",
        "command": helper_command(member, plan, member.get("receiptBinding"), startup_recovery=startup_recovery,
                                  raw_recovery=raw_recovery),
        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}},
    }
    mounted_source = (clone_seed.name_for(plan, member["sourceClaim"])
                      if clone_seed.active(plan, member) else member["sourceClaim"])
    volumes = [
        {"name": "source", "persistentVolumeClaim": {"claimName": mounted_source, "readOnly": True}},
        {"name": "destination", "persistentVolumeClaim": {"claimName": member["destinationClaim"]}},
    ]
    init_containers = []
    if mode == "Filesystem":
        if plan.get("fileOwners") is True:
            from .fidelity import file_access
            container["securityContext"] = file_access(writing=True)
        container["volumeMounts"] = [
            {"name": "source", "mountPath": "/src", "readOnly": True},
            {"name": "destination", "mountPath": "/dst"},
        ]
        reuse = "--require-prepared-state" in container["command"]
        if plan.get("linkAware") or reuse:
            # Never let imports or temporary-file probes use a prepared
            # member directory before the lease and identity checks.
            container["volumeMounts"].append({"name":"index","mountPath":"/tmp"})
            volumes.append({"name":"index","emptyDir":{"sizeLimit":"16Gi"}})
        if plan.get("stateClaim"):
            scratch = "/tmp" if reuse or plan.get("linkAware") else "/run-state/owned/" + member["sourceClaim"]
            container["env"] = [{"name": "TMPDIR", "value": scratch}]
            if "scanScratchBytes" in plan:
                container["env"].append({"name":"K8ATOR_SCAN_SCRATCH_BYTES", "value":str(plan["scanScratchBytes"])})
            container["volumeMounts"].append({"name": "run-state", "mountPath": "/run-state"})
            volumes.append({"name": "run-state", "persistentVolumeClaim": {"claimName": plan["stateClaim"]}})
            init_containers.append({
                "name": "state-access",
                "image": plan["image"],
                "imagePullPolicy": "IfNotPresent",
                "command": ["python", "-m", "k8ator.group_cutover", "prepare-state", "--state", "/run-state", "--member", member["sourceClaim"]],
                "securityContext": {
                    "runAsUser": 0,
                    "runAsNonRoot": False,
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"], "add": ["CHOWN", "DAC_OVERRIDE", "FOWNER"]},
                },
                "volumeMounts": [{"name": "run-state", "mountPath": "/run-state"}],
            })
            if plan.get("fileOwners") is True:
                init_containers[0]["command"].append("--file-owners")
    else:
        if plan.get("supplementalGroup") is not None:
            security["supplementalGroups"] = [int(plan["supplementalGroup"])]
        container["volumeDevices"] = [
            {"name": "source", "devicePath": "/dev/source"},
            {"name": "destination", "devicePath": "/dev/dest"},
        ]
    spec = {
        "restartPolicy": "Never",
        "automountServiceAccountToken": False,
        "securityContext": security,
        "containers": [container],
        "volumes": volumes,
    }
    if plan.get("automaticRequests"):
        container["resources"] = {"requests": dict(auto_slots.REQUESTS)}
    if mode == "Block" and member.get("blockNode") and not plan.get("copyNode"):
        spec["affinity"] = same_node_affinity(member["blockNode"])
    if plan.get("releasedNode") and not member.get("workerFailover"):
        spec["affinity"] = same_node_affinity(plan["releasedNode"])
    if member.get("copyMounts") and not member.get("workerFailover") and not member.get("stageRetry"):
        spec["affinity"] = same_node_affinity(member["copyMounts"]["node"])
    if member.get("warmNode") and member.get("copyPass") in {"initial", "warm"}:
        spec["affinity"] = same_node_affinity(member["warmNode"])
        if plan.get("warm") and plan.get("unixNfs") and member.get("sharePublication") and mode == "Filesystem":
            # Match the kubelet's CSI publication mode, never the container's
            # write access. mount_policy also checks /src is actually read-only.
            volumes[0]["persistentVolumeClaim"].pop("readOnly")
    if plan.get("copyNode"):
        spec["nodeSelector"] = {"kubernetes.io/hostname": plan["copyNode"]}
    if init_containers and "--require-prepared-state" not in container["command"]:
        spec["initContainers"] = init_containers
    if "--await-mount" in spec["containers"][0]["command"]:
        spec["volumes"].append(block_ready.GATE_VOLUME)
        spec["containers"][0]["volumeMounts"].append(block_ready.GATE_MOUNT)
    if mode == "Filesystem" and plan.get("fileOwners") is True:
        from .worker_policy import configure_files
        configure_files(spec)
        from .run_access import label_policy
        label_policy(spec, plan)
        group = plan.get("restartGroups", {}).get(member["sourceClaim"])
        if group is not None:
            spec["containers"][0].setdefault("env", []).append(
                {"name": "K8ATOR_RESTART_GROUP", "value": str(group)})
    elif mode == "Block":
        if "--detect-missing" in spec["containers"][0]["command"]:
            spec["volumes"].append(block_ready.GATE_VOLUME)
            spec["containers"][0]["volumeMounts"] = [block_ready.GATE_MOUNT]
        from .worker_policy import configure_device
        configure_device(namespace, spec)
    worker_loss.exclude_previous(spec, member)
    return arm({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {RUN_LABEL: run_id, "app.kubernetes.io/name": "k8ator-group-cutover-helper"},
            "annotations": {"k8ator.example/helper-token": token},
        },
        "spec": worker_spec(spec),
    })


# The name only locates a candidate. A helper result can move the group toward destructive
# claim changes, so check which Pod ran and which volumes it could access.
def helper_trust_reasons(pod, requested=None):
    spec = pod.get("spec") or {}
    reasons = []
    containers = spec.get("containers") or []
    requested_inits = (requested or {}).get("spec", {}).get("initContainers") or []
    if [item.get("name") for item in spec.get("initContainers", [])] != [item["name"] for item in requested_inits]:
        reasons.append("helper has unexpected initContainers")
    if spec.get("ephemeralContainers"):
        reasons.append("helper has ephemeralContainers")
    if len(containers) != 1:
        reasons.append(f"helper has {len(containers)} containers; admission may have injected a sidecar")
    for field in ("hostNetwork", "hostPID", "hostIPC", "hostUsers", "shareProcessNamespace"):
        if spec.get(field):
            reasons.append(f"helper sets {field}")
    for volume in spec.get("volumes") or []:
        if (volume in (block_ready.GATE_VOLUME, {"name": "index", "emptyDir": {"sizeLimit": "16Gi"}})
                and volume in (requested or {}).get("spec", {}).get("volumes", [])):
            continue
        if set(volume) - {"name", "persistentVolumeClaim"}:
            reasons.append(f"helper volume {volume.get('name')} is not only a claim")
    for container in containers:
        if container.get("args"):
            reasons.append("helper command args are not trusted")
        security = container.get("securityContext") or {}
        if security.get("privileged") or security.get("allowPrivilegeEscalation") is True:
            reasons.append("helper container is privileged")
        expected = ((requested or {}).get("spec") or {}).get("containers") or [{}]
        required = expected[0].get("securityContext") or {}
        if (security.get("capabilities") or {}).get("add") or (required.get("capabilities") or {}).get("add"):
            from .fidelity import file_access
            approved = file_access(writing=True)
            if (required != approved or security != approved or spec.get("automountServiceAccountToken") is not False
                    or any(container.get(k) != expected[0].get(k) for k in ("command","image","volumeMounts"))
                    or spec.get("volumes") != requested["spec"]["volumes"]):
                reasons.append("helper container adds unapproved capabilities or mounts")
        mounts = container.get("volumeMounts") or []
        devices = container.get("volumeDevices") or []
        if mounts and devices and not (mounts == [block_ready.GATE_MOUNT]
                                       and mounts == expected[0].get("volumeMounts")):
            reasons.append("helper mixes mounts and devices")
    return reasons


def bulk_inventory_enabled(plan):
    return len(plan["members"]) >= 16 and (
        os.environ.get("K8ATOR_BULK_PV_INVENTORY") == "1" or plan.get("runVolumeInventory") is True)


def _raw_wait_plan(plan):
    return (plan.get("confirmOverwriteDestination") is True and not plan.get("warm")
            and not plan.get("copyNode") and any(m.get("volumeMode") == "Block" for m in plan["members"]))


def render_bundle(plan, *, saved=False):
    # Freeze the administrator's policy at submission. Never opt a legacy
    # journal into automatic admission while adopting an existing run.
    if plan.get("parallelCopies", os.getenv("K8ATOR_PARALLEL_COPIES", "auto")) == "auto":
        plan = dict(plan, parallelCopies="auto")
        plan.setdefault("parallelDrivers", sorted(copy_control.allowed_drivers()))
        if os.getenv("K8ATOR_COPY_NODE"):
            plan.setdefault("autoNode", os.environ["K8ATOR_COPY_NODE"])
    pool = copy_pool.pool_id()
    if pool and not saved:
        plan = dict(plan, copyPool=pool)
    plan = normalize_plan(plan, saved=saved)
    # Resolve the scratch claim before computing recovery access or serializing the plan.
    if any(member.get("volumeMode") != "Block" for member in plan["members"]):
        state_claim = plan.get("stateClaim") or hashed_name("k8ator-rst", plan["runId"], "run-state", plan["namespace"], plan["runId"])
        plan["stateClaim"] = state_claim
    namespace = plan["namespace"]
    role = run_object_name(namespace, plan["runId"])
    claims = [name for member in plan["members"] for name in (member["sourceClaim"], member["destinationClaim"])]
    helpers = [helper_pod_name(namespace, plan["runId"], member["sourceClaim"]) for member in plan["members"]]
    readers = [block_ready.pod_name(namespace, plan["runId"], member["sourceClaim"])
               for member in plan["members"] if member.get("volumeMode") == "Block"]
    holders = []
    if copy_mounts.candidate(plan) and os.getenv("K8ATOR_FILE_STARTUP_RECOVERY") in {"1", "auto"}:
        for member in plan["members"]:
            holders.extend(copy_mounts.names(namespace, plan["runId"], member["sourceClaim"]).values())
    journal = journal_config_name(namespace, plan["runId"])
    plan_name = plan_config_name(namespace, plan["runId"])
    scale_names = [item["name"] for item in plan["scale"]]
    rules = [
        {"apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["get", "list", "watch"]},
        {"apiGroups": [""], "resources": ["persistentvolumeclaims"], "resourceNames": claims, "verbs": ["update", "patch", "delete"]},
        {"apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["create"]},
        {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch", "create"]},
        {"apiGroups": [""], "resources": ["pods"], "resourceNames": helpers + readers + holders, "verbs": ["get", "patch", "delete"]},
        {"apiGroups": [""], "resources": ["events"], "verbs": ["list"]},
        {"apiGroups": [""], "resources": ["pods/log"], "resourceNames": helpers, "verbs": ["get"]},
        {"apiGroups": ["apps"], "resources": ["deployments", "replicasets", "statefulsets", "daemonsets"], "verbs": ["get", "list", "watch"]},
        {"apiGroups": ["batch"], "resources": ["jobs", "cronjobs"], "verbs": ["get", "list", "watch"]},
        {"apiGroups": ["autoscaling"], "resources": ["horizontalpodautoscalers"], "verbs": ["get", "list", "watch"]},
        {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [journal, plan_name], "verbs": ["get", "update", "patch"]},
        {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["create"]},
    ]
    if plan.get("applicationHooks"):
        rules.append({"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["patch"],
                      "resourceNames": sorted(ref["name"] for ref in plan["applicationHooks"].values())})
    if plan.get("evictPods"):
        rules.append(dict(apiGroups=[""], resources=["pods/eviction"], verbs=["create"],
                          resourceNames=[ref["name"] for ref in plan["evictPods"]]))
    if scale_names:
        for kind, plural in (("Deployment","deployments"), ("StatefulSet","statefulsets"), ("ReplicaSet","replicasets")):
            targets = [item["name"] for item in plan["scale"] if item["kind"] == kind]
            if targets:
                resources = [plural + "/scale"] if kind == "ReplicaSet" else [plural, plural + "/scale"]
                rules.append({"apiGroups": ["apps"], "resources": resources, "resourceNames": targets, "verbs": ["get", "update", "patch"]})
    pv_names = sorted({name for member in plan["members"] for name in (member.get("sourcePv"), member.get("destinationPv")) if name})
    if pv_names and len(pv_names) == len(plan["members"]) * 2:
        pv_rules = [
            {"apiGroups": [""], "resources": ["persistentvolumes"], "resourceNames": pv_names, "verbs": ["get", "update", "patch"]},
        ]
    else:
        # Plans without captured names keep the previous rule. The admission API refuses this shape.
        pv_rules = [{"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["get", "list", "watch", "update", "patch"]}]
    if plan.get("cloneSeed"):
        if plan.get("snapshotClass"):
            from . import online_snapshot
            group="snapshot.storage.k8s.io"
            rules.extend([dict(apiGroups=[group],resources=["volumesnapshots"],verbs=["create"]),
                          dict(apiGroups=[group],resources=["volumesnapshots"],verbs=["get","delete"],
                               resourceNames=sorted(online_snapshot.name(plan,m,i) for m in plan["members"] for i in range(online_snapshot.SLOTS)))])
            pv_rules.extend([dict(apiGroups=[group],resources=["volumesnapshotclasses"],verbs=["get"],
                                  resourceNames=[plan["snapshotClass"]]),
                             dict(apiGroups=[group],resources=["volumesnapshotcontents"],verbs=["get"]),
                             dict(apiGroups=["storage.k8s.io"],resources=["storageclasses"],verbs=["get"])])
        # Provisioning assigns each new PV a different name. No PV mutation grant for clones.
        pv_rules.append({"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["get"]})
        rules.append({"apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["delete"],
                      "resourceNames": sorted(clone_seed.name_for(plan, m["sourceClaim"]) for m in plan["members"])})
    if plan["fidelity"] == "posix" and plan.get("stateClaim") and not plan.get("snapshotClass"):
        scratch_class = run_state_claim(plan, plan["stateClaim"])["spec"]["storageClassName"]
        if scratch_class:
            pv_rules.append(dict(apiGroups=["storage.k8s.io"], resources=["storageclasses"],
                                 resourceNames=[scratch_class], verbs=["get"]))
    # The final gate re-reads the two namespace identities, node and dynamically
    # allocated scratch PV even if the plan already includes namespace UIDs.
    mount_checks = plan["fidelity"] == "posix" and os.getenv("K8ATOR_FILE_STARTUP_RECOVERY") in {"1", "auto"}
    placement = (not plan.get("warm") or worker_loss.staged_copy(plan) or worker_loss.network_stage(plan)) and not plan.get("copyNode")
    if placement or mount_checks:
        node_read = dict(apiGroups=[""], resources=["nodes"], verbs=["get"])
        if plan.get("copyNode"):
            node_read["resourceNames"] = [plan["copyNode"]]
        pv_rules.append(node_read)
        if not plan.get("cloneSeed") and len(readers) < len(plan["members"]):
            # The run-state PV is provisioned after the per-run role is created.
            # Its name cannot be predicted. Never extend the named mutation rule.
            pv_rules.append({"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["get"]})
    if plan.get("parallelCopies") == "auto":
        rules.append(dict(apiGroups=[""], resources=["resourcequotas"], verbs=["list"]))
        if plan.get("warm") and not (placement or mount_checks):
            pv_rules.append(dict(apiGroups=[""], resources=["nodes"], verbs=["get"]))
        if plan.get("parallelDrivers"):
            pv_rules.append(dict(apiGroups=["storage.k8s.io"], resources=["csinodes"], verbs=["get"]))
    discovery = {"apiGroups": ["storage.k8s.io"], "resources": ["volumeattachments"], "verbs": ["get", "list", "watch"]}
    # Auto admission resolves the write gate after the per-run role is rendered.
    raw_checks = _raw_wait_plan(plan) and os.getenv("K8ATOR_RAW_COPY_GATE") in {"1", "auto"}
    if raw_checks or (plan["fidelity"] == "posix" and (mount_checks or not (plan.get("clusterUid") and plan.get("namespaceUid")))):
        pv_rules.append({"apiGroups": [""], "resources": ["namespaces"], "resourceNames": sorted({"kube-system", namespace}), "verbs": ["get"]})
    account = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": role, "namespace": namespace}}
    role_obj = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": role, "namespace": namespace}, "rules": rules}
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
        "metadata": {"name": role, "namespace": namespace},
        "subjects": [{"kind": "ServiceAccount", "name": role, "namespace": namespace}],
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": role},
    }
    cluster = {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole", "metadata": {"name": role},
        "rules": pv_rules + [discovery],
    }
    cluster_binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": {"name": role},
        "subjects": [{"kind": "ServiceAccount", "name": role, "namespace": namespace}],
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
    }
    plan_map = {
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": plan_name, "namespace": namespace, "labels": {RUN_LABEL: plan["runId"]}},
        "data": {"plan.json": json.dumps(plan, indent=2, sort_keys=True)},
    }
    if any(plan.get(key) for key in ("runFileAccess", "runDeviceAccess", "runVolumeInventory")):
        plan_map["immutable"] = True
    job = {
        "apiVersion": "batch/v1", "kind": "Job",
        "metadata": {"name": role, "namespace": namespace, "labels": {RUN_LABEL: plan["runId"]}},
        "spec": {
            "backoffLimit": 0 if plan.get("evictPods") else 1,
            "parallelism": 1,
            "ttlSecondsAfterFinished": 86400,
            "template": {
                "metadata": {"labels": {RUN_LABEL: plan["runId"]}},
                "spec": worker_spec({
                    "restartPolicy": "Never",
                    "serviceAccountName": role,
                    "automountServiceAccountToken": True,
                    "containers": [{
                        "name": "cutover",
                        "image": plan["image"],
                        "imagePullPolicy": "IfNotPresent",
                        "command": ["python", "-m", "k8ator.group_cutover"],
                        "args": ["execute", "--plan", "/plan/plan.json"],
                        "env": [{"name": "K8ATOR_WRITER_POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}}],
                        "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}, "capabilities": {"drop": ["ALL"]}},
                        "volumeMounts": [{"name": "plan", "mountPath": "/plan", "readOnly": True}],
                    }],
                    "volumes": [{"name": "plan", "configMap": {"name": plan_name}}],
                }, coordinator=True),
            },
        },
    }
    if plan.get("groupSnapshot"):
        group_snapshot.rules(plan, rules, cluster["rules"])
    from .run_access import shared_policy
    shared_policy(job["spec"]["template"]["spec"], plan)
    if plan.get("runVolumeInventory"):
        subject = coordinator_account(plan)
        account["metadata"]["name"] = subject
        for grant in (binding, cluster_binding):
            grant["subjects"][0]["name"] = subject
        job["spec"]["template"]["spec"]["serviceAccountName"] = subject
        # A same-named replacement namespace must never inherit this grant.
        # Namespaces are cluster-scoped, so both RBAC objects can have this
        # owner. Deleting only the run Job does not retire the run credentials.
        for grant in (cluster, cluster_binding):
            grant["metadata"]["ownerReferences"] = [
                dict(apiVersion="v1", kind="Namespace", name=namespace, uid=plan["namespaceUid"])]
    if bulk_inventory_enabled(plan):
        cluster["rules"].append(dict(apiGroups=[""], resources=["persistentvolumes"], verbs=["list"]))
        job["spec"]["template"]["spec"]["containers"][0]["env"].append(dict(name="K8ATOR_BULK_PV_INVENTORY", value="1"))
    rules.extend(ownership.observation_grant(rule) for rule in plan.get("observedOwners", []))
    if plan.get("ownership"):
        rules.extend(ownership.role_rules(plan["ownership"]))
        ownership.pod_access(job["spec"]["template"]["spec"],plan["ownership"])
        plan_map["immutable"] = True
    docs = [account, role_obj, binding, cluster, cluster_binding, plan_map]
    job["metadata"]["annotations"] = {"k8ator.example/plan-sha256": hashlib.sha256(plan_map["data"]["plan.json"].encode()).hexdigest()}
    if any(plan.get(key) for key in ("runFileAccess", "runDeviceAccess", "runVolumeInventory")):
        # Finished Jobs have a TTL. Keep the approval hash on the run's
        # controller-created ClusterRole, beyond the namespace's write scope.
        cluster["metadata"]["annotations"] = dict(job["metadata"]["annotations"])
    docs.append(job)
    return docs


def reservation_run(namespace, run_id):
    return "reserve-" + hashlib.sha256((namespace + "/" + run_id).encode()).hexdigest()[:24]


def reservation_bundle(plan):
    """A reservation job can bind the selected PV. It has no data mounts or deletion rights."""
    namespace = plan["namespace"]
    member, = plan["members"]
    binding_run = reservation_run(namespace, plan["runId"])
    objects = render_bundle(dict(plan, runId=binding_run))
    documents = {obj["kind"]: obj for obj in objects}
    config = documents["ConfigMap"]
    config["immutable"] = True
    config["data"]["plan.json"] = json.dumps(normalize_plan(plan), sort_keys=True, indent=2)
    documents["Role"]["rules"] = [
        {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"], "resourceNames": [config["metadata"]["name"]]},
        {"apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["get"],
         "resourceNames": [member["sourceClaim"], member["destinationClaim"]]},
        {"apiGroups": [""], "resources": ["persistentvolumeclaims"], "verbs": ["create"]},
    ]
    documents["ClusterRole"]["rules"] = [
        {"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["get"], "resourceNames": [member["sourcePv"]]},
        {"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["get", "update"], "resourceNames": [member["destinationPv"]]},
    ]
    job = documents["Job"]
    job["spec"]["template"]["spec"]["containers"][0]["args"] = ["reserve", "--plan", "/plan/plan.json"]
    return objects


def staging_claim(source, member, run_id):
    claim = {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": member["destinationClaim"],
            "namespace": _meta(source)["namespace"],
            "labels": {RUN_LABEL: run_id, "app.kubernetes.io/name": "k8ator-group-staging"},
            "annotations": {OPT_IN: OPT_IN_VALUE, STAGING_MARK: run_id},
        },
        "spec": {
            "accessModes": list(source["spec"]["accessModes"]),
            "resources": {"requests": {"storage": source["spec"]["resources"]["requests"]["storage"]}},
            "storageClassName": claim_storage_class(member),
            "volumeMode": source["spec"].get("volumeMode") or "Filesystem",
        },
    }
    if member["targetStorageClass"]:
        claim["spec"]["storageClassName"] = member["targetStorageClass"]
    else:
        claim["spec"]["storageClassName"] = ""
        claim["spec"]["volumeName"] = member["destinationPv"]
    return claim


def rebuilt_claim(snapshot, destination_pv, namespace, run_id, *, frozen_nfs=False, source_driver=None, unix_shared=False):
    reasons = access_reasons(snapshot, frozen_nfs=frozen_nfs, unix_shared=unix_shared)
    reasons = [reason for reason in reasons if OPT_IN not in reason]
    if reasons:
        raise CutoverError(reasons)
    labels, annotations = portable_metadata(snapshot, (source_driver, *observed_drivers(destination_pv)))
    labels[RUN_LABEL] = run_id
    annotations = without_beta_storage_class(annotations)
    selected = claim_storage_class({}, destination_pv)
    conflict = class_conflict_record(snapshot, selected)
    if conflict.get("visibleConflict"):
        annotations["k8ator.example/storage-class-conflict"] = conflict["visibleConflict"]
    annotations[REBUILD_MARK] = run_id
    annotations[OPT_IN] = OPT_IN_VALUE
    if BETA_STORAGE_CLASS in annotations:
        raise CutoverError(["refusing to publish a beta storage class annotation on the rebuilt claim"])
    return {
        "apiVersion": "v1", "kind": "PersistentVolumeClaim",
        "metadata": {"name": _meta(snapshot)["name"], "namespace": namespace, "labels": labels, "annotations": annotations},
        "spec": {
            "accessModes": list(snapshot["spec"]["accessModes"]),
            "resources": {"requests": {"storage": snapshot["spec"]["resources"]["requests"]["storage"]}},
            "storageClassName": selected,
            "volumeMode": snapshot["spec"].get("volumeMode") or "Filesystem",
            "volumeName": _meta(destination_pv)["name"],
        },
    }


def reservation_decision(pv, staging_uid, rebuilt_uid):
    """Keep a reservation that already names the rebuilt claim. Replace only the staging claim.

    An empty claimRef makes the PV Available to any matching Pending claim. This never clears one.
    """
    if (pv.get("status") or {}).get("phase") == "Available":
        raise CutoverError(["PV is Available; refusing to race the binder"])
    uid = ((pv.get("spec") or {}).get("claimRef") or {}).get("uid")
    if not uid:
        raise CutoverError(["PV claimRef is empty; refusing to make the volume bindable"])
    if uid == rebuilt_uid:
        return "keep"
    if uid == staging_uid:
        return "replace"
    raise CutoverError([f"PV is reserved by {uid}; not replacing it"])


def run_copy_queue(names, limit, copy_steps, sleep, adjust=None, gate=None, *, pace_refill=None, responsive=False, startup_pacer=None):
    """Run bounded helper polls on one journal owner and drain issued work on failure."""
    pending = deque(names)
    active = []
    failure = None
    delays = poll_delays()
    startup_until = 0
    while True:
        polled = len(active)
        started = time.monotonic()
        for steps in active.copy():
            try:
                next(steps)
            except StopIteration:
                active.remove(steps)
                if startup_pacer and not failure:
                    startup_pacer.verified()
            except Exception as error:
                failure = failure or error
                active.remove(steps)
        # Completed helpers still contributed to polling time. Counting only
        # survivors makes a batch of successful exits look like API pressure.
        allowed = min(limit, max(1, adjust(polled, time.monotonic()-started))) if adjust else limit
        survivors = len(active)
        refill_at = time.monotonic() if pace_refill and survivors < polled else None
        while pending and not failure and len(active) < allowed:
            # Issuing one helper can encounter pressure before the next poll.
            if gate and len(active) >= gate():
                break
            if startup_pacer and startup_pacer.defer(len(active)):
                break
            name = pending.popleft()
            steps = copy_steps(name)
            try:
                next(steps)
            except StopIteration:
                continue
            except Exception as error:
                failure = error
                break
            active.append(steps)
            if startup_pacer:
                startup_pacer.launched()
        if not active:
            if failure:
                raise failure
            if not pending:
                return
        delay = next(delays)
        # A busy refill already gave the other helpers time to run. Credit only
        # time spent admitting replacements, never speed up idle polls or drains.
        if (refill_at is not None and len(active) > survivors and delay > 1
                and not failure and pace_refill()):
            if responsive:
                # On an urgent bulk pass a full poll + dispatch often already
                # costs a second. Give that work credit once, on turnover only.
                delay = max(.1, 1 - (time.monotonic() - started))
            else:
                delay = max(1, delay - (time.monotonic() - refill_at))
        # Do not make a new short-lived helper pay the full idle delay
        # at both startup and completion. Bound the faster cadence to the
        # first six seconds after an admission and only while work is queued.
        # An idle grant wait, pressure signal or drain uses ordinary backoff.
        if responsive and active and pending and not failure:
            now = time.monotonic()
            if len(active) > survivors:
                startup_until = now + 6
            if delay > .5 and now < startup_until and pace_refill and pace_refill():
                # At most two polls per second while a new worker may be
                # waiting for a permit. Count API time as part of the period.
                # A slow mount must not maintain the fast cadence indefinitely.
                cadence = .5 if now < startup_until - 3 else 1.1
                delay = min(delay, max(.25, cadence - (now-started)))
            if (startup_pacer and startup_pacer.follow_exit() and delay > .75
                    and pace_refill and pace_refill()):
                # A terminal container may still belong to a Running Pod.
                # Poll once sooner, never release it from this hint.
                delay = .75
        _queue_sleep(sleep, delay)


@timing.measure("queueSleep")
def _queue_sleep(sleep, delay):
    sleep(delay)


# A ready slot can request a journal barrier without handing off any live
# Kubernetes observation. Only the synchronous scheduler consumes this token.
_CreateIntent = namedtuple("_CreateIntent", "name")
# A successful DELETE only queues an observation. This token never proves
# that the original UID left the cluster and never survives coordinator loss.
_ReleaseCheck = namedtuple("_ReleaseCheck", "name role step deadline")


class GroupEngine:
    named_prebinding = True
    frozen_smb = False
    frozen_nfs = False
    split_local_block = False
    split_local_files = False

    @property
    def journal_namespace(self):
        return self.namespace

    def __init__(self, api, plan, writer_uid, sleep=time.sleep, now=time.monotonic, adopt_wait=180, idle_wait=180, pause_wait=3600, *, recovery_only=False):
        self.api = api
        self.plan = normalize_plan(plan, frozen_nfs=self.frozen_nfs, frozen_smb=self.frozen_smb, saved=recovery_only)
        from . import raw_observer
        self.raw_plan_digest = raw_observer.digest(self.plan) if self.plan["fidelity"] == "block" else None
        self.members_by_source = {item["sourceClaim"]: item for item in self.plan["members"]}
        self.namespace = self.plan["namespace"]
        self.writer_uid = writer_uid
        self.sleep = sleep
        self.now = now
        self.pressure = control_pressure.Pressure(now)
        self._running_helpers = set()
        self._publishing_helpers = {}
        self._mount_stages = {}
        self._retiring_helpers = {}
        self.adopt_wait = adopt_wait
        self.idle_wait = idle_wait
        self.pause_wait = pause_wait
        self.generation = None
        self.journal = None
        self.after_locks = None
        self.before_copy = None
        self.halt_after = None
        self.fixture_halt = None
        self.lock_token = lock_token(self.namespace, self.plan["runId"])

    def _recorded_members(self):
        if self.journal:
            return self.journal.get("members") or {}
        try:
            current = self.api.get(f"/api/v1/namespaces/{q(self.journal_namespace)}/configmaps/{q(journal_config_name(self.namespace, self.plan['runId']))}")
        except CutoverError as error:
            if _missing(error):
                return {}
            raise
        raw = ((current or {}).get("data") or {}).get("journal")
        if not raw:
            return {}
        return journal_codec.decode(raw).get("members") or {}

    def _bulk_overlap_allowed(self, *, named=False):
        stats = (self.journal or {}).get("transferStats") or {}
        # Automatic storage placement can choose a single copy on a
        # shared device. Independent control-plane reads still have a pool.
        parallel = self.plan.get("parallelCopies", 1) != 1 or (named and hasattr(self, "_copy_capacity"))
        return (parallel and not self.pressure.holding()
                and not any((stats.get(key) or {}).get("holding") for key in ("copyPressure", "switchPressure")))

    @contextlib.contextmanager
    def _validation_view(self, *, claims=False, guard=False):
        """One read-only admission check. Never reuse a view across writes or polls."""
        if not self.api or getattr(self, "_view", None) is not None:
            yield
            return
        view = {}
        bulk = len(self.plan["members"]) >= 16 and hasattr(self.api, "validation_list")
        if not bulk and isinstance(self.api, Api):
            # The names come from the pinned plan, never from an untrusted live claimRef.
            names = {m.get(side+"Pv") for m in self.plan["members"] for side in ("source", "destination")}
            if None not in names and all(m.get("expected") for m in self.plan["members"]):
                names = sorted(names)
                rows = self.api.read_batch(["/api/v1/persistentvolumes/" + q(n) for n in names])
                view["pv"] = dict(zip(names, rows))
        inventories = {}
        if claims and bulk:
            inventories["pvc"] = (
                f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims", self.claim_names())
        # Inventory permission is not part of a regular worker's cluster role.
        if bulk and os.environ.get("K8ATOR_BULK_PV_INVENTORY") == "1":
            names = {m.get(side+"Pv") for m in self.plan["members"] for side in ("source", "destination")}
            if None not in names:
                inventories["pv"] = ("/api/v1/persistentvolumes", names)
        if len(inventories) == 2 and isinstance(self.api, Api) and self._bulk_overlap_allowed():
            if guard and self.plan.get("runVolumeInventory"):
                # Read only the controller lists in parallel with this
                # attempt's PVC and PV checks. A controller may create
                # a Pod. Always list Pods separately after checking locks.
                paths = [path for path, kind in self._workload_queries() if kind != "Pod"]
                volumes, controllers = self.api.guard_batch(inventories, paths)
                view.update(volumes, controllers=controllers)
            else:
                view.update(self.api.validation_batch(inventories))
        else:
            for kind, spec in inventories.items():
                view[kind] = self.api.validation_list(*spec)
        self._view = view
        try:
            yield
        finally:
            self._view = None

    def _require_expected(self):
        with self._validation_view(claims=True):
            self._check_expected()

    def _check_expected(self):
        nfs_volumes = set()
        backing = set()
        journal_members = self._recorded_members()
        for member in self.plan["members"]:
            expected = member.get("expected")
            recorded = journal_members.get(member["sourceClaim"]) or {}
            if not expected:
                # CLI-created targets have no plan pins until identification.
                if not all(recorded.get(k) for k in ("sourceUid", "sourcePvUid", "destinationUid", "destinationPvUid")):
                    continue
                expected = {s: {"claimUid": recorded[s+"Uid"], "pvUid": recorded[s+"PvUid"]}
                            for s in ("source", "destination")}
            if recorded.get("rebuiltUid") and _step_reached(recorded.get("step"), "rebuilt-created"):
                claim = self.pvc(member["sourceClaim"])
                volume = ((claim or {}).get("spec") or {}).get("volumeName") or ""
                pv = self.pv(volume) if volume else None
                live = (_meta(claim).get("uid") if claim else None, _meta(pv).get("uid") if pv else None, volume)
                wanted = (recorded["rebuiltUid"], recorded.get("destinationPvUid"), recorded.get("destinationPv"))
                if live != wanted:
                    raise CutoverError(["post-swap original-name PVC or target PV does not match the journal; refusing to write"])
                if recorded.get("prebind") and recorded.get("step") != "rebound":
                    target, state = self._check_prebind(recorded, claim)
                    if (state == "pinned" and (target.get("status") or {}).get("phase") == "Bound"
                            and (claim.get("status") or {}).get("phase") == "Bound"):
                        self._wake_binder(member["sourceClaim"])
                    continue
                if member["sourceClaim"] in getattr(self, "_binding_waits", {}):
                    ref = (pv.get("spec") or {}).get("claimRef") or {}
                    if (ref.get("uid") != recorded["rebuiltUid"] or ref.get("name") != member["sourceClaim"]
                            or ref.get("namespace") != self.namespace or _meta(claim).get("deletionTimestamp")
                            or _meta(pv).get("deletionTimestamp") or (pv.get("status") or {}).get("phase") == "Available"):
                        raise CutoverError(["A pending reservation changed. No further claims will be switched."])
                continue
            # Classify and validate the same observation. A protected PVC can
            # disappear between GETs while another slot checks this member.
            source = self.pvc(member["sourceClaim"])
            lost_delete = (recorded.get("step") == "copied" and recorded.get("intent") == "delete-source"
                           and source is None)
            if lost_delete:
                self._confirmed_tombstone(recorded)
                if self.pvc(member["sourceClaim"]) is not None:
                    raise CutoverError(["source PVC reappeared during release; refusing to write"])
            if (lost_delete or recorded.get("step") == "source-released") and not recorded.get("rebuiltUid"):
                claim = source
                if claim is not None and not _meta(claim).get("deletionTimestamp") and _meta(claim).get("uid") == expected["source"]["claimUid"]:
                    raise CutoverError(["original claim is still present after release; refusing to write"])
                destination = self.pvc(member["destinationClaim"])
                if recorded.get("prebind") and destination is None:
                    _, state = self._check_prebind(recorded, claim)
                    if state == "ready" and recorded.get("intent") == "prebind":
                        self._wake_binder(member["sourceClaim"])
                    continue
                if recorded.get("prebind"):
                    self._confirmed_tombstone(recorded)
                    if (claim or recorded.get("intent") != "delete-destination"
                            or not reservation_confirmed(self._live_destination(recorded), destination)):
                        raise CutoverError(["A claim or reservation changed before staging release"])
                volume = ((destination or {}).get("spec") or {}).get("volumeName") or ""
                pv = self.pv(volume) if volume else None
                live = (_meta(destination).get("uid") if destination else None, _meta(pv).get("uid") if pv else None)
                if live != (expected["destination"]["claimUid"], expected["destination"]["pvUid"]):
                    raise CutoverError(["destination PVC or PV UID changed; refusing to write"])
                continue
            for side in ("source", "destination"):
                claim = source if side == "source" else self.pvc(member["destinationClaim"])
                if not claim or _meta(claim).get("uid") != expected[side]["claimUid"]:
                    raise CutoverError([f"{side} PVC or PV UID changed; refusing to write"])
                volume = (claim.get("spec") or {}).get("volumeName") or ""
                pinned_volume = member.get(side + "Pv") or recorded.get(side + "Pv")
                if pinned_volume and pinned_volume != volume:
                    raise CutoverError([f"{side} PVC binding changed; refusing to write"])
                pv = self.pv(volume) if volume else None
                if not pv or _meta(pv).get("uid") != expected[side]["pvUid"]:
                    raise CutoverError([f"{side} PVC or PV UID changed; refusing to write"])
                identity = csi_identity(pv)
                if identity and identity[0] == "csi":
                    if identity in backing:
                        raise CutoverError(["Two claims in this group reference the same CSI volume. No copy is safe."])
                    backing.add(identity)
                if self.plan.get("unixNfs"):
                    from .unix_nfs import unique_volume
                    try:
                        unique_volume(nfs_volumes, pv)
                    except ValueError as error:
                        raise CutoverError([str(error)]) from error

    def _settled_executor_record(self):
        """Wait without writing while a terminating predecessor can still switch claims.

        Kubernetes can start a replacement before the previous Pod exits. A PVC/PV
        inventory taken during that interval can legitimately predate the next
        journal generation. Never compare such a view, release helpers or take
        ownership on the strength of a deletion timestamp. Adoption still checks
        attachments, helpers, the writer and the journal CAS separately.
        """
        first = self.read_config()
        if first is None:
            return None
        generation, previous = self._journal_identity(first)
        if previous == self.writer_uid:
            return first
        if not previous or not _meta(first).get("uid") or type(generation) is not int:
            raise CutoverError(["Cannot establish the prior executor and journal identity"])
        deadline = self.now() + self.adopt_wait
        while True:
            pod = self.find_pod(previous)
            if pod is None or (pod.get("status") or {}).get("phase") in {"Failed", "Succeeded"}:
                break
            if self.now() >= deadline:
                raise CutoverError(["previous writer is not proven terminated; refusing to compare live bindings"])
            self.sleep(min(2, max(0, deadline - self.now())))
        latest = self.read_config()
        if latest is None or _meta(latest).get("uid") != _meta(first)["uid"]:
            raise CutoverError(["The migration journal was replaced while waiting for the previous writer"])
        new_generation, writer = self._journal_identity(latest)
        if (writer != previous or type(new_generation) is not int or new_generation < generation
                or (generation == new_generation and first["data"]["journal"] != latest["data"]["journal"])):
            raise CutoverError(["Journal history or writer identity changed while waiting; refusing to adopt"])
        return latest

    # On re-entry decide whether this process may write before starting another pass. An
    # approved raw worker may still be writing after the coordinator that launched it has
    # exited.
    def run(self):
        _require_current_size(self.plan)
        current = self._settled_executor_record()
        self._require_expected()
        if current:
            recorded = journal_codec.decode(current["data"]["journal"])
            from . import raw_observer
            # Cancel wins through the control CAS. A coordinator replacement
            # must finish releasing this run, never restart copying or switch.
            if self._seed_cancel_requested(current, recorded):
                if not recorded.get("cancelled"):
                    self.rollback(cancel=True, waiting=True)
                else:
                    self.journal = recorded
                return self.result()
            # An interrupted coordinator may leave an approved copy running. Resolve that
            # attempt before evaluating any ordinary restart path.
            if raw_observer.active(recorded) and (recorded.get("rawOrigin") or recorded.get("rawObserver")):
                return raw_observer.resume(self, current)
            mount_wait.refuse_replay(recorded)
            if recorded.get("phase") == "copy-blocked":
                for member in recorded.get("members", {}).values():
                    progress = member.get("progress") or {}
                    if progress.get("writeAttempted") or progress.get("targetCleared") or progress.get("mountRetryExhausted"):
                        raise CutoverError([progress.get("error") or MANUAL_RESET])
            if recorded.get("phase") in {"aborted","aborting"}:
                raise CutoverError(["this migration was aborted and cannot be executed again"])
            if recorded.get("phase") == "complete":
                self.journal = recorded
                self.generation = recorded["generation"]
                self._require_expected()
                if not recorded.get("members") or any(member.get("step") != "rebound" for member in recorded["members"].values()):
                    raise CutoverError(["completed group contains an unfinished member"])
                for name in recorded["members"]:
                    self._require_rebuilt_claim(name, self.pvc(name))
                self.release_all_locks()
                return self.result()
        if self.plan["confirmOverwriteDestination"] is not True:
            raise CutoverError(["copying requires confirmOverwriteDestination"])
        reasons = self.read_only_preflight()
        if reasons:
            raise CutoverError(reasons)
        self._require_expected()
        # Bind adoption to the record that was validated. Control-only updates
        # may advance resourceVersion without changing the execution journal.
        self._executor_record = current
        try:
            self.adopt_writer()
        finally:
            del self._executor_record
        mount_wait.refuse_replay(self.journal)
        if self.journal.get("phase") in ("aborting", "aborted", "complete"):
            raise CutoverError(["Another worker finished this run while the executor was waiting"])
        self.journal.pop("executionStopped",None)
        if self.journal.get("scheduleKind") == "offline" and not self.journal.get("startClaimed"):
            if not self.wait_for_offline_start():
                return self.result()
        try:
            self._require_expected()
            from . import raw_policy
            from .worker_policy import select_startup_recovery
            raw_policy.record(self, "handoff")
            if not self.plan.get("warm") or not self.journal.get("finalRequested"):
                select_startup_recovery(self, "online" if self.plan.get("warm") else "final")
            self.ensure_identified()
            self._require_expected()
            self.acquire_locks()
            self._require_expected()
            from .destination_access import before_stop
            before_stop(self)
            if self.plan.get("cloneSeed") and not self.journal.get("finalRequested"):
                clone_seed.preflight(self)
            if self.plan.get("observedOwners"):
                ownership.check_hold(self)
            if self.plan.get("ownership"):
                # Staging may have a live source. The final pass always repeats the full writer checks.
                check = "stage" if self.plan.get("warm") and not self.journal.get("finalRequested") else "plan"
                blockers = workload_blockers(self.claim_names(), self.list_objects(), self.plan, check, self.helper_uids())
                if blockers:
                    raise CutoverError(blockers)
                ownership.activate(self)
            self.ensure_retain()
            self._require_expected()
            if self.plan.get("fidelity") == "posix":
                recorded = self._recorded_fidelity()
                blocked = quiesce_blocked(recorded) if recorded is not None else ""
                if blocked:
                    raise CutoverError([f"refusing to quiesce; {blocked}"])
            if self.plan.get("warm"):
                self.run_staged_group()
                if self.journal.get("phase") == "aborted":
                    return self.result()
            else:
                self.quiesce_and_wait()
                self._require_expected()
                self.copy_all()
            self._require_expected()
            self.swap_all()
            self._require_expected()
            self.mark_complete()
        except GroupInterrupt:
            raise
        except CutoverError:
            if not (self.journal or {}).get("destinationWritten"):
                try:
                    self.assert_writer()
                    if self.copy_helpers_stopped():
                        if self._unstarted_targets():
                            stopped = "managerSetupStopped" if self.plan.get("ownership") else "preflightStopped"
                            self.journal[stopped] = True
                            self.journal = self.save_journal(self.journal)
                        elif (self.journal or {}).get("ownership",{}).get("paused"):
                            self.journal["executionStopped"]=True
                            self.journal=self.save_journal(self.journal)
                        self.release_all_locks()
                except CutoverError:
                    pass
            raise
        return self.result()


    def _recorded_fidelity(self):
        """A prior tree report. No report is not approval, and a volume file is not this report."""
        report = getattr(self, "mounted_fidelity", None)
        if isinstance(report, dict):
            return report
        for member in ((self.journal or {}).get("members") or {}).values():
            delta = member.get("treeDelta")
            if isinstance(delta, dict) and delta.get("exactFullTree") is not True:
                return delta
            if isinstance(delta, dict) and delta.get("rebindApproved") is not True:
                return delta
        return None

    def result(self):
        body = {
            "action": "complete" if self.journal.get("phase") == "complete" else self.journal.get("phase"),
            "contract": CONTRACT,
            "fencing": "none",
            "destinationWritten": bool(self.journal.get("destinationWritten")),
            "reopenAuthorized": bool(self.journal.get("reopenAuthorized")),
            "warnings": list(FENCE_WARNINGS) + self._mount_warnings(),
            "mountOptions": {
                name: member.get("mountOptionReport")
                for name, member in self.journal["members"].items()
            },
            "members": {
                name: {
                    "digest": member.get("digest"),
                    "step": member.get("step"),
                    "sourceUid": member.get("sourceUid"),
                    "rebuiltUid": member.get("rebuiltUid"),
                    "sourcePv": member.get("sourcePv"),
                    "destinationPv": member.get("destinationPv"),
                }
                for name, member in self.journal["members"].items()
            },
        }
        from .block_cutover import ui_progress
        claims = []
        for name, member in self.journal["members"].items():
            row = ui_progress(member.get("progress"), self.namespace, name)
            if row:
                claims.append(row)
        if claims:
            body["progress"] = {
                "operation": "raw-block copy",
                "status": "Complete" if all(row.get("phase") == "Verified" for row in claims) else "Running",
                "claims": claims,
            }
        return body

    def _mount_warnings(self):
        warnings = []
        for member in (self.journal or {}).get("members", {}).values():
            report = member.get("mountOptionReport") or {}
            warnings.extend(report.get("securityFlags") or [])
            warnings.extend(report.get("differences") or [])
        return warnings

    def names(self):
        return journal_config_name(self.namespace, self.plan["runId"])

    def config_path(self):
        return f"/api/v1/namespaces/{q(self.journal_namespace)}/configmaps/{q(self.names())}"

    def read_config(self):
        try:
            return self.api.get(self.config_path())
        except CutoverError as error:
            if _missing(error):
                return None
            raise

    def read_journal(self):
        current = self.read_config()
        if current is None:
            raise CutoverError(["group journal is missing"])
        return journal_codec.decode(current["data"]["journal"])

    def _accept_journal(self, saved):
        """Keep the immutable response bytes and two scalar fields, never mutable member rows."""
        wire = saved["data"]["journal"]
        self.journal = journal_codec.decode(wire)
        self._saved_identity = (_meta(saved).get("uid"), wire, self.journal.get("generation"),
                                self.journal.get("writerPodUid"))
        # Only for an optimistic journal PUT. Never use this response to
        # authorize a claim, volume or workload mutation.
        meta = _meta(saved)
        self._journal_cas = {
            "metadata": {"uid": meta.get("uid"), "resourceVersion": meta.get("resourceVersion"),
                         "annotations": dict(meta.get("annotations") or {})},
            "data": {"journal": wire, "control": saved["data"].get("control")},
        }
        return self.journal

    def _journal_identity(self, current):
        # Writer checks still read Kubernetes. Only skip decompression for
        # an exact match with this executor's last successful write.
        wire = current["data"]["journal"]
        cached = getattr(self, "_saved_identity", None)
        if cached and cached[0]:
            if cached[0] != _meta(current).get("uid"):
                raise CutoverError(["The migration journal was replaced. Refusing to write."])
            if wire == cached[1]:
                return cached[2], cached[3]
        stored = journal_codec.decode(wire)
        return stored.get("generation"), stored.get("writerPodUid")

    @timing.measure("journal")
    def save_journal(self, journal, *, handoff=False):
        """Compare-and-swap the journal. A newer generation is never overwritten."""
        # An owned filesystem batch saves several checkpoints per helper.
        # Just as for handoff, let the API check the last acknowledged UID
        # and resourceVersion on PUT. A conflict requires a fresh read.
        copying = (journal.get("phase") == "copying" and self.plan.get("fidelity") == "posix"
                   and len(journal.get("members") or {}) > 1)
        prior = getattr(self, "_journal_cas", None) if (handoff or copying) and journal is self.journal else None
        if prior and (not _meta(prior).get("uid") or not _meta(prior).get("resourceVersion")
                      or journal.get("writerPodUid") != self.writer_uid
                      or not self.generation or journal.get("generation") != self.generation
                      or self._saved_identity[2:] != (self.generation, self.writer_uid)):
            prior = None
        # Generation is the only local edit. The API body is serialized before
        # sending and the returned journal is always an independent decoded copy.
        journal = dict(journal)
        timing.snapshot(journal)
        expected = journal.get("generation")
        for attempt in range(5):
            current = prior if prior and not attempt else self.read_config()
            self._check_executor_record(current)
            if current is None:
                if expected not in {None, 0}:
                    raise CutoverError(["journal disappeared; refusing to recreate it"])
                journal["generation"] = 1
                created = self.api.create(
                    f"/api/v1/namespaces/{q(self.journal_namespace)}/configmaps",
                    self._journal_body(journal),
                )
                self.generation = 1
                return self._accept_journal(created)
            generation, writer = self._journal_identity(current)
            cached = getattr(self, "_saved_identity", None)
            if cached and generation == cached[2] and writer != cached[3]:
                raise CutoverError(["The recorded writer changed without a new generation. Refusing to write."])
            self._preserved_control = (current.get("data") or {}).get("control")
            if generation != expected:
                raise CutoverError(["journal generation changed; this execution lost ownership and did not write"])
            if prior and attempt and current["data"]["journal"] != prior["data"]["journal"]:
                raise CutoverError(["journal contents changed during migration; refusing to overwrite them"])
            journal["generation"] = expected + 1
            body = self._journal_body(journal, _meta(current).get("resourceVersion"), _meta(current).get("uid"), _meta(current).get("annotations"))
            try:
                saved = self.api.replace(self.config_path(), body)
            except CutoverError as error:
                if not _conflict(error):
                    raise
                continue
            self.generation = journal["generation"]
            return self._accept_journal(saved)
        raise CutoverError(["journal compare-and-swap conflicted; refusing to write"])

    def _journal_body(self, journal, resource_version=None, uid=None, annotations=None):
        metadata = {"name": self.names(), "namespace": self.journal_namespace, "labels": {RUN_LABEL: self.plan["runId"]}}
        if resource_version:
            metadata["resourceVersion"] = str(resource_version)
        if uid:
            metadata["uid"] = uid
        if annotations:
            metadata["annotations"] = dict(annotations)
        try:
            wire = journal_codec.encode(journal)
        except ValueError:
            # Optional timings must never cost a near-capacity group its journal.
            if "coordinatorTimings" not in journal:
                raise
            wire = journal_codec.encode({k: v for k, v in journal.items() if k != "coordinatorTimings"})
        data = {"journal": wire}
        if getattr(self, "_preserved_control", None):
            data["control"] = self._preserved_control
        return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": metadata, "data": data}

    def _check_executor_record(self, current):
        if not hasattr(self, "_executor_record"):
            return
        checked = self._executor_record
        if ((current is None) != (checked is None) or current is not None and (
                _meta(current).get("uid") != _meta(checked).get("uid")
                or current["data"]["journal"] != checked["data"]["journal"])):
            raise CutoverError(["The verified executor journal changed before adoption"])

    def adopt_writer(self, *, restoring=False):
        current = self.read_config()
        self._check_executor_record(current)
        if current is None:
            _require_current_size(self.plan)
            if self.plan.get("notBefore"):
                self._preserved_control = json.dumps({"notBefore": self.plan["notBefore"], "n": 0})
            self.journal = self.save_journal(blank_journal(self.plan, self.writer_uid))
            return
        stored = _recovery_journal(self.plan, current)
        for key in ("runFileAccess", "runDeviceAccess", "runVolumeInventory"):
            if (self.plan.get(key) != stored.get(key)
                    or self.plan.get(key) and self.plan["namespaceUid"] != stored.get("namespaceUid")):
                raise CutoverError(["Volume access approval changed since the original run"])
        if (self.plan.get("unixNfs") != stored.get("unixNfs") or
                self.plan.get("unixNfs") and any(self.plan.get(k) != stored.get(k)
                                                 for k in ("linkAware", "unixModeOnly", "unixPosixAcl", "nativeNfs4Acl"))):
            raise CutoverError(["Unix NFS contract changed since the original run"])
        self.generation = stored.get("generation")
        self.journal = stored
        if stored.get("writerPodUid") == self.writer_uid:
            return
        old = stored.get("writerPodUid")
        reopened = (restoring and stored.get("phase") == "complete" and stored.get("reopenAuthorized") is True
                    and stored.get("members") and all(m.get("step") == "rebound" for m in stored["members"].values()))
        if reopened:
            if not self._restore_writer_excluded(old):
                raise CutoverError(["previous restore writer or copy helper is still active"])
        elif not self._wait_until_excluded(old):
            raise CutoverError(["previous writer is not proven terminated and its volumes are not released; a lease expiry is not exclusion"])
        stored = self.read_journal()
        self.journal = stored
        self.generation = stored.get("generation")
        if stored.get("writerPodUid") != old:
            raise CutoverError(["writer identity changed while waiting; refusing to adopt"])
        excluded = self._restore_writer_excluded(old) if reopened else self._writer_excluded(old)
        if not excluded:
            raise CutoverError(["previous writer is not proven terminated; refusing to take over the journal"])
        if not restoring and stored.get("phase") != "complete":
            stored["coordinatorRestarts"] = stored.get("coordinatorRestarts", 0) + 1
        stored["writerPodUid"] = self.writer_uid
        pending = stored.pop("appMountRequest", None)
        if pending and pending.get("key") in stored["scale"]:
            stored["scale"][pending["key"]]["mountRetry"] = "unconfirmed"
        stored.pop("managerSetupStopped", None)
        stored.pop("preflightStopped", None)
        self.journal = self.save_journal(stored)

    def _restore_writer_excluded(self, uid):
        # Restored controllers legitimately keep destination volumes attached.
        # Only this post-handback restore path may take over with those mounts.
        if not uid:
            return False
        pod = self.find_pod(uid)
        return (pod is None or (pod.get("status") or {}).get("phase") in {"Failed", "Succeeded"}) and self.copy_helpers_stopped()

    def _wait_until_excluded(self, pod_uid):
        deadline = self.now() + self.adopt_wait
        while True:
            previous = self.find_pod(pod_uid)
            phase = ((previous or {}).get("status") or {}).get("phase")
            if previous is None or phase in {"Succeeded", "Failed"}:
                self._release_finished_helpers()
            if self._writer_excluded(pod_uid):
                return True
            if self.now() >= deadline:
                return False
            self.sleep(2)

    def _release_finished_helpers(self):
        """After the old writer exits, reclaim its reader and completed copy helpers."""
        block_ready.cleanup_previous(self)
        for member in (self.journal or {}).get("members", {}).values():
            block_release.remove(self, member)
            if member.get("digest") and member.get("helperUid"):
                self.remove_verified_helper(member)

    def remove_verified_helper(self, member):
        name = helper_pod_name(self.namespace, self.plan["runId"], member["sourceClaim"])
        path = f"/api/v1/namespaces/{q(self.namespace)}/pods/{q(name)}"
        previous = None
        for attempt in range(3):
            pod = self.pod(name)
            if pod is None:
                return
            uid = helper_delete_uid(member["helperUid"], pod)
            if (pod.get("status") or {}).get("phase") != "Succeeded":
                raise CutoverError(["the recorded verified helper is no longer successful"])
            version = _meta(pod).get("resourceVersion")
            if not version or version == previous:
                raise CutoverError(["no fresh resource version for verified helper cleanup"])
            if previous is not None:
                # During takeover the previous writer can still be recorded.
                # A journal change invalidates this cleanup decision in either case.
                current = self.read_config()
                if current is None or self._journal_identity(current) != (
                        self.generation, self.journal["writerPodUid"]):
                    raise CutoverError(["journal changed during verified helper cleanup"])
            try:
                self.api.delete(path, delete_options(uid, version))
                return
            except ApiStatusError as error:
                # Kubelet can publish another status after Succeeded. Only
                # retry a rejected DELETE with the same UID and a fresh version.
                if error.http_code != 409 or attempt == 2:
                    raise
                previous = version

    def copy_helpers_stopped(self):
        # A create response can be lost before the helper UID reaches the journal.
        # Check the deterministic pod name even if the journal has no UID yet.
        for member in (self.journal or {}).get("members", {}).values():
            if not member.get("helperToken") and not member.get("helperUid") and member.get("intent") != "copy":
                continue
            name = helper_pod_name(self.namespace, self.plan["runId"], member["sourceClaim"])
            helper = self.pod(name)
            if helper is not None and (helper.get("status") or {}).get("phase") not in {"Failed", "Succeeded"}:
                return False
        return True

    def _unstarted_targets(self):
        """Identify untouched targets before the first manager, scale or copy action."""
        journal = self.journal or {}
        plan = self.plan
        if (journal.get("phase") != "identified" or journal.get("ownership") is not None
                or (plan.get("ownership") is not None and not plan["ownership"].get("manager"))
                or plan.get("quiesce") != "selected" or not plan.get("scale") or plan.get("warm")
                or journal.get("podShutdown") or journal.get("scale")
                or journal.get("destinationWritten") is not False):
            return None
        members = journal.get("members") or {}
        if not members or set(members) != {m["sourceClaim"] for m in plan["members"]}:
            return None
        targets = set()
        for pair in plan["members"]:
            row = members[pair["sourceClaim"]]
            if (row.get("step") != "pending" or row.get("written") is not False
                    or any(row.get(k) for k in ("helperUid", "helperToken", "intent", "rebuiltUid", "digest"))):
                return None
            for side in ("source", "destination"):
                expected = (pair.get("expected") or {}).get(side) or {}
                if (not expected.get("claimUid") or not expected.get("pvUid") or not pair.get(side + "Pv")
                        or row.get(side + "Claim") != pair.get(side + "Claim")
                        or row.get(side + "Pv") != pair[side + "Pv"]
                        or row.get(side + "Uid") != expected["claimUid"]
                        or row.get(side + "PvUid") != expected["pvUid"]):
                    return None
            targets.add(pair["destinationPv"])
        if len(targets) != len(members) or any(m["sourcePv"] in targets for m in plan["members"]):
            return None
        return targets

    def _writer_excluded(self, pod_uid):
        """Positive exclusion only. Timestamps on the journal are not consulted."""
        if not pod_uid:
            return False
        pod = self.find_pod(pod_uid)
        if pod is not None:
            phase = (pod.get("status") or {}).get("phase") or ""
            if phase not in {"Succeeded", "Failed"}:
                return False
        # Prior to the first scale or copy the app may legitimately occupy its source.
        # Exclude the old worker and any helper first. Every mutation of data or bindings
        # still waits for all writers and attachments in before_write.
        journal = self.journal or {}
        members = list((journal.get("members") or {}).values())
        if journal.get("phase") in {"aborting", "aborted"} and journal.get("ownership", {}).get("paused"):
            return self.copy_helpers_stopped()
        if ((journal.get("ownership", {}).get("paused") or self.plan.get("evictPods"))
                and not journal.get("podShutdown") and not journal.get("scale")
                and not journal.get("destinationWritten") and members and all(
                    m.get("step") == "pending" and not m.get("helperUid") and not m.get("intent") for m in members)
                and self.copy_helpers_stopped()):
            return True
        # A live application may legitimately retain the ORIGINAL volume during
        # a clone pass. Only take over after the prior coordinator and its helpers
        # have stopped. No clone, state volume or target may still be attached.
        if (worker_loss.staged_copy(self.plan) and journal.get("stagePass") in ("initial", "warm")
                and not journal.get("finalRequested") and not journal.get("scale")
                and journal.get("reopenAuthorized") is False and members):
            return self.copy_helpers_stopped() and worker_loss.staging_released(self)
        # A preflight refusal can leave the selected app running. The new
        # coordinator must adopt the journal before it can stop that app.
        # Only takeover can ignore source mounts. before_write checks all mounts.
        targets = self._unstarted_targets()
        if targets:
            return self.copy_helpers_stopped() and not self.attachments_present(only=targets)
        if journal.get("phase") == "identified" and (self.plan.get("ownership") or {}).get("manager"):
            for pair in self.plan["members"]:
                captured = (journal.get("members") or {}).get(pair["sourceClaim"], {})
                if any(pair.get(key) != captured.get(key) for key in ("sourcePv", "destinationPv")):
                    return False
        return not self.attachments_present()

    def assert_writer(self):
        """Return the checked writer identity. Call read_journal for member data."""
        current = self.read_config()
        if current is None:
            raise CutoverError(["group journal is missing"])
        generation, writer = self._journal_identity(current)
        reasons = []
        if writer != self.writer_uid:
            reasons.append("this process is not the recorded writer")
        if generation != self.generation:
            reasons.append("journal generation does not match this process")
        if reasons:
            raise CutoverError([reason + "; refusing to write" for reason in reasons])
        return {"writerPodUid": writer, "generation": generation}

    def assert_locks(self):
        with self._validation_view():
            self._check_locks()

    def _check_locks(self):
        reasons = []
        for uid in self.pv_uids():
            current = self.pv_by_uid(uid)
            if current is None or _meta(current).get("uid") != uid:
                reasons.append(f"PV {uid} identity changed")
                continue
            holder = lock_holder(current)
            if holder != self.lock_token:
                reasons.append(f"PV {uid} lock is held by {holder or 'nobody'}")
        if reasons:
            raise CutoverError([reason + "; refusing to write" for reason in reasons])

    @timing.measure("guard")
    def before_write(self, *, detach_wait=None, reader_drain=False):
        """Re-read the journaled identity, then ownership, before a mutation."""
        deadline = self.now() + (self.idle_wait if detach_wait is None else detach_wait)
        delays = poll_delays()
        while True:
            ownership.check_hold(self)
            # Use one fresh validation view per attempt. A delayed poll must also
            # re-check both claim identities, even if the PV locks still match.
            with self._validation_view(claims=True, guard=True):
                self._require_expected()
                self.assert_writer()
                self.assert_locks()
                objects = self.list_objects()
            reasons = workload_blockers(self.claim_names(), objects, self.plan, "write", self.helper_uids())
            blocking = [reason for reason in reasons if "still consumes" not in reason and "replicas are" not in reason]
            if blocking:
                raise CutoverError(blocking)
            if not reasons and not self.attachments_present():
                return self.assert_writer()
            if self.now() >= deadline:
                if self.attachments_present():
                    reasons.append("a group volume is still attached")
                raise CutoverError(reasons or ["a group volume is still attached"])
            if reader_drain and not reasons:
                reader_drain = False
                if block_release.follow_reader(self, deadline):
                    continue
            self.sleep(min(next(delays), max(0, deadline - self.now())))

    def pv_uids(self):
        found = []
        for member in self.journal["members"].values():
            for key in ("sourcePvUid", "destinationPvUid"):
                uid = member.get(key)
                if not uid:
                    raise CutoverError(["volume identities are incomplete; refusing to lock"])
                found.append(uid)
        if len(found) != len(set(found)):
            raise CutoverError(["two members share a PV UID; refusing"])
        return sorted(found)

    def helper_uids(self):
        result = set()
        for row in (self.journal or {}).get("members", {}).values():
            result.update(row[k] for k in ("helperUid", "sourceHoldUid") if row.get(k))
            state = row.get("copyMounts") or {}
            if state.get("helper") and state["helper"] == row.get("helperUid"):
                result.update(state["pins"].values())
        return result

    def claim_names(self):
        names = set()
        for member in self.plan["members"]:
            names.add(member["sourceClaim"])
            names.add(member["destinationClaim"])
        return names

    def acquire_locks(self):
        self.assert_writer()
        uids = self.pv_uids()
        acquired = []
        try:
            for uid in uids:
                if self._cas_lock(uid):
                    acquired.append(uid)
            if self.after_locks:
                self.after_locks()
            conflicts = [uid for uid in uids if lock_holder(self.pv_by_uid(uid)) != self.lock_token]
            if conflicts:
                raise CutoverError([f"lock conflict after acquisition on {', '.join(conflicts)}; no copy was started"])
        except CutoverError:
            # Retain locks inherited from a previous attempt. They can protect a
            # partially rebound group even when this attempt cannot acquire its peers.
            self.assert_writer()
            for uid in reversed(acquired):
                self._release_if_ours(uid)
            raise

    def _cas_lock(self, uid):
        for _ in range(5):
            pv = self.pv_by_uid(uid)
            holder = lock_holder(pv)
            if holder == self.lock_token:
                return False
            if holder:
                raise CutoverError([f"PV {uid} is locked by {holder}; not stealing it"])
            updated = json.loads(json.dumps(pv))
            updated.setdefault("metadata", {}).setdefault("annotations", {})[LOCK] = self.lock_token
            try:
                self.api.replace(f"/api/v1/persistentvolumes/{q(_meta(pv)['name'])}", updated)
                return True
            except CutoverError as error:
                if not _conflict(error):
                    raise
        raise CutoverError([f"PV {uid} lock compare-and-swap failed"])

    def _release_if_ours(self, uid):
        pv = self.pv_by_uid(uid)
        if lock_holder(pv) != self.lock_token:
            return
        updated = json.loads(json.dumps(pv))
        annotations = updated.setdefault("metadata", {}).setdefault("annotations", {})
        annotations.pop(LOCK, None)
        try:
            self.api.replace(f"/api/v1/persistentvolumes/{q(_meta(pv)['name'])}", updated)
        except CutoverError as error:
            if _conflict(error):
                current = self.pv_by_uid(uid)
                if lock_holder(current) == self.lock_token:
                    raise CutoverError([f"releasing PV {uid} conflicted while this run still held it"]) from error
                return
            raise

    def release_all_locks(self):
        if not self.journal:
            return
        try:
            uids = list(reversed(self.pv_uids()))
        except CutoverError:
            return
        for uid in uids:
            self._release_if_ours(uid)

    def _confirmed_tombstone(self, member):
        pv = self.pv(member["sourcePv"])
        spec = (pv or {}).get("spec", {})
        ref = spec.get("claimRef") or {}
        if (not pv or _meta(pv).get("uid") != member.get("sourcePvUid")
                or _meta(pv).get("deletionTimestamp") or spec.get("persistentVolumeReclaimPolicy") != "Retain"
                or (pv.get("status") or {}).get("phase") not in {"Bound", "Released"}
                or (ref.get("namespace"), ref.get("name"), ref.get("uid")) !=
                    (self.namespace,member["sourceClaim"],member.get("sourceUid"))):
            raise CutoverError(["Cannot prove the retained source after interruption"])

    # A successful POST can lose its response. Recover the new UID only when the creation
    # marker, recorded shape and deletion evidence tie this PVC to this exact handoff.
    def _adopt_lost_create(self, name, claim):
        member = self.journal["members"][name]
        if member.get("step") != "source-released" or member.get("intent") != "create-rebuilt" or member.get("rebuiltUid"):
            return False
        intent = member.get("rebuiltIntent") or {}
        marker = (_meta(intent).get("annotations") or {}).get("k8ator.example/handoff-creation-id")
        if (not re.fullmatch("[a-f0-9]{32}", marker or "") or not _meta(claim).get("uid")
                or _meta(claim).get("deletionTimestamp") or _meta(claim).get("ownerReferences")
                or _rebuilt_shape_problems(claim, intent, self.plan["runId"])):
            raise CutoverError(["The original name is occupied without the recorded creation identity"])
        self._confirmed_tombstone(member)
        self.before_write()
        member.update(rebuiltUid=_meta(claim)["uid"],
                      step="destination-released" if member.get("prebind") else "rebuilt-created")
        self._require_rebuilt_claim(name, self.pvc(name))
        self.journal = self.save_journal(self.journal)
        return True

    def ensure_identified(self):
        self.assert_writer()
        for source_name in sorted(self.journal["members"]):
            member = self.journal["members"][source_name]
            source = self.pvc(source_name)
            if source is None:
                if member.get("intent") == "delete-source" and member.get("step") == "copied":
                    self._confirmed_tombstone(member)
                    member["step"] = "source-released"
                    continue
                if member.get("step") in {"source-released", "rebuilt-created", "rebound"} or member.get("rebuiltUid"):
                    continue
                raise CutoverError([f"source claim {source_name} is missing"])
            if member.get("rebuiltUid") and _meta(source)["uid"] == member["rebuiltUid"]:
                self._require_rebuilt_claim(source_name, source)
                continue
            if member.get("sourceUid") and _meta(source)["uid"] != member["sourceUid"]:
                if self._adopt_lost_create(source_name, source):
                    continue
                raise CutoverError([f"source claim {source_name} belongs to a different UID; refusing the ownership conflict"])
            reasons = access_reasons(source, frozen_nfs=self.frozen_nfs or self.frozen_smb, unix_shared=self.plan.get("unixNfs") in unix_nfs.TWO_EXPORTS)
            if reasons:
                raise CutoverError(reasons)
            mode = source["spec"].get("volumeMode") or "Filesystem"
            if self.plan["fidelity"] == "block" and mode != "Block":
                raise CutoverError([f"{source_name} is not raw Block"])
            if self.plan["fidelity"] == "posix" and mode == "Block":
                pass
            planned = self.members_by_source[source_name]
            if planned.get("destinationBinding") == "available-pv":
                for field in ("destinationBinding", "destinationPv", "destinationPvUid", "destinationPvResourceVersion", "classless"):
                    if field in member and member[field] != planned[field]:
                        raise CutoverError(["captured manual PV changed since the previous attempt"])
                    member[field] = planned[field]
                if _meta(source)["uid"] != member.setdefault("sourceUid", _meta(source)["uid"]):
                    raise CutoverError(["source claim was replaced during manual PV reservation"])
            destination = self.pvc(member["destinationClaim"])
            if member.get("destinationBinding") == "available-pv":
                destination = self._reserve_available(planned, source)
                member = self.journal["members"][source_name]
            elif destination is None:
                if not self.plan["confirmOverwriteDestination"]:
                    raise CutoverError(["creating a target claim requires confirmOverwriteDestination"])
                created = self.api.create(
                    f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims",
                    staging_claim(source, member, self.plan["runId"]),
                )
                destination = self._wait_bound_claim(member["destinationClaim"], _meta(created)["uid"])
            else:
                marker = (_meta(destination).get("annotations") or {}).get(STAGING_MARK)
                reserved = planned.get("batchReservation")
                if reserved:
                    volume = self.pv(planned["destinationPv"])
                    if (reserved["runId"] != marker or not reservation_confirmed(volume,destination)
                            or any((_meta(obj).get("annotations") or {}).get(RESERVATION_MARK)!=reserved["uid"]
                                   for obj in (volume,destination))):
                        raise CutoverError(["Batch reservation changed after approval"])
                elif marker not in {None, self.plan["runId"]} and (_meta(destination).get("labels") or {}).get(RUN_LABEL) != self.plan["runId"]:
                    raise CutoverError([f"destination {member['destinationClaim']} belongs to another run"])
                if (_meta(destination).get("annotations") or {}).get(OPT_IN) != OPT_IN_VALUE and marker != self.plan["runId"]:
                    raise CutoverError([f"destination {member['destinationClaim']} is not opted in"])
            self._record_pair(member, source, destination)
        self.journal["phase"] = "identified"
        self.journal = self.save_journal(self.journal)

    def reserve_staging(self):
        _require_current_size(self.plan)
        member, = self.plan["members"]
        if member["destinationBinding"] != "available-pv" or not member.get("sourceIdentity"):
            raise CutoverError(["a reservation-only Job requires pinned source and destination identities"])
        name = plan_config_name(self.namespace, reservation_run(self.namespace, self.plan["runId"]))
        config = self.api.get(f"/api/v1/namespaces/{q(self.namespace)}/configmaps/{q(name)}")
        if (not config.get("immutable") or not _meta(config).get("uid")
                or json.loads(config["data"]["plan.json"]) != self.plan):
            raise CutoverError(["reservation intent differs from the immutable plan"])
        source = self.pvc(member["sourceClaim"])
        if not source:
            raise CutoverError(["the selected source claim is missing"])
        claim = self._reserve_available(member, source, plan_uid=_meta(config)["uid"])
        return {"phase": "Bound", "claim": _meta(claim)["name"], "claimUid": _meta(claim)["uid"], "pvUid": member["destinationPvUid"]}

    def _reserve_available(self, member, source, *, plan_uid=None):
        """Reserve one captured PV by resourceVersion, then bind a distinctly named staging claim."""
        if not self.plan["confirmOverwriteDestination"]:
            raise CutoverError(["creating a target claim requires confirmOverwriteDestination"])
        run_id = self.plan["runId"]
        name = member["destinationPv"]
        uid = member["destinationPvUid"]
        version = member["destinationPvResourceVersion"]
        claim_name = member["destinationClaim"]
        pv = self.pv(name)
        if pv is None:
            raise CutoverError([f"{name} is missing"])
        source_volume = (source.get("spec") or {}).get("volumeName")
        source_pv = self.pv(source_volume) if source_volume else None
        if (not source_pv or not reservation_confirmed(source_pv, source)
                or (source.get("status") or {}).get("phase") != "Bound"
                or _meta(source).get("deletionTimestamp") or _meta(source_pv).get("deletionTimestamp")):
            raise CutoverError(["source claim and PV must have a stable binding before reservation"])
        identity = {"claimUid": _meta(source)["uid"], "pvUid": _meta(source_pv)["uid"]}
        if member.get("sourcePv", source_volume) != source_volume or member.get("sourceIdentity", identity) != identity:
            raise CutoverError(["source PVC or PV changed since manual PV selection"])
        fingerprint = source_fingerprint(pv)
        intent = {"runId": run_id, "pvUid": uid, "namespace": self.namespace, "name": claim_name}
        # A reservation-only Job's immutable plan also serves as its durable intent record.
        record = dict(intent, id=plan_uid) if plan_uid else self.journal.get("reservations", {}).get(uid)

        def proves_intent(current):
            if not current or not reservation_record_proves(record, lock_holder(current), run_id, uid, self.namespace, claim_name, self.lock_token):
                return False
            return not record.get("id") or (_meta(current).get("annotations") or {}).get(RESERVATION_MARK) == record["id"]

        decision, problems = reserve_decision(pv, uid, version, self.namespace, claim_name, proves_intent(pv))
        existing = self.pvc(claim_name)
        if existing and (decision != "resume" or (_meta(existing).get("annotations") or {}).get(STAGING_MARK) != run_id
                         or (existing.get("spec") or {}).get("volumeName") != name):
            problems.append("the staging claim name is occupied by another claim")
        candidate = staging_claim(source, member, run_id)
        candidate["spec"]["volumeName"] = name
        if (effective_storage_class(pv)["effective"] or "") != member["targetStorageClass"]:
            problems.append("selected manual volume and staging claim StorageClass differ")
        if not set(candidate["spec"]["accessModes"]).issubset(pv["spec"].get("accessModes") or []):
            problems.append("manual PV does not provide the source claim access modes")
        if parse_quantity(pv["spec"]["capacity"]["storage"]) < parse_quantity(candidate["spec"]["resources"]["requests"]["storage"]):
            problems.append("manual PV is smaller than the requested staging capacity")
        problems.extend(access_reasons(source, frozen_nfs=self.frozen_nfs or self.frozen_smb, unix_shared=self.plan.get("unixNfs") in unix_nfs.TWO_EXPORTS))
        problems.extend(pair_problems(source_pv, pv, source, candidate, self.plan["fidelity"], split_local_block=self.split_local_block, split_local_files=self.split_local_files, unix_nfs=self.plan.get("unixNfs")))
        if problems:
            raise CutoverError(problems)
        if decision == "reserve":
            if lock_holder(pv) not in (None, "", self.lock_token):
                raise CutoverError(["the selected manual PV is locked by another run"])
            if not record:
                record = dict(intent, id=uuid.uuid4().hex)
                self.journal.setdefault("reservations", {})[uid] = record
                self.journal = self.save_journal(self.journal)
            target = claim_ref_body(pv, self.namespace, claim_name)
            if record.get("id"):
                target["metadata"].setdefault("annotations", {})[RESERVATION_MARK] = record["id"]
            try:
                pv = self.api.replace(f"/api/v1/persistentvolumes/{q(name)}", target)
            except CutoverError as error:
                if not _conflict(error):
                    raise
                pv = self.pv(name)
                decision, _ = reserve_decision(pv or {}, uid, version, self.namespace, claim_name, proves_intent(pv))
                if decision != "resume":
                    raise CutoverError(["another writer changed the PV reservation"]) from error
            if _meta(pv)["uid"] != uid or source_fingerprint(pv) != fingerprint:
                raise CutoverError(["PV identity changed during reservation"])
        created = self.pvc(claim_name)
        if created is None:
            if record.get("id"):
                candidate["metadata"]["annotations"][RESERVATION_MARK] = record["id"]
            try:
                created = self.api.create(f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims", candidate)
            except CutoverError as error:
                if not _conflict(error):
                    raise
                created = self.pvc(claim_name)
        notes = (_meta(created).get("annotations") or {}) if created else {}
        if (not created or notes.get(STAGING_MARK) != run_id
                or (record.get("id") and notes.get(RESERVATION_MARK) != record["id"])
                or created["spec"].get("volumeName") != name or _meta(created).get("deletionTimestamp")):
            raise CutoverError(["staging claim does not match this reservation"])
        deadline = self.now() + self.idle_wait
        delays = poll_delays()
        while self.now() < deadline:
            current = self.pv(name)
            if not proves_intent(current) or _meta(current)["uid"] != uid or source_fingerprint(current) != fingerprint:
                raise CutoverError(["PV UID or source changed during reservation; the volume was not rewritten"])
            ref = (current.get("spec") or {}).get("claimRef") or {}
            if ref.get("name") != claim_name or ref.get("namespace") != self.namespace:
                raise CutoverError(["PV claimRef is not this staging claim; the foreign claimRef was not cleared"])
            if ref.get("uid") and ref.get("uid") != _meta(created)["uid"]:
                raise CutoverError(["PV claimRef UID is not the staging claim; the foreign claimRef was not cleared"])
            if not ref.get("uid"):
                try:
                    current = self.api.replace(
                        f"/api/v1/persistentvolumes/{q(name)}",
                        claim_ref_uid_body(current, created),
                    )
                except CutoverError as error:
                    if not _conflict(error):
                        raise
                    current = self.pv(name)
            if reservation_confirmed(current, created):
                bound = self._wait_bound_claim(claim_name, _meta(created)["uid"])
                if _meta(bound)["uid"] != _meta(created)["uid"]:
                    raise CutoverError(["staging claim UID changed before it bound"])
                return bound
            self.sleep(next(delays))
        raise CutoverError(["available PV did not reserve the staging claim"])

    def _record_pair(self, member, source, destination):
        source_pv = self.pv(source["spec"]["volumeName"])
        dest_pv = self.pv(destination["spec"]["volumeName"])
        if source_pv is None or dest_pv is None:
            raise CutoverError(["a bound claim has no PV"])
        for label, pvc, pv in (("source", source, source_pv), ("destination", destination, dest_pv)):
            claim = (pv.get("spec") or {}).get("claimRef") or {}
            if (claim.get("uid"), claim.get("name"), claim.get("namespace")) != (_meta(pvc)["uid"], _meta(pvc)["name"], self.namespace):
                raise CutoverError([f"{label} PV claimRef does not match {_meta(pvc)['name']}; refusing the ownership conflict"])
            planned = self.members_by_source.get(member["sourceClaim"], member)
            if label == "source":
                expected = member.get("sourcePv") or planned.get("sourcePv")
            else:
                expected = member.get("destinationPv") or planned.get("destinationPv")
            captured_uid = member.get(label + "PvUid") or (planned.get("expected") or {}).get(label, {}).get("pvUid")
            if captured_uid and captured_uid != _meta(pv)["uid"]:
                raise CutoverError([f"{label} PV UID changed after selection"])
            if expected and expected != _meta(pv)["name"]:
                raise CutoverError([f"{label} PV is not the captured volume {expected}"])
            spec = pv.get("spec") or {}
            static = isinstance(spec.get("local") or spec.get("hostPath"), dict) or (self.frozen_nfs and isinstance(spec.get("nfs"), dict))
            identity = csi_identity(pv)
            if identity and identity[0] == "incomplete" and not static:
                raise CutoverError([f"{label} PV spec.csi has no driver and volumeHandle"])
            driver, handle = _pv_handle(pv)
            if isinstance(spec.get("iscsi"), dict):
                static = (spec.get("volumeMode") == pvc.get("spec", {}).get("volumeMode") == "Block"
                          and self.plan.get("externalWriterExclusion") == "operator-asserted")
            if (not driver or not handle) and not (static and expected):
                raise CutoverError([f"{label} PV has no CSI driver and handle"])
        handoff_pv_metadata(source_pv, dest_pv)
        drivers = observed_drivers(source_pv, dest_pv)
        member.setdefault("metadataDrivers", drivers)
        member.setdefault("pvMetadataDigest", pv_metadata_digest(source_pv, drivers))
        problems = pair_problems(source_pv, dest_pv, source, destination, self.plan["fidelity"], split_local_block=self.split_local_block, split_local_files=self.split_local_files, unix_nfs=self.plan.get("unixNfs"))
        if not (self.frozen_nfs or self.frozen_smb) and self.plan.get("externalWriterExclusion") != "operator-asserted":
            for label, pv in (("source", source_pv), ("destination", dest_pv)):
                if external_writer_status(pv) == "unproven-external":
                    problems.append(f"{label} external writers are not visible and were not asserted")
        if problems:
            raise CutoverError(problems)
        source_request = parse_quantity(source["spec"]["resources"]["requests"]["storage"])
        target_request = parse_quantity(destination["spec"]["resources"]["requests"]["storage"])
        planned = self.members_by_source[member["sourceClaim"]]
        larger = planned.get("blockGeometry") == "zero-tail"
        if larger:
            member.update(blockGeometry="zero-tail", blockCapacities=planned["blockCapacities"])
        if target_request < source_request or (not larger and target_request != source_request):
            raise CutoverError(["source and destination storage requests differ"])
        if (source["spec"].get("volumeMode") or "Filesystem") != (destination["spec"].get("volumeMode") or "Filesystem"):
            raise CutoverError(["source and destination volume modes differ"])
        source_ident, dest_ident = csi_identity(source_pv), csi_identity(dest_pv)
        if source_ident and dest_ident and source_ident[0] == "csi" and dest_ident[0] == "csi" and source_ident[2] == dest_ident[2]:
            raise CutoverError(["source and destination CSI volume handles are not distinct"])
        source_mounts = mount_option_list(source_pv)
        destination_mounts = mount_option_list(dest_pv)
        mount_report = mount_option_report(source_mounts, destination_mounts)
        if mount_report["refusals"]:
            raise CutoverError(mount_report["refusals"])
        copy_bytes = parse_quantity(source["spec"]["resources"]["requests"]["storage"])
        if source["spec"].get("volumeMode") == "Block":
            copy_bytes = bound_block_bytes(source, source_pv)
            target_bytes = bound_block_bytes(destination, dest_pv)
            if larger and member.get("blockCapacities") != {"source":copy_bytes, "target":target_bytes}:
                raise CutoverError(["raw source or target capacity changed since admission"])
            if not larger and copy_bytes != target_bytes:
                raise CutoverError(["source and destination capacity differ"])
        elif member.get("step") == "copied" and member.get("digest") and type(member.get("bytes")) is int:
            # Revalidating a copied filesystem on resume must preserve the receipt,
            # even for an empty tree. The PVC request is only a capacity estimate.
            copy_bytes = member["bytes"]
        member["sourceMountOptions"] = source_mounts
        member["destinationMountOptions"] = destination_mounts
        member["mountOptionReport"] = mount_report
        source_info, dest_info = evidence(source_pv), evidence(dest_pv)
        member.update({
            "sourceUid": _meta(source)["uid"],
            "sourcePv": _meta(source_pv)["name"],
            "sourcePvUid": _meta(source_pv)["uid"],
            "sourceHandle": (source_info.get("evidence") or {}).get("volumeHandle") or (source_info.get("evidence") or {}).get("path") or source_info.get("kind"),
            "sourceDriver": (source_info.get("evidence") or {}).get("driver") or source_info.get("kind"),
            "sourceClassification": source_info.get("classification"),
            "sourceEvidence": source_info.get("evidence"),
            "sourceEffectiveClass": inventory_class(source, source_pv),
            "destinationUid": _meta(destination)["uid"],
            "destinationPv": _meta(dest_pv)["name"],
            "destinationPvUid": _meta(dest_pv)["uid"],
            "destinationHandle": (dest_info.get("evidence") or {}).get("volumeHandle") or (dest_info.get("evidence") or {}).get("path") or dest_info.get("kind"),
            "destinationDriver": (dest_info.get("evidence") or {}).get("driver") or dest_info.get("kind"),
            "destinationClassification": dest_info.get("classification"),
            "destinationEvidence": dest_info.get("evidence"),
            "externalWriters": external_writer_status(source_pv),
            "sourceAccess": source_access_qualification(source_pv, frozen_nfs=self.frozen_nfs, frozen_smb=self.frozen_smb, unix_shared=self.plan.get("unixNfs") in unix_nfs.TWO_EXPORTS),
            "mountIdentityRequired": mount_identity_required(source_pv, dest_pv),
            "volumeMode": source["spec"].get("volumeMode") or "Filesystem",
            "storage": source["spec"]["resources"]["requests"]["storage"],
            "bytes": copy_bytes,
            "sourceSnapshot": member.get("sourceSnapshot") or source,
        })

    def ensure_retain(self):
        if len(self.plan["members"]) >= 16:
            self.assert_writer()
            with self._validation_view():
                self.assert_locks()
                if all(self.pv_by_uid(uid)["spec"].get("persistentVolumeReclaimPolicy") == "Retain"
                       for uid in self.pv_uids()):
                    return
        if not self.plan["allowSetRetain"]:
            self.assert_writer()
            self.assert_locks()
            for uid in self.pv_uids():
                if self.pv_by_uid(uid)["spec"].get("persistentVolumeReclaimPolicy") != "Retain":
                    raise CutoverError(["reclaim policy is not Retain and allowSetRetain was not set"])
            return
        for uid in self.pv_uids():
            self._set_retain(uid)

    def _set_retain(self, uid):
        for _ in range(5):
            self.assert_writer()
            self.assert_locks()
            pv = self.pv_by_uid(uid)
            if pv["spec"].get("persistentVolumeReclaimPolicy") == "Retain" and lock_holder(pv) == self.lock_token:
                return
            updated = json.loads(json.dumps(pv))
            updated["spec"]["persistentVolumeReclaimPolicy"] = "Retain"
            try:
                self.api.replace(f"/api/v1/persistentvolumes/{q(_meta(pv)['name'])}", updated)
            except CutoverError as error:
                if not _conflict(error):
                    raise
                continue
            confirmed = self.pv_by_uid(uid)
            if confirmed["spec"].get("persistentVolumeReclaimPolicy") != "Retain" or _pv_handle(confirmed) != _pv_handle(pv) or source_fingerprint(confirmed) != source_fingerprint(pv):
                raise CutoverError(["Retain confirmation failed"])
            if _meta(confirmed)["uid"] != uid:
                raise CutoverError(["PV UID changed during Retain"])
            return
        raise CutoverError(["Retain compare-and-swap failed"])

    def quiesce_and_wait(self):
        self.assert_writer()
        self.assert_locks()
        reasons = self.read_only_preflight()
        objects = self.list_objects()
        reasons.extend(workload_blockers(self.claim_names(), objects, self.plan, "plan", self.helper_uids()))
        if reasons:
            raise CutoverError(reasons)
        place_block_pairs(self, objects)
        block_release.drain_probes(self)
        self._source_placement = auto_slots.source_placement(self)
        self._mount_placement = copy_mounts.observe(self)
        ownership.check_hold(self)
        ownership.activate(self)
        if self.journal is not None:
            self.journal.setdefault("transferStats",{}).setdefault("quiescing",time.time())
        if self.plan.get("groupSnapshot") and not (self.journal or {}).get("groupSnapshot", {}).get("ready"):
            group_snapshot.validate(self)
        pod_shutdown.stop(self, dry_run=True)
        application_hooks.run_hook(self, "flush")
        if self.plan["quiesce"] == "selected":
            for action in self.plan["scale"]:
                self.scale_to_zero(action)
            pod_shutdown.stop(self, dry_run=False)
        self.wait_idle()
        flush = (self.journal.get("applicationHooks") or {}).get("flush")
        if flush and not flush.get("drained"):
            flush["drained"] = True
            self.journal = self.save_journal(self.journal)
        if self.plan.get("groupSnapshot") and not self.journal.get("groupSnapshot", {}).get("ready"):
            group_snapshot.capture(self)

    def _check_replica_set(self, current):
        if (_meta(current).get("ownerReferences") or _meta(current).get("deletionTimestamp")
                or not claims_referenced(current, {m["sourceClaim"] for m in self.plan["members"]})):
            raise CutoverError(["Select a standalone ReplicaSet mounting a source claim. Managed or unrelated sets cannot be scaled"])

    def scale_to_zero(self, action):
        reasons = self.read_only_preflight()
        if reasons:
            raise CutoverError(reasons)
        key = f"{action['apiVersion']}/{action['kind']}/{action['name']}"
        record = self.journal["scale"].get(key)
        current = self.workload(action["kind"], action["name"])
        if action["kind"] == "ReplicaSet":
            self._check_replica_set(current)
        if _meta(current)["uid"] != (record or {}).get("uid", _meta(current)["uid"]):
            raise CutoverError([f"{action['kind']}/{action['name']} UID changed"])
        replicas = (current.get("spec") or {}).get("replicas", 1)
        if record is None:
            self.assert_writer()
            self.assert_locks()
            record = {"apiVersion": action["apiVersion"], "kind": action["kind"], "name": action["name"], "uid": _meta(current)["uid"], "replicas": replicas, "restored": False}
            if replicas and self.plan.get("fidelity") == "block":
                record["rawClaims"] = sorted(claims_referenced(current, self.members_by_source))
            self.journal["scale"][key] = record
            self.journal = self.save_journal(self.journal)
        if replicas == 0:
            return
        if replicas != record["replicas"]:
            raise CutoverError([f"{action['kind']}/{action['name']} replicas are {replicas}, not the recorded {record['replicas']}"])
        ownership.check_hold(self)
        self._put_scale(action, 0, record["uid"], expected=record["replicas"])

    def _put_scale(self, action, replicas, uid, *, expected):
        path = f"/apis/{action['apiVersion']}/namespaces/{q(self.namespace)}/{self._plural(action['kind'])}/{q(action['name'])}/scale"
        for _ in range(5):
            self.assert_writer()
            ownership.check_hold(self)
            current = self.api.get(path)
            if action["kind"] in ("ReplicaSet", "StatefulSet") or "_restartTemplate" in action:
                live = self.workload(action["kind"], action["name"])
                if "_restartTemplate" in action and (
                        action["kind"] != "Deployment" or live["spec"].get("template") != action["_restartTemplate"]):
                    raise CutoverError(["Deployment template changed during restart. Check its volume references."])
                if action["kind"] == "ReplicaSet":
                    self._check_replica_set(live)
                elif replicas == 0 and (when_scaled(live) != "Retain" or operator_reason(live)
                                        or not claims_referenced(live, self.members_by_source)):
                    raise CutoverError(["StatefulSet retention, owner or claims changed. Refusing scale-down."])
                if (_meta(live).get("uid") != uid or not _meta(current).get("resourceVersion")
                        or _meta(current).get("resourceVersion") != _meta(live).get("resourceVersion")):
                    continue
            if not uid or _meta(current).get("uid") != uid:
                raise CutoverError(["scale UID changed or is missing"])
            if not _meta(current).get("resourceVersion") or _meta(current).get("deletionTimestamp"):
                raise CutoverError(["scale version is missing or the workload is terminating"])
            live_replicas = (current.get("spec") or {}).get("replicas")
            if (live_replicas is None and current.get("kind") == "Scale"
                    and current.get("apiVersion") == "autoscaling/v1" and current.get("spec") == {}):
                # The scale subresource omits the zero value of spec.replicas.
                live_replicas = 0
            if live_replicas == replicas:
                return False
            if live_replicas != expected:
                raise CutoverError([f"{action['kind']}/{action['name']} replica count changed since the recorded scale action"])
            updated = json.loads(json.dumps(current))
            updated.setdefault("spec", {})["replicas"] = replicas
            try:
                self.api.replace(path, updated)
                return True
            except CutoverError as error:
                if not _conflict(error):
                    raise
        raise CutoverError([f"{action['kind']}/{action['name']} scale compare-and-swap failed"])

    def wait_idle(self):
        deadline = self.now() + self.idle_wait
        delays = poll_delays()
        while True:
            self.assert_writer()
            self.assert_locks()
            reasons = workload_blockers(self.claim_names(), self.list_objects(), self.plan, "write", self.helper_uids())
            attached = self.attachments_present()
            blocking = [reason for reason in reasons if "still consumes" not in reason and "replicas are" not in reason]
            if blocking:
                raise CutoverError(blocking)
            if not reasons and not attached:
                return
            if self.now() >= deadline:
                raise CutoverError(reasons or ["a group volume is still attached"])
            self.sleep(next(delays))

    def ensure_run_state(self):
        name = self.plan.get("stateClaim")
        if not name:
            return
        if name in self.claim_names():
            raise CutoverError(["run state must be a separate claim"])
        identity = self.journal.get("stateClaimIdentity")
        path = f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims/{q(name)}"
        try:
            claim = self.api.get(path)
        except CutoverError as error:
            if not _missing(error):
                raise
            if identity and identity.get("uid"):
                raise CutoverError(["the recorded run-state PVC is missing"])
            if not identity:
                self.journal["stateClaimIdentity"] = {"name": name, "token": uuid.uuid4().hex}
                self.journal = self.save_journal(self.journal)
                identity = self.journal["stateClaimIdentity"]
            body = run_state_claim(self.plan, name)
            body["metadata"]["annotations"] = {"k8ator.example/state-token": identity["token"]}
            claim = self.api.create(path.rsplit("/", 1)[0], body)
        meta = _meta(claim)
        if (not identity or identity.get("name") != name or not meta.get("uid")
                or (meta.get("annotations") or {}).get("k8ator.example/state-token") != identity["token"]
                or (identity.get("uid") and meta["uid"] != identity["uid"])):
            raise CutoverError(["a different PVC occupies the run-state name"])
        if "scanScratchBytes" in self.plan:
            wanted = run_state_claim(self.plan,name)["spec"]["resources"]["requests"]["storage"]
            actual = claim["spec"]["resources"]["requests"]["storage"]
            if parse_quantity(actual) < parse_quantity(wanted):
                raise CutoverError(["the run-state claim is smaller than the plan's scan scratch reservation"])
        if not identity.get("uid"):
            identity["uid"] = meta["uid"]
            self.journal = self.save_journal(self.journal)

        self._wait_for_run_state(claim, identity, path)

    def _wait_for_run_state(self, claim, identity, path):
        """Only immediate binding can complete without a scheduled copy Pod."""
        from .block_cutover import STARTUP_SECONDS
        storage = claim["spec"].get("storageClassName")
        deadline = self.now() + STARTUP_SECONDS
        delays = poll_delays()
        checked_mode = False
        while True:
            meta = _meta(claim)
            spec = claim.get("spec") or {}
            phase = (claim.get("status") or {}).get("phase")
            if (meta.get("deletionTimestamp") or phase == "Lost"
                    or meta.get("uid") != identity["uid"] or spec.get("storageClassName") != storage
                    or (meta.get("annotations") or {}).get("k8ator.example/state-token") != identity["token"]):
                raise CutoverError(["Run-state claim was lost, changed or deleted while waiting for storage"])
            if phase == "Bound" and spec.get("volumeName"):
                return
            if not checked_mode:
                if not storage:
                    return
                try:
                    obj = self.api.get("/apis/storage.k8s.io/v1/storageclasses/" + q(storage))
                except CutoverError as error:
                    # A legacy role may lack this read. Never block a delayed
                    # binding class waiting for a Pod that we have yet to create.
                    if _missing(error) or getattr(error, "http_code", None) == 403:
                        return
                    raise
                if not obj or obj.get("volumeBindingMode", "Immediate") != "Immediate":
                    return
                checked_mode = True
            remaining = deadline - self.now()
            if remaining <= 0:
                raise CutoverError(["K8ator's temporary run-state claim did not bind. Check its storage class and PVC events."])
            self.sleep(min(remaining, next(delays)))
            claim = self.api.get(path) or {}

    def capacity_bytes(self, claim_name):
        claim = self.pvc(claim_name) or {}
        text = str((((claim.get("status") or {}).get("capacity") or {}).get("storage") or ""))
        try:
            return parse_quantity(text)
        except CutoverError:
            return None

    def run_staged_group(self):
        if any(member.get("volumeMode") == "Block" for member in self.plan["members"]):
            raise CutoverError(["staged group execution requires filesystem members"])
        if not self.journal.get("stagePass") and any(
            member.get("step") not in {"", "pending", "identified", None} for member in self.journal["members"].values()
        ):
            raise CutoverError(["legacy staged journal needs review before resuming a handoff"])
        if not self.journal.get("finalRequested"):
            if not self.journal.get("stagePass"):
                self.start_stage_pass("initial", 0)
            self.online_pass()
            self.wait_for_warm_control()
            if self.journal.get("phase") == "aborted":
                return
        try:
            self._require_expected()
        except CutoverError:
            self.journal["phase"] = "identity-check-failed"
            self.journal = self.save_journal(self.journal)
            raise
        from .worker_policy import select_startup_recovery
        select_startup_recovery(self, "final")
        self.quiesce_and_wait()
        self._require_expected()
        self.start_stage_pass("final-quiesced", self.journal.get("refreshNumber", 0))
        self.copy_all()
        if any(member.get("finalPass") != self.journal["passGeneration"] for member in self.journal["members"].values()):
            raise CutoverError(["the group has no frozen final receipt for every claim"])

    def start_stage_pass(self, kind, number):
        if self.journal.get("stagePass") == kind and self.journal.get("refreshNumber") == number:
            return
        for member in self.journal["members"].values():
            if _step_reached(member.get("step"), "source-released"):
                raise CutoverError(["a claim has entered handoff and cannot start another copy pass"])
            if member.get("helperUid"):
                name = helper_pod_name(self.namespace, self.plan["runId"], member["sourceClaim"])
                deadline = self.now() + 90
                while (pod := self.pod(name)) is not None:
                    if _meta(pod).get("uid") != member["helperUid"] or self.now() >= deadline:
                        raise CutoverError(["the prior helper has not released its name"])
                    self.sleep(1)
            state = self.journal.get("stateClaimIdentity") or {}
            member.pop("preparedStateUid", None)
            if (kind == "final-quiesced" and member.get("copyPass") in {"initial", "warm"}
                    and member.get("step") == "copied" and member.get("digest")
                    and member.get("helperUid") and member["helperUid"] == member.get("writePermit")
                    and self.plan.get("warm") and not self.plan.get("fileOwners")
                    and not self.plan.get("unixNfs") and not self.plan.get("cloneSeed")
                    and self.plan["fidelity"] == "posix" and member.get("volumeMode") == "Filesystem"
                    and self.journal.get("filesystemStartupRecovery") is True
                    and state.get("uid") and state.get("token") and state.get("name") == self.plan.get("stateClaim")):
                member["preparedStateUid"] = state["uid"]
            for key in ("helperUid", "helperToken", "writePermit", "receiptBinding", "digest", "digestFormat", "mtimeDigest", "finalPass"):
                member.pop(key, None)
            nvme_transfer.retire_pass(member)
            # A prior pass can never authorize a write or a retry in this pass.
            # destinationWritten remains true for abort and restore decisions.
            for key in ("copyPlacement", "workerFailover", "copySample", "fileMountRetry", "nvmeRecovery", "progress", "warmNode", "sharePublication"):
                member.pop(key, None)
            member.update(step="pending", done=0, written=False, copyPass=kind)
        # Publish the refresh number and busy state in one journal CAS. Preparing
        # clones and run storage may take minutes before the first helper starts.
        if kind == "warm":
            self.journal["phase"] = "refreshing"
        self.journal.update(stagePass=kind, refreshNumber=number, passGeneration=self.generation + 1)
        self.journal = self.save_journal(self.journal)

    def claim_scheduled_start(self, current, control, action):
        """Race cancellation, rescheduling and refresh against one exact ConfigMap version."""
        from .schedule import start_window
        # Calendar schedules use UTC wall time. self.now measures elapsed time for local deadlines.
        when = control.get("notBefore")
        if not when or start_window(when, time.time()) != "due":
            return False
        recorded = journal_codec.decode(current["data"]["journal"])
        if (recorded.get("generation") != self.generation or recorded.get("writerPodUid") != self.writer_uid
                or recorded.get("phase") != ("warm" if action == "finalize" else "waiting-start")
                or control.get("n", 0) != recorded.get("refreshNumber", 0)):
            raise CutoverError(["The scheduled request no longer belongs to this worker"])
        self._require_expected()
        if action == "finalize":
            ownership.check_hold(self)
        if workload_blockers(self.claim_names(), self.list_objects(), self.plan, "plan", self.helper_uids()):
            return False
        if start_window(when, time.time()) != "due":
            return False
        request = json.dumps({"action": action, "n": control.get("n", 0)})
        meta = _meta(current)
        body = self._journal_body(recorded, meta["resourceVersion"], meta["uid"], meta.get("annotations"))
        body["data"]["control"] = request
        try:
            saved = self.api.replace(self.config_path(), body)
        except CutoverError as error:
            if _conflict(error):
                return False
            raise
        if _meta(saved).get("uid") != meta["uid"] or saved.get("data", {}).get("control") != request:
            raise CutoverError(["Unable to confirm scheduled start"])
        return True

    def wait_for_offline_start(self):
        # No locks, Retain changes, scale operations, or manager holds before the scheduled start.
        self.journal["phase"] = "waiting-start"
        self.journal = self.save_journal(self.journal)
        while True:
            self.assert_writer()
            current = self.read_config()
            control = json.loads(current["data"].get("control") or "{}")
            if control.get("action") == "cancel":
                self.journal.update(phase="aborted", cancelledSchedule=True)
                self.journal = self.save_journal(self.journal)
                return False
            if control.get("action") == "start" or self.claim_scheduled_start(current, control, "start"):
                self.journal.update(phase="adopted", startClaimed=True)
                self.journal = self.save_journal(self.journal)
                return True
            self.sleep(2)

    def wait_for_warm_control(self):
        """Resume a numbered refresh once, and persist final intent before quiescing."""
        while True:
            self.journal["phase"] = "warm"
            self.journal = self.save_journal(self.journal)
            while True:
                self.assert_writer()
                self.assert_locks()
                current = self.read_config() or {}
                control = json.loads((current.get("data") or {}).get("control") or "{}")
                action = control.get("action")
                number = int(control.get("n") or 0)
                if action == "cancel":
                    self.rollback(cancel=True, waiting=True)
                    return
                if action == "finalize" or (
                        number == self.journal["refreshNumber"]
                        and self.claim_scheduled_start(current, control, "finalize")):
                    self.journal.update(phase="finalizing", finalRequested=True)
                    self.journal = self.save_journal(self.journal)
                    return
                if action == "refresh" and number > self.journal["refreshNumber"]:
                    self.start_stage_pass("warm", number)
                    self.online_pass()
                    break
                self.sleep(2)

    def online_pass(self):
        if self.plan.get("cloneSeed"):
            clone_seed.prepare(self)
        self.copy_all()
        if self.plan.get("cloneSeed"):
            clone_seed.release(self)

    def check_copy_placement(self, member):
        if clone_seed.active(self.plan, member):
            clone_seed.check(self, member)
        if (self.plan.get("parallelCopies", 1) in (1, "auto")
                and not (member.get("copyRecovery") or {}).get("waiting")):
            return self.before_copy_write(member)
        # The group already crossed the idle barrier. In-flight helpers may
        # attach other disjoint pairs. Every swap rechecks all attachments.
        self._attachment_scope = {member["sourcePv"], member["destinationPv"]}
        try:
            return self.before_copy_write(member)
        finally:
            self._attachment_scope = None

    # A queued copy can wait through changes in the cluster. Recheck authority at the point
    # where the worker would first be allowed to modify the destination.
    def before_copy_write(self, member):
        ownership.check_hold(self)
        if not self.plan.get("warm") or self.journal.get("stagePass") == "final-quiesced":
            if (member.get("copyRecovery") or {}).get("waiting"):
                return self.before_write(detach_wait=self.idle_wait)
            return self.before_write()
        # Read each pinned PV once for both identity and lock ownership.
        # Placement uses the very same PVC/PV observations. The context ends
        # before the caller can save intent, yield or create a helper.
        with self._validation_view(claims=True):
            self._require_expected()
            self.assert_writer()
            self.assert_locks()
            self._online_placement()
        self.assert_writer()

    def _online_placement(self):
        destinations = {member["destinationClaim"] for member in self.plan["members"]}
        if self.plan.get("cloneSeed"):
            destinations.update(clone_seed.name_for(self.plan, m["sourceClaim"]) for m in self.plan["members"])
        objects = self.list_objects()
        blockers = workload_blockers(destinations, objects, {**self.plan, "quiesce": "manual", "scale": []}, "write", self.helper_uids())
        issued = self.helper_uids()
        for member in self.journal["members"].values():
            if clone_seed.active(self.plan, member):
                member.pop("warmNode", None)
                continue
            source = self.pvc(member["sourceClaim"])
            consumers = [pod for pod in objects if pod.get("kind") == "Pod" and _meta(pod).get("uid") not in issued
                         and claims_referenced(pod, {member["sourceClaim"]})]
            from .inventory import published_claims, separate_online_mount
            member.pop("sharePublication", None)
            if (source or {}).get("spec", {}).get("accessModes") == ["ReadWriteOncePod"]:
                blockers.append("RWOP online copy needs a temporary clone. Review the migration plan.")
            elif consumers and member["sourceClaim"] in published_claims(consumers):
                pv = self.pv(member["sourcePv"])
                if pv and self.plan.get("unixNfs"):
                    # Request the existing RWO publication on the writer's node.
                    # The unprivileged copy process still gets only a read-only bind.
                    member["sharePublication"] = True
                elif not pv or separate_online_mount(pv["spec"]):
                    blockers.append(f"{member['sourceClaim']} now has a writable CSI mount. Review temporary copies or use one pass.")
            nodes = {(pod.get("spec") or {}).get("nodeName") for pod in consumers}
            access = (source or {}).get("spec", {}).get("accessModes")
            if self.plan.get("unixNfs") in unix_nfs.TWO_EXPORTS and access == ["ReadWriteMany"]:
                member.pop("warmNode", None)
                member.pop("sharePublication", None)
                continue
            if consumers and (access != ["ReadWriteOnce"] or len(nodes) != 1 or not all(nodes)):
                blockers.append(f"{member['sourceClaim']} has no legal same-node warm mount")
            if consumers:
                member["warmNode"] = next(iter(nodes)) if len(nodes) == 1 else None
                if self.plan.get("copyNode") and self.plan["copyNode"] != member["warmNode"]:
                    blockers.append("The configured copy node does not match the live application node")
            else:
                member.pop("warmNode", None)
        if blockers:
            raise CutoverError(blockers)

    @staticmethod
    def _finished_on(pod, member, node):
        return (pod and member.get("helperUid") and _meta(pod).get("uid") == member["helperUid"]
                and not _meta(pod).get("deletionTimestamp") and pod.get("spec", {}).get("nodeName") == node
                and pod.get("status", {}).get("phase") == "Succeeded")

    def _collect_released_copies(self, state):
        """Collect late terminal receipts under the original spec, never its old grant."""
        node, width = state.get("slotNode"), state.get("ceiling")
        if (state.get("selection") != "released" or self.plan["fidelity"] != "posix"
                or not node or not state.get("slotNodeUid") or type(width) is not int
                or not 1 < width <= len(self.plan["members"])):
            return
        pending = [m for m in self.journal["members"].values() if m.get("step") == "copying"]
        if not pending or len(pending) > width:
            return
        worker = self.api.get("/api/v1/nodes/" + q(node))["metadata"]
        if worker.get("uid") != state["slotNodeUid"] or worker.get("deletionTimestamp"):
            return
        for member in pending:
            name = helper_pod_name(self.namespace, self.plan["runId"], member["sourceClaim"])
            pod = self.pod(name)
            if (not self._finished_on(pod, member, node) or not member.get("helperToken")
                    or not member.get("receiptBinding") or member.get("intent") != "copy"
                    or member.get("workerFailover") or member.get("fileMountRetry")):
                return
        original = self.plan
        try:
            # Reuse the regular pin, lock, token, pod spec and receipt checks.
            # The completed pods can disappear between inspection and collection.
            self.plan = dict(original, parallelCopies=width, automaticRequests=True,
                             releasedNode=node, collectOnly=True)
            for member in pending:
                self.copy_member(member["sourceClaim"])
        finally:
            self.plan = original

    @timing.session
    @control_pressure.monitor
    def copy_all(self):
        if self.before_copy:
            self.before_copy()
        self.ensure_run_state()
        if self.plan.get("parallelCopies") != "auto":
            return self._copy_pass()
        with self._validation_view():
            volumes = self._pinned_volumes()
        raw = self.plan.get("fidelity") == "block"
        choice = auto_slots.select(self.plan, volumes, self.api, source=getattr(self, "_source_placement", None))
        self._storage_key = copy_pool.storage_key(volumes, choice.node)
        self._copy_capacity = choice.copies
        if self.plan.get("copyLimit", 200) < choice.copies:
            choice = auto_slots.Selection(self.plan["copyLimit"], choice.bindings, choice.reason,
                                          choice.node if self.plan["copyLimit"] > 1 else "")
        state = copy_control.start(self.journal, choice.copies)
        if state.get("selection") == "released" and not state.get("finished"):
            self._collect_released_copies(state)
            state = self.journal["transferStats"]
        if any(m.get("step") == "copying" for m in self.journal["members"].values()):
            # Never issue a different Pod spec for a journaled helper.
            if state["ceiling"] != choice.copies or state.get("slotNode", "") != choice.node:
                # Placement can shrink after a helper exits. Keep the actual
                # error visible when a Job retry encounters that second guard.
                for name, row in self.journal["members"].items():
                    progress = row.get("progress") or {}
                    if (row.get("step") == "copying" and progress.get("phase") == "failed"
                            and row.get("helperUid") and row["helperUid"] == progress.get("failedHelperUid")
                            and progress.get("error")):
                        raise CutoverError([f"{name} copy failed. {progress['error']}",
                                            "Automatic capacity changed. No replacement copy was started."])
                raise CutoverError(["Automatic capacity changed with a copy in progress. Recheck placement and quota before retrying."])
        if not state.get("finished"):
            state.update(ceiling=choice.copies, limit=min(2, choice.copies), slotNode=choice.node,
                         selection=choice.reason)
        if (raw or choice.reason == "released") and choice.node:
            state["slotNodeUid"] = self._source_placement.uid
        self._binding_ceiling = min(choice.bindings, choice.copies) if raw else choice.bindings
        state["bindingCeiling"] = self._binding_ceiling
        original = self.plan
        try:
            self.plan = dict(original, parallelCopies=choice.copies)
            if choice.copies > 1:
                self.plan["automaticRequests"] = True
                if choice.reason == "released":
                    # Keep normal fencing and replacement eligibility. A fixed
                    # copyNode disables both, even after the old worker is gone.
                    self.plan["releasedNode"] = choice.node
                elif not raw:
                    self.plan["copyNode"] = choice.node
                # Raw helpers retain per-pair blockNode affinity. A fixed
                # copyNode would bypass ordered detach and fenced recovery.
            self._copy_pass(checked=True, volumes=volumes)
        finally:
            self.plan = original

    def _copy_pass(self, *, checked=False, volumes=()):
        members = self.journal["members"]
        names = sorted(members, key=lambda n: (members[n].get("step") != "copying", n))
        limit = self.plan.get("parallelCopies", 1)
        stats = copy_control.start(self.journal, limit)
        if "copyLimit" in self.plan:
            stats["copyLimit"] = self.plan["copyLimit"]
        pooled = bool(self.plan.get("copyPool"))
        self._copy_failed = False
        if limit == 1 and not pooled:
            try:
                for name in names:
                    self.copy_member(name)
            except Exception:
                if any((m.get("mountWait") or m.get("stageRetry") or m.get("rawWait")) and m.get("step") == "copying" for m in self.journal["members"].values()):
                    self.assert_writer()
                    self.journal.update(phase="copy-blocked", reopenAuthorized=False)
                    self.journal = self.save_journal(self.journal)
                raise
        else:
            if not checked and limit > 1:
                self.check_parallel_volumes()
            window = copy_control.Window(limit, self.now)
            share = copy_pool.Share(self, "copy", limit) if pooled else None
            if share:
                # The controller ramps the shared path. Keep local pressure
                # checks active even for a manually selected maximum.
                window.limit = limit
            pacer = None

            def admission():
                width = gate()
                if not share:
                    return width
                rows = self.journal["members"].values()
                active = sum(v.get("step") == "copying" for v in rows)
                left = sum(not v.get("digest") for v in rows)
                if not left:
                    return width  # Only reconcile finished rows, no new helper.
                if pacer:
                    # Ask for less capacity during a startup burst. Outstanding
                    # UIDs remain charged until ordinary receipt verification.
                    live = {v["helperUid"] for v in rows if v.get("step") == "copying" and v.get("helperUid")}
                    width = pacer.constrain(width, live)
                granted = share.limit(width, active, left, window.stalled)
                self.journal["transferStats"]["limit"] = granted
                return granted

            def gate():
                if (self.plan["fidelity"] == "block" or self.plan.get("releasedNode")) and any(
                        m.get("workerFailover") or m.get("copyRecovery") for m in self.journal["members"].values()):
                    # Never use the old worker's capacity to start a new pair
                    # after a recovery. Issued helpers still drain normally.
                    window.limit = 1
                    self.plan.pop("releasedNode", None)
                state = self.journal["transferStats"]
                window.limit, held = self.pressure.constrain(window.limit, state, "copy")
                if held:
                    window.since = self.now()
                if not share:
                    state["limit"] = window.limit
                return window.limit

            def adjust(active, elapsed):
                gate()
                state = self.journal["transferStats"]
                markers, mounts = {}, {}
                for name, row in self.journal["members"].items():
                    if row.get("step") != "copying":
                        continue
                    markers[name] = (row.get("copySample") or {}).get("at")
                    uid = row.get("helperUid")
                    if uid in self._mount_stages:
                        mounts[name] = self._mount_stages[uid]
                finished = sum(1 for v in self.journal["members"].values() if v.get("digest"))
                held = state.get("copyPressure", {}).get("holding", False)
                width = window.adjust(active, elapsed, markers, completed=finished, held=held, mounts=mounts)
                state.update(peak=max(window.peak,state["peak"]), reason=window.reason)
                if share:
                    admission()
                else:
                    state["limit"] = width
                return width
            try:
                if self.journal["transferStats"].get("finished"):
                    # Reconcile any remaining helper cleanup without rewriting
                    # the completed pass's limits with the new writer's startup.
                    for name in names:
                        self.copy_member(name)
                else:
                    # A replacement must poll every existing helper regardless
                    # of a lower new grant. A completed row only needs cleanup.
                    replay = sum(members[n].get("step") == "copying" for n in names)
                    def admit():
                        nonlocal replay
                        if replay:
                            replay -= 1
                            return limit
                        # Let existing copies release the shared state disk before replay.
                        if any((r.get("stageRetry") or {}).get("state") == "draining"
                               for r in self.journal["members"].values()):
                            return 1
                        width = admission()
                        if width > 1 and self.plan.get("releasedNode"):
                            width = min(width, auto_slots.file_window(self, volumes))
                        return width
                    def queued_copy(name):
                        try:
                            yield from self.copy_steps(name)
                        except Exception:
                            self._copy_failed = True
                            raise
                    overlap = (len(names) >= 16 and self.plan["fidelity"] == "posix" or
                               self.plan["fidelity"] == "block" and self.plan.get("automaticRequests"))
                    pace = self._bulk_overlap_allowed if overlap else None
                    responsive = (overlap and self.plan["fidelity"] == "posix"
                                  and self.journal.get("finalRequested") is True and pooled)
                    if responsive:
                        def pace():
                            if window.stalled or not self._bulk_overlap_allowed() or share.count <= 0:
                                return False
                            if pacer:
                                return pacer.can_poll(share.reason)
                            return share.reason not in ("stall", "api", "slower", "waiting")
                    # Resume every issued worker before pacing fresh admissions.
                    # This observation belongs to the current coordinator only.
                    if responsive and not replay and "copyLimit" not in self.plan:
                        pacer = copy_control.StartupPacer(self.now)
                    self._startup_pacer = pacer
                    try:
                        run_copy_queue(names, limit, queued_copy, self.sleep, adjust, admit,
                                       pace_refill=pace, responsive=responsive, startup_pacer=pacer)
                    finally:
                        self._startup_pacer = None
                        if pacer:
                            self.journal["transferStats"].update(delayedStarts=len(pacer.delayed),
                                                                  deferredBursts=pacer.deferred,
                                                                  startupBacklogs=pacer.backlogs,
                                                                  peakStartupWait=pacer.peak_waiting)
            except Exception:
                self.assert_writer()
                self.journal.update(phase="copy-blocked", reopenAuthorized=False)
                self.journal = self.save_journal(self.journal)
                raise
            finally:
                if share:
                    share.close()
        copy_control.finish(self.journal)
        self.journal = self.save_journal(self.journal)

    def _pinned_volumes(self):
        volumes = []
        for member in self.plan["members"]:
            for side in ("source", "destination"):
                volume = self.pv(member[side + "Pv"]) or {}
                if _meta(volume).get("uid") != member["expected"][side]["pvUid"]:
                    raise CutoverError(["A parallel copy PV identity changed"])
                volumes.append(volume)
        return volumes

    def check_parallel_volumes(self):
        if not copy_control.independent(self._pinned_volumes(), self.plan["copyNode"], self.plan.get("parallelDrivers", [])):
            raise CutoverError(["Concurrent copies require disjoint local directories or independent volumes from an approved CSI driver"])

    def finish_steps(self, steps):
        delays = poll_delays()
        while True:
            try:
                next(steps)
            except StopIteration as done:
                return done.value
            self.sleep(next(delays))

    def copy_member(self, name):
        return self.finish_steps(self.copy_steps(name))

    def mark_missing_helper(self, member):
        reason = "Worker disappeared before verification. Inspect the staging PVC and use a new target for another attempt."
        member.setdefault("progress", {}).update(phase="failed", verified=False, writeAttempted=True,
                                                 beforeWrite=False, error=reason, failedHelperUid=member["helperUid"])
        member["intent"] = ""
        self.journal.update(phase="copy-blocked", reopenAuthorized=False)
        self.journal = self.save_journal(self.journal)
        raise CutoverError([reason])

    def copy_steps(self, name):
        member = self.journal["members"][name]
        if member.get("digest") and member.get("step") in {"copied", "source-released", "rebuilt-created", "destination-released", "rebound"}:
            if member.get("helperUid"):
                self.remove_verified_helper(member)
            return
        if getattr(self, "_raw_observing", False) is True:
            from . import raw_observer
            report = yield from raw_observer.observe(self, name)
            yield from self.accept_copy(name, report)
            return
        if member.get("step") != "copying":
            timing.admitted()
        progress = member.get("progress") or {}
        # Retry proof is the journal. A file on the volume, including a user file
        # named .k8ator-group-attempt, is not evidence that this run may discard or recopy.
        if progress.get("writeAttempted") or progress.get("targetCleared"):
            self.journal["phase"] = "copy-blocked"
            self.journal["reopenAuthorized"] = False
            raise CutoverError([MANUAL_RESET])
        self.check_copy_placement(member)
        if not self.plan["confirmOverwriteDestination"]:
            raise CutoverError(["copying requires confirmOverwriteDestination"])
        # A new pinned filesystem helper has no prior writer to adopt.
        # _helper_steps immediately saves intent, token and live binding
        # together before the first Pod operation. A crash before that save
        # leaves a pending claim with no helper, and a crash after it leaves
        # the full recovery record. Keep the separate barrier on replay.
        combined = (member.get("step") == "pending" and member.get("volumeMode") == "Filesystem"
                    and self.plan["fidelity"] == "posix" and self.members_by_source[name].get("expected")
                    and not any(member.get(k) for k in ("helperUid", "helperToken", "writePermit",
                        "receiptBinding", "intent", "fileMountRetry", "copyRecovery", "copyMounts",
                        "workerFailover", "stageRetry", "copyPlacement", "sourceHoldUid"))
                    and not self.plan.get("cloneSeed"))
        member["intent"] = "copy"
        member["total"] = self.capacity_bytes(member["sourceClaim"])
        member["done"] = 0
        member["step"] = "copying"
        self.journal["phase"] = "copying"
        if not combined:
            self.journal = self.save_journal(self.journal)
            self.check_copy_placement(member)
        report = yield from self.helper_steps(self.journal["members"][name])
        yield from self.accept_copy(name, report)

    def accept_copy(self, name, report):
        member = self.journal["members"][name]
        binding = member.get("receiptBinding") or self.live_binding(member)
        stage = member.get("copyPass")
        if stage in {"initial", "warm"}:
            if clone_seed.active(self.plan, member):
                clone_seed.check(self, member)
            checked = []
            if stage == "initial" and report.get("onlineReconciliations") == 1:
                member["onlineReconciliations"] = 1
            if (report.get("pass") != stage or report.get("cutoverEligible") is not False or not report.get("sha256")
                    or any(report.get(key) != binding.get(key) for key in ("runId", "generation", "namespace", "source", "destination", "clusterUid", "namespaceUid"))):
                checked.append("staging receipt does not match the issued pass and mounted volumes")
        else:
            checked = evaluate_cutover_receipt(report, binding)
            if member.get("volumeMode") != "Block":
                from .fresh_read import DIGEST_FORMAT
                digest = report.get("readbackDigest") if isinstance(report, dict) else None
                if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                        or not re.fullmatch(r"[0-9a-f]{64}", str(report.get("mtimeDigest") or ""))
                        or report.get("digestFormat") != DIGEST_FORMAT or report.get("exactFullTree") is not True):
                    checked.append("the frozen filesystem pass requires a full data and metadata readback")
        if self.plan.get("unixNfs") and (not isinstance(report, dict) or report.get("unixNfs") != self.plan["unixNfs"]
                or report.get("nativeNfs4Acl") != self.plan.get("nativeNfs4Acl")
                or report.get("unixPosixAcl") != self.plan.get("unixPosixAcl")
                or (self.plan.get("linkAware") and report.get("fidelity", {}).get("metadata", {}).get("hardLinks") != "verified")):
            checked.append("Unix NFS verification receipt is missing")
        if checked:
            raise CutoverError(checked)
        if member.get("stageRetry"):
            stage_retry.require_receipt(member, report)
        nvme_transfer.check_continuity(member)
        if not nvme_transfer.validate(member, report):
            raise CutoverError(["NVMe transfer proof did not match the approved copy worker"])
        if report.get("nvmeTransfer"):
            member["nvmeTransfer"] = report["nvmeTransfer"]
        if member.get("volumeMode") == "Block" and isinstance(report.get("fidelity"), dict):
            raw_metadata = report["fidelity"].get("metadata") or {}
            member["blockVerification"] = {k: raw_metadata[k] for k in
                ("geometry", "fullDeviceDigest", "writtenBytes", "zeroTailBytes", "sampleSha256", "logicalSector")
                if k in raw_metadata}
            block_ready.require_proof(member)
            restart = (member.get("copyRecovery") or {}).get("restart")
            if restart:
                target = (member.get("blockCapacities") or {}).get("target", member["bytes"])
                if (report.get("sha256") != restart["sha256"] or report.get("bytes") != restart["prefixBytes"]
                        or raw_metadata.get("writtenBytes") != target or raw_metadata.get("logicalSector") != restart["sector"]
                        or member.get("helperUid") != member.get("writePermit")
                        or member.get("helperUid") == member["copyRecovery"]["uid"]):
                    raise CutoverError(["The replacement did not prove a complete raw volume rewrite"])
                member.pop("progress", None)
        member["digest"] = report.get("readbackDigest") or report.get("sha256")
        if report.get("readbackDigest"):
            member["digestFormat"] = report["digestFormat"]
            if report.get("mtimeDigest"):
                member["mtimeDigest"] = report["mtimeDigest"]
        if stage == "final-quiesced":
            member["finalPass"] = self.journal["passGeneration"]
        member["written"] = True
        member["done"] = member.get("total") or report.get("bytes")
        member["bytes"] = report.get("bytes")
        member["step"] = "copied"
        member["intent"] = ""
        self.journal["destinationWritten"] = True
        self.journal["phase"] = "copying"
        self.journal = self.save_journal(self.journal)
        self.remove_verified_helper(self.journal["members"][name])
        if self.plan.get("releasedNode") or (member.get("volumeMode") == "Block" and self.plan.get("automaticRequests")):
            # Free the slot only when both attachment records have gone.
            # Yield so sibling helpers keep receiving permits and cleanup.
            deadline = self.now() + self.idle_wait
            # This generator keeps its slot until BOTH attachments disappear.
            # Only its own verified cleanup can explain a lingering attachment.
            retiring = self.plan.get("releasedNode") and member.get("helperUid")
            if retiring:
                self._retiring_helpers[name] = (member["helperUid"], self.now())
            try:
                while block_release.pending(self, {member["sourcePv"], member["destinationPv"]}):
                    if self.now() >= deadline:
                        raise CutoverError(["The verified volume pair did not detach. Check storage events."])
                    yield
            finally:
                if retiring:
                    self._retiring_helpers.pop(name, None)

    @contextlib.contextmanager
    def _pair_view(self, member, *, after_ack=False):
        """One bounded set of independent GETs for a single pinned pair.

        Always drain all readers. The view must end before any write, journal
        update, iterator yield, new poll, or plan-wide validation. In particular
        a completed guard is never a cache for the subsequent DELETE.
        """
        if (not self.plan.get("runVolumeInventory") or not isinstance(self.api, Api)
                or getattr(self, "_view", None) is not None or not self._bulk_overlap_allowed(named=True)):
            yield
            return
        names = [member[k] for k in ("sourceClaim","destinationClaim","sourcePv","destinationPv")]
        paths = [f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims/{q(n)}" for n in names[:2]]
        paths += ["/api/v1/persistentvolumes/" + q(n) for n in names[2:]]
        if after_ack:
            # The exact destination PV has just acknowledged the reservation.
            # Only the two claim names and retained source are still needed.
            names.pop()
            paths.pop()
        rows = self.api.read_batch(paths)
        if len(rows) != len(names) or any(row is not None and _meta(row).get("name") != n
                                 for n, row in zip(names, rows)):
            raise CutoverError(["Inconsistent volume pair identities"])
        self._view = {"pvc":dict(zip(names[:2],rows[:2])), "pv":dict(zip(names[2:],rows[2:]))}
        try:
            yield
        finally:
            self._view = None

    def _confirm_prepared_state(self, member):
        state = self.journal.get("stateClaimIdentity") or {}
        if (state.get("uid") != member["preparedStateUid"] or not state.get("token")
                or not state.get("name") or state["name"] != self.plan.get("stateClaim")):
            raise CutoverError(["the prepared run state changed before final copy"])
        # Recheck the separate state PVC at launch and again before granting
        # the Pod-specific permit. A name or directory alone proves nothing.
        claim = self.api.get(f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims/{q(state['name'])}")
        meta = _meta(claim or {})
        if (meta.get("uid") != state["uid"] or meta.get("name") != state["name"]
                or meta.get("namespace") != self.namespace or meta.get("deletionTimestamp")
                or (meta.get("annotations") or {}).get("k8ator.example/state-token") != state["token"]
                or (claim.get("status") or {}).get("phase") != "Bound"
                or not (claim.get("spec") or {}).get("volumeName")):
            raise CutoverError(["the prepared run-state claim is no longer bound to its approved identity"])

    def live_binding(self, member):
        if member.get("preparedStateUid"):
            self._confirm_prepared_state(member)
        with self._pair_view(member):
            return self._binding_receipt(member)

    def _binding_receipt(self, member):
        source = self.pvc(member["sourceClaim"])
        destination = self.pvc(member["destinationClaim"])
        source_pv = self.pv(member["sourcePv"])
        destination_pv = self.pv(member["destinationPv"])
        if not source or not destination or not source_pv or not destination_pv:
            raise CutoverError(["current PVC or PV identity disappeared before the final pass"])
        for side, claim, pv in (("source", source, source_pv), ("destination", destination, destination_pv)):
            ref = pv["spec"].get("claimRef") or {}
            if (not member.get(side + "Uid") or _meta(claim).get("uid") != member[side + "Uid"]
                    or not member.get(side + "PvUid") or _meta(pv).get("uid") != member[side + "PvUid"]
                    or _meta(claim).get("deletionTimestamp") or _meta(pv).get("deletionTimestamp")
                    or claim["spec"].get("volumeName") != member[side + "Pv"]
                    or (ref.get("name"), ref.get("namespace"), ref.get("uid")) !=
                       (member[side + "Claim"], self.namespace, member[side + "Uid"])
                    or any((v.get("status") or {}).get("phase") != "Bound" for v in (claim, pv))):
                raise CutoverError([f"{side} PVC or PV binding changed. Refusing to grant copy access."])
        return {
            "runId": self.plan["runId"],
            "generation": self.generation,
            "namespace": self.namespace,
            "bytes": member.get("bytes"),
            "blockCapacities":member.get("blockCapacities"),
            "volumeMode": member.get("volumeMode") or "Filesystem",
            "source": {"claimUid": _meta(source)["uid"], "pvUid": _meta(source_pv)["uid"]},
            "destination": {"claimUid": _meta(destination)["uid"], "pvUid": _meta(destination_pv)["uid"]},
            "clusterUid": self.plan.get("clusterUid"),
            "namespaceUid": self.plan.get("namespaceUid"),
        }

    def run_helper(self, member):
        return self.finish_steps(self.helper_steps(member))

    def helper_steps(self, member):
        try:
            return (yield from self._helper_steps(member))
        finally:
            row = self.journal["members"][member["sourceClaim"]]
            block_release.remove(self, row)
            if (row.get("copyMounts") or {}).get("pins"):
                issued = helper_pod(self.namespace, self.plan["runId"], row, self.plan, row["helperToken"],
                                    startup_recovery=self.journal.get("filesystemStartupRecovery"))
                copy_mounts.remove(self, row, issued)

    def _adopt_helper(self, member, pod, existing, path, name, token):
        if existing is not None:
            if helper_trust_reasons(existing, pod) or (_meta(existing).get("annotations") or {}).get("k8ator.example/helper-token") != token:
                raise CutoverError(["preexisting helper was not trusted; it was not deleted"])
            if member.get("helperUid") and member["helperUid"] != _meta(existing)["uid"]:
                raise CutoverError(["helper UID changed; refusing to adopt a replacement pod"])
            previous = member.get("progress") or {}
            retry_before_write = (previous.get("beforeWrite") is True and previous.get("writeAttempted") is False
                                  and previous.get("failedHelperUid") == _meta(existing)["uid"])
            if (existing.get("status") or {}).get("phase") == "Failed" and retry_before_write:
                failed_uid = helper_delete_uid(member.get("helperUid") or _meta(existing)["uid"], existing)
                self.api.delete(path, delete_options(failed_uid, _meta(existing)["resourceVersion"]))
                deadline = self.now() + 90
                while self.pod(name) is not None:
                    if self.now() >= deadline:
                        raise CutoverError(["failed helper did not finish terminating; it was not replaced"])
                    yield
                existing = None
            else:
                member["helperUid"] = _meta(existing)["uid"]
                self.journal = self.save_journal(self.journal)
        return existing

    def _failed_helper(self, member, current, pod, path, hold_uid, phase):
        name = member["sourceClaim"]
        if (yield from stage_retry.replace(self, name, current, pod, path)):
            return (yield from self.helper_steps(self.journal["members"][name]))
        reason = fs_recovery.failure(current, "copy", "before-copy")
        if reason:
            row = self.journal["members"][member["sourceClaim"]]
            if (yield from fs_recovery.replace_copy(self, row, current, pod, path, reason)):
                return (yield from self.helper_steps(self.journal["members"][member["sourceClaim"]]))
            failure_message = "The replacement worker also lost its filesystem mount. Check storage before retrying."
            row["progress"] = dict(phase="failed", beforeWrite=True, writeAttempted=False, verified=False,
                                   error=failure_message, failedHelperUid=row["helperUid"], mountRetryExhausted=True)
            row["intent"] = ""
            self.journal.update(phase="copy-blocked", reopenAuthorized=False)
            self.journal = self.save_journal(self.journal)
            raise CutoverError([failure_message])
        text = optional_helper_log(self.api, path)
        member = self.journal["members"][member["sourceClaim"]]
        progress = member.setdefault("progress", {})
        failure = {}
        if member.get("volumeMode") == "Block":
            failure = block_ready.interruption(current, member)
        if not failure and member.get("volumeMode") == "Block" and text.strip():
            try:
                last = json.loads(text.strip().splitlines()[-1])
                if isinstance(last, dict) and isinstance(last.get("blockFailure"), str):
                    # Logs are diagnostic only for an interrupted writer.
                    failure = {k: last[k] for k in ("beforeWrite", "blockFailure", "missingDevices") if k in last}
            except ValueError:
                pass
        if (member.get("volumeMode") == "Filesystem" and fs_recovery.unsafe_mounts(current)
                and not progress.get("writeAttempted") and not progress.get("targetCleared")):
            progress.update(beforeWrite=True, writeAttempted=False)
            reason = fs_recovery.MOUNT_MESSAGE
        elif failure:
            before = (failure.get("beforeWrite") is True and not progress.get("writeAttempted")
                      and not (member.get("copyRecovery") or {}).get("restart"))
            reason = failure["blockFailure"][:600]
            if (before or failure.get("restart")) and (yield from block_ready.retry_copy(
                    self, member, failure, current, pod, path, hold_uid=hold_uid)):
                return (yield from self.helper_steps(self.journal["members"][member["sourceClaim"]]))
            progress.update(beforeWrite=before, writeAttempted=not before)
        elif "before any destination write" in text and not progress.get("writeAttempted"):
            progress["beforeWrite"] = True
            progress["writeAttempted"] = False
            reason = "fixture failure before any destination write"
        else:
            progress["writeAttempted"] = True
            progress["beforeWrite"] = False
            if member.get("stageRetry"):
                reason = stage_retry.HOLD
            elif "Final source and destination verification did not match" in text:
                reason = "The frozen source and destination differ in content or metadata"
            elif "destination POSIX security does not match the checkpoint" in text:
                reason = "The staged ownership, mode, or POSIX ACL differs from the security checkpoint"
            elif "application extended attributes do not match the checkpoint" in text:
                reason = "The staged application extended attributes differ from the checkpoint"
            elif "modification times do not match" in text or "modification times did not match" in text:
                reason = "The staged modification times differ from the checkpoint or the frozen source"
            elif "reset file permissions on restart" in text:
                reason = "The app would reset permissions. Check the source root group, setgid and owner/group access."
            elif "SELinux" in text and "Unqualified security attributes" not in text:
                reason = "Could not verify persistent SELinux labels. Check the mount type and file labels on both volumes."
            elif "PermissionError" in text and "Permission denied: '/app/k8ator/" in text:
                reason = "The copy worker cannot read its installed code. Check the container image before retrying."
            elif "Cannot preserve UID" in text or "PermissionError: [Errno 1]" in text or "Permission denied" in text:
                reason = "The worker could not read or preserve file permissions. Check ownership, mount permissions and fileOwnerNamespaces."
            elif "not an exact full-tree copy" in text:
                reason = "The full-tree comparison failed. Check root and file metadata before retrying."
            elif "destination is not an empty target volume" in text:
                reason = "The destination contains other files. Choose an empty staging claim."
            elif "cannot verify hard-link topology" in text:
                reason = ("Hard links detected. Managed SELinux label checks do not support links."
                          if "restartGroups" in self.plan else
                          "Hard links detected. Select Preserve links for an ext4 or XFS pair and use fresh staging.")
            elif "Link inventory scratch" in text:
                reason = "Link inventory storage is full or unavailable. Check worker ephemeral storage and the scratch quota."
            elif "Link scan exceeded" in text:
                reason = "Link scanning exceeded the directory depth or configured inventory limit."
            elif "Staging data or link topology changed" in text:
                reason = "Staging data or link topology changed outside the migration. Inspect the destination."
            elif "Unqualified security attributes (" in text and "security.selinux" in text:
                reason = "The POSIX worker cannot preserve the visible SELinux labels"
            else:
                reason = f"helper finished {phase or 'without success'}; the destination was not committed"
        progress.update({"phase": "failed", "verified": False, "error": reason, "failedHelperUid": member.get("helperUid")})
        member["intent"] = ""
        self.journal["phase"] = "copy-blocked"
        self.journal["reopenAuthorized"] = False
        self.journal = self.save_journal(self.journal)
        raise CutoverError([reason])

    def _helper_steps(self, member):
        if (member.get("fileMountRetry") or {}).get("waiting"):
            yield from fs_recovery.resume_drain(self, member)
            member = self.journal["members"][member["sourceClaim"]]
        token = member.get("helperToken") or uuid.uuid4().hex
        member["helperToken"] = token
        captured = member.get("receiptBinding")
        current = self.live_binding(member)
        if captured and ((member.get("copyRecovery") or {}).get("restart") or member.get("copyPlacement") or self.pod(
                helper_pod_name(self.namespace, self.plan["runId"], member["sourceClaim"])) is not None):
            if any(captured.get(key) != value for key, value in current.items() if key != "generation"):
                raise CutoverError(["the live PVC/PV binding changed since the helper was issued"])
        else:
            member["receiptBinding"] = current
        self.journal = self.save_journal(self.journal)
        member = self.journal["members"][member["sourceClaim"]]
        pod = helper_pod(self.namespace, self.plan["runId"], member, self.plan, token,
                         startup_recovery=self.journal.get("filesystemStartupRecovery"))
        name = _meta(pod)["name"]
        path = f"/api/v1/namespaces/{q(self.namespace)}/pods/{q(name)}"
        existing = self.pod(name)
        if self.plan.get("collectOnly") and not self._finished_on(existing, member, self.plan["releasedNode"]):
            raise CutoverError(["The finished filesystem helper changed before collection. No replacement was started."])
        existing = yield from self._adopt_helper(member, pod, existing, path, name, token)
        if existing is None:
            member = self.journal["members"][member["sourceClaim"]]
            prior = member.get("progress") or {}
            if member.get("helperUid") and not (prior.get("failedHelperUid") == member["helperUid"]
                    and prior.get("beforeWrite") is True and prior.get("writeAttempted") is False):
                if (yield from worker_loss.replace(self, member["sourceClaim"], name)):
                    return (yield from self.helper_steps(self.journal["members"][member["sourceClaim"]]))
                self.mark_missing_helper(member)
            self.check_copy_placement(member)
            worker_loss.check_replacement(self, member)
            if (member.get("copyMounts") or {}).get("pins"):
                raise CutoverError(["The previous copy mount sequence has not drained"])
            member.pop("copyMounts", None)
            state = copy_mounts.select(self, member, pod)
            if state:
                pod["spec"]["affinity"] = same_node_affinity(state["node"])
            created = self.api.create(f"/api/v1/namespaces/{q(self.namespace)}/pods", pod)
            member["helperUid"] = _meta(created)["uid"]
            if state:
                member["copyMounts"] = dict(state, helper=member["helperUid"])
            self.journal = self.save_journal(self.journal)
        if existing is None or any(item.get("name") == GATE for item in existing["spec"].get("schedulingGates", [])):
            try:
                if clone_seed.active(self.plan, member):
                    clone_seed.check(self, member)
                yield from block_release.start(self, member, name)
                yield from copy_mounts.start(self, member["sourceClaim"], pod)
                self.live_binding(member)
                review_and_release(self.api, self.namespace, pod, member["helperUid"])
            except MountGateRefusal as error:
                raise CutoverError(error.reasons) from error
        startup_at = self.now()
        evidence_at = startup_at
        path_check = startup_at + 30
        previous = None
        phase = ""
        placement_checked = False
        refresh_attempted = False
        while True:
            current = self.pod(name)
            if current is None:
                yield from block_release.finish(self, self.journal["members"][member["sourceClaim"]])
                if (yield from worker_loss.replace(self, member["sourceClaim"], name)):
                    return (yield from self.helper_steps(self.journal["members"][member["sourceClaim"]]))
                self.mark_missing_helper(self.journal["members"][member["sourceClaim"]])
            if _meta(current).get("uid") != member.get("helperUid"):
                raise CutoverError(["helper UID changed; refusing to read or delete a different pod"])
            assigned = current["spec"].get("nodeName")
            if assigned and member.get("blockNode") and assigned != member["blockNode"]:
                raise CutoverError(["The block copy was scheduled outside the selected worker"])
            phase = (current.get("status") or {}).get("phase") or ""
            pacer = getattr(self, "_startup_pacer", None)
            if pacer:
                pacer.observe(member["helperUid"], current)
            if phase in {"Succeeded", "Failed"}:
                # finish retires the live holder. Its exact UID is still needed
                # if the worker reports a lost device before or during copying.
                hold_uid = self.journal["members"][member["sourceClaim"]].get("sourceHoldUid")
                yield from block_release.finish(self, self.journal["members"][member["sourceClaim"]],
                                                ordered=phase == "Succeeded")
                if phase == "Failed" and (yield from worker_loss.replace(self, member["sourceClaim"], name)):
                    return (yield from self.helper_steps(self.journal["members"][member["sourceClaim"]]))
                break
            row = self.journal["members"][member["sourceClaim"]]
            if self.plan.get("releasedNode"):
                # Never infer that a pending helper can write from its attachments.
                # Its observation may only pace starts on another independent pair.
                uid = member["helperUid"]
                self._publishing_helpers.pop(uid, None)
                if (phase == "Pending" and assigned == self.plan["releasedNode"]
                        and not _meta(current).get("deletionTimestamp")):
                    self._publishing_helpers[uid] = startup_at
                if phase == "Running" and not _meta(current).get("deletionTimestamp"):
                    self._running_helpers.add(member["helperUid"])
                else:
                    self._running_helpers.discard(member["helperUid"])
            if phase == "Running" and (row.get("copyMounts") or {}).get("pins"):
                yield from copy_mounts.mounted(self, row, pod, current)
                # Re-read the worker and gate after any cleanup wait.
                continue
            if phase == "Running" and not placement_checked:
                worker_loss.remember(self, row, current)
                placement_checked = True
                row = self.journal["members"][member["sourceClaim"]]
            if current["spec"].get("nodeName") in worker_loss.excluded(row):
                raise CutoverError(["Replacement copy landed on the isolated worker"])
            if block_ready.copy_gate(self, row, current, pod, path):
                return (yield from self.helper_steps(self.journal["members"][member["sourceClaim"]]))
            log = optional_helper_log(self.api, path)
            kind, marker = helper_wait_state(current, log)
            if kind == "running" and not refresh_attempted:
                refresh_attempted = block_ready.refresh_permit(self, row, current, path, log)
            if kind == "progress":
                copy_control.observe(self,member["sourceClaim"],marker)
            now = self.now()
            action, evidence_at, previous = consider_helper(kind, marker, now, startup_at, evidence_at, previous)
            if kind == "startup" and action == "wait" and now >= path_check:
                path_check = now + 30
                if fs_recovery.repeated_mount_failure(self, row, current, pod, include_last=True):
                    if fs_recovery.last_attempt(self, row):
                        current = yield from mount_wait.observe(self, row, current, pod)
                        row = self.journal["members"][member["sourceClaim"]]
                        block_ready.copy_gate(self, row, current, pod, path)
                        placement_checked = True
                        startup_at = evidence_at = self.now()
                        previous = None
                        continue
                    if (yield from fs_recovery.replace_copy(self, row, current, pod, path, "mount-startup", repeated=True)):
                        return (yield from self.helper_steps(self.journal["members"][member["sourceClaim"]]))
            if action == "startup-timeout":
                diagnostic = block_ready.startup_diagnostic(self, current)
                if fs_recovery.unstarted(row, current, pod):
                    print(diagnostic, file=sys.stderr, flush=True)
                    if (yield from fs_recovery.replace_copy(self, row, current, pod, path, "mount-startup")):
                        return (yield from self.helper_steps(self.journal["members"][member["sourceClaim"]]))
                raise CutoverError(["Copy Pod did not start within 240s. " + diagnostic])
            if action == "stall-timeout":
                if row.get("volumeMode") == "Block" and row.get("writePermit"):
                    from . import raw_wait
                    yield from raw_wait.observe(self, row, current, pod, path, marker)
                    evidence_at = self.now()
                    previous = None
                    continue
                raise CutoverError(["helper made no progress for 240s; a long copy is not a failure while progress continues"])
            yield
        if phase != "Succeeded":
            return (yield from self._failed_helper(member, current, pod, path, hold_uid, phase))
        log = self.api.get(helper_log_path(path + "/log", limit_bytes=LOG_RESULT_BYTES))
        text = log if isinstance(log, str) else log.get("log") or ""
        report = json.loads(text.strip().splitlines()[-1])
        confirmed = self.pod(name)
        helper_delete_uid(member.get("helperUid"), confirmed)
        # Also covers idle CLI runs, fast copies and non-CSI pairs with no attachment proof.
        if member.get("volumeMode") == "Block" and assigned and not self.plan.get("copyNode"):
            self.journal["members"][member["sourceClaim"]]["blockNode"] = assigned
        # The caller durably verifies the receipt before releasing its source log.
        return report

    @timing.session
    @control_pressure.monitor
    def swap_all(self):
        # End the read-only inventory before the first handoff. Every write
        # still runs its own guard and fetches fresh named deletion inputs.
        bulk = (self.plan.get("runVolumeInventory") and len(self.plan["members"]) >= 16
                and isinstance(self.api, Api) and self._bulk_overlap_allowed(named=True))
        with self._validation_view(claims=True) if bulk else contextlib.nullcontext():
            self._check_handoff_sources()
        if self.plan.get("fidelity") == "block":
            self._binding_ceiling = min(getattr(self, "_binding_ceiling", 1), auto_slots.raw_window(self))
            if "transferStats" in self.journal:
                self.journal["transferStats"]["bindingCeiling"] = self._binding_ceiling
        self._switch_bindings()

    def _check_handoff_sources(self):
        for member in self.journal["members"].values():
            if not _step_reached(member.get("step"), "source-released"):
                source_pv = self.pv(member["sourcePv"])
                target_pv = self._live_destination(member)
                if not source_pv or _meta(source_pv).get("uid") != member["sourcePvUid"]:
                    raise CutoverError(["source PV identity changed before claim handoff"])
                source = self.pvc(member["sourceClaim"])
                if not source or _meta(source).get("uid") != member["sourceUid"]:
                    raise CutoverError(["source PVC identity changed before claim handoff"])
                check_source_metadata(source, member["sourceSnapshot"], source_pv, target_pv, member.get("pvMetadataDigest"))

    def _switch_bindings(self):
        if not self.plan.get("copyPool"):
            return self._bind_claims(None)
        ceiling = getattr(self, "_binding_ceiling", self.plan.get("parallelCopies", 1))
        share = copy_pool.Share(self, "switch", min(8, ceiling if type(ceiling) is int else 1))
        try:
            self._bind_claims(share)
        finally:
            share.close()

    def _bulk_intents(self):
        return (self.named_prebinding and self.plan.get("fidelity") == "posix"
                and self.plan.get("runVolumeInventory") is True and len(self.plan["members"]) >= 16)

    def _pending_delete(self, name):
        # A crash may leave a durable request with no DELETE yet. Such a
        # source still competes for a fresh grant. Only an actual deletion
        # (including a terminating UID) needs reconciliation ahead of peers.
        row = self.journal["members"][name]
        claim = self.pvc(name)
        if claim is None:
            self._confirmed_tombstone(row)
            return True
        if _meta(claim).get("uid") != row["sourceUid"]:
            raise CutoverError(["The prepared source claim changed before handoff"])
        return bool(_meta(claim).get("deletionTimestamp"))

    @timing.measure("switch")
    @timing.measure("intentBatch")
    def _record_intents(self, names, *, create):
        """Commit only write-ahead records in one ConfigMap compare-and-swap.

        No physical operation uses this check. Keep the normal per-operation
        guard, preconditions and independent result checkpoints. A failed
        validation leaves no partially prepared set in the working journal.
        """
        self.before_write()
        updates = {}
        for name in names:
            row = self.journal["members"][name]
            if name in updates or row.get("rebuiltUid") or row.get("rebuiltIntent"):
                raise CutoverError(["Unexpected duplicate handoff preparation"])
            if create:
                pv = self.pv(row["destinationPv"])
                if (row["step"] != "source-released" or row.get("intent") != "prebind"
                        or not row.get("prebind") or self._reservation_state(row, None, pv) != "ready"):
                    raise CutoverError(["The name reservation changed before preparing the replacement"])
                updates[name] = dict(intent="create-rebuilt", rebuiltIntent=self._creation_body(row, pv))
            else:
                if (row["step"] != "copied" or row.get("intent") == "delete-source"
                        or not row.get("digest") or self._pending_delete(name)):
                    raise CutoverError(["Original claim is no longer ready for handoff"])
                updates[name] = dict(intent="delete-source")
        for name, fields in updates.items():
            self.journal["members"][name].update(fields)
        self.journal = self.save_journal(self.journal, handoff=True)
        for name, fields in updates.items():
            if any(self.journal["members"][name].get(k) != v for k, v in fields.items()):
                raise CutoverError(["Inconsistent handoff intent in the persisted journal"])

    @timing.measure("releaseBatch")
    def _record_releases(self, checks):
        """Checkpoint only newly observed absences. Leave protected claims in flight.

        Check every name before editing any member. Commit the acknowledgements
        atomically, before any of these slots can advance. If the reply is lost,
        takeover finds either the earlier delete intents or this single record.
        No observation here authorizes the next DELETE, reservation or CREATE.
        """
        if len({c.name for c in checks}) != len(checks):
            raise CutoverError(["Duplicate release checkpoint during handoff"])
        missing = {}
        for check in checks:
            name, role, step, deadline = check
            row = self.journal["members"][name]
            if (role not in ("source", "destination")
                    or row.get("intent") != "delete-" + role or step != role + "-released"
                    or row.get("step") != ("copied" if role == "source" else "source-released")
                    or role == "destination" and not row.get("prebind")
                    or row.get("rebuiltUid") or row.get("rebuiltIntent")):
                raise CutoverError(["Unexpected release checkpoint during handoff"])
            if self._release_absent(name, role, deadline):
                missing[name] = (role, step)
        if not missing:
            return
        for name, (role, step) in missing.items():
            self._mark_released(name, role, step)
        self.journal = self.save_journal(self.journal, handoff=True)
        for name, (role, _) in missing.items():
            if not self._recorded_release(name, role):
                raise CutoverError(["The persisted release checkpoint changed"])

    def _recorded_release(self, name, role):
        row = self.journal["members"][name]
        return (row.get("prebind") is True and row.get("step") == "source-released"
                and row.get("intent") == ("delete-destination" if role == "source" else "prebind"))

    def _wake_binder(self, name):
        # A sibling guard can see the binder respond before a sleeping poll
        # is due. This is a one-turn wakeup, never authorization or evidence
        # of completion. Do not retain any PV, PVC or resourceVersion here.
        ready = getattr(self, "_binder_ready", None)
        if ready is not None:
            ready.add(name)

    def _bind_claims(self, share):
        members = self.journal["members"]
        width = self.plan.get("parallelCopies", 1)
        adaptive = width == "auto"
        # Only a live admission decision can authorize automatic overlap.
        ceiling = getattr(self, "_binding_ceiling", 1) if adaptive else min(8, width)
        # For validated raw groups the live ceiling already includes the worker,
        # released disks and quota checks. Let the broker see that demand before
        # the first release. No slot can start until the grant arrives.
        pooled_raw = share is not None and self.plan.get("fidelity") == "block"
        width = min(2, ceiling) if adaptive and not pooled_raw else ceiling
        confirmed = 0
        # Even a successor reduced to one slot must reacquire a grant for a
        # recorded delete that never started. Drain earlier mutations first.
        combined = self._bulk_intents()
        prepared = {n for n, m in members.items()
                    if combined and m.get("step") == "copied" and m.get("intent") == "delete-source"
                    and not self._pending_delete(n)}
        replay = sorted(n for n, m in members.items() if n not in prepared
                        and (m.get("step") != "copied" or m.get("intent") == "delete-source"))
        fresh = sorted(set(members) - set(replay))
        if (width < 2 or self.plan.get("pauseBetweenClaims") or self.halt_after
                or self.fixture_halt or not (self.plan.get("fidelity") == "posix"
                                            or adaptive and self.plan.get("fidelity") == "block")
                or any(not m.get("expected") for m in self.plan["members"])):
            order = replay + fresh if prepared else sorted(members)
            for index, name in enumerate(order):
                if share and name in fresh:
                    while not share.limit(1, 0, len(members)-index):
                        self.sleep(1)
                        self.assert_writer()
                self.swap_member(name)
            return

        # The copy admission check already proved these pairs independent.
        # Only Kubernetes operations overlap. One writer advances each iterator
        # synchronously and every write still uses the current journal generation.
        pending = deque()
        owners = {}
        self._binding_waits = {}
        try:
            stats = self.journal.setdefault("transferStats", {})
            width, _ = self.pressure.constrain(width, stats, "switch")
            for batch in (replay, fresh):
                names = deque(batch)
                while True:
                    allowed = width
                    if share and batch is fresh and (names or pending):
                        inflight = sum(steps is not None for steps, _ in pending)
                        allowed = share.limit(width, inflight, len(names)+inflight)
                        if not allowed and not pending:
                            self._grant_sleep()
                            self.assert_writer()
                            continue
                    if names:
                        self.journal["transferStats"]["switchLimit"] = allowed
                    # Empty seats keep round-robin order. Only start the pair
                    # when its turn arrives and it still fits the current limit.
                    while names and len(pending) < allowed:
                        pending.append((None, None))
                    if not pending:
                        break
                    # A slot keeps its place through both releases, reservation,
                    # creation and final binding. Never refill on an error.
                    # A slow reservation keeps its slot but must not stall the
                    # writer if another pair is ready. Never spin on the API.
                    now = self.now()
                    for _ in range(len(pending)):
                        steps, due = pending.popleft()
                        if isinstance(due, (_CreateIntent, _ReleaseCheck)) or due is None or due <= now:
                            break
                        pending.append((steps, due))
                    else:
                        self._reserve_sleep(min(due for _, due in pending) - now)
                        continue
                    if isinstance(due, _ReleaseCheck):
                        checks = [due] + [d for _, d in pending if isinstance(d, _ReleaseCheck)]
                        if len(checks) > 1:
                            self._record_releases(checks)
                        pending = deque((s, None if isinstance(d, _ReleaseCheck) else d) for s, d in pending)
                    if isinstance(due, _CreateIntent):
                        # Only slots that have individually observed binder
                        # acknowledgement participate. Never wait for a straggler.
                        ready = [due.name] + [d.name for _, d in pending if isinstance(d, _CreateIntent)]
                        self._record_intents(ready, create=True)
                        pending = deque((s, None if isinstance(d, _CreateIntent) else d) for s, d in pending)
                    if steps is None:
                        if not names or len(pending) >= allowed:
                            continue
                        fresh_bulk = combined and batch is fresh
                        if fresh_bulk and names[0] not in prepared:
                            # Asynchronous binding usually frees one slot at a time.
                            # Amortize the journal barrier across up to one current
                            # window of future requests. This never reserves a slot,
                            # starts a delete or carries any live object forward.
                            # Sparse intents can survive a takeover. Never rewrite
                            # those, even when they occur later in the same window.
                            group = [n for n in islice(names, min(8, allowed)) if n not in prepared]
                            if len(group) > 1:
                                self._record_intents(group, create=False)
                                prepared.update(group)
                                # A ConfigMap write did not consume any slots.
                                # Ask again even for the first physical release.
                                pending.appendleft((None, None))
                                width, held = self.pressure.constrain(width, self.journal["transferStats"], "switch")
                                if held:
                                    confirmed = 0
                                continue
                        name = names.popleft()
                        steps = self._swap_steps(name, overlap=True, prepared=name in prepared,
                                                 combine_create=fresh_bulk)
                        owners[steps] = name
                    # Only wake *other* live slots after a successful turn.
                    # The next poll reacquires writer, claim, PV and lock
                    # observations even if a name was ready a moment ago.
                    hints = set() if combined and batch is fresh and pending else None
                    self._binder_ready = hints
                    try:
                        delay = self._advance_swap(steps)
                    finally:
                        self._binder_ready = None
                    if hints and self._bulk_overlap_allowed():
                        # Preserve the binder's initial 50 ms head start.
                        after = self.now() + .05
                        for i, (other, when) in enumerate(pending):
                            if isinstance(when, (int, float)) and when > after and owners.get(other) in hints:
                                pending[i] = (other, None)
                                timing.binder_wake()
                    if delay is None:
                        owners.pop(steps, None)
                    if isinstance(delay, (_CreateIntent, _ReleaseCheck)):
                        pending.append((steps, delay))
                    elif delay is not None:
                        pending.append((steps, self.now() + delay if delay else None))
                    # A request inside this step may itself have triggered a cut.
                    width, held = self.pressure.constrain(width, self.journal["transferStats"], "switch")
                    if held:
                        confirmed = 0
                    elif adaptive and self.now() - now > 2:
                        width, confirmed = max(1, width // 2), 0
                    elif delay is None and batch is fresh and width < ceiling:
                        confirmed += 1
                        if confirmed >= width:
                            width, confirmed = width + 1, 0
        finally:
            self._binding_waits = {}

    @timing.measure("switch")
    def _advance_swap(self, steps):
        # None means finished, zero means runnable, positive means poll later.
        # A create token keeps its slot until the durable intent barrier.
        try:
            return next(steps) or 0
        except StopIteration:
            return None

    def _note_audit(self, action, **fields):
        self.journal.setdefault("audit", []).append({"action": action, **fields})

    def _fixture_halt(self, step, name):
        """Fixture boundary only. A killed pod is a different event and is not this exception."""
        if getattr(self, "fixture_halt", None) == (step, name):
            raise GroupInterrupt(f"fixture-halt {step}:{name}; simulated exception, not a killed pod")

    def _live_destination(self, member):
        destination_pv = self.pv(member.get("destinationPv"))
        if destination_pv is None or _meta(destination_pv).get("uid") != member.get("destinationPvUid"):
            raise CutoverError(["destination PV is missing or its UID changed; the reservation was not written"])
        ref = (destination_pv.get("spec") or {}).get("claimRef") or {}
        if not ref.get("uid") or not ref.get("name") or not ref.get("namespace"):
            raise CutoverError(["destination PV claimRef is empty; refusing to make the volume bindable"])
        if (destination_pv.get("status") or {}).get("phase") == "Available":
            raise CutoverError(["destination PV is Available; refusing to race the binder"])
        return destination_pv

    def _expected_rebuilt_intent(self, member):
        intent = member.get("rebuiltIntent")
        if intent:
            return intent
        snapshot = member.get("sourceSnapshot")
        destination_pv = self.pv(member.get("destinationPv"))
        if not snapshot or destination_pv is None:
            raise CutoverError(["rebuilt claim has no saved intent; it was not adopted"])
        return self.rebuild_intent(member, destination_pv)

    def _require_rebuilt_claim(self, name, current):
        member = self.journal["members"][name]
        if current is None:
            raise CutoverError([f"{member['sourceClaim']} rebuilt claim is missing; it was not adopted"])
        if not member.get("rebuiltUid") or _meta(current).get("uid") != member.get("rebuiltUid"):
            raise CutoverError([f"{member['sourceClaim']} belongs to a different claim; it will not be adopted"])
        mismatches = _rebuilt_shape_problems(current, self._expected_rebuilt_intent(member), self.plan["runId"])
        if mismatches:
            raise CutoverError(mismatches)
        if member.get("step") not in {"rebuilt-created", "destination-released", "rebound"}:
            raise CutoverError([f"{name} journal step {member.get('step') or 'unset'} cannot adopt a rebuilt claim"])
        if member.get("prebind") and member["step"] == "destination-released":
            self._check_prebind(member, current)
            return current
        destination_pv = self._live_destination(member)
        ref = (destination_pv.get("spec") or {}).get("claimRef") or {}
        staging = ref.get("uid") == member.get("destinationUid") and ref.get("name") == member.get("destinationClaim") and ref.get("namespace") == self.namespace
        rebuilt = ref.get("uid") == member.get("rebuiltUid") and ref.get("name") == member.get("sourceClaim") and ref.get("namespace") == self.namespace
        step = member.get("step")
        if step == "rebuilt-created" and not staging:
            raise CutoverError(["destination PV claimRef is not the staging claim; the rebuilt claim was not adopted"])
        if step == "destination-released" and not (staging or rebuilt):
            raise CutoverError(["destination PV claimRef is not the staging claim or the rebuilt claim; the rebuilt claim was not adopted"])
        if step == "rebound" and not rebuilt:
            raise CutoverError(["destination PV claimRef is not the rebuilt claim; the rebound was not adopted"])
        return current

    def _confirm_released(self, name, role):
        member = self.journal["members"][name]
        claim = member["sourceClaim" if role == "source" else "destinationClaim"]
        uid = member["sourceUid" if role == "source" else "destinationUid"]
        current = self.pvc(claim)
        if role == "destination":
            if current is None:
                self._note_audit("skip-delete", name=name, role=role, claim=claim, uid=uid, reason="already released")
                return
            raise CutoverError([f"{claim} is still present after destination release; it was not deleted again"])
        if current is None:
            if _step_reached(member.get("step"), "rebuilt-created"):
                raise CutoverError([f"{claim} rebuilt claim is missing after {member.get('step')}"])
            self._note_audit("skip-delete", name=name, role=role, claim=claim, uid=uid, reason="already released")
            return
        live = _meta(current)["uid"]
        if live == uid:
            raise CutoverError([f"{claim} original claim is still present after release; it was not deleted again"])
        if live == member.get("rebuiltUid") or self._adopt_lost_create(name, current):
            self._require_rebuilt_claim(name, current)
            self._note_audit("skip-delete", name=name, role=role, claim=claim, uid=live, reason="rebuilt claim")
            return
        raise CutoverError([f"{claim} belongs to a different claim; it will not be deleted"])

    def swap_member(self, name):
        steps = self._swap_steps(name, overlap=False)
        while self._advance_swap(steps):
            pass

    def _swap_steps(self, name, *, overlap, prepared=False, combine_create=False):
        """Yield only at durable boundaries. Reload journal state after other pairs advance."""
        member = self.journal["members"][name]
        if member.get("step") == "rebound":
            self._require_rebuilt_claim(name, self.pvc(member["sourceClaim"]))
            self.pause_after(name)
            return
        if not _step_reached(member.get("step"), "source-released"):
            yield from self._release_steps(name, "source", "source-released",
                                           overlap and self.named_prebinding, prepared=prepared,
                                           combine=combine_create)
        else:
            self._confirm_released(name, "source")
        member = self.journal["members"][name]
        # Older journals can have the source release without the next intent.
        # In-flight creates must replay the protocol they began with.
        if (self.named_prebinding and self.members_by_source[name].get("expected")
                and member["step"] == "source-released" and member.get("intent") == "delete-source"
                and not member.get("rebuiltIntent")):
            member["prebind"] = True
            member["intent"] = "delete-destination"
            self.journal = self.save_journal(self.journal, handoff=True)
        member = self.journal["members"][name]
        if member.get("prebind"):
            if member["step"] == "source-released":
                if member["intent"] == "delete-destination":
                    yield from self._release_steps(name, "destination", "destination-released", overlap,
                                                   combine=combine_create)
                deadline = self.now() + self.idle_wait
                if not self._prebind(name, deadline, defer=overlap):
                    # Give the binder a short head start. A ready sibling
                    # can use this interval. Keep normal backoff if it lags.
                    yield self._binder_head_start()
                    delays = poll_delays()
                    while not self._prebind(name, deadline, defer=True, submitted=True):
                        yield min(next(delays), max(0, deadline - self.now()))
                if combine_create:
                    yield _CreateIntent(name)
                self.create_rebuilt(name, prepared=combine_create)
            else:
                self._require_rebuilt_claim(name, self.pvc(name))
        else:
            if not _step_reached(member.get("step"), "rebuilt-created"):
                self.create_rebuilt(name)
            else:
                self._require_rebuilt_claim(name, self.pvc(member["sourceClaim"]))
            if not _step_reached(self.journal["members"][name].get("step"), "destination-released"):
                self.delete_original(name, "destination", "destination-released")
            else:
                self._confirm_released(name, "destination")
            self.reserve(name)
        if overlap:
            self._binding_waits[name] = self.now()
            yield self._binder_head_start() if self.journal["members"][name].get("prebind") else None
        # A pending PVC must retain its slot, but sleeping here would also
        # stop every unrelated reservation. Only yield outside the pair view,
        # after a durable create. The next poll rechecks all four bindings.
        if overlap and self.journal["members"][name].get("prebind"):
            polls = self._binding_steps(name)
            while (delay := self._poll_binding(polls)) is not None:
                yield delay
        else:
            self.wait_member(name)
        self._finish_swap(name)
        if overlap:
            del self._binding_waits[name]

    def _binder_head_start(self):
        if self.plan.get("runVolumeInventory") and self._bulk_overlap_allowed(named=True):
            return min(.05, self.idle_wait / 4)
        return None

    @timing.measure("bindWait")
    def _poll_binding(self, polls):
        return next(polls, None)

    def _finish_swap(self, name):
        self.journal["members"][name]["step"] = "rebound"
        self.journal["members"][name]["intent"] = ""
        self.journal["phase"] = "swapping"
        self.journal = self.save_journal(self.journal, handoff=True)
        if self.halt_after == ("rebound", name):
            raise GroupInterrupt(name)
        self.pause_after(name)

    def _check_prebind(self, member, claim, pv=None):
        """Only our exact name may be reserved without a UID, until binding."""
        self._confirmed_tombstone(member)
        if self.pvc(member["destinationClaim"]) is not None:
            raise CutoverError(["The staging name is occupied after release"])
        pv = self.pv(member["destinationPv"]) if pv is None else pv
        return pv, self._reservation_state(member, claim, pv)

    def _reservation_state(self, member, claim, pv):
        spec = (pv or {}).get("spec") or {}
        meta = _meta(pv or {})
        phase = ((pv or {}).get("status") or {}).get("phase")
        ref = spec.get("claimRef") or {}
        if (not meta.get("resourceVersion") or meta.get("uid") != member["destinationPvUid"]
                or meta.get("name") != member["destinationPv"] or meta.get("deletionTimestamp")
                or spec.get("persistentVolumeReclaimPolicy") != "Retain"
                or lock_holder(pv) != self.lock_token or ref.get("namespace") != self.namespace
                or phase not in {"Bound", "Released", "Available"}):
            raise CutoverError(["Destination PV identity, lock or Retain reservation changed during prebinding"])
        intent = member.get("intent")
        if (intent in {"delete-destination", "prebind"} and claim is None
                and ref.get("name") == member["destinationClaim"] and phase != "Available"
                and ref.get("uid") == member["destinationUid"]):
            return "staging"
        if (intent not in {"prebind", "create-rebuilt"} or ref.get("name") != member["sourceClaim"]
                or ref.get("kind") != "PersistentVolumeClaim" or ref.get("apiVersion") != "v1"):
            raise CutoverError(["Destination PV does not have the exact replacement reservation"])
        if claim is not None:
            uid = _meta(claim).get("uid")
            expected = member.get("rebuiltIntent") or {}
            if (intent != "create-rebuilt" or not uid or _meta(claim).get("deletionTimestamp")
                    or member.get("rebuiltUid") not in (None, uid) or not expected
                    or not (_meta(expected).get("annotations") or {}).get("k8ator.example/handoff-creation-id")
                    or _rebuilt_shape_problems(claim, expected, self.plan["runId"])):
                raise CutoverError(["An unexpected claim occupies the replacement name"])
        elif member.get("rebuiltUid"):
            raise CutoverError(["The replacement claim disappeared"])
        if ref.get("uid"):
            if not claim or not reservation_confirmed(pv, claim):
                raise CutoverError(["Destination PV bound to an unexpected claim UID"])
            return "pinned"
        if phase != "Available" and intent == "create-rebuilt":
            raise CutoverError(["The destination name reservation is no longer ready"])
        return "ready" if phase == "Available" else "waiting"

    # Reserve by namespace and name while the replacement PVC has no UID. Creating it
    # against the previous claimRef would make the binder see a volume owned by another
    # claim.
    @timing.measure("reserve")
    def _prebind(self, name, deadline, *, defer=False, submitted=False):
        """Return False only when a named reservation is awaiting acknowledgement."""
        member = self.journal["members"][name]
        delays = poll_delays()
        conflicts = 0
        while True:
            self.assert_writer()
            # Waiting cannot authorize progress. Inspect the exact reservation
            # first and repeat the full claim and retained-source checks as
            # soon as the binder acknowledges it. No cached PV crosses a poll.
            pv = self.pv(member["destinationPv"]) if submitted else None
            if submitted and self._reservation_state(member, None, pv) == "waiting":
                state = "waiting"
            else:
                if pv is None:
                    with self._pair_view(member):
                        pv, state = self._check_prebind(member, self.pvc(name))
                else:
                    # An acknowledgement read precedes the tombstone/claim
                    # checks. Do not reuse any values from a previous poll.
                    with self._pair_view(member, after_ack=True):
                        pv, state = self._check_prebind(member, self.pvc(name), pv)
            if state == "ready":
                return True
            if self.now() >= deadline or state == "pinned":
                raise CutoverError(["The binder did not confirm the destination name reservation"])
            if state == "staging":
                if submitted:
                    raise CutoverError(["The submitted destination reservation reverted to the staging claim"])
                self.before_write()
                source = self.pv(member["sourcePv"])
                if (member.get("pvMetadataDigest") and
                        pv_metadata_digest(source, member["metadataDrivers"]) != member["pvMetadataDigest"]):
                    raise CutoverError(["Source PV metadata changed before reservation"])
                ref = {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
                       "namespace": self.namespace, "name": name}
                updated = handoff_volume(pv, ref, source)
                updated["metadata"]["annotations"][LOCK] = self.lock_token
                try:
                    # One resourceVersion-conditional PUT. Never clear claimRef
                    # or write status. The binder reports a named reservation
                    # as Available once it has consumed the new reference.
                    self.api.replace(f"/api/v1/persistentvolumes/{q(member['destinationPv'])}", updated)
                except ApiStatusError as error:
                    if error.http_code != 409 or conflicts >= 2:
                        raise
                    conflicts += 1
                    continue
                submitted = True
                if defer:
                    return False
                continue
            if defer:
                return False
            self._reserve_sleep(next(delays))

    @timing.measure("grantSleep")
    def _grant_sleep(self):
        # Keep the aggregate reservation metric comparable to prior runs.
        # grantSleep is the subset waiting for admission with no active pair.
        self._reserve_sleep(1)

    @timing.measure("reserveSleep")
    def _reserve_sleep(self, delay):
        self.sleep(delay)

    @timing.measure("releaseSleep")
    def _release_sleep(self, delay):
        self.sleep(delay)

    def _mark_released(self, name, role, step):
        member = self.journal["members"][name]
        if (role == "source" and step == "source-released" and self.named_prebinding
                and self.members_by_source[name].get("expected") and member.get("intent") == "delete-source"
                and not member.get("rebuiltIntent")):
            # Only after observing disappearance of the original UID. Commit
            # both facts atomically. The next DELETE still needs a fresh guard.
            member.update(step=step, prebind=True, intent="delete-destination")
        elif role == "destination" and member.get("prebind"):
            # Keep source-released until the replacement UID exists. Consumers
            # of older journals treat destination-released as proof of that UID.
            member["intent"] = "prebind"
        else:
            member["step"] = step

    def _released(self, name, role, step):
        self._mark_released(name, role, step)
        self.journal = self.save_journal(self.journal, handoff=True)
        self._fixture_halt(step, name)

    def _release_steps(self, name, role, step, overlap, *, prepared=False, combine=False):
        deadline = self._issue_delete(name, role, step, prepared=prepared)
        if deadline is not None:
            if overlap and combine:
                yield _ReleaseCheck(name, role, step, deadline)
                if self._recorded_release(name, role):
                    return
            elif overlap:
                yield
            delay = .15
            while not self._released_if_absent(name, role, step, deadline):
                # The DELETE is durable. Keep this slot, but let independent
                # pairs progress while pvc-protection removes its finalizer.
                if overlap:
                    yield delay
                else:
                    self._release_sleep(delay)
                delay = min(1, delay * 2)

    def delete_original(self, name, role, step):
        for _ in self._release_steps(name, role, step, False):
            pass

    def _release_observation(self, member, claim):
        """Read one deletion candidate and its two pinned PVs after the guard."""
        if (not self.plan.get("runVolumeInventory") or not isinstance(self.api, Api)
                or not self._bulk_overlap_allowed(named=True)):
            return self.pvc(claim), None
        # These GETs have no dependency on one another. Never derive the
        # volume names from a returned claim or reuse a prior guard's data.
        names = [member["sourcePv"], member["destinationPv"]]
        path = f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims/{q(claim)}"
        observed = self.api.read_batch([path] + ["/api/v1/persistentvolumes/" + q(n) for n in names])
        if len(observed) != 3 or (observed[0] is not None and _meta(observed[0]).get("name") != claim):
            raise CutoverError(["Inconsistent claim identity before release"])
        current, source, destination = observed
        for pv, side in ((source, "source"), (destination, "destination")):
            if (not pv or _meta(pv).get("name") != member[side+"Pv"]
                    or _meta(pv).get("uid") != member[side+"PvUid"]
                    or _meta(pv).get("deletionTimestamp") or lock_holder(pv) != self.lock_token):
                raise CutoverError(["Inconsistent volume identity or ownership before release"])
        return current, (source, destination)

    # The same name is expected to exist again later. Bind deletion to the observed
    # incarnation so a delayed request cannot remove the replacement.
    @timing.measure("release")
    def _issue_delete(self, name, role, step, *, prepared=False):
        member = self.journal["members"][name]
        previously_requested = member.get("intent") == f"delete-{role}"
        claim = member["sourceClaim" if role == "source" else "destinationClaim"]
        uid = member["sourceUid" if role == "source" else "destinationUid"]
        if _step_reached(member.get("step"), step):
            self._confirm_released(name, role)
            return
        # For a committed staging intent the guarded read below is the
        # first and only read we need. It also handles a lost DELETE response.
        if prepared:
            if role != "source" or member.get("step") != "copied" or member.get("intent") != "delete-source":
                raise CutoverError(["The prepared release record changed"])
        elif not (role == "destination" and member.get("prebind")
                  and member.get("step") == "source-released" and member.get("intent") == "delete-destination"):
            current = self.pvc(claim)
            if current is not None and role == "source" and _meta(current)["uid"] == member.get("rebuiltUid"):
                self._require_rebuilt_claim(name, current)
                self._note_audit("skip-delete", name=name, role=role, claim=claim, uid=_meta(current)["uid"], reason="rebuilt claim")
                return
            if current is None:
                self._note_audit("skip-delete", name=name, role=role, claim=claim, uid=uid, reason="already absent")
                self._released(name, role, step)
                return
            if _meta(current)["uid"] != uid:
                raise CutoverError([f"{claim} belongs to a different claim; it will not be deleted"])
            self.before_write()
            member["intent"] = f"delete-{role}"
            self.journal = self.save_journal(self.journal, handoff=True)
        self.before_write()
        current, volumes = self._release_observation(member, claim)
        if prepared and (current is None or _meta(current).get("deletionTimestamp")):
            raise CutoverError(["The prepared source disappeared or started terminating before release"])
        if current is None:
            self._note_audit("skip-delete", name=name, role=role, claim=claim, uid=uid, reason="already absent")
            self._released(name, role, step)
            return
        if _meta(current)["uid"] != uid:
            if role == "source" and _meta(current)["uid"] == self.journal["members"][name].get("rebuiltUid"):
                self._require_rebuilt_claim(name, current)
                self._note_audit("skip-delete", name=name, role=role, claim=claim, uid=_meta(current)["uid"], reason="rebuilt claim")
                return
            raise CutoverError([f"{claim} changed UID before delete; the incumbent was not deleted"])
        from .inventory import CLONING_FINALIZER, pending_clones, replacement_risk
        if CLONING_FINALIZER in (_meta(current).get("finalizers") or ()):
            if claim in pending_clones(self.list_pvcs()):
                raise CutoverError([f"{claim} still has a pending PVC clone"])
            # A namespace scan intervened. Obtain both volumes again below.
            volumes = None
        risk = replacement_risk(_meta(current))
        if risk:
            raise CutoverError([risk])
        path = f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims/{q(claim)}"
        if volumes is not None:
            source_pv, destination_pv = volumes
        else:
            source_pv = self.pv(member["sourcePv"])
            destination_pv = self.pv(member["destinationPv"])
        if role == "source":
            check_source_metadata(current, member["sourceSnapshot"], source_pv, destination_pv, member.get("pvMetadataDigest"))
        policy_problems = release_policy_problems(source_pv, destination_pv)
        if policy_problems:
            raise CutoverError(policy_problems)
        if _meta(current).get("deletionTimestamp"):
            if not previously_requested:
                raise CutoverError(["The original claim started terminating before the release request"])
            # A lost response may leave pvc-protection on the exact UID. Keep
            # the slot and wait for absence instead of issuing a second DELETE.
            self._note_audit("skip-delete", name=name, role=role, claim=claim, uid=uid, reason="terminating")
            return time.monotonic() + self.adopt_wait
        self._note_audit("delete", name=name, role=role, claim=claim, uid=uid, reason="original")
        self.api.delete(path, delete_options(uid, _meta(current)["resourceVersion"]))
        # pvc-protection can outlive the DELETE call. Do not recreate the name, or record the release, until this UID is gone.
        return time.monotonic() + self.adopt_wait

    @timing.measure("release")
    def _released_if_absent(self, name, role, step, deadline):
        if not self._release_absent(name, role, deadline):
            return False
        self._released(name, role, step)
        return True

    def _release_absent(self, name, role, deadline):
        member = self.journal["members"][name]
        claim = member["sourceClaim" if role == "source" else "destinationClaim"]
        uid = member["sourceUid" if role == "source" else "destinationUid"]
        current = self.pvc(claim)
        if current is None:
            return True
        if _meta(current).get("uid") != uid:
            raise CutoverError([f"{claim} changed UID during release; the new claim was left untouched"])
        if time.monotonic() >= deadline:
            raise CutoverError([f"{claim} original claim is still present after release; it was not deleted again"])
        return False

    def rebuild_intent(self, member, destination_pv):
        return rebuilt_claim(
            member["sourceSnapshot"], destination_pv, self.namespace, self.plan["runId"],
            frozen_nfs=self.frozen_nfs or self.frozen_smb, unix_shared=self.plan.get("unixNfs") in unix_nfs.TWO_EXPORTS,
            source_driver=(member.get("sourceEvidence") or {}).get("driver"),
        )

    def _creation_body(self, member, destination_pv):
        intent = self.rebuild_intent(member, destination_pv)
        creation_key = "k8ator.example/handoff-creation-id"
        prior = (_meta(member.get("rebuiltIntent") or {}).get("annotations") or {}).get(creation_key)
        intent["metadata"]["annotations"][creation_key] = prior if prior and member.get("intent") == "create-rebuilt" else uuid.uuid4().hex
        return intent

    @timing.measure("create")
    def create_rebuilt(self, name, *, prepared=False):
        member = self.journal["members"][name]
        if member.get("rebuiltUid") and _step_reached(member.get("step"), "rebuilt-created"):
            self._require_rebuilt_claim(name, self.pvc(member["sourceClaim"]))
            return
        if prepared:
            intent = member.get("rebuiltIntent")
            if not intent or member.get("intent") != "create-rebuilt" or not member.get("prebind"):
                raise CutoverError(["The prepared replacement record changed"])
        else:
            self.before_write()
            intent = self._creation_body(member, self.pv(member["destinationPv"]))
            member["intent"] = "create-rebuilt"
            member["rebuiltIntent"] = intent
            self.journal = self.save_journal(self.journal, handoff=True)
        self.before_write()
        try:
            body = intent
            if member.get("prebind"):
                with self._pair_view(member):
                    pv, state = self._check_prebind(self.journal["members"][name], self.pvc(name))
                    if prepared and (state != "ready" or self._creation_body(member, pv) != intent):
                        raise CutoverError(["The prepared replacement no longer matches the reservation"])
            elif self.plan["fidelity"] == "posix" and isinstance(self.api, Api):
                body = _awaiting_reservation(intent)
            created = self.api.create(f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims", body)
        except CutoverError as error:
            if not _conflict(error):
                raise
            current = self.pvc(member["sourceClaim"])
            mismatches = _rebuilt_shape_problems(current, intent, self.plan["runId"])
            if mismatches:
                raise CutoverError(
                    [f"{member['sourceClaim']} is occupied by a different claim; it was not replaced", *mismatches]
                ) from error
            created = current
        mismatches = _rebuilt_shape_problems(created, intent, self.plan["runId"])
        if mismatches:
            raise CutoverError(mismatches)
        member = self.journal["members"][name]
        member["rebuiltUid"] = _meta(created)["uid"]
        member["step"] = "destination-released" if member.get("prebind") else "rebuilt-created"
        self.journal = self.save_journal(self.journal, handoff=True)
        self._fixture_halt("rebuilt-created", name)

    def _refuse_available(self, pv, role):
        if (pv.get("status") or {}).get("phase") == "Available" or not ((pv.get("spec") or {}).get("claimRef") or {}).get("uid"):
            raise CutoverError([f"{role} PV is freely available; refusing to continue"])

    def reserve(self, name):
        member = self.journal["members"][name]
        self.before_write()
        destination_pv = self._live_destination(member)
        rebuilt = self.pvc(member["sourceClaim"])
        self._require_rebuilt_claim(name, rebuilt)
        source_pv = self.pv(member["sourcePv"])
        self._refuse_available(source_pv, "source")
        source_ref = ((source_pv.get("spec") or {}).get("claimRef") or {}).get("uid")
        if source_ref != member["sourceUid"]:
            raise CutoverError(["source PV claimRef is no longer the original claim; it was not cleared or replaced"])
        decision = reservation_decision(destination_pv, member["destinationUid"], member["rebuiltUid"])
        if decision == "keep":
            self._note_audit("reserve-kept", name=name, pv=member["destinationPv"], uid=member["destinationPvUid"], claimRef=member["rebuiltUid"])
            return
        member["intent"] = "reserve"
        self.journal = self.save_journal(self.journal)
        for attempt in range(3):
            self.before_write()
            destination_pv = self._live_destination(member)
            source_pv = self.pv(member["sourcePv"])
            if not source_pv or _meta(source_pv).get("deletionTimestamp") or _meta(destination_pv).get("deletionTimestamp"):
                raise CutoverError(["volume disappeared or is terminating during handoff"])
            self._refuse_available(source_pv, "source")
            if (_meta(source_pv).get("uid") != member["sourcePvUid"] or
                    ((source_pv["spec"].get("claimRef") or {}).get("uid") != member["sourceUid"])):
                raise CutoverError(["source PV identity or reservation changed during handoff"])
            rebuilt = self.pvc(member["sourceClaim"])
            self._require_rebuilt_claim(name, rebuilt)
            if reservation_decision(destination_pv, member["destinationUid"], member["rebuiltUid"]) == "keep":
                self._note_audit("reserve-kept", name=name, pv=member["destinationPv"], uid=member["destinationPvUid"], claimRef=_meta(rebuilt)["uid"])
                return
            updated = with_claim_ref(destination_pv, rebuilt, source_pv)
            if not ((updated.get("spec") or {}).get("claimRef") or {}).get("uid"):
                raise CutoverError(["refusing to write an empty destination claimRef"])
            if (updated.get("status") or {}).get("phase") == "Available":
                raise CutoverError(["refusing to mark the destination PV Available"])
            if lock_holder(destination_pv):
                updated.setdefault("metadata", {}).setdefault("annotations", {})[LOCK] = self.lock_token
            if str(_meta(updated).get("resourceVersion")) != str(_meta(destination_pv).get("resourceVersion")) or _meta(updated).get("uid") != _meta(destination_pv).get("uid"):
                raise CutoverError(["destination reservation is not the PV UID and resourceVersion just read"])
            try:
                self.api.replace(f"/api/v1/persistentvolumes/{q(member['destinationPv'])}", updated)
                return
            except ApiStatusError as error:
                # A binder update can race this exact PUT. Recompute from
                # fresh guarded reads. Never replay an old request body.
                if error.http_code != 409 or attempt == 2:
                    raise
                self.sleep(0.1 * (attempt + 1))

    def _notify_reservation(self, name, member, claim, pv, *, defer_removal=False, recheck=False):
        """Request a binder event with our own annotation, never a spec or status change."""
        wanted = (_meta(member.get("rebuiltIntent") or {}).get("annotations") or {})
        token = wanted.get("k8ator.example/handoff-creation-id")
        actual = _meta(claim or {})
        marker = (actual.get("annotations") or {}).get(BINDING_PENDING)
        if BINDING_PENDING in wanted or not token:
            return False
        phase = (claim.get("status") or {}).get("phase")
        pending = phase == "Pending"
        if member.get("prebind"):
            # A conflict saving PV status may leave the PVC waiting for a
            # resync. Give only a stalled, UID-pinned pair one new PVC event.
            # A surviving marker after takeover means it was already sent.
            owned = f"recheck-{token}"
            if marker is None:
                if not recheck or not pending:
                    return False
                value = owned
            elif marker != owned:
                raise CutoverError(["Temporary binding marker changed. Check the replacement claim."])
            elif phase == "Bound":
                value = None
            else:
                return False
        else:
            # Older swaps mark on create while the staging UID is still reserved.
            if marker is None:
                return False
            reserved = f"reserved-{token}"
            if marker not in (token, reserved):
                raise CutoverError(["Temporary binding marker changed. Check the replacement claim."])
            if marker == reserved and pending and defer_removal:
                return False
            value = reserved if marker == token and pending else None
        ref = ((pv or {}).get("spec") or {}).get("claimRef") or {}
        if (not actual.get("resourceVersion") or actual.get("deletionTimestamp")
                or actual.get("uid") != member["rebuiltUid"]
                or _meta(pv or {}).get("uid") != member["destinationPvUid"]
                or ref.get("uid") != member["rebuiltUid"]
                or ref.get("namespace") != self.namespace or ref.get("name") != member["sourceClaim"]):
            raise CutoverError(["Binding identity changed before reservation notification"])
        self.before_write()
        if member.get("prebind"):
            with self._pair_view(member):
                fresh, state = self._check_prebind(member, claim)
                if getattr(self, "_view", None) is not None:
                    latest = self.pvc(name)
                    if not latest or _meta(latest).get("uid") != member["rebuiltUid"]:
                        raise CutoverError(["Claim identity changed before reservation notification"])
                    if _meta(latest).get("resourceVersion") != actual["resourceVersion"]:
                        return True  # The binder made progress. Do not patch stale state.
            if (state != "pinned" or (fresh.get("status") or {}).get("phase") != "Bound"
                    or _meta(fresh)["resourceVersion"] != _meta(pv).get("resourceVersion")):
                return True  # Observe the changed pair again before doing anything.
            problems = binding_metadata_problems(member, claim, fresh, self.plan["runId"])
            if problems:
                raise CutoverError(problems)
        else:
            self._require_rebuilt_claim(name, claim)
        patch = {"metadata": {"uid": member["rebuiltUid"], "resourceVersion": actual["resourceVersion"],
                              "annotations": {BINDING_PENDING: value}}}
        try:
            result = self.api.patch(f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims/{q(member['sourceClaim'])}", patch)
        except ApiStatusError as error:
            if error.http_code == 409:
                return True  # A fresh read may already show the completed binding.
            if member.get("prebind") and value is not None and error.http_code in (403, 422):
                return False  # Optional notification denied. Keep waiting for the binder.
            raise
        except CutoverError as error:
            if not member.get("prebind") and _conflict(error):
                return True
            raise
        if (_meta(result).get("uid") != member["rebuiltUid"] or
                (_meta(result).get("annotations") or {}).get(BINDING_PENDING) != value):
            raise CutoverError(["Could not confirm reservation notification"])
        return True

    @timing.measure("bindWait")
    def wait_member(self, name):
        for delay in self._binding_steps(name):
            self.sleep(delay)

    def _binding_steps(self, name):
        delay = 0.2
        expected_uid = self.journal["members"][name].get("rebuiltUid")
        started = self.now()
        deadline = started + self.idle_wait
        retry_at = getattr(self, "_binding_waits", {}).get(name, started) + min(1.0, self.idle_wait / 3)
        previous_pending = None
        attempted = False
        while self.now() < deadline:
            self.assert_writer()
            member = self.journal["members"][name]
            if member.get("rebuiltUid") != expected_uid:
                raise CutoverError(["The recorded replacement identity changed while waiting for binding"])
            with self._pair_view(member) if member.get("prebind") else contextlib.nullcontext():
                claim = self.pvc(member["sourceClaim"])
                pv = self.pv(member["destinationPv"])
                claim_ref = ((pv or {}).get("spec") or {}).get("claimRef") or {}
                if member.get("prebind"):
                    if not claim or _meta(claim).get("uid") != member["rebuiltUid"]:
                        raise CutoverError(["The replacement claim changed before binding"])
                    _, state = self._check_prebind(member, claim, pv)
            if member.get("prebind"):
                if state != "pinned" or (pv.get("status") or {}).get("phase") != "Bound":
                    previous_pending = None
                    yield delay
                    delay = min(2, delay * 2)
                    continue
                # No additional requests on the fast path. Use the normal
                # polls to distinguish a stalled binder from a bind in flight.
                versions = None
                if (claim.get("status") or {}).get("phase") == "Pending" and _meta(claim).get("resourceVersion"):
                    versions = (_meta(claim)["resourceVersion"], _meta(pv)["resourceVersion"])
                recheck = not attempted and versions is not None and previous_pending == versions
                previous_pending = versions
                attempted |= recheck
                if self._notify_reservation(name, member, claim, pv, recheck=recheck):
                    yield 0.1
                    continue
            elif self._notify_reservation(name, member, claim, pv, defer_removal=self.now() < retry_at):
                yield 0.1
                continue
            if claim and _meta(claim)["uid"] == member.get("rebuiltUid") and (claim.get("status") or {}).get("phase") == "Bound" and claim_ref.get("uid") == member["rebuiltUid"]:
                problems = binding_metadata_problems(member, claim, pv, self.plan["runId"])
                if problems:
                    raise CutoverError(problems)
                return
            yield delay
            delay = min(2, delay * 2)
        raise CutoverError([f"{name} did not bind back; the reservation was not cleared"])

    def pause_after(self, name):
        if not self.plan.get("pauseBetweenClaims"):
            return
        if name == sorted(self.journal["members"])[-1]:
            return
        deadline = self.now() + self.pause_wait
        while self.now() < deadline:
            self.assert_writer()
            current = self.read_config()
            if (_meta(current).get("annotations") or {}).get(RELEASE) == "continue":
                return
            self.sleep(2)
        raise CutoverError(["paused between claims; the application stays stopped"])

    # The group can be fully rebound with the application still stopped. Persist that
    # distinction so a later restore has to pass its own live restart audit.
    def mark_complete(self):
        self.before_write()
        for name, member in self.journal["members"].items():
            if member.get("step") != "rebound":
                raise CutoverError([f"{name} is not rebound"])
        block_ready.verify_group(self)
        self.journal["phase"] = "complete"
        if self.journal.get("transferStats"):
            self.journal["transferStats"].setdefault("bound",time.time())
        # After a crash the next coordinator must still obtain independent readback before
        # reopening access.
        self.journal["reopenAuthorized"] = False
        self.journal = self.save_journal(self.journal)
        self.release_all_locks()

    def restart_audit(self, name, member):
        """Read the live original-name binding before any workload is scaled back."""
        claim = self.pvc(member["sourceClaim"])
        pv = self.pv(member.get("destinationPv"))
        claim_meta = _meta(claim) if claim else {}
        pv_meta = _meta(pv) if pv else {}
        claim_ref = ((pv.get("spec") or {}).get("claimRef") or {}) if pv else {}
        volume = (claim.get("spec") or {}).get("volumeName") if claim else None
        phase = (claim.get("status") or {}).get("phase") if claim else None
        pv_phase = (pv.get("status") or {}).get("phase") if pv else None
        audit = {
            "claim": member.get("sourceClaim"),
            "claimNamespace": claim_meta.get("namespace"),
            "claimUid": claim_meta.get("uid"),
            "rebuiltUid": member.get("rebuiltUid"),
            "claimResourceVersion": claim_meta.get("resourceVersion"),
            "claimDeletionTimestamp": claim_meta.get("deletionTimestamp"),
            "pv": member.get("destinationPv"),
            "pvUid": pv_meta.get("uid"),
            "expectedPvUid": member.get("destinationPvUid"),
            "pvResourceVersion": pv_meta.get("resourceVersion"),
            "pvPhase": pv_phase,
            "pvDeletionTimestamp": pv_meta.get("deletionTimestamp"),
            "claimRefUid": claim_ref.get("uid"),
            "claimRefName": claim_ref.get("name"),
            "claimRefNamespace": claim_ref.get("namespace"),
            "volumeName": volume,
            "phase": phase,
        }
        reasons = []
        for field in ("sourceClaim", "rebuiltUid", "destinationPv", "destinationPvUid"):
            if not isinstance(member.get(field), str) or not member.get(field):
                reasons.append(f"{field} is empty")
        if not claim or claim_meta.get("uid") != member.get("rebuiltUid"):
            reasons.append("original-name claim UID is not the rebuilt claim")
        if claim_meta.get("namespace") != self.namespace:
            reasons.append("claim namespace is not the plan namespace")
        if phase != "Bound":
            reasons.append("original-name claim is not Bound")
        if pv_phase != "Bound":
            reasons.append("destination PV is not Bound")
        if claim_meta.get("deletionTimestamp") or pv_meta.get("deletionTimestamp"):
            reasons.append("claim or PV is terminating")
        if volume != member.get("destinationPv"):
            reasons.append("original-name claim is not bound to the destination PV")
        if not pv or pv_meta.get("uid") != member.get("destinationPvUid"):
            reasons.append("destination PV UID changed")
        if claim_ref.get("uid") != claim_meta.get("uid") or claim_ref.get("name") != member.get("sourceClaim") or claim_ref.get("namespace") != self.namespace:
            reasons.append("destination PV claimRef is not the rebuilt original-name claim")
        reasons.extend(binding_metadata_problems(member, claim, pv, self.plan["runId"]))
        audit["ok"] = not reasons
        audit["reasons"] = reasons
        audit["member"] = name
        return audit

    def _member_set_problems(self):
        planned = [member["sourceClaim"] for member in self.plan["members"]]
        actual = list((self.journal.get("members") or {}).keys())
        if not planned or not actual or set(actual) != set(planned) or len(actual) != len(set(planned)):
            return ["journal members do not match the plan; refusing to restart"]
        return []

    def _record_restart_audit(self):
        problems = self._member_set_problems()
        audits = []
        if not problems:
            audits = [self.restart_audit(name, self.journal["members"][name]) for name in (member["sourceClaim"] for member in self.plan["members"])]
            problems = [f"{item['member']}: {reason}" for item in audits for reason in item["reasons"]]
        self.journal.setdefault("audit", []).append({"action": "restart", "ok": not problems, "bindings": audits})
        self.journal = self.save_journal(self.journal)
        return problems

    def original_binding_audit(self, name, member):
        """The pre-handoff claim must still be the original binding before writers restart."""
        if not all(member.get(k) for k in ("sourceClaim", "sourceUid", "sourcePv", "sourcePvUid")):
            return {"member": name, "ok": False, "reasons": ["original binding identities are incomplete"],
                    "claimUid": None, "pvUid": None, "claimRefNamespace": None}
        claim = self.pvc(member["sourceClaim"])
        claim_meta = _meta(claim) if claim else {}
        volume_name = (claim.get("spec") or {}).get("volumeName") if claim else None
        pv = self.pv(volume_name) if volume_name else None
        pv_meta = _meta(pv) if pv else {}
        claim_ref = ((pv.get("spec") or {}).get("claimRef") or {}) if pv else {}
        reasons = []
        if not claim:
            reasons.append("original claim is missing")
            return {"member": name, "ok": False, "reasons": reasons, "claimUid": None, "pvUid": None, "claimRefNamespace": None}
        if claim_meta.get("uid") != member["sourceUid"]:
            reasons.append("original claim UID changed")
        if not claim_meta.get("uid"):
            reasons.append("original claim UID is empty")
        if (claim.get("status") or {}).get("phase") != "Bound":
            reasons.append("original claim is not Bound")
        if (pv.get("status") or {}).get("phase") != "Bound" if pv else True:
            reasons.append("original PV is not Bound")
        if claim_meta.get("deletionTimestamp") or pv_meta.get("deletionTimestamp"):
            reasons.append("original claim or PV is terminating")
        if claim_meta.get("namespace") != self.namespace or claim_ref.get("namespace") != self.namespace:
            reasons.append("original binding namespace does not match the plan")
        if not pv or (claim.get("spec") or {}).get("volumeName") != pv_meta.get("name"):
            reasons.append("original claim is not bound to its PV")
        if volume_name != member["sourcePv"]:
            reasons.append("original claim volume is not the recorded PV")
        if pv_meta.get("uid") != member["sourcePvUid"]:
            reasons.append("original PV UID changed")
        if claim_ref.get("uid") != claim_meta.get("uid") or claim_ref.get("name") != member.get("sourceClaim"):
            reasons.append("original PV claimRef is not this claim")
        return {"member": name, "ok": not reasons, "reasons": reasons, "claimUid": claim_meta.get("uid"), "pvUid": pv_meta.get("uid"), "claimRefNamespace": claim_ref.get("namespace")}

    def _reopen_original(self):
        problems = self._member_set_problems()
        audits = []
        if not problems:
            audits = [self.original_binding_audit(name, self.journal["members"][name]) for name in (member["sourceClaim"] for member in self.plan["members"])]
            problems = [f"{item['member']}: {reason}" for item in audits for reason in item["reasons"]]
        self.journal.setdefault("audit", []).append({"action": "abort-reopen", "ok": not problems, "bindings": audits})
        self.journal = self.save_journal(self.journal)
        if problems:
            raise CutoverError(problems)
        if not self.journal.get("scale"):
            self.journal["phase"] = "aborted"
            self.journal = self.save_journal(self.journal)
            return {"action": "aborted", "reopenAuthorized": False, "scaled": False, "fencing": "none"}
        for key, record in list(self.journal["scale"].items()):
            if record.get("restored"):
                continue
            self._put_scale(record, record["replicas"], record["uid"], expected=0)
            self.journal["scale"][key]["restored"] = True
            self.journal = self.save_journal(self.journal)
        self.journal["phase"] = "aborted"
        self.journal["reopenAuthorized"] = False
        self.journal = self.save_journal(self.journal)
        return {"action": "aborted", "reopenAuthorized": False, "scaled": True, "fencing": "none"}

    def _observe_restored_controller(self, record):
        wanted = record["replicas"]
        result = {"desired": wanted, "state": "unavailable"}
        try:
            current = self.workload(record["kind"], record["name"])
        except CutoverError:
            return result
        meta = _meta(current)
        if meta.get("uid") != record["uid"]:
            return {**result, "state": "identity-changed"}
        if (current.get("spec") or {}).get("replicas", 1) != wanted:
            return {**result, "state": "replicas-changed"}
        generation = meta.get("generation")
        status = current.get("status") or {}
        ready = status.get("readyReplicas", 0)
        if type(ready) is not int or type(generation) is not int:
            return result
        result.update(ready=ready, resourceVersion=meta.get("resourceVersion", ""),
                      generation=generation, observedGeneration=status.get("observedGeneration"))
        if wanted == 0:
            return {**result, "state": "zero-requested"}
        matched = status.get("observedGeneration") == generation and ready == wanted
        if record["kind"] == "Deployment":
            matched = matched and status.get("updatedReplicas") == wanted and status.get("availableReplicas") == wanted
        elif record["kind"] == "StatefulSet":
            matched = matched and bool(status.get("currentRevision")) and status.get("currentRevision") == status.get("updateRevision")
        else:
            matched = matched and status.get("availableReplicas") == wanted
        return {**result, "state": "ready" if matched else "starting"}

    def _restored_result(self, action):
        # Repeated restore reads readiness again after a timeout, without scaling a second time.
        for attempt in range(31):
            observed = {key: self._observe_restored_controller(record)
                        for key, record in self.journal["scale"].items()}
            starting = {key for key, item in observed.items() if item["state"] == "starting"}
            if not starting:
                break
            if attempt >= 10 and (not app_mounts.diagnose(self, starting, observed) or attempt == 30):
                break
            self.sleep(2 if attempt < 10 else 4)
        self.assert_writer()
        if (self.journal.get("transferStats") and observed
                and all(item["state"] in {"ready","zero-requested"} for item in observed.values())
                and any(item["state"]=="ready" for item in observed.values())):
            self.journal["transferStats"].setdefault("ready",time.time())
        self.journal["controllerReadiness"] = {"checkedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                                               "controllers": observed}
        self.journal = self.save_journal(self.journal)
        result = {"action": action, "reopenAuthorized": bool(self.journal.get("reopenAuthorized")), "fencing": "none",
                  "controllerReadiness": self.journal["controllerReadiness"]}
        if "health" in self.plan.get("applicationHooks", {}):
            if not all(item["state"] in {"ready", "zero-requested"} for item in observed.values()) or not any(
                    item["state"] == "ready" for item in observed.values()):
                raise CutoverError(["application health hook awaits the restored controller; retry restore to check readiness"])
            result["applicationHealth"] = application_hooks.run_hook(self, "health")
        if self.plan.get("ownership"):
            if any(item["state"] not in {"ready","zero-requested"} for item in observed.values()):
                raise CutoverError(["Waiting for workload readiness. Retry restore to finish reconciliation."])
            ownership.resume(self)
        return result

    def restore(self):
        current = self.read_config()
        if current is None:
            raise CutoverError(["group journal is missing"])
        self.journal = _recovery_journal(self.plan, current)
        self.generation = self.journal.get("generation")
        if self.journal.get("writerPodUid") != self.writer_uid:
            self.adopt_writer(restoring=True)
        if self.journal.get("phase") != "complete":
            raise CutoverError(["refusing to restore while the group is not complete; the application stays stopped"])
        if any(member.get("step") != "rebound" for member in self.journal["members"].values()):
            raise CutoverError(["refusing to restore a partial handoff"])
        manual_owner = (self.plan.get("ownership") or {}).get("manualWriters") is True
        if manual_owner:
            if self.journal.get("scale") or not self.journal.get("ownership", {}).get("paused"):
                raise CutoverError(["Reconciliation requires an intact pause record and no scale actions"])
        elif not self.journal.get("scale"):
            raise CutoverError(["manual quiesce recorded no replica counts; refusing to start writers"])
        problems = self._record_restart_audit()
        if problems:
            raise CutoverError(problems)
        if any(row.get("mountRetry") == "draining" for row in self.journal["scale"].values()):
            raise CutoverError(["An older recovery stopped an application. Check its replica count before continuing."])
        if ((manual_owner and self.journal["ownership"].get("resumed"))
                or (not manual_owner and all(record.get("restored") for record in self.journal["scale"].values()))):
            return self._restored_result("already-restored")
        verifier = self.journal.get("freshVerifier") or {}
        filesystem_readback = any(member.get("digestFormat") for member in self.journal["members"].values())
        if manual_owner or filesystem_readback or self.journal.get("stagePass") == "final-quiesced" or verifier or self.journal.get("freshClient"):
            receipt = self.journal.get("freshClient") or {}
            observed_times = receipt.get("modificationTimes") or {}
            if any(member.get("mtimeDigest") and observed_times.get(name) != member["mtimeDigest"]
                   for name, member in self.journal["members"].items()):
                raise CutoverError(["a matching independent read of modification times is required before restarting writers"])
            from .fresh_read import check_restart_receipt
            if (not verifier or (filesystem_readback and not check_restart_receipt(self.journal))
                    or receipt.get("matched") is not True or receipt.get("metadata") != "complete"
                    or receipt.get("client") != verifier.get("podUid") or receipt.get("seq") != verifier.get("seq")
                    or receipt.get("jobUid") != verifier.get("jobUid")):
                raise CutoverError(["a matching independent read of the current rebuilt claims is required before restarting writers"])
        ownership.check_hold(self)
        if not self.journal.get("reopenAuthorized") and block_ready.claims(self):
            # Restore may be requested long after cutover. Never reuse old I/O evidence.
            from . import raw_policy
            raw_policy.record(self, "restart")
            self.acquire_locks()
            try:
                self.before_write()
                block_ready.verify_group(self)
            finally:
                self.release_all_locks()
        ownership.prepare_restore(self)
        if self.journal.get("destinationWritten") and not self.journal.get("reopenAuthorized"):
            self.journal["reopenAuthorized"] = True
            self.journal = self.save_journal(self.journal)
        for key, record in restart_pacing.steps(self):
            self._put_scale(record, record["replicas"], record["uid"], expected=0)
            self.journal["scale"][key]["restored"] = True
            self.journal = self.save_journal(self.journal)
        return self._restored_result("restored")

    def _discard_exited_helpers(self):
        # An exited Pod can still hold PVC protection. Keep the failure in the journal.
        for member in self.journal["members"].values():
            name = helper_pod_name(self.namespace, self.plan["runId"], member["sourceClaim"])
            pod = self.pod(name)
            if pod is None:
                continue
            uid = helper_delete_uid(member.get("helperUid"), pod)
            if (pod["status"].get("phase") not in ("Failed", "Succeeded")
                    or not member.get("helperToken")
                    or (_meta(pod).get("annotations") or {}).get("k8ator.example/helper-token") != member["helperToken"]):
                raise CutoverError(["Cannot release an unconfirmed copy helper"])
            self.assert_writer()
            self.api.delete(f"/api/v1/namespaces/{q(self.namespace)}/pods/{q(name)}",
                            delete_options(uid, _meta(pod)["resourceVersion"]))

    def _seed_cancel_requested(self, current, journal):
        if not self.plan.get("warm") or journal.get("scheduleKind") != "final":
            return False
        control = json.loads(current["data"].get("control") or "{}")
        if control.get("action") != "cancel":
            return False
        from .progress import can_cancel_seed
        if (control.get("n") != journal.get("refreshNumber") or journal.get("finalRequested")
                or journal.get("namespace") != self.namespace or journal.get("runId") != self.plan["runId"]
                or journal.get("scale") or journal.get("podShutdown")
                or not (can_cancel_seed(journal) or journal.get("phase") in {"aborting", "aborted"})):
            raise CutoverError(["The cancellation does not match the waiting online pass"])
        return True

    def _adopt_for_cancel(self, *, waiting=False):
        # A cancelled warm copy can leave the application running. Exclude
        # attachments only on the destinations during journal takeover. No
        # bind or data operation runs under this narrower check.
        from .progress import can_cancel_originals
        journal = self.journal
        if (not self.plan.get("warm") or self.plan.get("fidelity") != "posix"
                or self.plan.get("ownership") or journal.get("scale") or journal.get("finalRequested")
                or not can_cancel_originals(journal, waiting=waiting)):
            return self.adopt_writer()
        records = journal["members"]
        targets = {m.get("destinationPv") for m in self.plan["members"]}
        if (not targets or None in targets or "" in targets or len(targets) != len(records)
                or targets != {m.get("destinationPv") for m in records.values()}
                or not self.copy_helpers_stopped()):
            raise CutoverError(["Still waiting for the original staging volumes and copy helpers"])
        self._attachment_scope = targets
        try:
            self.adopt_writer()
        finally:
            self._attachment_scope = None

    def rollback(self, *, cancel=False, waiting=False):
        current = self.read_config()
        if current is None:
            raise CutoverError(["automatic rollback is not available"])
        self.journal = _recovery_journal(self.plan, current)
        self.generation = self.journal.get("generation")
        if waiting and (not cancel or not self._seed_cancel_requested(current, self.journal)):
            raise CutoverError(["Cancellation no longer owns this control request"])
        if self.journal.get("writerPodUid") != self.writer_uid:
            if cancel:
                self._adopt_for_cancel(waiting=waiting)
            else:
                self.adopt_writer()
        if waiting:
            # Recheck after adoption, which can wait for a previous worker.
            self.assert_writer()
            if not self._seed_cancel_requested(self.read_config(), self.journal):
                raise CutoverError(["Cancellation changed during takeover"])
        if cancel:
            from .progress import can_cancel_originals
            if (self.plan.get("fidelity") != "posix"
                    or bool(self.plan.get("ownership")) != bool(self.journal.get("ownership"))
                    or not can_cancel_originals(self.journal, waiting=waiting)
                    or not all(m.get("expected") for m in self.plan["members"])):
                raise CutoverError(["Only a file copy with unchanged original bindings can be cancelled"])
        elif self.journal.get("destinationWritten") or any(member.get("written") for member in (self.journal.get("members") or {}).values()):
            raise CutoverError(["automatic rollback is refused after a destination write; both copies stay retained and the application stays stopped"])
        if self.journal.get("phase") == "complete":
            raise CutoverError(["automatic rollback is refused after handoff; use restore only when the rebuilt binding is still valid"])
        if cancel or self.plan.get("ownership"):
            self._require_expected()
            if (not self.copy_helpers_stopped()
                    or (self.plan.get("ownership") and not self.journal.get("ownership",{}).get("paused"))
                    or any(m.get("step") not in ("pending","identified","copying","copied") or not m.get("sourceUid")
                           or not m.get("sourcePvUid") for m in self.journal["members"].values())):
                raise CutoverError(["The migration is no longer safe to cancel"])
            if any(lock_holder(self.pv_by_uid(uid)) not in (None,"",self.lock_token) for uid in self.pv_uids()):
                raise CutoverError(["A different migration controls these volumes"])
            if cancel:
                self._discard_exited_helpers()
                self._require_expected()
                for name, member in self.journal["members"].items():
                    target = {"source"+k: member.get("destination"+k) for k in ("Claim","Pv","Uid","PvUid")}
                    if not self.original_binding_audit(name, target)["ok"]:
                        raise CutoverError(["Staging binding changed during cancellation"])
                self.assert_writer()
                if self.journal["phase"] != "aborted":
                    ownership.check_hold(self)
                    self.journal["phase"] = "aborting"
                    self.journal = self.save_journal(self.journal)
        if not cancel and not self.plan.get("ownership") and not self.copy_helpers_stopped():
            raise CutoverError(["Copy workers must stop before reopening the original volumes"])
        result = self._reopen_original()
        if cancel or self.plan.get("ownership"):
            self.release_all_locks()
        if cancel and not self.plan.get("ownership"):
            self.journal["cancelled"] = True
            self.journal = self.save_journal(self.journal)
        ownership.resume(self, abort=True)
        return result

    def pvc(self, name):
        cache = getattr(self, "_view", None)
        if cache and "pvc" in cache:
            return cache["pvc"].get(name)
        try:
            return self.api.get(f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims/{q(name)}")
        except CutoverError as error:
            if _missing(error):
                return None
            raise

    def pv(self, name):
        cache = getattr(self, "_view", None)
        # A namespace LIST grant says nothing about PV inventory access.
        # Lazily issue only the pinned names when a large validation actually
        # needs PVs. No observation survives this validation boundary.
        if (cache is not None and "pv" not in cache and isinstance(self.api, Api)
                and len(self.plan["members"]) >= 16):
            names = {m.get(side+"Pv") for m in self.plan["members"] for side in ("source", "destination")}
            if None not in names and name in names and all(m.get("expected") for m in self.plan["members"]):
                names = sorted(names)
                paths = ["/api/v1/persistentvolumes/" + q(n) for n in names]
                rows = []
                wide = False
                for offset in range(0, len(paths), 16):
                    chunk = paths[offset:offset + 16]
                    if self._bulk_overlap_allowed(named=True):
                        # Earn wider overlap separately for each scan. Require
                        # a full group at under 50 ms per wave. Pressure on
                        # any read still sends the next group to serial mode.
                        started = time.monotonic()
                        rows.extend(self.api.read_batch(chunk, wide=wide))
                        waves = 2 if wide else 4
                        wide = (len(paths) >= 128 and len(chunk) == 16
                                and time.monotonic() - started < .050 * waves)
                    else:
                        wide = False
                        rows.extend(self._get_pv(n) for n in names[offset:offset + 16])
                if len(rows) != len(names) or any(
                        row is not None and _meta(row).get("name") != n for n, row in zip(names, rows)):
                    raise CutoverError(["The named PV validation returned inconsistent identities"])
                cache["pv"] = dict(zip(names, rows))
        if cache and "pv" in cache:
            return cache["pv"].get(name)
        return self._get_pv(name)

    def _get_pv(self, name):
        try:
            return self.api.get(f"/api/v1/persistentvolumes/{q(name)}")
        except CutoverError as error:
            if _missing(error):
                return None
            raise

    def pv_by_uid(self, uid):
        pv = self._recorded_pv(uid)
        meta = (pv or {}).get("metadata") or {}
        if not uid or meta.get("uid") != uid or meta.get("deletionTimestamp"):
            raise CutoverError(["PV UID changed or PV is terminating. Refusing to change its lock or policy."])
        return pv

    def _recorded_pv(self, uid):
        view = getattr(self, "_view", None)
        if view is not None and "pv" in view:
            if "by_uid" not in view:
                view["by_uid"] = {m.get(side+"PvUid"):m.get(side+"Pv")
                                  for m in self.journal["members"].values() for side in ("source","destination")}
            if uid in view["by_uid"]:
                return self.pv(view["by_uid"][uid])
        for member in self.journal["members"].values():
            if member.get("sourcePvUid") == uid:
                return self.pv(member["sourcePv"])
            if member.get("destinationPvUid") == uid:
                return self.pv(member["destinationPv"])
        raise CutoverError([f"PV UID {uid} is not part of this run"])

    def pod(self, name):
        try:
            return self.api.get(f"/api/v1/namespaces/{q(self.namespace)}/pods/{q(name)}")
        except CutoverError as error:
            if (error.http_code == 404 if isinstance(error, ApiStatusError) else _missing(error)):
                return None
            raise

    def find_pod(self, uid):
        path = f"/api/v1/namespaces/{q(self.journal_namespace)}/pods"
        match = None
        for pod in inventory_items(self.api, path):
            identity = _meta(pod).get("uid")
            if not identity or (identity == uid and match is not None):
                raise CutoverError(["Cannot establish coordinator Pod identity"])
            if identity == uid:
                match = pod
        return match

    def attachments_present(self, *, only=None):
        try:
            uids = set(self.pv_uids()) if self.journal and all(member.get("sourcePvUid") and member.get("destinationPvUid") for member in self.journal["members"].values()) else set()
        except CutoverError:
            uids = set()
        names = {member.get("sourcePv") for member in (self.journal or {}).get("members", {}).values()} | {member.get("destinationPv") for member in (self.journal or {}).get("members", {}).values()}
        names.discard(None)
        if only is not None:
            names &= only
        if getattr(self, "_attachment_scope", None):
            names &= self._attachment_scope
        if not names and not uids:
            return False
        if ((self.journal or {}).get("deviceCheck") or {}).get("readers"):
            return block_release.pending(self, names)
        return volume_attached(inventory_items(self.api, block_release.ATTACHMENTS), names)

    def list_pvcs(self):
        try:
            return self.api.get(f"/api/v1/namespaces/{q(self.namespace)}/persistentvolumeclaims").get("items") or []
        except CutoverError as error:
            if _missing(error):
                return []
            raise

    def list_pvs(self):
        try:
            return self.api.get("/api/v1/persistentvolumes").get("items") or []
        except CutoverError as error:
            if _missing(error):
                return []
            raise

    def _captured_pvs(self, objects):
        """Named pairs need no cluster PV list. The family check refuses uncovered ordinals."""
        names = []
        for member in self.plan.get("members") or []:
            source, destination = member.get("sourcePv"), member.get("destinationPv")
            if not source or not destination:
                names = []
                break
            names.extend((source, destination))
        if not names:
            return self.list_pvs()
        found = []
        for name in names:
            item = self.pv(name)
            if item is not None:
                found.append(item)
        return found

    def read_only_preflight(self):
        """GET the StatefulSet policy and both ordinal identities. This does not write."""
        objects = self.list_objects()
        pvcs = self.list_pvcs()
        # Only StatefulSet families use the PV inventory. Keep fresh owner,
        # HPA, retention and clone checks on each scale operation.
        pvs = self._captured_pvs(objects) if any(obj.get("kind") == "StatefulSet" for obj in objects) else []
        families = observe_stateful_families(objects, pvcs, pvs)
        self.observed_families = families
        recorded = None
        current = self.read_config()
        if current:
            recorded = journal_codec.decode(current["data"]["journal"]).get("statefulFamilies")
        if self.plan.get("parallelCopies", 1) not in (1, "auto"):
            self.check_parallel_volumes()
        from .inventory import pending_clones
        reasons = scale_refusal(self.plan, objects, pvcs)
        if "restartGroups" in self.plan:
            from .worker_policy import restart_groups
            try:
                for name, gid in restart_groups(self.plan, objects).items():
                    if self.plan["restartGroups"].get(name) != gid:
                        reasons.append(f"{name}: the app filesystem group changed since submission")
            except ValueError as error:
                reasons.append(str(error))
        if pending_clones(pvcs).intersection(self.claim_names()):
            reasons.append("Wait for pending PVC clones before stopping writers")
        reasons.extend(family_identity_problems(self.plan, families, recorded))
        return reasons

    def preview(self):
        _require_current_size(self.plan)
        reasons = self.read_only_preflight()
        return {
            "action": "refuse" if reasons else "ok",
            "writes": False,
            "contract": CONTRACT,
            "refusals": reasons,
            "orchestration": "manual" if reasons else self.plan["quiesce"],
            "identities": self.observed_families,
            "reference": STS_POLICY_URL,
        }

    def _workload_queries(self):
        return [
            (f"/api/v1/namespaces/{q(self.namespace)}/pods", "Pod"),
            (f"/apis/apps/v1/namespaces/{q(self.namespace)}/deployments", "Deployment"),
            (f"/apis/apps/v1/namespaces/{q(self.namespace)}/replicasets", "ReplicaSet"),
            (f"/apis/apps/v1/namespaces/{q(self.namespace)}/statefulsets", "StatefulSet"),
            (f"/apis/apps/v1/namespaces/{q(self.namespace)}/daemonsets", "DaemonSet"),
            (f"/apis/batch/v1/namespaces/{q(self.namespace)}/jobs", "Job"),
            (f"/apis/batch/v1/namespaces/{q(self.namespace)}/cronjobs", "CronJob"),
            (f"/apis/autoscaling/v2/namespaces/{q(self.namespace)}/horizontalpodautoscalers", "HorizontalPodAutoscaler"),
        ]

    def list_objects(self):
        objects = []
        queries = self._workload_queries()
        def one(path):
            try:
                return self.api.get(path)
            except CutoverError as error:
                if (error.http_code == 404 if isinstance(error, ApiStatusError) else _missing(error)):
                    return None
                raise

        prefetched = (getattr(self, "_view", None) or {}).pop("controllers", None)
        if prefetched is not None:
            # Consume exactly once. Continuation pages, discovery fallback,
            # attachments and the closing writer check still run as usual.
            results = [one(path) if kind == "Pod" else prefetched[path] for path, kind in queries]
        elif isinstance(self.api, Api):
            # Independent GETs only. Use the existing eight reader sessions for
            # an approved large plan while the API is healthy. Preserve the
            # fresh attachment and last-writer checks after these lists.
            if self.plan.get("runVolumeInventory") and self._bulk_overlap_allowed(named=True):
                results = self.api.read_batch([path for path, _ in queries], wide=True)
            else:
                results = self.api.read_batch([path for path, _ in queries])
        else:
            results = [one(path) for path, _ in queries]
        for (path, kind), listed in zip(queries, results):
            # Both API versions expose the same HPA objects. Only fall back
            # when v2 is absent, never on authorization or transport errors.
            if listed is None and kind == "HorizontalPodAutoscaler":
                path = f"/apis/autoscaling/v1/namespaces/{q(self.namespace)}/horizontalpodautoscalers"
                listed = one(path)
            if listed is None:
                continue
            for item in inventory_items(self.api, path, first=listed):
                if item.get("kind", kind) != kind:
                    raise CutoverError([f"unexpected object in {kind} list"])
                objects.append({**item, "kind": kind})
        return objects

    def workload(self, kind, name):
        return self.api.get(f"/apis/apps/v1/namespaces/{q(self.namespace)}/{self._plural(kind)}/{q(name)}")

    def _wait_bound_claim(self, name, uid):
        deadline = self.now() + self.idle_wait
        delays = poll_delays()
        while self.now() < deadline:
            current = self.pvc(name)
            if current and _meta(current)["uid"] == uid and (current.get("status") or {}).get("phase") == "Bound" and current["spec"].get("volumeName"):
                return current
            self.sleep(next(delays))
        raise CutoverError([f"{name} did not bind"])

    @staticmethod
    def _plural(kind):
        return {"Deployment": "deployments", "StatefulSet": "statefulsets", "ReplicaSet": "replicasets"}[kind]


def eligibility_receipt(args, body, profile, metadata):
    bound = all([
        args.cutover_pass == "final-quiesced",
        args.run_id, args.generation is not None, args.namespace,
        args.source_uid, args.source_pv_uid, args.destination_uid, args.destination_pv_uid,
    ])
    if getattr(args, "mode", None) == "Filesystem":
        bound = bound and body.get("exactFullTree") is True
    result = {
        "contract": ELIGIBILITY_CONTRACT,
        "cutoverEligible": bool(bound),
        "pass": "final-quiesced" if bound else ("initial" if args.cutover_pass == "initial" else "warm"),
        "consistency": "quiesced-final" if bound else "read-compare",
        "quiesced": bool(bound),
        "writersStopped": bool(bound),
        "runId": args.run_id,
        "generation": args.generation,
        "namespace": args.namespace,
        "volumeMode": args.mode,
        "bytes": body["bytes"],
        "sha256": body["sha256"],
        "names": body.get("names"),
        "clusterUid": getattr(args, "cluster_uid", None),
        "namespaceUid": getattr(args, "namespace_uid", None),
        "source": {"claimUid": args.source_uid, "pvUid": args.source_pv_uid},
        "destination": {"claimUid": args.destination_uid, "pvUid": args.destination_pv_uid},
        "fidelity": {"profile": profile, "qualified": bool(bound), "metadata": metadata},
    }
    if "exactFullTree" in body:
        result["exactFullTree"] = body["exactFullTree"] is True
        result["rebindApproved"] = body["exactFullTree"] is True and (body.get("treeDelta") or {}).get("rebindApproved", body["exactFullTree"]) is True
    if isinstance(body.get("treeDelta"), dict) and "contentSubset" in body["treeDelta"]:
        result["contentSubset"] = body["treeDelta"]["contentSubset"] is True and result.get("rebindApproved") is not True
    if isinstance(body.get("treeDelta"), dict):
        result["treeDelta"] = body["treeDelta"]
    return result


OWNED_DIR = ".k8ator"
IDENTITY_KEYS = ("version", "clusterUid", "namespace", "namespaceUid", "runId", "sourceClaimUid", "sourcePvUid", "destinationClaimUid", "destinationPvUid")
PROOF_KEYS = ("version", "clusterUid", "namespace", "namespaceUid", "sourceClaimUid", "sourcePvUid", "destinationClaimUid", "destinationPvUid")


def owned_identity(namespace, run_id, source_uid, source_pv_uid, destination_uid, destination_pv_uid, cluster_uid, namespace_uid):
    """Volume proof is the cluster uid, namespace uid, and both PVC and PV uids. Names are not proof."""
    identity = {
        "version": 1,
        "clusterUid": cluster_uid,
        "namespace": namespace,
        "namespaceUid": namespace_uid,
        "runId": run_id,
        "sourceClaimUid": source_uid,
        "sourcePvUid": source_pv_uid,
        "destinationClaimUid": destination_uid,
        "destinationPvUid": destination_pv_uid,
    }
    if any(not isinstance(identity[key], str) or not identity[key] for key in IDENTITY_KEYS if key != "version"):
        raise ValueError("owned-stage identity is incomplete. Refusing to copy.")
    if identity["version"] != 1:
        raise ValueError("owned-stage identity is incomplete. Refusing to copy.")
    return identity


def _nested(child, parent):
    try:
        child.relative_to(parent)
    except ValueError:
        return False
    return True


def assert_separate_state(state_root, source, destination):
    """Authoritative run state stays off both customer mounts."""
    state = Path(state_root)
    info = state.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("run state must be a directory outside the customer volumes")
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise ValueError("run state directory must be owned by this worker and not accessible to other users")
    state_real = state.resolve()
    for raw in (source, destination):
        customer = Path(raw).resolve()
        if state_real == customer or _nested(state_real, customer) or _nested(customer, state_real):
            raise ValueError("run state must not be on the source or destination volume")
    return state


def _user_k8ator(relative):
    return relative == OWNED_DIR or relative.startswith(OWNED_DIR + "/")


def _binding_matches(recorded, identity):
    """A later run id may differ. The cluster, namespace, and four volume uids may not."""
    return isinstance(recorded, dict) and all(recorded.get(key) == identity.get(key) for key in PROOF_KEYS)


def _read_owned_json(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("owned-stage record is missing or is a symlink")
    return json.loads(path.read_text(encoding="utf-8"))


def _require_binding(state_root, identity):
    path = Path(state_root) / "binding.json"
    if not path.is_file() or path.is_symlink():
        raise ValueError("warm and final require the initial copy binding. Refusing to clear this destination.")
    recorded = _read_owned_json(path)
    if not _binding_matches(recorded, identity):
        raise ValueError("staging binding does not match this source and destination. Refusing to clear this destination.")
    return recorded


def _manifest_digest(manifest):
    """Same bytes as a joined UTF-8 digest, without building that string.

    Escaped manifest lines are ASCII, so this matches canonical_digest.
    A legacy line with a raw newline or a non-UTF-8 name is not repaired here.
    """
    if hasattr(manifest, "canonical_digest"):
        return manifest.canonical_digest()
    digest = hashlib.sha256()
    started = False
    for line in manifest:
        if started:
            digest.update(b"\n")
        started = True
        digest.update(line.encode("utf-8"))
    return digest.hexdigest()


def destination_manifest(destination, workers=None):
    """Copy digest. A lost+found name is included. It is not reserved by name."""
    return manifest_tree(destination, workers=workers)


def _source_manifest(source, workers=None):
    return manifest_tree(source, workers=workers)


def list_all_entries(root):
    """Every mounted entry, including the volume root and dotfiles. Nothing is skipped."""
    root = Path(root)
    info = root.lstat()
    entries = [{
        "path": "",
        "kind": "dir",
        "mode": stat.S_IMODE(info.st_mode),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "size": 0,
        "sha256": "",
        "readable": True,
    }]

    def walk(path, prefix):
        try:
            scanned = os.scandir(path)
        except PermissionError:
            if prefix == "":
                entries[0]["readable"] = False
                return
            entries[-1]["readable"] = False
            return
        with scanned:
            names = scanned
            for entry in names:
                name = entry.name
                relative = name if not prefix else f"{prefix}/{name}"
                full = Path(entry.path)
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    entries.append({"path": relative, "kind": "unreadable", "mode": 0, "uid": None, "gid": None, "size": 0, "sha256": "", "readable": False})
                    continue
                if stat.S_ISLNK(info.st_mode):
                    kind = "symlink"
                elif stat.S_ISDIR(info.st_mode):
                    kind = "dir"
                elif stat.S_ISREG(info.st_mode):
                    kind = "file"
                else:
                    kind = "other"
                entry = {
                    "path": relative,
                    "kind": kind,
                    "mode": stat.S_IMODE(info.st_mode),
                    "uid": info.st_uid,
                    "gid": info.st_gid,
                    "size": info.st_size if kind == "file" else 0,
                    "sha256": _hash_file(full) if kind == "file" else "",
                    "readable": True,
                }
                entries.append(entry)
                if kind == "dir":
                    walk(full, relative)

    walk(Path(root), "")
    return entries


def compare_entries(source_entries, dest_entries):
    """Full fidelity includes the volume root and every name that could not be read."""
    source = {item["path"]: item for item in source_entries}
    dest = {item["path"]: item for item in dest_entries}
    only_source = sorted(set(source) - set(dest))
    only_dest = sorted(set(dest) - set(source))
    changed = sorted(path for path in set(source) & set(dest) if source[path] != dest[path])
    incomplete = sorted(
        path for path, item in list(source.items()) + list(dest.items())
        if item.get("readable") is False
    )
    roots_differ = source.get("") != dest.get("")
    exact = not only_source and not only_dest and not changed and not incomplete and not roots_differ
    readable_files = [
        path for path, item in source.items()
        if item.get("kind") == "file" and item.get("readable") is True and path in dest
        and dest[path].get("kind") == "file" and dest[path].get("readable") is True
        and dest[path].get("sha256") == item.get("sha256")
    ]
    reason = ""
    if incomplete:
        reason = "traversal incomplete: " + ", ".join(incomplete or ["volume root"])
    elif roots_differ:
        reason = "volume roots differ"
    elif only_source or only_dest or changed:
        reason = "mounted trees differ"
    return {
        "exactFullTree": exact,
        "rebindApproved": exact,
        "contentSubset": bool(readable_files) and not exact,
        "incomplete": incomplete,
        "onlySource": only_source,
        "onlyDestination": only_dest,
        "changed": changed,
        "unexplainedDestination": only_dest,
        "reason": reason,
    }


def quiesce_blocked(report):
    """A content subset is not approval to stop the application or rebind."""
    if not isinstance(report, dict) or report.get("exactFullTree") is not True or report.get("rebindApproved") is not True:
        reason = report.get("reason") if isinstance(report, dict) else ""
        return reason or "full fidelity is incomplete"
    if report.get("incomplete"):
        return "traversal incomplete"
    return ""


_COMPARE_SPILL = 512
_COMPARE_FAN = 16
_COMPARE_FRONTIER = 64


def _entry_blob(entry):
    payload = json.dumps(entry, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return struct.pack(">I", len(payload)) + payload


def _iter_entry_handle(handle):
    while True:
        raw = handle.read(4)
        if not raw:
            return
        if len(raw) != 4:
            raise ValueError("mounted-entry spill ended inside a length")
        (size,) = struct.unpack(">I", raw)
        blob = handle.read(size)
        if len(blob) != size:
            raise ValueError("mounted-entry spill ended inside a record")
        yield json.loads(blob.decode("utf-8"))


def _spill_entries(entries, scratch):
    if not entries:
        return None
    entries.sort(key=lambda item: item["path"])
    dest = scratch.new_file()
    with open(dest, "wb") as handle:
        for item in entries:
            scratch.write(handle, _entry_blob(item))
    entries.clear()
    return dest


def _merge_entry_group(paths, scratch):
    dest = scratch.new_file()
    scratch.reserve_merge(paths)
    with contextlib.ExitStack() as stack:
        handles = [stack.enter_context(open(path, "rb")) for path in paths]
        streams = (_iter_entry_handle(handle) for handle in handles)
        with open(dest, "wb") as out:
            for item in heapq.merge(*streams, key=lambda item: item["path"]):
                out.write(_entry_blob(item))
    for path in paths:
        scratch.drop(path)
    return dest


@contextlib.contextmanager
def _mounted_directory(root_fd, chain):
    """Reopen each selected directory relative to its pinned parent."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(".", flags, dir_fd=root_fd)
    device = os.fstat(fd).st_dev
    try:
        for name, dev, ino in chain:
            child = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_dev != device or (info.st_dev, info.st_ino) != (dev, ino):
                raise ValueError("mounted directory changed identity or crossed a filesystem")
        yield fd
    finally:
        os.close(fd)


# Sort bounded runs of entries so an exact tree comparison can merge both sides in path
# order without keeping all names in memory.
def _mounted_entry_run(root, scratch):
    entries = []
    runs = SpillPaths(scratch)
    disk = SpillPaths(scratch)
    stats = WalkStats()
    root_fd = os.open(root, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
    info = os.fstat(root_fd)
    memory = [[[], stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid]]

    def push(item):
        memory.append(item)
        if len(memory) > _COMPARE_FRONTIER:
            disk.append(scratch.write_bytes(json.dumps(memory).encode("utf-8")))
            memory.clear()

    def pop():
        if not memory and disk:
            path = disk.pop()
            with open(path, "rb") as handle:
                memory.extend(json.load(handle))
            scratch.drop(path)
        return memory.pop() if memory else None

    def add(entry):
        entries.append(entry)
        if len(entries) >= _COMPARE_SPILL:
            run = _spill_entries(entries, scratch)
            if run:
                runs.append(run)

    def scan(fd, chain, relative):
        with os.scandir(fd) as children:
            for found in children:
                name = found.name
                child = name if not relative else relative + "/" + name
                try:
                    st = found.stat(follow_symlinks=False)
                except OSError:
                    add({"path":child, "kind":"unreadable", "mode":0, "uid":None,
                         "gid":None, "size":0, "sha256":"", "readable":False})
                    continue
                if st.st_dev != info.st_dev:
                    raise ValueError("mounted comparison encountered another filesystem")
                mode = stat.S_IMODE(st.st_mode)
                if stat.S_ISDIR(st.st_mode):
                    push([chain + [[name, st.st_dev, st.st_ino]], mode, st.st_uid, st.st_gid])
                    continue
                digest = ""
                readable = True
                if stat.S_ISREG(st.st_mode):
                    kind = "file"
                    digest = hash_regular_at(fd, name, (st.st_dev, st.st_ino), stats)[0].hex()
                elif stat.S_ISLNK(st.st_mode):
                    kind = "symlink"
                    readable = False
                else:
                    kind = "other"
                    readable = False
                add({"path":child, "kind":kind, "mode":mode, "uid":st.st_uid, "gid":st.st_gid,
                     "size":st.st_size if kind == "file" else 0, "sha256":digest, "readable":readable})
    try:
        while (item := pop()) is not None:
            chain, mode, uid, gid = item
            relative = "/".join(part[0] for part in chain)
            readable = True
            try:
                with _mounted_directory(root_fd, chain) as directory:
                    before = os.fstat(directory)
                    scan(directory, chain, relative)
                    after = os.fstat(directory)
                    if before.st_ctime_ns != after.st_ctime_ns:
                        raise ValueError("directory changed while its mounted contents were read")
            except PermissionError:
                readable = False
            add({"path":relative, "kind":"dir", "mode":mode, "uid":uid, "gid":gid,
                 "size":0, "sha256":"", "readable":readable})
    finally:
        os.close(root_fd)
    run = _spill_entries(entries, scratch)
    if run:
        runs.append(run)
    if not runs:
        raise ValueError("mounted comparison produced no entries")
    return runs.merge(_COMPARE_FAN, lambda group: _merge_entry_group(group, scratch))


_DIFF_PREVIEW = 32


def _remember(kind, path, counts, first, preview, limit):
    counts[kind] += 1
    if first[kind] is None:
        first[kind] = path
    if len(preview[kind]) < limit:
        preview[kind].append(path)


def _walk_entry_differences(left_path, right_path):
    """Yield difference events in path order. Callers keep only what they need."""
    left_handle = open(left_path, "rb")
    right_handle = open(right_path, "rb")
    try:
        left_iter = _iter_entry_handle(left_handle)
        right_iter = _iter_entry_handle(right_handle)
        left = next(left_iter, None)
        right = next(right_iter, None)
        while left is not None or right is not None:
            if right is None or (left is not None and left["path"] < right["path"]):
                yield "onlySource", left["path"]
                if left.get("readable") is False:
                    yield "incomplete", left["path"]
                left = next(left_iter, None)
                continue
            if left is None or right["path"] < left["path"]:
                yield "onlyDestination", right["path"]
                if right.get("readable") is False:
                    yield "incomplete", right["path"]
                right = next(right_iter, None)
                continue
            if left != right:
                yield "changed", left["path"]
            if left.get("readable") is False:
                yield "incomplete", left["path"]
            if right.get("readable") is False:
                yield "incomplete", right["path"]
            if (
                left.get("kind") == "file" and right.get("kind") == "file"
                and left.get("readable") is True and right.get("readable") is True
                and left.get("sha256") == right.get("sha256")
            ):
                yield "matchedFile", left["path"]
            left = next(left_iter, None)
            right = next(right_iter, None)
    finally:
        left_handle.close()
        right_handle.close()


def _summarize_differences(left_path, right_path, preview_limit):
    kinds = ("onlySource", "onlyDestination", "changed", "incomplete")
    counts = {kind: 0 for kind in kinds}
    first = {kind: None for kind in kinds}
    preview = {kind: [] for kind in kinds}
    matched_file = False
    for kind, path in _walk_entry_differences(left_path, right_path):
        if kind == "matchedFile":
            matched_file = True
            continue
        _remember(kind, path, counts, first, preview, preview_limit)
    roots_differ = first["changed"] == ""
    exact = all(count == 0 for count in counts.values())
    if counts["incomplete"]:
        shown = first["incomplete"] or "volume root"
        reason = f"traversal incomplete: {shown}"
        if counts["incomplete"] > 1:
            reason += f" (+{counts['incomplete'] - 1} more)"
    elif roots_differ:
        reason = "volume roots differ"
    elif counts["onlySource"] or counts["onlyDestination"] or counts["changed"]:
        reason = "mounted trees differ"
    else:
        reason = ""
    return {
        "exactFullTree": exact,
        "rebindApproved": exact,
        "contentSubset": matched_file and not exact,
        "incomplete": preview["incomplete"],
        "onlySource": preview["onlySource"],
        "onlyDestination": preview["onlyDestination"],
        "changed": preview["changed"],
        "unexplainedDestination": preview["onlyDestination"],
        "incompleteCount": counts["incomplete"],
        "onlySourceCount": counts["onlySource"],
        "onlyDestinationCount": counts["onlyDestination"],
        "changedCount": counts["changed"],
        "firstIncomplete": first["incomplete"],
        "firstOnlySource": first["onlySource"],
        "firstOnlyDestination": first["onlyDestination"],
        "firstChanged": first["changed"],
        "previewLimit": preview_limit,
        "reason": reason,
    }


def compare_mounted_trees(source, destination, *, scratch_quota=None, preview_limit=_DIFF_PREVIEW):
    """Reader comparison. The report keeps counts, the first difference, and a short preview."""
    if type(preview_limit) is not int or isinstance(preview_limit, bool) or preview_limit < 1:
        raise ValueError("compare preview must be a positive integer")
    with Scratch(scratch_limit(512 * 1024 * 1024) if scratch_quota is None else scratch_quota) as scratch:
        left = _mounted_entry_run(source, scratch)
        right = _mounted_entry_run(destination, scratch)
        return _summarize_differences(left, right, preview_limit)


ORACLE_FIELDS = ("kind", "mode", "uid", "gid", "size", "sha256", "readable")


def path_metadata_oracle(entries):
    """Each exact relative path keeps its own hash and fidelity fields.

    A sorted multiset of content hashes is not this oracle. Two files that
    exchange equal-length payloads keep the multiset and change the map.
    Native ACLs and security.* xattrs are not fields in this oracle.
    """
    oracle = {}
    for entry in entries:
        key = entry["path"]
        if key in oracle:
            raise ValueError("duplicate path in metadata oracle")
        oracle[key] = tuple(entry[field] for field in ORACLE_FIELDS)
    return oracle


def iter_mounted_entries(root, *, scratch_quota=None):
    """Stream mounted entries in path order. The caller pages them."""
    scratch = Scratch(scratch_limit(512 * 1024 * 1024) if scratch_quota is None else scratch_quota)
    try:
        run = _mounted_entry_run(root, scratch)
        with open(run, "rb") as handle:
            yield from _iter_entry_handle(handle)
    finally:
        scratch.cleanup()
        scratch.live = False


def iter_mounted_differences(source, destination, *, scratch_quota=None):
    """Full difference stream for a caller that pages. This is not the cutover report."""
    scratch = Scratch(scratch_limit(512 * 1024 * 1024) if scratch_quota is None else scratch_quota)
    try:
        left = _mounted_entry_run(source, scratch)
        right = _mounted_entry_run(destination, scratch)
        for kind, path in _walk_entry_differences(left, right):
            if kind == "matchedFile":
                continue
            yield kind, path
    finally:
        scratch.cleanup()
        scratch.live = False


def _write_exact(path, text):
    path = Path(path)
    if path.exists() or path.is_symlink():
        raise ValueError(f"refusing to replace {path.name}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow(), 0o600)
    try:
        payload = text.encode()
        if os.write(fd, payload) != len(payload):
            raise OSError("short owned-stage write")
        os.fsync(fd)
    finally:
        os.close(fd)



def _write_all(fd, payload):
    view = memoryview(payload)
    while view:
        wrote = os.write(fd, view)
        if wrote <= 0:
            raise OSError("short preexisting write")
        view = view[wrote:]


def _write_preexisting(destination, path):
    """Audit the destination without holding its entries. Refused trees are not written."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow(), 0o600)
    try:
        with Scratch(scratch_limit(32 * 1024 * 1024)) as scratch:
            run = _mounted_entry_run(destination, scratch)
            _write_all(fd, b"[")
            comma = False
            with open(run, "rb") as handle:
                for entry in _iter_entry_handle(handle):
                    if comma:
                        _write_all(fd, b",")
                    comma = True
                    _write_all(fd, json.dumps(entry, separators=(",", ":"), sort_keys=True).encode("utf-8"))
            _write_all(fd, b"]")
            os.fsync(fd)
    except Exception:
        os.close(fd)
        os.unlink(path)
        raise
    os.close(fd)


def _application_attrs(snapshot):
    return {key: value for key, value in snapshot[3].items() if key.startswith("user.")}


def _posix_acls(snapshot):
    return {key: value for key, value in snapshot[3].items() if key in POSIX_ACLS}


def _align_stage_entry(target, current, original, profile, replay_acl):
    wanted = capture(original, profile)
    if profile == "posix":
        sync_xattr_values(target, _application_attrs(current), _application_attrs(wanted))
        update_acl = replay_acl and current[:3] == wanted[:3]
        if update_acl:
            sync_xattr_values(target, _posix_acls(current), _posix_acls(wanted))
        actual = capture(target, profile)
        if actual[:3] != current[:3]:
            raise ValueError("destination ownership or mode changed while applying extended attributes")
        if _application_attrs(actual) != _application_attrs(wanted):
            raise ValueError("application extended attributes did not survive destination readback")
        if update_acl and _posix_acls(actual) != _posix_acls(wanted):
            raise ValueError("POSIX ACLs did not survive destination readback")
        current = actual
    mtime = os.fstat(original).st_mtime_ns
    before = os.fstat(target)
    if before.st_mtime_ns != mtime:
        os.utime(target, ns=(before.st_atime_ns, mtime))
    matched = current[:3] == wanted[:3] and _posix_acls(current) == _posix_acls(wanted)
    return current, matched


def stage_metadata(destination, manifest, profile, source=None, *, replay_acl=False, root_acl_owned=False):
    """Read the destination checkpoint and mirror supported attributes on an owned target."""
    from contextlib import closing
    from .fresh_read import application_attribute_lines, open_tree_entry, security_line, tree_descriptors, update_mtime_digest

    times = hashlib.sha256()
    attributes = hashlib.sha256()
    security = hashlib.sha256()
    root_matched = False
    source_fd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | _nofollow()) if source is not None else None
    try:
        with closing(tree_descriptors(destination, manifest.records())) as targets:
            for path, target in targets:
                current = capture(target, profile)
                if source_fd is not None:
                    try:
                        original = open_tree_entry(source_fd, path)
                    except FileNotFoundError:
                        original = None  # The full-tree comparison reports destination-only entries.
                    if original is not None:
                        try:
                            current, matched = _align_stage_entry(
                                target, current, original, profile, replay_acl and (bool(path) or root_acl_owned)
                            )
                            if not path:
                                root_matched = matched
                        finally:
                            os.close(original)
                entry = os.fstat(target)
                kind = "root" if not path else ("dir" if stat.S_ISDIR(entry.st_mode) else "file")
                security.update(security_line(path, kind, current))
                update_mtime_digest(times, path, entry.st_mtime_ns)
                for line in application_attribute_lines(path, current[3]):
                    attributes.update(line)
    finally:
        if source_fd is not None:
            os.close(source_fd)
    return {"mtimeDigest": times.hexdigest(), "applicationXattrDigest": attributes.hexdigest(),
            "posixSecurityDigest": security.hexdigest(), "rootSecurityMatched": root_matched}


def initial_owned_copy(source, destination, profile, identity, state_root, mountinfo_text=None):
    """First pass only. Control files go to state_root. A populated target is left as it is."""
    state = assert_separate_state(state_root, source, destination)
    with StageLease(state):
        return _initial_copy_locked(source, destination, profile, identity, state, mountinfo_text, live_seed=True)


def _initial_copy_locked(source, destination, profile, identity, state, mountinfo_text, *, attempt=None, live_seed=False):
    if any(entry.name != "lease" for entry in state.iterdir()):
        raise ValueError("initial copy requires an empty run state directory")
    unexpected = _unexpected_destination_names(Path(destination))
    if unexpected:
        raise ValueError("destination is not an empty target volume: " + ", ".join(unexpected))
    if profile == "posix":
        source_attrs = application_values(source)
        for name, value in application_values(destination).items():
            if source_attrs.get(name) != value:
                raise ValueError("the fresh destination root contains a different application extended attribute")
    file_replay.begin(state, identity, attempt)
    from .seed_readback import SeedProof
    proof = SeedProof() if live_seed and profile == "posix" else None
    report = copy_tree(source, destination, profile, mountinfo_text, live_seed=live_seed, _proof=proof)
    if not (proof and proof.settled and report.get("sourceAdvanced")):
        proof = None
    _write_exact(state / "binding.json", json.dumps(identity, separators=(",", ":"), sort_keys=True))
    _write_preexisting(destination, state / "preexisting.json")
    manifest = destination_manifest(destination)
    try:
        initial_checkpoint = _checkpoint(manifest, state / "initial.idx")
        if initial_checkpoint["sha256"] != report["sha256"]:
            raise ValueError("destination changed between readback and the first checkpoint")
        checkpoint = {"sha256": initial_checkpoint["sha256"], "fileCount": initial_checkpoint["fileCount"]}
        if proof:
            # No timestamp alignment, xattr sync or repair of an unproved target.
            proof.check_written(destination, manifest)
            proof.require(source)
        checkpoint.update(stage_metadata(destination, manifest, profile, source))
        _write_exact(state / "initial.json", json.dumps(initial_checkpoint, separators=(",", ":"), sort_keys=True))
        _write_exact(state / "checkpoint.json", json.dumps(checkpoint, separators=(",", ":"), sort_keys=True))
    finally:
        manifest.close()
    # Reconciliation is permitted once, under the same lease and binding.
    # _sync_owned_locked revalidates content and metadata before replacing
    # anything. A second moving target or a corrupt retry must stop here.
    if report.get("sourceAdvanced"):
        refreshed = _sync_owned_locked(source, destination, profile, identity, state, reconcile=True, proof=proof)
        return dict(refreshed, sourceAdvanced=True)
    delta = compare_mounted_trees(source, destination)
    return {
        "bytes": report["bytes"],
        "sha256": initial_checkpoint["sha256"],
        "files": report["files"],
        "names": None,
        "exactFullTree": delta["exactFullTree"],
        "treeDelta": delta,
    }


def _hash_file(path):
    digest = hashlib.sha256()
    fd = os.open(path, os.O_RDONLY | _nofollow())
    try:
        while block := os.read(fd, 1024 * 1024):
            digest.update(block)
    finally:
        os.close(fd)
    return digest.hexdigest()


@contextlib.contextmanager
def _entry_parent(root_fd, relative):
    parent, _, name = relative.rpartition("/")
    if not name or name in {".", ".."} or relative.startswith("/"):
        raise ValueError("Invalid relative manifest name")
    fd = _open_relative(root_fd, parent)
    try:
        yield fd, name
    finally:
        os.close(fd)


def _clone_delta(src, parent, leaf, dst, info):
    """Try a private copy-on-write baseline. Only the unpublished temp file is written."""
    clone = getattr(fcntl, "FICLONE", None)
    if clone is None or info.st_size < 4 << 20 or info.st_blocks * 512 < info.st_size:
        return False
    old = os.open(leaf, os.O_RDONLY | os.O_NONBLOCK | _nofollow(), dir_fd=parent)
    try:
        before = os.fstat(old)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise ValueError("Refresh target changed type or link count")
        if before.st_size != info.st_size:
            return False
        try:
            fcntl.ioctl(dst, clone, old)
        except OSError as error:
            if error.errno not in {errno.ENOTTY, errno.EOPNOTSUPP, errno.EXDEV, errno.EINVAL, errno.ENOSYS}:
                raise
            os.ftruncate(dst, 0)
            return False
    finally:
        os.close(old)
    if os.fstat(dst).st_size != info.st_size:
        raise OSError("Incomplete temporary file clone")
    chunk = 1 << 20
    guard = nvme_transfer.CURRENT.get()
    for pos in range(0, info.st_size, chunk):
        if guard:
            guard.checkpoint()
        length = min(chunk, info.st_size - pos)
        data = os.pread(src, length, pos)
        baseline = os.pread(dst, length, pos)
        if len(data) != length or len(baseline) != length:
            raise OSError("Short read during file refresh")
        for start, stop in changed_ranges(baseline, data, 65536):
            if os.pwrite(dst, data[start:stop], pos + start) != stop - start:
                raise OSError("Short write during file refresh")
    after = os.fstat(src)
    if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError("Source changed during file refresh")
    return True


def _copy_regular(source_fd, dest_fd, path, profile, *, refresh=False):
    with _entry_parent(source_fd, path) as (origin, name), _entry_parent(dest_fd, path) as (parent, leaf):
        src = os.open(name, os.O_RDONLY | os.O_NONBLOCK | _nofollow(), dir_fd=origin)
        # Use a unique name independent of leaf length and retain foreign scratch files.
        tmp = ".k8ator-copy-" + uuid.uuid4().hex
        published = False
        created = False
        try:
            info = os.fstat(src)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("Refresh source is no longer a regular file")
            snapshot = capture(src, profile)
            dst = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL | _nofollow(), 0o600, dir_fd=parent)
            created = True
            try:
                if not refresh or not _clone_delta(src, parent, leaf, dst, info):
                    guard = nvme_transfer.CURRENT.get()
                    _copy_new_contents(src, dst, guard.advance if guard else None)
                apply_security(dst, profile, snapshot)
                os.fsync(dst)
            finally:
                os.close(dst)
            os.replace(tmp, leaf, src_dir_fd=parent, dst_dir_fd=parent)
            published = True
            os.fsync(parent)
        finally:
            os.close(src)
            if created and not published:
                os.unlink(tmp, dir_fd=parent)



def _write_file_index(manifest, index_path):
    """Sorted file-name index on disk. Lookup reads one record, not the tree."""
    index_path = Path(index_path)
    offsets_path = Path(str(index_path) + ".off")
    count = 0
    index_fd = os.open(index_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow(), 0o600)
    offset_fd = os.open(offsets_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _nofollow(), 0o600)
    try:
        with os.fdopen(index_fd, "wb") as data, os.fdopen(offset_fd, "wb") as offsets:
            index_fd = offset_fd = None
            for line in manifest:
                if not line.startswith("f\t"):
                    continue
                kind, name, _size, digest, *_rest = line.split("\t")
                del kind
                payload = f"{name}\t{digest}".encode("ascii")
                offsets.write(struct.pack(">Q", data.tell()))
                data.write(struct.pack(">I", len(payload)) + payload)
                count += 1
            data.flush()
            os.fsync(data.fileno())
            offsets.flush()
            os.fsync(offsets.fileno())
    finally:
        if index_fd is not None:
            os.close(index_fd)
        if offset_fd is not None:
            os.close(offset_fd)
    return {"fileIndex": str(index_path), "fileOffsets": str(offsets_path), "fileCount": count}


def _checkpoint(manifest, index_path):
    info = _write_file_index(manifest, index_path)
    info["sha256"] = _manifest_digest(manifest)
    return info


def _index_lookup(checkpoint, name):
    recorded = checkpoint.get("files")
    if isinstance(recorded, dict):
        return recorded.get(name)
    index_path = checkpoint.get("fileIndex")
    offsets_path = checkpoint.get("fileOffsets")
    if not index_path or not offsets_path:
        return None
    key = name.encode("ascii")
    count = os.path.getsize(offsets_path) // 8
    lo, hi = 0, count
    with open(index_path, "rb") as data, open(offsets_path, "rb") as offsets:
        while lo < hi:
            mid = (lo + hi) // 2
            offsets.seek(mid * 8)
            (pos,) = struct.unpack(">Q", offsets.read(8))
            data.seek(pos)
            (size,) = struct.unpack(">I", data.read(4))
            payload = data.read(size)
            rec_name, digest = payload.split(b"\t", 1)
            if rec_name == key:
                return digest.decode("ascii")
            if rec_name < key:
                lo = mid + 1
            else:
                hi = mid
    return None


def _display_path(name):
    if "\\" not in name:
        return name
    return os.fsdecode(unescape_path(name).replace(b"\0", b"/"))


def _load_checkpoint(state_root, name):
    return _read_owned_json(Path(state_root) / name)


class StageLease:
    """Exclusive lease on the external run state. Pruning waits until this is held."""

    def __init__(self, state_root, *, recovery=False, existing=None):
        self.existing = existing
        self.recovery = recovery
        self.path = Path(state_root) / "lease"
        self.fd = None

    def __enter__(self):
        create = os.O_CREAT if self.existing is None else 0
        self.fd = os.open(self.path, os.O_RDWR | create | os.O_NONBLOCK | _nofollow(), 0o600)
        try:
            info = os.fstat(self.fd)
            if self.existing is not None and not os.path.samestat(info, self.existing[-1]):
                raise ValueError("prepared state lease changed before locking")
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise ValueError("run state lease is not an owned regular file")
            # A disconnected client may still own the server-side file lock.
            # Only a fenced replay waits. Never unlink, steal or skip the lock.
            deadline = time.monotonic() + (180 if self.recovery else 0)
            delay = 0.1
            while True:
                try:
                    fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise
                    time.sleep(min(delay, left))
                    delay = min(2.0, delay * 2)
            if self.existing is not None:
                # Re-open each component under the exclusive lease. Compare
                # only within this mount, never across nodes or passes.
                state = self.path.parent
                pinned = _prepared_lease(state.parent.parent, state.name)
                if not all(os.path.samestat(a, b) for a, b in zip(self.existing, pinned, strict=True)):
                    raise ValueError("prepared state changed during lease acquisition")
            current = os.stat(self.path, follow_symlinks=False)
            if (not os.path.samestat(info, current) or current.st_nlink != 1
                    or current.st_uid != os.geteuid()):
                raise ValueError("run state lease changed during acquisition")
        except BaseException as error:
            self.__exit__(None, None, None)
            if isinstance(error, BlockingIOError):
                raise ValueError("stage lease is held by another worker") from error
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None



def refuse_identical_replacement(destination, relative, initial):
    """A same-name file that still matches the initial checkpoint is not replaced."""
    recorded = _index_lookup(initial, relative)
    dest = Path(destination) / relative
    if recorded and dest.exists() and not dest.is_symlink() and _hash_file(dest) == recorded:
        raise ValueError(f"refusing to replace {relative}; it still matches the initial checkpoint")


def _tree_result(source, destination, summary):
    delta = compare_mounted_trees(source, destination)
    return {**summary, "names": None, "exactFullTree": delta["exactFullTree"], "treeDelta": delta}


def _remember_rmdir(handle, name):
    payload = name.encode("utf-8")
    handle.write(struct.pack(">I", len(payload)) + payload + struct.pack(">I", len(payload)))


def _reverse_names(path):
    size = os.path.getsize(path)
    with open(path, "rb") as handle:
        pos = size
        while pos:
            pos -= 4
            handle.seek(pos)
            (nlen,) = struct.unpack(">I", handle.read(4))
            pos -= nlen
            handle.seek(pos)
            yield handle.read(nlen).decode("utf-8")
            pos -= 4


def _parsed_manifest(manifest):
    for line in manifest:
        parts = line.split("\t")
        yield parts[0], parts[1], parts


def _apply_manifest_diff(source, destination, profile, state):
    """Merge two sorted manifests. Directory deletes are spilled, not held as a set."""
    with contextlib.ExitStack() as stack:
        src_root = os.open(source, os.O_RDONLY | os.O_DIRECTORY | _nofollow())
        stack.callback(os.close, src_root)
        dst_root = os.open(destination, os.O_RDONLY | os.O_DIRECTORY | _nofollow())
        stack.callback(os.close, dst_root)
        source_manifest = manifest_tree(source)
        stack.callback(source_manifest.close)
        dest_manifest = manifest_tree(destination)
        stack.callback(dest_manifest.close)
        _merge_manifests(src_root, dst_root, source_manifest, dest_manifest, profile, state)


def _refresh_unix_security(src_root, dst_root, name, kind):
    # Only run on an owned stage after validating the destination checkpoint.
    # The new manifest must include permission changes even with identical bytes.
    from .fresh_read import open_tree_entry
    path = unescape_path(name)
    if not path:
        raise ValueError("Cannot refresh the volume root")
    with contextlib.ExitStack() as stack:
        entries = []
        for root in (src_root, dst_root):
            fd = open_tree_entry(root, path)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if (info.st_dev != os.fstat(root).st_dev or
                    not ((kind == "f" and stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
                         or (kind == "d" and stat.S_ISDIR(info.st_mode)))):
                raise ValueError("Unix NFS metadata refresh requires an ordinary file or directory on this volume")
            entries.append(fd)
        source, target = entries
        wanted = capture(source, "posix")
        if capture(target, "posix") != wanted:
            apply_security(target, "posix", wanted)
            os.fsync(target)
            if capture(target, "posix") != wanted:
                raise ValueError("Unix NFS ownership, mode or attributes failed readback")


def _merge_manifests(src_root, dst_root, source_manifest, dest_manifest, profile, state):
    from .unix_nfs import active as unix_active
    unix = profile == "posix" and unix_active()
    remove_path = state / "rmdir.work"
    try:
        src = _parsed_manifest(source_manifest)
        dst = _parsed_manifest(dest_manifest)
        left = next(src, None)
        right = next(dst, None)
        with open(remove_path, "wb") as doomed:
            while left or right:
                if right and (left is None or right[1] < left[1]):
                    kind, name, _parts = right
                    if not _user_k8ator(name):
                        displayed = _display_path(name)
                        if kind == "f":
                            with _entry_parent(dst_root, displayed) as (parent, leaf):
                                os.unlink(leaf, dir_fd=parent)
                        else:
                            _remember_rmdir(doomed, displayed)
                    right = next(dst, None)
                    continue
                if left and (right is None or left[1] < right[1]):
                    kind, name, parts = left
                    displayed = _display_path(name)
                    if kind == "d":
                        with _entry_parent(dst_root, displayed) as (parent, leaf):
                            os.mkdir(leaf, int(parts[2], 8), dir_fd=parent)
                        if unix:
                            _refresh_unix_security(src_root, dst_root, name, kind)
                    else:
                        _copy_regular(src_root, dst_root, displayed, profile)
                    left = next(src, None)
                    continue
                skind, sname, sparts = left
                dkind, dname, dparts = right
                displayed = _display_path(sname)
                if skind != dkind:
                    raise ValueError(f"{displayed} changed kind; refusing")
                if skind == "f" and sparts[2:4] != dparts[2:4]:
                    _copy_regular(src_root, dst_root, displayed, profile, refresh=True)
                elif unix and sparts[-3:] != dparts[-3:]:
                    _refresh_unix_security(src_root, dst_root, sname, skind)
                left = next(src, None)
                right = next(dst, None)
        for displayed in _reverse_names(remove_path):
            with _entry_parent(dst_root, displayed) as (parent, leaf):
                os.rmdir(leaf, dir_fd=parent)
    finally:
        if remove_path.exists():
            remove_path.unlink()


def sync_owned_tree(source, destination, profile, identity, state_root):
    """Update a populated stage in place. Do not clear it, and do not delete a user .k8ator tree."""
    state = assert_separate_state(state_root, source, destination)
    _require_binding(state, identity)
    with StageLease(state):
        return _sync_owned_locked(source, destination, profile, identity, state)


# A file missing from the source is safe to prune only within a stage we still own. Compare
# the live destination to the last checkpoint before interpreting any changes as source
# edits.
def _sync_owned_locked(source, destination, profile, identity, state, *, reconcile=False, proof=None):
    if (state / "receipt.json").exists():
        raise ValueError("final receipt is already recorded. Refusing to sync over it.")
    _require_binding(state, identity)
    check_profile(profile, Path(source), Path(destination))
    root_mode = stat.S_IMODE(Path(destination).lstat().st_mode)
    _load_checkpoint(state, "initial.json")  # Require the original ownership record.
    checkpoint = _load_checkpoint(state, "checkpoint.json")
    live = destination_manifest(destination)
    try:
        if _manifest_digest(live) != checkpoint.get("sha256"):
            raise ValueError("destination manifest does not match the checkpoint. Refusing to prune.")
        recorded = stage_metadata(destination, live, profile)
        # Older checkpoints refused every user.* attribute, so only an empty set is proven.
        if recorded["applicationXattrDigest"] != checkpoint.get("applicationXattrDigest", hashlib.sha256().hexdigest()):
            raise ValueError("destination application extended attributes do not match the checkpoint. Refusing to rewrite them.")
        expected_times = checkpoint.get("mtimeDigest")
        if not expected_times:
            # Earlier checkpoints recorded no mtimes. Adopt them only if both live views agree.
            expected_times = stage_metadata(source, live, profile)["mtimeDigest"]
        expected_security = checkpoint.get("posixSecurityDigest")
        if not expected_security:
            # Older stages can establish a baseline only when both live security views agree.
            expected_security = stage_metadata(source, live, profile)["posixSecurityDigest"]
        if recorded["posixSecurityDigest"] != expected_security:
            raise ValueError("destination POSIX security does not match the checkpoint. Refusing to rewrite it.")
        if recorded["mtimeDigest"] != expected_times:
            raise ValueError("destination modification times do not match the checkpoint. Refusing to rewrite them.")
    finally:
        live.close()
    if proof:
        proof.require(source)
    _apply_manifest_diff(source, destination, profile, state)
    if stat.S_IMODE(Path(destination).lstat().st_mode) != root_mode:
        raise ValueError("destination root mode changed. Refusing to chmod it.")
    manifest = destination_manifest(destination)
    try:
        summary = manifest.summary()
        updated = {"sha256": summary["sha256"], "fileCount": summary["files"]}
        updated.update(stage_metadata(
            destination, manifest, profile, source, replay_acl=True,
            root_acl_owned=checkpoint.get("rootSecurityMatched", False),
        ))
        result = _tree_result(source, destination, summary)
        if reconcile and (not result["exactFullTree"] or manifest_summary(source)["sha256"] != summary["sha256"]):
            raise ValueError("source changed again or target readback failed during online reconciliation")
        if proof:
            proof.require(destination, target=True)
            proof.require(source)
        publish_json(state / "checkpoint.json", updated)
    finally:
        manifest.close()
    return result


def _volume_binding(state_root, identity):
    """The stage is identified by the claim and PV uids. A later handoff run id is not a new stage."""
    path = Path(state_root) / "binding.json"
    if not path.is_file() or path.is_symlink():
        raise ValueError("final requires the initial copy binding. Refusing to clear this destination.")
    recorded = _read_owned_json(path)
    if not isinstance(recorded, dict) or any(recorded.get(key) != identity.get(key) for key in PROOF_KEYS):
        raise ValueError("staging binding does not match this source and destination. Refusing to clear this destination.")
    return recorded


def remove_temporary_marker(path, state_record, external_checkpoint):
    """Remove one run-owned marker after an external checkpoint. Never a user .k8ator path."""
    marker = Path(path)
    if not isinstance(state_record, dict) or not isinstance(external_checkpoint, dict):
        raise ValueError("marker removal needs the external run record and a verified checkpoint")
    if external_checkpoint.get("verified") is not True:
        raise ValueError("refusing to remove a marker before the external checkpoint is verified")
    if external_checkpoint.get("sha256") != state_record.get("verifiedTree"):
        raise ValueError("external checkpoint does not match the verified tree")
    if marker.name == OWNED_DIR or OWNED_DIR in marker.parts:
        raise ValueError("refusing to delete a .k8ator path; it may be user data")
    owned = state_record.get("temporaryMarker")
    if not isinstance(owned, dict) or owned.get("path") != str(marker):
        raise ValueError("marker is not proven run-owned")
    if not marker.is_file() or marker.is_symlink():
        raise ValueError("marker is not a regular file this run recorded")
    if _hash_file(marker) != owned.get("sha256"):
        raise ValueError("marker is not proven run-owned")
    os.unlink(marker)


# Even identical empty trees can belong to unrelated PVCs. A reused receipt needs both
# fresh content evidence and the original volume identities.
def consume_matching_receipt(source, destination, identity, state_root):
    """Return the stored data result when the live trees still match it. Do not rewrite."""
    state = assert_separate_state(state_root, source, destination)
    path = state / "receipt.json"
    if not path.exists():
        return None
    _volume_binding(state, identity)
    receipt = json.loads(path.read_text(encoding="utf-8"))
    manifest = destination_manifest(destination)
    try:
        digest = _manifest_digest(manifest)
    finally:
        manifest.close()
    if receipt.get("sha256") != digest:
        raise ValueError("final receipt does not match the destination tree. Refusing to rewrite it.")
    if _manifest_digest(_source_manifest(source)) != digest:
        raise ValueError("source no longer matches the final receipt. Refusing to rewrite the destination.")
    delta = compare_mounted_trees(source, destination)
    if delta["exactFullTree"] is not True:
        raise ValueError("mounted trees are not an exact full-tree copy. Refusing to rewrite the receipt.")
    source_ids = receipt.get("source") if isinstance(receipt.get("source"), dict) else {}
    dest_ids = receipt.get("destination") if isinstance(receipt.get("destination"), dict) else {}
    if receipt.get("clusterUid") != identity["clusterUid"] or receipt.get("namespaceUid") != identity["namespaceUid"]:
        raise ValueError("receipt cluster or namespace uid does not match. A digest is not that proof.")
    if source_ids.get("claimUid") != identity["sourceClaimUid"] or source_ids.get("pvUid") != identity["sourcePvUid"]:
        raise ValueError("receipt source identity does not match. Refusing to rewrite the destination.")
    if dest_ids.get("claimUid") != identity["destinationClaimUid"] or dest_ids.get("pvUid") != identity["destinationPvUid"]:
        raise ValueError("receipt destination identity does not match. Refusing to rewrite the destination.")
    return {"bytes": receipt.get("bytes"), "sha256": receipt.get("sha256"), "names": receipt.get("names"), "exactFullTree": True, "treeDelta": delta}


def final_owned_result(source, destination, profile, identity, args, state_root):
    state = assert_separate_state(state_root, source, destination)
    with StageLease(state, recovery=bool(getattr(args, "recover_files", False)),
                    existing=getattr(args, "prepared_lease", None)):
        return _final_owned_locked(source, destination, profile, identity, args, state)


def _final_owned_locked(source, destination, profile, identity, args, state):
    def serialize(body, metadata):
        from .fresh_read import DIGEST_FORMAT, verify_tree
        receipt = eligibility_receipt(args, body, "posix", metadata)
        if getattr(args, "unix_nfs", None):
            receipt["unixNfs"] = args.unix_nfs
            metadata.update(posixAcl="verified absent", selinux="transport defaults only")
        src = verify_tree(source, profile)
        dst = verify_tree(destination, profile)
        if not src["complete"] or not dst["complete"] or src["sha256"] != dst["sha256"]:
            raise ValueError("Final source and destination verification did not match")
        if not src.get("mtimeDigest") or src["mtimeDigest"] != dst.get("mtimeDigest"):
            raise ValueError("Final source and destination modification times did not match")
        receipt.update(readbackDigest=src["sha256"], digestFormat=DIGEST_FORMAT, mtimeDigest=src["mtimeDigest"])
        return json.dumps(receipt, separators=(",", ":"), sort_keys=True)

    recovering = getattr(args, "recover_files", None)
    if recovering:
        file_replay.require(state, identity, args)
    consumed = consume_matching_receipt(source, destination, identity, state)
    if consumed is not None:
        metadata = {"mode": "preserved", "uid": "preserved", "gid": "preserved", "posixAcl": "preserved"}
        body = {"bytes": consumed["bytes"], "sha256": consumed["sha256"], "names": consumed["names"], "exactFullTree": True, "treeDelta": consumed["treeDelta"]}
        return serialize(body, metadata)
    if recovering:
        mountinfo = getattr(args, "mountinfo", None) or Path("/proc/self/mountinfo").read_text()
        report = file_replay.recover_plain(source, destination, profile, state, identity, mountinfo)
    elif getattr(args, "single_phase", False) and not any(p.name != "lease" for p in state.iterdir()):
        report = _initial_copy_locked(source, destination, profile, identity, state, getattr(args, "mountinfo", None),
                                      attempt=getattr(args, "file_attempt", None))
    else:
        report = _sync_owned_locked(source, destination, profile, identity, state)
    if report["exactFullTree"] is not True:
        raise ValueError("refusing final receipt; the mounted trees are not an exact full-tree copy")
    metadata = {"mode": "preserved", "uid": "preserved", "gid": "preserved", "posixAcl": "preserved"}
    body = {"bytes": report["bytes"], "sha256": report["sha256"], "names": report["names"], "exactFullTree": True, "treeDelta": report["treeDelta"]}
    if recovering:
        metadata["partialBytesChecked"] = report["partialBytesChecked"]
    text = serialize(body, metadata)
    _write_exact(state / "receipt.json", text)
    return text


def _prepared_lease(root, member):
    """Read an existing seed without needing the root setup container again.

    The setup lock serializes mkdir/chown. There is no creation or ownership
    change on this path. The member's own exclusive lease still covers every
    access to the seed contents, including recovery and digest verification.
    """
    if not member or "/" in member or member in {".", "..", OWNED_DIR}:
        raise ValueError("invalid prepared state member")
    flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW
    with contextlib.ExitStack() as stack:
        def directory(parent, name):
            fd = os.open(name, flags, dir_fd=parent)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if parent is not None and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
                raise ValueError("prepared run state ownership or mode changed")
            return fd

        top = directory(None, root)
        lock = os.stat(".k8ator-state-init.lock", dir_fd=top, follow_symlinks=False)
        if not stat.S_ISREG(lock.st_mode) or lock.st_nlink != 1:
            raise ValueError("run state initialization lock is not a private regular file")
        owned = directory(top, "owned")
        child = directory(owned, member)
        lease = os.stat("lease", dir_fd=child, follow_symlinks=False)
        if (not stat.S_ISREG(lease.st_mode) or lease.st_nlink != 1
                or lease.st_uid != os.geteuid() or stat.S_IMODE(lease.st_mode) != 0o600):
            raise ValueError("prepared run state lease is not a private owned file")
        return os.fstat(top), os.fstat(owned), os.fstat(child), lock, lease


def prepare_run_state(path, member, *, file_owners=False):
    """Create the worker-owned state directory. This mount is not a customer volume."""
    root = Path(path)
    if not root.is_dir() or root.is_symlink():
        raise ValueError("run state mount is not a directory")
    if not isinstance(member, str) or not member or "/" in member or member in {".", "..", OWNED_DIR}:
        raise ValueError("run state member name is not a single path segment")
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    root_fd = os.open(root, flags)
    lock_name = ".k8ator-state-init.lock"
    owner = 0 if file_owners else 65532
    def open_owned(parent, name):
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
            created = True
        except FileExistsError:
            created = False
        fd = os.open(name, flags, dir_fd=parent)
        try:
            if created:
                os.fchown(fd, owner, 65532)
                os.fsync(fd)
                os.fsync(parent)
            info = os.fstat(fd)
            if info.st_uid != owner or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError(f"run state directory must be uid {owner} mode 0700")
            return fd
        except BaseException:
            os.close(fd)
            raise
    try:
        names = set(os.listdir(root_fd))
        if "owned" not in names and names - {lock_name, "lost+found"}:
            raise ValueError("run state volume is not empty. Refusing to claim it.")
        lock_fd = os.open(lock_name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=root_fd)
        try:
            info = os.fstat(lock_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("run state initialization lock is not a private regular file")
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            owned_fd = open_owned(root_fd, "owned")
            try:
                os.close(open_owned(owned_fd, member))
            finally:
                os.close(owned_fd)
        finally:
            os.close(lock_fd)
    finally:
        os.close(root_fd)


def run_state_claim(plan, name):
    member = next(item for item in plan["members"] if item.get("volumeMode") != "Block")
    storage_class = plan.get("stateStorageClass") or member.get("targetStorageClass") or ""
    return {
        "apiVersion": "v1",
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": name,
            "namespace": plan["namespace"],
            "labels": {RUN_LABEL: plan["runId"], "app.kubernetes.io/name": "k8ator-run-state"},
        },
        "spec": {
            "accessModes": ["ReadWriteOnce"],
            "resources": {"requests": {"storage": str(max(512*1024**2, 4*plan["scanScratchBytes"]))
                                       if "scanScratchBytes" in plan else "512Mi"}},
            "storageClassName": storage_class,
            "volumeMode": "Filesystem",
        },
    }


def _filesystem_pass(args, identity):
    if args.cutover_pass == "final-quiesced":
        result = final_owned_result(args.source, args.destination, args.profile, identity, args, args.state)
        if nvme_transfer.CURRENT.get():
            result = json.dumps(nvme_transfer.seal(json.loads(result)), separators=(",", ":"), sort_keys=True)
        sys.stdout.write(result)
        return 0
    if args.cutover_pass == "initial":
        report = initial_owned_copy(args.source, args.destination, args.profile, identity, args.state, getattr(args, "mountinfo", None))
    elif args.cutover_pass == "warm":
        report = sync_owned_tree(args.source, args.destination, args.profile, identity, args.state)
    else:
        raise SystemExit("filesystem pass must be initial, warm, or final-quiesced")
    metadata = {"mode": "preserved", "uid": "preserved", "gid": "preserved", "posixAcl": "preserved"}
    body = {k: report[k] for k in ("bytes", "sha256", "names", "exactFullTree", "treeDelta")}
    receipt = eligibility_receipt(args, body, "posix", metadata)
    if report.get("sourceAdvanced"):
        receipt["onlineReconciliations"] = 1
    if getattr(args, "unix_nfs", None):
        receipt["unixNfs"] = args.unix_nfs
        metadata.update(posixAcl="verified absent", selinux="transport defaults only")
    print(json.dumps(nvme_transfer.seal(receipt), separators=(",", ":"), sort_keys=True))
    return 0


def copy_main(args):
    gate = "await_mount" if args.mode == "Filesystem" else "detect_missing"
    if getattr(args, gate, False):
        payload = block_ready.wait_for_permit(report_wait=True)
        if payload:
            with contextlib.ExitStack() as stack:
                try:
                    stack.enter_context(nvme_transfer.monitor(args, payload))
                except FileNotFoundError as exc:
                    # No transfer code has run. A missing attribute alone is
                    # insufficient. Confirm the same block device is gone too.
                    if args.mode != "Block" or getattr(args, "restart_prefix", None):
                        raise
                    missing = block_ready.missing_at_startup(args.source, args.destination, exc.filename)
                    if not missing:
                        raise
                    print(json.dumps({"blockFailure": "Block device disappeared during initial identity check",
                                      "beforeWrite": True, "missingDevices": missing}), flush=True)
                    return 1
                return _copy_main(args)
    return _copy_main(args)


def _copy_main(args):
    if getattr(args, "require_prepared_state", False) is True:
        if (args.mode != "Filesystem" or args.profile != "posix" or args.file_owners or args.unix_nfs
                or args.single_phase or args.cutover_pass != "final-quiesced" or not args.await_mount
                or args.state != "/run-state/owned/" + args.member or os.geteuid() != 65532):
            raise ValueError("prepared state requires an approved non-root final filesystem copy")
        args.prepared_lease = _prepared_lease("/run-state", args.member)
    if args.mode == "Filesystem":
        if not getattr(args, "state", None):
            raise SystemExit("filesystem copy needs --state outside the customer volumes")
        if args.profile == "posix" and (args.source, args.destination) == ("/src", "/dst"):
            from . import worker_labels
            try:
                fs_recovery.probe(args.source)
                fs_recovery.probe(args.destination)
                table = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
                if not table.strip() or mount_identity_problems(args.source, args.destination, table):
                    return fs_recovery.report_unsafe_mounts()
                worker_labels.start([(args.source, True), (args.destination, False)])
            except OSError as error:
                if fs_recovery.stale(error):
                    return fs_recovery.report("before-copy", error)
                raise
            from .fidelity import mount_type
            if getattr(args, "unix_nfs", None):
                from .unix_nfs import worker, mount_role
                from .fresh_read import verify_tree
                side = args.unix_nfs
                if ((args.single_phase and args.cutover_pass != "final-quiesced") or not args.file_owners
                        or args.recover_files and args.cutover_pass != "final-quiesced"
                        or (args.recover_files or args.file_attempt) and not (args.single_phase or args.durable_stage)
                        or getattr(args, "unix_posix_acl", False) and not args.link_aware):
                    raise ValueError("Unix NFS requires file owner access and a supported pass")
                mounts = [(args.source, True, mount_role(side, "source")),
                          (args.destination, False, mount_role(side, "destination"))]
                acl = getattr(args, "unix_posix_acl", False)
                native = getattr(args, "native_nfs4_acl", False)
                if native and (side != "both" or not args.link_aware or acl):
                    raise ValueError("Native NFSv4 ACLs require two NFS shares and the link index")
                with worker(mounts, posix_acl=acl, native_acl=native):
                    identity = owned_identity(
                        args.namespace, args.run_id, args.source_uid, args.source_pv_uid,
                        args.destination_uid, args.destination_pv_uid, args.cluster_uid, args.namespace_uid)
                    if args.link_aware or args.durable_stage:
                        from .link_stage import copy
                        receipt = copy(args, identity)
                        receipt["unixNfs"] = side
                        if native:
                            receipt["nativeNfs4Acl"] = True
                        if acl:
                            receipt["unixPosixAcl"] = True
                        print(json.dumps(receipt, sort_keys=True, separators=(",", ":")))
                        return 0
                    if not verify_tree(args.source)["complete"]:
                        raise ValueError("Unix NFS source contains unsupported metadata or links")
                    return _filesystem_pass(args, identity)
            if any(mount_type(Path(path)) not in {"ext4", "xfs"} for path in (args.source, args.destination)):
                raise SystemExit("POSIX helper requires mounted ext4 or XFS on both claims")
        identity = owned_identity(
            args.namespace, args.run_id, args.source_uid, args.source_pv_uid,
            args.destination_uid, args.destination_pv_uid, args.cluster_uid, args.namespace_uid,
        )
        if getattr(args, "durable_stage", False) or getattr(args, "link_aware", False):
            from .link_stage import copy
            try:
                result = copy(args, identity)
            except stage_retry.Interrupted as failure:
                return failure.report()
            print(json.dumps(nvme_transfer.seal(result), sort_keys=True, separators=(",", ":")))
            return 0
        return _filesystem_pass(args, identity)
    else:
        from .block_cutover import BlockCopyError, transfer_raw_block
        target_size = getattr(args, "zero_tail_to", None)
        try:
            if getattr(args, "detect_missing", False):
                block_ready.check_copy_devices(args.source, args.destination, args.bytes, target_size or args.bytes)
            guard = nvme_transfer.CURRENT.get()

            def activity(count, **kwargs):
                guard.checkpoint(count if kwargs["phase"] == "block" else None)
                emit_copy_progress(count, **kwargs)

            attempt = getattr(args, "block_attempt", None)
            result = transfer_raw_block(args.source, args.destination, args.bytes, zero_tail_to=target_size,
                                        checkpoint=bool(attempt),
                                        capture_samples=True, activity=activity if guard else emit_copy_progress,
                                        monitor=getattr(args, "detect_missing", False),
                                        restart=json.loads(args.restart_prefix) if getattr(args, "restart_prefix", None) else None)
            flush_copy_progress()
        except BlockCopyError as error:
            failure = {"blockFailure": str(error), "beforeWrite": error.before_write}
            if getattr(error, "missing", None):
                failure["missingDevices"] = error.missing
            if getattr(error, "restart", None):
                return fs_recovery.report_exit(block_ready.RAW_EXIT, dict(
                    rawIO=error.device_error, attempt=attempt, restart=error.restart))
            print(json.dumps(failure), flush=True)
            return 1
        metadata = {"geometry": "zero-tail" if target_size is not None else "equal", "fullDeviceDigest": True,
                    "writtenBytes": result["writtenBytes"], "zeroTailBytes": result["zeroTailBytes"],
                    "sampleSha256": result["sampleSha256"], "logicalSector": result["logicalSector"]}
        profile = "block"
        body = {"bytes":result["source_size"], "sha256":result["source_sha256"]}
    receipt = eligibility_receipt(args, body, profile, metadata)
    print(json.dumps(nvme_transfer.seal(receipt)))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m k8ator.group_cutover")
    commands = parser.add_subparsers(dest="command", required=True)
    render = commands.add_parser("render")
    render.add_argument("--plan", required=True, type=Path)
    preview = commands.add_parser("preview")
    preview.add_argument("--plan", required=True, type=Path)
    reserve = commands.add_parser("reserve")
    reserve.add_argument("--plan", required=True, type=Path)
    execute = commands.add_parser("execute")
    execute.add_argument("--plan", required=True, type=Path)
    restore = commands.add_parser("restore")
    restore.add_argument("--plan", required=True, type=Path)
    commands.add_parser("cancel").add_argument("--plan", required=True, type=Path)
    rollback = commands.add_parser("rollback")
    rollback.add_argument("--plan", required=True, type=Path)
    copy = commands.add_parser("copy")
    copy.add_argument("--member", required=True)
    copy.add_argument("--mode", required=True, choices=("Filesystem", "Block"))
    copy.add_argument("--source", required=True)
    copy.add_argument("--destination", required=True)
    copy.add_argument("--profile", default="posix")
    copy.add_argument("--bytes", type=int)
    copy.add_argument("--zero-tail-to", type=int)
    copy.add_argument("--pass", dest="cutover_pass", default="warm")
    copy.add_argument("--run-id")
    copy.add_argument("--generation", type=int)
    copy.add_argument("--namespace")
    copy.add_argument("--source-uid")
    copy.add_argument("--source-pv-uid")
    copy.add_argument("--destination-uid")
    copy.add_argument("--destination-pv-uid")
    copy.add_argument("--cluster-uid")
    copy.add_argument("--namespace-uid")
    copy.add_argument("--state")
    copy.add_argument("--require-prepared-state", action="store_true")
    copy.add_argument("--single-phase", action="store_true")
    copy.add_argument("--durable-stage", action="store_true")
    attempt = copy.add_mutually_exclusive_group()
    attempt.add_argument("--file-attempt")
    attempt.add_argument("--recover-files")
    copy.add_argument("--stage-proof")
    copy.add_argument("--detect-missing", action="store_true")
    copy.add_argument("--restart-prefix")
    copy.add_argument("--block-attempt")
    copy.add_argument("--await-mount", action="store_true")
    copy.add_argument("--file-workers", type=int, choices=range(1, 9), default=8)
    copy.add_argument("--file-owners", action="store_true")
    copy.add_argument("--link-aware", action="store_true")
    copy.add_argument("--unix-nfs", choices=unix_nfs.DIRECTIONS)
    copy.add_argument("--unix-posix-acl", action="store_true")
    copy.add_argument("--native-nfs4-acl", action="store_true")
    prepare = commands.add_parser("prepare-state")
    prepare.add_argument("--state", required=True)
    prepare.add_argument("--member", required=True)
    prepare.add_argument("--file-owners", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "prepare-state":
        prepare_run_state(args.state, args.member, file_owners=args.file_owners)
        return 0
    if args.command == "copy":
        if args.file_owners and args.mode == "Filesystem" and args.profile=="posix" and args.destination=="/dst":
            os.environ["K8ATOR_FILE_OWNER_WORKER"] = "1"
        token = _file_workers.set(args.file_workers)
        try:
            return copy_main(args)
        finally:
            _file_workers.reset(token)
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    plan = normalize_plan(plan, saved=args.command in RECOVERY_COMMANDS)
    if args.command == "render":
        print(dump_documents(render_bundle(plan)), end="")
        return 0
    if args.command == "preview":
        print(json.dumps(GroupEngine(kubernetes_client(), plan, os.environ.get("K8ATOR_WRITER_POD_UID") or "preview").preview(), indent=2))
        return 0
    if not in_cluster_execution():
        raise CutoverError(["execute, restore, and rollback run only inside the rendered Job"])
    writer = os.environ.get("K8ATOR_WRITER_POD_UID") or ""
    if not writer:
        raise CutoverError(["K8ATOR_WRITER_POD_UID is required"])
    client = kubernetes_client()
    try:
        return _run_job(client, args, plan, writer)
    finally:
        if isinstance(client, Api):
            client.close()


def _run_job(client, args, plan, writer):
    if args.command == "execute" and (plan["fidelity"] == "posix" or (block_ready.gated() and _raw_wait_plan(plan))):
        for key, namespace in (("clusterUid", "kube-system"), ("namespaceUid", plan["namespace"])):
            if not plan.get(key):
                uid = _meta(client.get("/api/v1/namespaces/" + q(namespace))).get("uid")
                if not uid:
                    raise CutoverError(["cannot establish the migration namespace identity"])
                plan[key] = uid
    engine = GroupEngine(client, plan, writer, recovery_only=args.command in RECOVERY_COMMANDS)
    raw_halt = os.environ.get("K8ATOR_FIXTURE_HALT_AFTER", "")
    if raw_halt:
        if args.command != "execute":
            raise CutoverError(["K8ATOR_FIXTURE_HALT_AFTER is only a fixture execute boundary"])
        step, sep, claim = raw_halt.partition(":")
        if not sep or step not in {"source-released", "rebuilt-created", "destination-released"} or not claim:
            raise CutoverError(["K8ATOR_FIXTURE_HALT_AFTER is not a fixture boundary"])
        engine.fixture_halt = (step, claim)
    if args.command == "reserve":
        print(json.dumps(engine.reserve_staging(), indent=2))
        return 0
    if args.command in {"rollback", "cancel"}:
        engine.rollback(cancel=args.command=="cancel")
        return 0
    if args.command == "restore":
        print(json.dumps(engine.restore(), indent=2))
        return 0
    print(json.dumps(engine.run(), indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CutoverError as error:
        print(json.dumps({"refused": error.reasons}, indent=2), file=sys.stderr)
        sys.exit(2)
    except GroupInterrupt as error:
        print(json.dumps({"interrupted": str(error)}, indent=2), file=sys.stderr)
        sys.exit(75)
