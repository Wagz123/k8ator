"""Post-rebind readback. The scanner owns names and bytes; metadata is separate.

A legacy copy digest is not this fidelity scope. A later fully observed mismatch
replaces the displayed result and keeps the earlier match in history. A stale
generation, the wrong verifier, or a different run does not.
"""
import hashlib
import json
import os
import re
from itertools import chain

from . import fs_recovery
from .image_pull import worker_spec
from .fidelity import GATED_PROFILES, capture
from .scan_walk import ScanError, escape_path, manifest_tree

DIGEST_FORMAT = "k8ator.fresh-read.v2"
LEGACY_FORMAT = "k8ator.copy-manifest.v1"


class FreshReadError(ValueError):
    """This observation cannot replace the displayed fresh-client result."""


def open_tree_entry(root_fd, path):
    fd = os.dup(root_fd)
    try:
        if path:
            for part in path.split(b"\0"):
                nxt = os.open(part, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = nxt
        return fd
    except Exception:
        os.close(fd)
        raise


def tree_descriptors(root, records):
    """Yield the mounted root and each manifest path with an open no-follow descriptor."""
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for path in chain((b"",), (row[0] for row in records)):
            fd = open_tree_entry(root_fd, path)
            try:
                yield path, fd
            finally:
                os.close(fd)
    finally:
        os.close(root_fd)


def update_mtime_digest(digest, path, nanoseconds):
    digest.update(escape_path(path).encode("ascii") + b"\t" + str(nanoseconds).encode("ascii") + b"\n")


def application_attribute_lines(path, attrs):
    # Hex-encode arbitrary Linux names and values. Separators cannot occur in a field.
    for name in sorted((key for key in attrs if key.startswith("user.")), key=os.fsencode):
        fields = (path, os.fsencode(name), attrs[name])
        yield b"user-xattr\t" + b"\t".join(field.hex().encode("ascii") for field in fields) + b"\n"


def security_line(path, kind, snapshot):
    uid, gid, mode, attrs = snapshot
    acl = ",".join(f"{name}={value.hex()}" for name, value in sorted(attrs.items()) if not name.startswith("user."))
    return escape_path(path).encode("ascii") + f"\t{kind}\t{mode:o}\t{uid}\t{gid}\t{acl}\n".encode("ascii")


def _meta_line(path, kind, snapshot):
    return security_line(path, kind, snapshot) + b"".join(application_attribute_lines(path, snapshot[3]))


def _metadata(root, records, profile):
    if profile in GATED_PROFILES:
        return "incomplete", "", "", f"{profile} preservation is gated; metadata was not inspected"
    if profile not in {"posix", "fixture-content-only"}:
        return "incomplete", "", "", f"{profile} is not a qualified fresh-read fidelity"
    if not hasattr(os, "listxattr"):
        return "incomplete", "", "", "this verifier cannot list extended attributes"
    digest = hashlib.sha256()
    times = hashlib.sha256()
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            update_mtime_digest(times, b"", os.fstat(root_fd).st_mtime_ns)
            digest.update(_meta_line(b"", "root", capture(root_fd, profile)))
        except (OSError, ValueError) as error:
            if fs_recovery.stale(error):
                raise
            return "incomplete", "", "", f"root metadata is unreadable: {error}"
        for path, kind, _mode, _uid, _gid, _size, _file_digest in records:
            try:
                fd = open_tree_entry(root_fd, path)
            except OSError as error:
                if fs_recovery.stale(error):
                    raise
                return "incomplete", "", "", f"{escape_path(path)} could not be opened: {error}"
            try:
                snapshot = capture(fd, profile)
                update_mtime_digest(times, path, os.fstat(fd).st_mtime_ns)
            except (OSError, ValueError) as error:
                if fs_recovery.stale(error):
                    raise
                return "incomplete", "", "", f"{escape_path(path)} metadata is unreadable: {error}"
            finally:
                os.close(fd)
            digest.update(_meta_line(path, "dir" if kind == 2 else "file", snapshot))
    finally:
        os.close(root_fd)
    return "complete", digest.hexdigest(), times.hexdigest(), ""


def verify_tree(root, profile="posix"):
    """Read one tree. Incomplete metadata is not a match and has no digest."""
    try:
        manifest = manifest_tree(root, workers=1)
    except ScanError as error:
        if fs_recovery.stale(error):
            raise
        return {
            "digestFormat": DIGEST_FORMAT, "fidelity": profile, "complete": False,
            "metadata": "incomplete", "metadataReason": str(error), "sha256": "",
            "contentDigest": "", "metadataDigest": "", "files": 0, "bytes": 0,
        }
    try:
        files = total = 0
        content = manifest.canonical_digest()
        content_only = hashlib.sha256()
        for path, kind, _mode, _uid, _gid, size, file_digest in manifest.records():
            if kind == 1:
                files += 1
                total += size
                content_only.update(escape_path(path).encode("ascii") + b"\t" + file_digest + b"\n")
        status, meta, times, reason = _metadata(root, manifest.records(), profile)
    finally:
        manifest.close()
    body = {
        "digestFormat": DIGEST_FORMAT,
        "fidelity": profile,
        "contentDigest": content_only.hexdigest(),
        "treeDigest": content,
        "metadataDigest": meta,
        "mtimeDigest": times,
        "metadata": status,
        "metadataReason": reason,
        "files": files,
        "bytes": total,
        "rootIncluded": True,
        "complete": status == "complete",
        "sha256": "",
    }
    if status == "complete":
        body["sha256"] = hashlib.sha256(
            f"format\t{DIGEST_FORMAT}\nfidelity\t{profile}\ncontent\t{body['contentDigest']}\nmetadata\t{meta}\n".encode()
        ).hexdigest()
    return body


def _member_identity(member):
    claim = member.get("rebuiltUid")
    pv = member.get("destinationPvUid")
    if not isinstance(claim, str) or not claim or not isinstance(pv, str) or not pv:
        raise FreshReadError("a rebound claim is missing its live PVC or PV UID")
    return {"claimUid": claim, "pvUid": pv, "pv": member.get("destinationPv") or ""}


def verifier_members(journal):
    if not isinstance(journal, dict) or journal.get("phase") != "complete":
        raise FreshReadError("fresh-client read waits until the handoff is complete")
    if journal.get("fidelity", "posix") != "posix":
        raise FreshReadError("This verifier requires a POSIX filesystem group")
    members = journal.get("members")
    if not isinstance(members, dict) or not members:
        raise FreshReadError("group journal has no members")
    identity = {}
    for name, member in members.items():
        if not isinstance(member, dict) or member.get("step") != "rebound":
            raise FreshReadError(f"{name} is not rebound")
        identity[name] = _member_identity(member)
    return identity


def check_restart_receipt(journal):
    """Bind the current verifier's readback to every rebuilt claim again at handoff."""
    job = journal.get("freshVerifier") or {}
    receipt = journal.get("freshClient") or {}
    members = journal["members"]
    try:
        pins = verifier_members(journal)
    except FreshReadError:
        return False
    return bool(job.get("runId") and job["runId"] == journal.get("runId")
                and job.get("members") == pins
                and job.get("seq") and job["seq"] == journal.get("freshSeq")
                and job.get("podUid") and job["podUid"] != journal.get("writerPodUid")
                and job.get("jobUid") and job.get("generation") is not None
                and receipt.get("generation") == job["generation"]
                and all(m.get("digest") for m in members.values())
                and receipt.get("claims") == {name: m["digest"] for name, m in members.items()})


def _history_row(receipt):
    return {k: receipt[k] for k in ("seq", "client", "matched", "digest", "digestFormat") if k in receipt}


def supersede_verifier(journal):
    """Revoke approval before creating a replacement, even if admission later fails."""
    updated = dict(journal)
    updated.pop("freshVerifier", None)
    prior = updated.pop("freshClient", None)
    if prior:
        updated["freshHistory"] = [*(journal.get("freshHistory") or ()), _history_row(prior)]
    return updated


# Bind the reader to the current member set and both execution UIDs. A report from an older
# reader may be internally valid yet describe a previous binding.
def issue_fresh_verifier(journal, *, job_uid, pod_uid):
    identity = verifier_members(journal)
    if not isinstance(job_uid, str) or not job_uid or not isinstance(pod_uid, str) or not pod_uid or pod_uid == "worker":
        raise FreshReadError("the verifier Job and Pod are required")
    if pod_uid == (journal.get("writerPodUid") or ""):
        raise FreshReadError("the cutover worker is not a fresh client")
    seq = int(journal.get("freshSeq") or 0) + 1
    updated = supersede_verifier(journal)
    updated["freshSeq"] = seq
    updated["freshVerifier"] = {
        "seq": seq,
        "jobUid": job_uid,
        "podUid": pod_uid,
        "generation": journal.get("generation"),
        "runId": journal.get("runId"),
        "members": identity,
    }
    return updated


def _reject(journal, observation, reason):
    rejected = list(journal.get("freshRejected") or [])
    item = {"seq": observation.get("seq"), "runId": observation.get("runId"), "reason": reason, "podUid": observation.get("podUid")}
    if rejected and rejected[-1] == item:
        return journal
    updated = dict(journal)
    rejected.append(item)
    updated["freshRejected"] = rejected
    return updated


def member_digest(digests, formats):
    rows = [f"{name}\t{formats[name]}\t{digests[name]}" for name in sorted(digests)]
    return hashlib.sha256("\n".join(rows).encode()).hexdigest()


def _receipt(journal, observation, matched):
    digests = {name: observation["members"][name]["digest"] for name in sorted(observation["members"])}
    expected = {}
    for name, member in journal["members"].items():
        expected[name] = {
            "digest": member.get("digest") or "",
            "digestFormat": member.get("digestFormat") or LEGACY_FORMAT,
        }
    return {
        "seq": observation["seq"],
        "generation": observation["generation"],
        "matched": matched,
        "client": observation["podUid"],
        "jobUid": observation["jobUid"],
        "digestFormat": DIGEST_FORMAT,
        "fidelity": observation.get("fidelity") or "posix",
        "metadata": observation.get("metadata") or "",
        "digest": member_digest(digests, {name: DIGEST_FORMAT for name in digests}),
        "expectedDigest": member_digest(
            {name: value["digest"] for name, value in expected.items()},
            {name: value["digestFormat"] for name, value in expected.items()},
        ),
        "claims": digests,
        "modificationTimes": {
            name: observation["members"][name].get("mtimeDigest") for name in sorted(expected)
            if journal["members"][name].get("mtimeDigest")
        },
        "expectedFormats": {name: expected[name]["digestFormat"] for name in sorted(expected)},
    }


def observe_fresh_read(journal, observation):
    """Apply one verifier result. The returned journal is the caller's to save."""
    if not isinstance(journal, dict) or not isinstance(observation, dict):
        raise FreshReadError("a journal and an observation are required")
    if observation.get("runId") != journal.get("runId"):
        return journal
    verifier = journal.get("freshVerifier") if isinstance(journal.get("freshVerifier"), dict) else None
    if not verifier:
        raise FreshReadError("no verifier was issued for this run")
    if observation.get("seq") != verifier.get("seq") or observation.get("seq") != journal.get("freshSeq"):
        return _reject(journal, observation, "stale")
    if observation.get("generation") != verifier.get("generation"):
        return _reject(journal, observation, "stale")
    if observation.get("jobUid") != verifier.get("jobUid") or observation.get("podUid") != verifier.get("podUid"):
        return _reject(journal, observation, "verifier")
    if observation.get("podUid") == (journal.get("writerPodUid") or ""):
        raise FreshReadError("the cutover worker is not a fresh client")
    reported = observation.get("members")
    expected = verifier.get("members") or {}
    if not isinstance(reported, dict) or set(reported) != set(expected) or set(reported) != set(journal.get("members") or {}):
        return _reject(journal, observation, "members")
    for name, item in reported.items():
        if not isinstance(item, dict):
            return _reject(journal, observation, "identity")
        current = journal["members"][name]
        if item.get("claimUid") != expected[name].get("claimUid") or item.get("pvUid") != expected[name].get("pvUid"):
            return _reject(journal, observation, "identity")
        if item.get("claimUid") != current.get("rebuiltUid") or item.get("pvUid") != current.get("destinationPvUid"):
            return _reject(journal, observation, "identity")
        if item.get("pv") != current.get("destinationPv"):
            return _reject(journal, observation, "identity")
    if observation.get("fullyObserved") is not True or observation.get("metadata") != "complete" or not observation.get("digest"):
        interrupted = {
            "seq": observation.get("seq"), "client": observation.get("podUid"), "matched": False,
            "metadata": observation.get("metadata") or "incomplete", "interrupted": True,
        }
        history = list(journal.get("freshHistory") or [])
        if history and history[-1] == interrupted:
            return journal
        updated = dict(journal)
        history.append(interrupted)
        updated["freshHistory"] = history
        return updated
    formats_agree = all(
        (journal["members"][name].get("digestFormat") or LEGACY_FORMAT) == DIGEST_FORMAT
        and journal["members"][name].get("digest") == reported[name].get("digest")
        and (not journal["members"][name].get("mtimeDigest")
             or journal["members"][name]["mtimeDigest"] == reported[name].get("mtimeDigest"))
        for name in reported
    )
    matched = bool(formats_agree and observation.get("metadata") == "complete")
    receipt = _receipt(journal, observation, matched)
    prior = journal.get("freshClient") if isinstance(journal.get("freshClient"), dict) else None
    if prior and prior.get("seq") == receipt["seq"] and prior.get("client") == receipt["client"] and prior.get("claims") == receipt["claims"] and prior.get("matched") == receipt["matched"] and prior.get("modificationTimes", {}) == receipt["modificationTimes"]:
        return journal
    if prior and prior.get("seq") == receipt["seq"] and prior.get("client") == receipt["client"] and prior.get("claims") != receipt["claims"]:
        return _reject(journal, observation, "conflict")
    updated = dict(journal)
    history = list(updated.get("freshHistory") or [])
    if prior:
        history.append(_history_row(prior))
    updated["freshHistory"] = history
    updated["freshClient"] = receipt
    return updated


def displayed_fresh_client(journal):
    receipt = journal.get("freshClient") if isinstance(journal, dict) else None
    if not isinstance(receipt, dict) or receipt.get("matched") not in {True, False}:
        return None
    client = receipt.get("client")
    if not isinstance(client, str) or not client or client == "worker" or client == (journal.get("writerPodUid") or ""):
        return None
    verifier = journal.get("freshVerifier") or {}
    if (not verifier or receipt.get("seq") != verifier.get("seq") or client != verifier.get("podUid")
            or receipt.get("jobUid") != verifier.get("jobUid")
            or receipt.get("generation") != verifier.get("generation")
            or (receipt.get("matched") and not check_restart_receipt(journal))):
        return None
    if receipt.get("metadata") == "incomplete":
        return None
    digest = receipt.get("digest") or ""
    claims = receipt.get("claims")
    if digest == "collected" and isinstance(claims, dict) and claims and receipt.get("digestFormat") == DIGEST_FORMAT:
        digest = member_digest(claims, {name: DIGEST_FORMAT for name in claims})
    return {
        "matched": receipt["matched"],
        "client": client,
        "seq": receipt.get("seq"),
        "generation": receipt.get("generation"),
        "digestFormat": receipt.get("digestFormat") or "",
        "fidelity": receipt.get("fidelity") or "",
        "metadata": receipt.get("metadata") or "",
        "digest": digest,
        "expectedDigest": receipt.get("expectedDigest") or "",
        "priorMatches": sum(1 for item in (journal.get("freshHistory") or []) if isinstance(item, dict) and item.get("matched") is True),
    }


def release_verified_job(kube, token, namespace, run_id, job, receipt):
    """Shorten retention only after persisting the independent readback."""
    meta = job.get("metadata") or {}
    if (not receipt.get("matched") or not meta.get("uid") or not meta.get("resourceVersion")
            or meta.get("uid") != receipt.get("jobUid") or meta.get("namespace") != namespace
            or (meta.get("labels") or {}).get("k8ator.example/fresh-read") != run_id[:48]
            or not meta.get("name", "").startswith("k8ator-fr-")):
        return False
    patch = {"metadata": {k:meta[k] for k in ("uid","resourceVersion")}, "spec":{"ttlSecondsAfterFinished":1}}
    try:
        response = kube("PATCH", f"/apis/batch/v1/namespaces/{namespace}/jobs/{meta['name']}", patch, token)
    except (OSError, TimeoutError):
        return False
    return isinstance(response,dict) and (response.get("metadata") or {}).get("uid") == meta["uid"]


def copy_worker(journal, *, allow_mount_retry=False):
    """Return one common, evidenced RWO worker or decline the optimization."""
    stats = journal.get("transferStats") or {}
    node, uid = stats.get("slotNode"), stats.get("slotNodeUid")
    rows = journal.get("members") or {}
    # A conservative one-slot plan may never receive a parallel worker
    # assignment. For pacing only, use the identities of completed copies.
    serial = (allow_mount_retry and stats.get("selection") == "attachments"
              and stats.get("ceiling") == stats.get("peak") == 1 and not node and not uid
              and not journal.get("stagePass") and len(rows) > 1)
    if serial:
        first = next(iter(rows.values())).get("copyPlacement") or {}
        node, uid = first.get("node"), first.get("nodeUid")
    if (journal.get("quiesce") != "selected" or journal.get("coordinatorRestarts")
            or (journal.get("stagePass") and not (allow_mount_retry and journal["stagePass"] == "final-quiesced"))
            or journal.get("unixNfs") or len(rows) < 2
            or (not serial and stats.get("selection") != "released") or not uid or not isinstance(node, str)
            or len(node) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", part)
                                         for part in node.split("."))):
        return
    for row in rows.values():
        placement = row.get("copyPlacement") or {}
        if (row.get("volumeMode") != "Filesystem" or row.get("step") != "rebound"
                or not row.get("digest") or not row.get("helperUid")
                or row.get("sourceClassification") != "dynamic-csi" or row.get("destinationClassification") != "dynamic-csi"
                or any(row.get(k) for k in ("workerFailover", "copyRecovery", "stageRetry"))
                or (row.get("fileMountRetry") and not (allow_mount_retry and resolved_mount_retry(journal, row)))
                or (serial and (placement.get("durableSingle") is not True or not placement.get("fileAttempt")
                                or placement["fileAttempt"] != placement.get("issuedAttempt")))
                or placement.get("podUid") != row["helperUid"] or placement.get("node") != node
                or placement.get("nodeUid") != uid
                or any(((row.get(k) or {}).get("spec") or {}).get("accessModes") != ["ReadWriteOnce"]
                       for k in ("sourceSnapshot", "rebuiltIntent"))):
            return
    return node, uid


def resolved_mount_retry(journal, row):
    prior = row.get("fileMountRetry") or {}
    return (prior.get("reason") == "mount-startup" and prior.get("waiting") is False
            and prior.get("passGeneration") == journal.get("passGeneration", 0)
            and prior.get("podUid") and prior["podUid"] != row.get("helperUid"))


def prefer_copy_worker(job, journal):
    """Give a new reader a soft preference for the proven RWO data path."""
    spec = job["spec"]["template"]["spec"]
    worker = copy_worker(journal)
    if not worker or any(k in spec for k in ("affinity", "nodeName", "nodeSelector")):
        return
    node, _ = worker
    # Never set nodeName or bypass topology, taints, volume limits or admission.
    term = {"matchFields": [{"key": "metadata.name", "operator": "In", "values": [node]}]}
    spec["affinity"] = {"nodeAffinity": {"preferredDuringSchedulingIgnoredDuringExecution": [
        {"weight": 100, "preference": term}]}}


def verifier_job(namespace, run_id, seq, members, image):
    digest = hashlib.sha256(f"{namespace}\n{run_id}\n{seq}".encode()).hexdigest()[:20]
    name = f"k8ator-fr-{digest}"
    mounts = []
    volumes = []
    mount_args = ["--profile", "posix"]
    for index, claim in enumerate(sorted(members)):
        volume_name = f"claim-{index}"
        mounts.append({"name": volume_name, "mountPath": f"/volumes/{claim}", "readOnly": True})
        volumes.append({"name": volume_name, "persistentVolumeClaim": {"claimName": claim, "readOnly": True}})
        mount_args.append(f"--mount={claim}=/volumes/{claim}")
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": name, "namespace": namespace, "labels": {"k8ator.example/fresh-read": run_id[:48]}},
        "spec": {
            "backoffLimit": 0,
            "ttlSecondsAfterFinished": 600,
            "template": {
                "metadata": {"labels": {"job-name": name}},
                "spec": worker_spec({
                    "restartPolicy": "Never",
                    "automountServiceAccountToken": False,
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 65532, "runAsGroup": 65532, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "read",
                        "image": image,
                        "imagePullPolicy": "Never",
                        "command": ["python", "-m", "k8ator.fresh_read", "--termination-report", "/dev/termination-log", *mount_args],
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "readOnlyRootFilesystem": True,
                            "runAsNonRoot": True,
                            "runAsUser": 65532,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "volumeMounts": mounts + [{"name": "tmp", "mountPath": "/tmp"}],
                    }],
                    "volumes": volumes + [{"name": "tmp", "emptyDir": {}}],
                }),
            },
        },
    }


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(prog="python -m k8ator.fresh_read")
    parser.add_argument("--mount", action="append", required=True, help="name=/path")
    parser.add_argument("--profile", default="posix")
    parser.add_argument("--link-aware", action="store_true")
    parser.add_argument("--unix-nfs", choices=("source", "destination", "both", "shared"))
    parser.add_argument("--unix-posix-acl", action="store_true")
    parser.add_argument("--native-nfs4-acl", action="store_true")
    parser.add_argument("--termination-report", choices=["/dev/termination-log"])
    args = parser.parse_args(argv)
    try:
        return read_all(args)
    except (OSError, ValueError) as error:
        if args.termination_report and fs_recovery.stale(error):
            return fs_recovery.report("verify", error)
        raise


def read_all(args):
    from . import worker_labels
    worker_labels.start([(item.partition("=")[2], True) for item in args.mount])
    reported = {}
    paths = {}
    for item in args.mount:
        name, sep, path = item.partition("=")
        if not sep or not name or not path or "/" in name:
            raise SystemExit("mount must be name=/path")
        if name in paths:
            raise ValueError("Duplicate verification mount name")
        paths[name] = path
        fs_recovery.probe(path)
    if getattr(args, "unix_nfs", None):
        from .unix_nfs import worker, network_side
        acl = getattr(args, "unix_posix_acl", False)
        native = getattr(args, "native_nfs4_acl", False)
        if native and (args.unix_nfs != "both" or not args.link_aware or acl):
            raise ValueError("Expected native NFSv4 ACL verification")
        if args.profile != "posix" or (acl and not args.link_aware):
            raise ValueError("Expected Unix NFS verification mounts")
        with worker([(p, True, network_side(args.unix_nfs, "destination")) for p in paths.values()], posix_acl=acl, native_acl=native, shared=args.unix_nfs == "shared"):
            if args.link_aware:
                from .link_stage import verify
                reported = {name: verify(path) for name, path in paths.items()}
            else:
                reported = {name: verify_tree(path, args.profile) for name, path in paths.items()}
    elif args.link_aware:
        from .link_stage import verify
        reported = {name: verify(path) for name, path in paths.items()}
    else:
        reported = {name: verify_tree(path, args.profile) for name, path in paths.items()}
    if args.termination_report:
        # The Pod status is already visible to the caller. Use logs only for
        # older Jobs, or when the complete compact receipt exceeds kubelet's limit.
        compact = {name: {key: report.get(key) for key in ("sha256", "complete", "metadata", "digestFormat", "mtimeDigest")}
                   for name, report in reported.items()}
        message = json.dumps({"profile": args.profile, "mounts": compact}, separators=(",", ":"))
        if len(message.encode()) <= 4096:
            with open(args.termination_report, "w", encoding="utf-8") as stream:
                stream.write(message)
    print(json.dumps({"profile": args.profile, "mounts": reported}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
