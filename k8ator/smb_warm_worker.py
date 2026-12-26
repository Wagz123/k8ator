"""Admitted worker for a mounted PVC pair.

A bare start still refuses. ``stage`` is the command admission puts on the Job.
Ordinary bytes are copied from the source mount to the target mount. Native SMB
owner, group, DACL, stream, and SACL metadata stays inaccessible unless a
scoped data credential has an independent readback. A CSI handle is not that
credential. The receipt stays incomplete and not promotable.
"""
from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

from .smb_mount_copy import prove_mounts, read_only_target, stage_mounted
from .smb_native_gate import assess_native

ENTRYPOINT = "python3 -m k8ator.smb_warm_worker"
GENERAL_SCHEDULING = False
FIXTURE_RUNNER = "python3 -m k8ator.smb_warm_fixture"
SOURCE_MOUNT = "/volumes/source"
TARGET_MOUNT = "/volumes/target"
STATE_ROOT = "/var/k8ator-state/owned"
BLOCKED_FIDELITY = (
    "owner", "group", "dacl", "sacl", "streams", "inheritance", "reparse-copy",
    "locks", "durable-handles", "active-directory", "other-dos",
)


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args != ["stage"]:
        raise SystemExit(
            "refusing general SMB worker scheduling; stage runs only from an admitted job "
            "and is not a migration. python3 -m k8ator.smb_warm_fixture is not this worker."
        )
    return stage()


def _need(name: str) -> str:
    value = os.environ.get(name, "")
    if not isinstance(value, str) or value == "" or "/" in value or "\\" in value:
        raise SystemExit("admitted identity is incomplete")
    return value


def _receipt(body: dict) -> int:
    encoded = json.dumps(body, sort_keys=True)
    secret = Path("/secrets/password")
    if secret.is_file():
        password = secret.read_text(encoding="utf-8").strip()
        if password and password in encoded:
            print('{"entrypoint":"python3 -m k8ator.smb_warm_worker","redacted":true,"complete":false,"promotable":false}')
            return 3
    print(encoded)
    return 2


def prepare_state(root=STATE_ROOT, *, initializer=False, worker=65532):
    """Create only our private ledger directory, never change an existing path."""
    path = Path(root)
    # An unprivileged mount owner can create its own directory. The initializer
    # has CHOWN only and may not even be able to traverse such a mount.
    if initializer and path.parent.stat().st_uid == worker:
        return
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    except PermissionError:
        if initializer:
            return  # A root-squashed mount may still permit the worker.
        raise
    else:
        if initializer:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
            try:
                os.fchown(fd, worker, worker)
            finally:
                os.close(fd)
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != worker
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise PermissionError("Unsafe resume ledger directory")


def stage() -> int:
    namespace = _need("K8ATOR_NAMESPACE")
    run_id = _need("K8ATOR_RUN_ID")
    source_claim = _need("K8ATOR_SOURCE_CLAIM")
    dest_claim = _need("K8ATOR_DEST_CLAIM")
    source_pv = _need("K8ATOR_SOURCE_PV")
    dest_pv = _need("K8ATOR_DEST_PV")
    scoped = os.environ.get("K8ATOR_DATA_SECRET", "")
    if scoped not in {"", "k8ator-smb-data"}:
        raise SystemExit("admitted identity is incomplete")
    try:
        mountinfo = Path("/proc/self/mountinfo").read_text(encoding="utf-8")
    except OSError:
        mountinfo = ""
    mounts = prove_mounts(mountinfo, SOURCE_MOUNT, TARGET_MOUNT)
    # This worker sees mounted files without a native SMB query adapter. A scoped Secret
    # name alone cannot establish what the server stored.
    native = assess_native(
        secret_name=scoped,
        fstype_source=(mounts.get("source") or {}).get("fstype", ""),
        fstype_target=(mounts.get("target") or {}).get("fstype", ""),
        query=None,
    )
    if not mounts.get("proven"):
        subset = {"performed": False, "verified": False, "mutated": False, "reason": mounts.get("reason", "mount-not-proven")}
    else:
        try:
            identity = {
                "clusterUid": _need("K8ATOR_CLUSTER_UID"),
                "namespaceUid": _need("K8ATOR_NAMESPACE_UID"),
                "namespace": namespace,
                "runId": run_id,
                "sourceClaimUid": _need("K8ATOR_SOURCE_PVC_UID"),
                "sourcePvUid": _need("K8ATOR_SOURCE_PV_UID"),
                "destinationClaimUid": _need("K8ATOR_DEST_PVC_UID"),
                "destinationPvUid": _need("K8ATOR_DEST_PV_UID"),
            }
            lease = _need("K8ATOR_LEASE_UID")
        # Without the binding and lease, limit the result to a read-only survey. Do not
        # initialize a ledger that a later run could mistake for ownership.
        except SystemExit:
            subset = {
                "performed": False, "verified": False, "mutated": False,
                "reason": "unproven-identity", "disposition": read_only_target(Path(TARGET_MOUNT)),
            }
        else:
            prepare_state(STATE_ROOT)
            subset = stage_mounted(
                Path(SOURCE_MOUNT), Path(TARGET_MOUNT),
                identity=identity, state_root=Path(STATE_ROOT),
            )
            subset["lease"] = lease
    verified = subset.get("verified") is True
    body = {
        "entrypoint": ENTRYPOINT,
        "command": [ENTRYPOINT, "stage"],
        "namespace": namespace,
        "runId": run_id,
        "claims": {"source": source_claim, "destination": dest_claim},
        "volumes": {"source": source_pv, "destination": dest_pv},
        "baseline": os.environ.get("K8ATOR_BASELINE", "mounted-pvc"),
        "mounts": {"source": SOURCE_MOUNT, "target": TARGET_MOUNT, "proof": mounts},
        "subsetCopy": subset,
        "contentVerified": verified,
        "nativeMetadata": "inaccessible" if native["state"] != "verified" else "verified",
        "native": native,
        "scopedCredential": "bound" if scoped == "k8ator-smb-data" else "absent",
        "complete": False,
        "promotable": False,
        "cutoverEligible": False,
        "fidelity": {
            "complete": False,
            "required": "full",
            "content": "subset" if verified else "unverified",
            "daclVerified": native["daclVerified"],
            "saclVerified": native["saclVerified"],
            "daclEqualsFull": False,
            "blocked": list(BLOCKED_FIDELITY),
        },
    }
    return _receipt(body)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as exc:
        body = {
            "entrypoint": ENTRYPOINT,
            "complete": False,
            "promotable": False,
            "reason": "worker-failed",
            "error": type(exc).__name__,
        }
        if isinstance(exc, OSError) and exc.errno:
            body["errno"] = exc.errno
        print(json.dumps(body, sort_keys=True))
        sys.exit(2)
