"""Check the admitted copy identity against a read-only fresh destination before downtime."""

import json
import os
import stat
from pathlib import Path

from .block_cutover import CutoverError, _meta, _missing, delete_options, q
from .mount_gate import MountGateRefusal, review_and_release

PROBLEMS = {
    "recovery": "The copy worker cannot inspect lost+found. Use an accessible empty destination. No recovery files were skipped.",
    "populated": "The destination contains entries, including possible recovery data. Choose an empty volume.",
    "root": "The copy worker cannot read and traverse the destination or its metadata.",
    "mode": "The destination directory does not grant the copy worker write and search access.",
    "owner": "The copy worker cannot preserve the destination root timestamp. Use an empty volume owned by the copy worker.",
    "unknown": "Kubernetes could not confirm destination access with the copy worker. Check the probe Pod and storage events.",
}


def inspect_target(path):
    # The mount is read-only. access(W_OK) would always fail. Reject a
    # missing POSIX permission bit conservatively. Never claim this proves
    # quota, export policy, SELinux writes or the later read/write mount.
    from .fidelity import capture

    try:
        root = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            info = os.fstat(root)
            capture(root, "posix")
            if not os.access(".", os.R_OK | os.X_OK, dir_fd=root):
                return "root"
            with os.scandir(root) as entries:
                for entry in entries:
                    if entry.name != "lost+found" or not entry.is_dir(follow_symlinks=False):
                        return "populated"
                    try:
                        folder = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
                        try:
                            capture(folder, "posix")
                            if not os.access(".", os.R_OK | os.X_OK, dir_fd=folder):
                                return "recovery"
                            with os.scandir(folder) as children:
                                if next(children, None) is not None:
                                    return "populated"
                        finally:
                            os.close(folder)
                    except OSError:
                        return "recovery"
            mode = stat.S_IMODE(info.st_mode)
            shift = 6 if info.st_uid == os.geteuid() else 3 if info.st_gid in {os.getegid(), *os.getgroups()} else 0
            if (mode >> shift) & 3 != 3:
                return "mode"
            # Directory write access permits creating children. Setting an
            # explicit mtime also requires ownership or a capability that this
            # worker does not have. Never probe by writing to staging.
            if info.st_uid != os.geteuid():
                return "owner"
            return "ready"
        finally:
            os.close(root)
    except (OSError, ValueError):
        return "root"


def _pod(engine, member):
    from .group_cutover import helper_pod

    # Same name, identity, placement rules and image as the future copy,
    # within existing name-scoped RBAC. No source, initializer or state.
    plan = engine.plan
    pod = helper_pod(engine.namespace, plan["runId"], member, plan, "access", startup_recovery=False)
    pod["metadata"]["labels"]["app.kubernetes.io/name"] = "k8ator-destination-check"
    spec = pod["spec"]
    spec.pop("initContainers", None)
    spec["volumes"] = [dict(name="destination", persistentVolumeClaim={
        "claimName": member["destinationClaim"], "readOnly": True})]
    worker, = spec["containers"]
    worker.pop("env", None)
    if plan.get("runFileAccess"):
        # Read-only probes do not need CHOWN, FOWNER or FSETID.
        from .fidelity import file_access
        from .run_access import label_policy
        worker["securityContext"] = file_access(writing=False)
        label_policy(spec, plan)
    worker["command"] = ["python", "-m", "k8ator.destination_access"]
    if plan.get("unixNfs"):
        # The probe sees only staging. Validate that exact mount with the same
        # transport and attribute rules the later copy must meet.
        worker.setdefault("env", []).append(dict(name="K8ATOR_TARGET_PROFILE", value=json.dumps({
            key: plan[key] for key in ("unixNfs", "unixPosixAcl", "nativeNfs4Acl") if key in plan})))
    worker["volumeMounts"] = [dict(name="destination", mountPath="/dst", readOnly=True)]
    return pod


def _run(engine, member):
    pod = _pod(engine, member)
    name = _meta(pod)["name"]
    base = f"/api/v1/namespaces/{q(engine.namespace)}/pods"
    path = base + "/" + q(name)
    engine.assert_writer()
    engine.live_binding(member)
    created = engine.api.create(base, pod)
    uid = _meta(created).get("uid")
    if not uid or _meta(created).get("name") != name:
        raise CutoverError(["Missing destination probe identity"])
    try:
        engine.live_binding(member)
        review_and_release(engine.api, engine.namespace, pod, uid)
        deadline = engine.now() + 120
        while engine.now() < deadline:
            current = engine.pod(name)
            if not current or _meta(current).get("uid") != uid or _meta(current).get("deletionTimestamp"):
                return "unknown"
            phase = current.get("status", {}).get("phase")
            if phase == "Failed":
                return "unknown"
            if phase == "Succeeded":
                log = engine.api.get(path + "/log")
                if _meta(engine.pod(name) or {}).get("uid") != uid:
                    return "unknown"
                try:
                    result = json.loads(log["log"])
                except (ValueError, KeyError, TypeError):
                    return "unknown"
                return result.get("access") if isinstance(result, dict) else "unknown"
            engine.sleep(1)
        return "unknown"
    except MountGateRefusal as error:
        raise CutoverError(error.reasons) from error
    finally:
        try:
            current = engine.pod(name)
            if current and _meta(current).get("uid") == uid:
                engine.api.delete(path, delete_options(uid, _meta(current)["resourceVersion"]))
        except CutoverError as error:
            if not _missing(error):
                raise
        deadline = engine.now() + 90
        while (pod := engine.pod(name)) is not None:
            if _meta(pod).get("uid") != uid or engine.now() >= deadline:
                raise CutoverError(["Cannot confirm release of the destination check Pod"])
            engine.sleep(1)


def before_stop(engine):
    plan, journal = engine.plan, engine.journal
    # An online seed has already used the destination and must never be
    # assessed as empty. A started or interrupted copy owns its own recovery.
    if (plan["fidelity"] != "posix" or plan.get("warm") or (plan.get("fileOwners") and not plan.get("runFileAccess"))
            or plan["quiesce"] != "selected" or journal.get("phase") != "identified"
            or journal.get("scale") or journal.get("podShutdown") or journal.get("destinationWritten")):
        return
    for member in journal["members"].values():
        if member.get("step") != "pending" or member.get("helperToken"):
            raise CutoverError(["Destination checks require untouched staging claims"])
        result = _run(engine, member)
        if result != "ready":
            problem = PROBLEMS.get(result, PROBLEMS["unknown"]) if isinstance(result, str) else PROBLEMS["unknown"]
            journal["destinationProblem"] = member["destinationClaim"] + " · " + problem
            engine.journal = engine.save_journal(journal)
            raise CutoverError([journal["destinationProblem"]])
    journal.pop("destinationProblem", None)
    engine._require_expected()
    engine.assert_writer()
    engine.assert_locks()


if __name__ == "__main__":
    from .worker_labels import start
    try:
        if "K8ATOR_TARGET_PROFILE" in os.environ:
            from . import unix_nfs
            policy = json.loads(os.environ["K8ATOR_TARGET_PROFILE"])
            side = policy["unixNfs"]
            mounts = [("/dst", True, unix_nfs.mount_role(side, "destination"))]
            with unix_nfs.worker(mounts, posix_acl=policy.get("unixPosixAcl", False),
                                 native_acl=policy.get("nativeNfs4Acl", False)):
                outcome = inspect_target(Path("/dst"))
        else:
            start([("/dst", True)])
            outcome = inspect_target(Path("/dst"))
    except (ValueError, OSError):
        outcome = "root"
    print(json.dumps({"access": outcome}))
