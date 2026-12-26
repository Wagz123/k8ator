"""Apply operator-controlled registry settings only to K8ator's own pod specs."""

import os
import re


_POLICY = "K8ATOR_IMAGE_PULL_POLICY"
_SECRETS = "K8ATOR_IMAGE_PULL_SECRETS"
_LABEL = re.compile(r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?")


def worker_spec(spec, *, coordinator=False):
    """Configure a newly constructed PodSpec before scheduling or signing it.

    The caller owns this new spec. A coordinator can create helper pods later,
    so pass the same policy and local Secret names on to that process. The
    kubelet resolves names in the pod's namespace. No credentials are mounted.
    Standalone tools without settings keep their existing per-image defaults.
    """
    shared = os.getenv("K8ATOR_SHARED_FILESYSTEMS")
    if shared:
        for container in spec["containers"]:
            env = container.setdefault("env", [])
            if not any(v["name"] == "K8ATOR_SHARED_FILESYSTEMS" for v in env):
                env.append({"name":"K8ATOR_SHARED_FILESYSTEMS","value":shared})
    policy = os.environ.get(_POLICY, "")
    names = os.environ.get(_SECRETS, "")
    account = os.environ.get("K8ATOR_FILE_WORKER_ACCOUNT", "")
    probe_account = os.environ.get("K8ATOR_PROBE_WORKER_ACCOUNT", "")
    device_namespaces = os.environ.get("K8ATOR_RAW_DEVICE_OWNER_NAMESPACES", "")
    labels = os.environ.get("K8ATOR_VERIFY_VOLUME_LABELS", "")
    recovery = os.getenv("K8ATOR_RAW_COPY_GATE") == "1"
    startup = os.getenv("K8ATOR_FILE_STARTUP_RECOVERY", "")
    if startup not in ("1", "auto"):
        startup = ""
    if not policy and not names and not (coordinator and (account or probe_account or device_namespaces or recovery or startup)):
        return spec
    if policy and policy not in ("Never", "IfNotPresent", "Always"):
        raise ValueError("Invalid operator image pull policy")
    if names:
        refs = names.split(",")
        if len(refs) != len(set(refs)) or any(
            len(name) > 253 or any(not _LABEL.fullmatch(part) for part in name.split("."))
            for name in refs
        ):
            raise ValueError("Use unique, namespace-local image pull Secret names")
        spec["imagePullSecrets"] = [{"name": name} for name in refs]
    # Initializers run before the copy process. A registry-only installation
    # must be able to start both, even on a node that has no cached images.
    if policy:
        for container in [*spec.get("initContainers", []), *spec["containers"]]:
            container["imagePullPolicy"] = policy
    if coordinator:
        # Pod settings are local to one Pod. A coordinator renders its own
        # helpers later, so it needs the operator settings in its environment.
        # Keep these deployment choices out of the saved migration plan so
        # retries can use rotated registry credentials for the same image.
        worker, = spec["containers"]
        for key, value in ((_POLICY, policy), (_SECRETS, names),
                           ("K8ATOR_RAW_COPY_GATE", "1" if recovery else ""),
                           ("K8ATOR_FILE_STARTUP_RECOVERY", startup),
                           ("K8ATOR_FILE_WORKER_ACCOUNT", account),
                           ("K8ATOR_PROBE_WORKER_ACCOUNT", probe_account),
                           ("K8ATOR_RAW_DEVICE_OWNER_NAMESPACES", device_namespaces),
                           ("K8ATOR_VERIFY_VOLUME_LABELS", labels if account else "")):
            if value:
                worker.setdefault("env", []).append({"name": key, "value": value})
    return spec
