"""SELinux label fidelity is not fsGroup and is not a mount-context view.

Kubernetes documents seLinuxChangePolicy and SELinuxMount in
"Configure a Security Context for a Pod or Container". Recursive relabels the
mounted files. MountOption can make security.selinux visible through the mount
context without proving the persistent per-file label. A kind cluster does not
qualify OpenShift.
"""


def _contexts(pod_security, container_security):
    contexts = []
    for source, body in (("pod", pod_security), ("container", container_security)):
        if body is None:
            continue
        if not isinstance(body, dict):
            raise ValueError(f"{source} security context must be an object")
        contexts.append((source, body))
    return contexts


# Keep the admission view separate from the persistent file evidence. A uniform context
# projected by a mount can make distinct underlying labels appear equal.
def audit_selinux(pod_security=None, container_security=None, export_policy=None, observation=None, distribution=None, enforcing_deployment=None):
    """Audit admitted settings, the source export, and whether a persistent label can be read.

    fsGroup is reported and then ignored. It is not label fidelity.
    """
    reasons = []
    admitted = []
    for source, body in _contexts(pod_security, container_security):
        if "fsGroup" in body or body.get("fsGroupChangePolicy"):
            admitted.append({
                "source": source,
                "fsGroup": body.get("fsGroup"),
                "fsGroupChangePolicy": body.get("fsGroupChangePolicy"),
                "labelEvidence": False,
            })
        policy = body.get("seLinuxChangePolicy")
        options = body.get("seLinuxOptions")
        if policy not in {None, "Recursive", "MountOption"}:
            reasons.append(f"{source} seLinuxChangePolicy {policy} is not Recursive or MountOption")
        if policy == "Recursive":
            reasons.append(f"{source} seLinuxChangePolicy Recursive would relabel source files. Refusing that source mutation.")
        admitted.append({
            "source": source,
            "seLinuxChangePolicy": policy,
            "seLinuxOptions": options if isinstance(options, dict) else None,
        })
    export = export_policy if isinstance(export_policy, dict) else {}
    seen = observation if isinstance(observation, dict) else {}
    mount_context = bool(export.get("mountContext") or seen.get("seenThroughMountContext"))
    persistent = bool(export.get("verifyPersistent") and seen.get("persistentLabelRead") and not mount_context)
    if mount_context and not persistent:
        reasons.append("a security.selinux value read through a context mount does not prove the persistent per-file label")
    if not persistent:
        reasons.append("persistent SELinux labels are not observable on this source. Refusing strict label cutover.")
    return {
        "distinctFromFsGroup": True,
        "admitted": admitted,
        "mountContext": mount_context,
        "persistentLabelsObservable": persistent,
        "unsafeSourceMutation": any("relabel" in reason for reason in reasons),
        "refused": bool(reasons),
        "reasons": reasons,
        "distribution": distribution if isinstance(distribution, str) else None,
        "enforcingObserved": enforcing_deployment is True,
    }


def strict_cutover_decision(witness):
    """Refuse strict cutover when relabeling is unsafe or the persistent label cannot be checked."""
    strict = isinstance(witness, dict) and (witness.get("strict") is True or witness.get("labelFidelity") == "strict")
    if not strict:
        return {
            "refused": True,
            "reasons": ["strict SELinux cutover needs an admission witness"],
            "distinctFromFsGroup": True,
        }
    decision = audit_selinux(
        witness.get("podSecurityContext"),
        witness.get("containerSecurityContext"),
        witness.get("exportPolicy"),
        witness.get("observation"),
        witness.get("distribution"),
        witness.get("enforcingDeployment"),
    )
    return decision


def block_security_note():
    """A raw block copy keeps guest security metadata only as device bytes."""
    return {
        "guestSecurityMetadata": "bytes",
        "exportPolicy": "separate",
        "labelFidelity": False,
        "detail": (
            "A raw block copy reproduces guest security metadata only as bytes inside the device image. "
            "Storage and export policy are a separate layer and are not proven by that copy."
        ),
    }
