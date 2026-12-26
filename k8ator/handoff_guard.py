"""Per-run API-server admission guards for a named claim pair and its retained volumes."""
import hashlib
import json
from .cutover_api import k8s_subdomain
from .nfs4_binding import CONTRACT
from .remote_block import CONTRACT as BLOCK_CONTRACT, FILE_CONTRACT
from .smb_binding import CONTRACT as SMB_CONTRACT
from .nfs4_qualify import QualificationError

API = "admissionregistration.k8s.io/v1"
BASE = "/apis/" + API
RESOURCE_TYPES = {"ValidatingAdmissionPolicy": "validatingadmissionpolicies",
                  "ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings"}


def render(binding, executor_namespace, executor_account):
    from .guard_probe import instrument
    return instrument(pair_policies(binding, executor_namespace, executor_account), executor_namespace)


def pair_policies(binding, executor_namespace, executor_account):
    ns = binding["namespace"]
    if binding.get("contract") not in (CONTRACT, BLOCK_CONTRACT, FILE_CONTRACT, SMB_CONTRACT) or not binding.get("namespaceUid"):
        raise QualificationError(["A captured native or two-node binding is required"])
    if not all(k8s_subdomain(x) for x in (ns, executor_namespace, executor_account)) or executor_namespace == ns:
        raise QualificationError(["The executor needs a distinct trusted namespace and named service account"])
    claims = [binding[k]["claim"] for k in ("source", "destination")]
    volumes = [binding[k]["pv"] for k in ("source", "destination")]
    if not all(k8s_subdomain(n) for n in claims + volumes) or len(set(claims)) != 2 or len(set(volumes)) != 2:
        raise QualificationError(["Expected two distinct named claims and volumes"])
    identity = json.dumps([binding["namespaceUid"], binding["runId"], claims, volumes, executor_namespace, executor_account],
                          separators=(",", ":")).encode()
    prefix = "k8ator-hold-" + hashlib.sha256(identity).hexdigest()[:20] + "-"
    ns_literal, cs, vs = map(json.dumps, (ns, claims, volumes))
    actor = json.dumps("system:serviceaccount:" + executor_namespace + ":" + executor_account)
    controller_names = ["system:kube-controller-manager"] + ["system:serviceaccount:kube-system:" + n for n in
                        ("persistent-volume-binder", "pvc-protection-controller", "pv-protection-controller")]
    storage_actor = "request.userInfo.username == " + actor + " || request.userInfo.username in " + json.dumps(controller_names)
    named_claim = f"(request.namespace == {ns_literal} && request.name in {cs})"
    pinned_volume = f"(has(item.spec.volumeName) && item.spec.volumeName in {vs})"
    pinned_ref = (f"(has(item.spec.claimRef) && has(item.spec.claimRef.namespace) && item.spec.claimRef.namespace == {ns_literal}"
                  f" && has(item.spec.claimRef.name) && item.spec.claimRef.name in {cs})")
    # Check both old and admitted objects. CREATE with generateName may not supply request.name.
    def either(expression):
        return "(" + " || ".join(f"({key} != null && ({expression.replace('item.', key + '.')}))" for key in ("oldObject", "object")) + ")"
    resources = [
        ("pvc", "persistentvolumeclaims", ["CREATE","UPDATE","DELETE"], named_claim + " || " +
         either(f"(item.metadata.name in {cs} && request.namespace == {ns_literal}) || {pinned_volume}"), storage_actor),
        ("pv", "persistentvolumes", ["CREATE","UPDATE","DELETE"], f"request.name in {vs} || " +
         either(f"item.metadata.name in {vs} || {pinned_ref}"), storage_actor),
        ("pod", "pods", ["CREATE","UPDATE"], f"request.namespace == {ns_literal} && " +
         either(f"has(item.spec.volumes) && item.spec.volumes.exists(v, has(v.persistentVolumeClaim) && v.persistentVolumeClaim.claimName in {cs})"),
         "request.userInfo.username == " + actor),
    ]
    output = []
    for short, resource, operations, condition, permitted in resources:
        name = prefix + short
        policy = {"apiVersion": API, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": name},
                  "spec": {"failurePolicy": "Fail", "matchConstraints": {"matchPolicy": "Equivalent", "resourceRules": [
                      {"apiGroups":[""], "apiVersions":["v1"], "operations":operations, "resources":[resource]}]},
                      "matchConditions": [{"name":"protected-objects", "expression":condition}],
                      "validations": [{"expression":permitted, "message":"k8ator handoff guard holds these PVC and PV names"}]}}
        output.extend((policy, {"apiVersion": API, "kind": "ValidatingAdmissionPolicyBinding",
                                "metadata": {"name": name}, "spec": {"policyName": name, "validationActions":["Deny"]}}))
    return output


# Compare what admission is enforcing with the exact rendered manifests. Pin the object
# identities as well so deleting and recreating a policy cannot silently bridge a gap in
# coverage.
def verify_guard(read, manifests, expected=None):
    observed = {}
    for wanted in manifests:
        kind, name = wanted["kind"], wanted["metadata"]["name"]
        actual = read(f"{BASE}/{RESOURCE_TYPES[kind]}/{name}")
        meta, spec = actual["metadata"], actual["spec"]
        if meta.get("deletionTimestamp") or not meta.get("uid") or meta["name"] != name:
            raise QualificationError(["Missing or terminating handoff guard " + name])
        # Kubernetes defaults empty selectors and "*" scope. Compare every enforcement field.
        canonical = json.loads(json.dumps(spec))
        match = canonical.get("matchConstraints", {})
        for key in ("namespaceSelector", "objectSelector"):
            if match.get(key) == {}:
                match.pop(key)
        for rule in match.get("resourceRules", []):
            if rule.get("scope") == "*":
                rule.pop("scope")
        if canonical != wanted["spec"]:
            raise QualificationError(["Admission guard enforcement differs from the required policy: " + name])
        if kind == "ValidatingAdmissionPolicy":
            status = actual.get("status", {})
            if (status.get("observedGeneration") != meta.get("generation") or "typeChecking" not in status
                    or status.get("typeChecking", {}).get("expressionWarnings") or any(
                        c.get("status") == "False" for c in status.get("conditions", []))):
                raise QualificationError(["Admission guard is not validated: " + name])
        observed[kind + "/" + name] = meta["uid"]
    if expected is not None and observed != expected:
        raise QualificationError(["An installed handoff guard UID changed"])
    return observed
