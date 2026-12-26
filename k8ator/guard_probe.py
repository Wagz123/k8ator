"""Prove that a rendered policy and binding are active at the Kubernetes API server."""
import copy
import json
import re
import time

from .block_cutover import ApiStatusError
from .nfs4_qualify import QualificationError

ANNOTATION = "k8ator.example/admission-check"


def probe_name(policies):
    return policies[0]["metadata"]["name"].removesuffix("-pvc") + "-check"


def config_map(policies, namespace):
    return {"apiVersion":"v1", "kind":"ConfigMap", "immutable":True,
            "metadata":{"name":probe_name(policies), "namespace":namespace}}


def instrument(policies, namespace):
    """Only this named dry-run ConfigMap request takes the probe branch."""
    name = probe_name(policies)
    for policy in (item for item in policies if item["kind"] == "ValidatingAdmissionPolicy"):
        spec = policy["spec"]
        policy_name = policy["metadata"]["name"]
        check = ("request.resource.resource == 'configmaps' && request.dryRun == true && "
                 f"request.namespace == {json.dumps(namespace)} && request.name == {json.dumps(name)} && "
                 f"has(object.metadata.annotations) && '{ANNOTATION}' in object.metadata.annotations && "
                 f"object.metadata.annotations['{ANNOTATION}'] == {json.dumps(policy_name)}")
        spec["matchConstraints"]["resourceRules"].append(
            {"apiGroups":[""], "apiVersions":["v1"], "resources":["configmaps"], "operations":["UPDATE"]})
        for condition in spec["matchConditions"]:
            # A policy now matches two Kubernetes schemas. Evaluate spec fields only on its primary type.
            original = re.sub(r"\b(oldObject|object)\.spec\b", r"dyn(\1).spec", condition["expression"])
            condition["expression"] = f"({check}) || (request.resource.resource != 'configmaps' && ({original}))"
        for validation in spec["validations"]:
            validation["expression"] = "request.resource.resource == 'configmaps' || (" + validation["expression"] + ")"
        spec["validations"].append({"expression":"request.resource.resource != 'configmaps'",
                                    "message":"k8ator-enforced-" + policy_name})
    return policies


# A policy can be stored before it becomes effective. Exercise each denial with a dry-run
# request and require the identifying response so an unrelated RBAC failure cannot count as
# enforcement.
def prove_enforcement(api, policies, namespace, *, timeout=35):
    name = probe_name(policies)
    path = f"/api/v1/namespaces/{namespace}/configmaps/{name}"
    live = api.get(path)
    meta = live.get("metadata", {})
    if (live.get("immutable") is not True or live.get("data") or live.get("binaryData") or not meta.get("uid")
            or meta.get("deletionTimestamp") or meta.get("name") != name or meta.get("namespace") != namespace):
        raise QualificationError(["Missing or replaced admission check ConfigMap"])
    deadline = time.monotonic() + timeout
    for item in policies:
        if item["kind"] != "ValidatingAdmissionPolicy":
            continue
        policy = item["metadata"]["name"]
        body = copy.deepcopy(live)
        body["metadata"].setdefault("annotations", {})[ANNOTATION] = policy
        while True:
            try:
                api.replace(path + "?dryRun=All", body)
            except ApiStatusError as error:
                message = error.status_body.get("message", "")
                expected = f"ValidatingAdmissionPolicy '{policy}' with binding '{policy}' denied request: k8ator-enforced-{policy}"
                if error.http_code in (403, 422) and (message == expected or message.endswith(": " + expected)):
                    break
                raise
            if time.monotonic() >= deadline:
                raise QualificationError(["API server accepted the dry-run enforcement check for " + policy])
            time.sleep(0.25)
