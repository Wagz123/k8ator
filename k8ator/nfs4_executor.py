"""Render the trusted namespace resources and two Jobs for one native NFS handoff."""
import json
from .image_pull import worker_spec
from .cutover_api import k8s_subdomain
from .group_cutover import journal_config_name
from .guard_probe import probe_name
from .handoff_guard import RESOURCE_TYPES


# The worker and controller share the approved Kubernetes binding. Render the admission
# guards from that same binding so the protected pair cannot drift from the requested pair.
def render(stage, *, namespace, account, secret, image, node, uid, gid, part):
    binding = stage["kubernetesBinding"]
    from .replica_handoff import validate_stage
    from . import smb_kubernetes
    validate_stage(stage)
    guards = smb_kubernetes.guards(binding, namespace, account)
    if not k8s_subdomain(secret) or node is not None or min(uid, gid) <= 0:
        raise ValueError("Select a named observer Secret, verifier node and non-root UID/GID")
    if not image or any(c.isspace() for c in image):
        raise ValueError("Select the K8ator image")
    prefix = guards[0]["metadata"]["name"].removesuffix("-pvc")
    tenant = binding["namespace"]
    pair = [binding[s] for s in ("source","destination")]
    state_name = journal_config_name(tenant, binding["runId"])
    rbac_api = "rbac.authorization.k8s.io/v1"
    service_account = {"kind":"ServiceAccount","namespace":namespace,"name":account}

    def rule(group, resources, verbs, names=None):
        return {"apiGroups":[group], "resources":resources, "verbs":verbs,
                **({"resourceNames":names} if names is not None else {})}

    def roles(kind, ns, rules):
        meta = {"name":prefix, **({"namespace":ns} if ns else {})}
        return [{"apiVersion":rbac_api, "kind":kind, "metadata":meta, "rules":rules},
                {"apiVersion":rbac_api, "kind":kind+"Binding", "metadata":meta, "subjects":[service_account],
                 "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":kind,"name":prefix}}]

    if part == "prepare":
        # The Kubernetes-only operator installs and probes these before the first write.
        early = []
        result = [*early, {"apiVersion":"v1","kind":"ServiceAccount","metadata":{"namespace":namespace,"name":account}},
                  {"apiVersion":"v1","kind":"ConfigMap","metadata":{"namespace":namespace,"name":prefix+"-stage"},
                   "immutable":True,"data":{"stage.json":json.dumps(stage,sort_keys=True)}}]
        cluster = [rule("",["namespaces"],["get"],[tenant]),rule("",["persistentvolumes"],["get","update"],[s["pv"] for s in pair]),
                   rule("storage.k8s.io",["volumeattachments"],["list"])]
        for kind,resource in RESOURCE_TYPES.items():
            cluster.append(rule("admissionregistration.k8s.io",[resource],["get","delete"],
                                [o["metadata"]["name"] for o in guards if o["kind"]==kind]))
        result += roles("ClusterRole",None,cluster)
        result += roles("Role",tenant,[rule("",["persistentvolumeclaims","pods"],["list"]),
                rule("",["persistentvolumeclaims"],["get","delete"],[s["claim"] for s in pair]),
                rule("",["persistentvolumeclaims"],["create"]),rule("apps",["deployments","statefulsets","replicasets","daemonsets"],["list"]),
                rule("batch",["jobs","cronjobs"],["list"]),rule("autoscaling",["horizontalpodautoscalers"],["list"])])
        result += roles("Role",namespace,[rule("",["configmaps"],["get","update"],[state_name, probe_name(guards)]),rule("",["configmaps"],["create"]),
                                          rule("",["pods"],["get","list"])])
        names = sorted({s["endpoint"]["login"]["name"] for s in pair})
        target = next(d for d in result if d["kind"]=="Role" and d["metadata"]["namespace"]==tenant)
        target["rules"].append(rule("",["secrets"],["get"],names))
        return result
    if part not in ("rebind","finish"):
        raise ValueError("Expected prepare, rebind or finish")
    volumes = [{"name":"plan","configMap":{"name":prefix+"-stage"}},{"name":"observer","secret":{"secretName":secret}},
               {"name":"scratch","emptyDir":{"sizeLimit":"256Mi"}}]
    mounts = [{"name":r,"mountPath":"/"+r,"readOnly":True} for r in ("plan","observer")]
    mounts.append({"name":"scratch","mountPath":"/tmp"})
    command = ["python", "-m", "k8ator.replica_handoff", part, "--executor-account", account]
    job = {"apiVersion":"batch/v1","kind":"Job","metadata":{"namespace":namespace,"name":prefix+"-"+part},
           "spec":{"backoffLimit":0,"template":{"spec":worker_spec({"restartPolicy":"Never","serviceAccountName":account,
           "nodeSelector":{"kubernetes.io/hostname":node},"securityContext":{"runAsNonRoot":True,"runAsUser":uid,"runAsGroup":gid,
           "seccompProfile":{"type":"RuntimeDefault"}},"volumes":volumes,"containers":[{"name":"worker","image":image,
           "imagePullPolicy":"IfNotPresent","command":command,"env":[{"name":key,"valueFrom":{"fieldRef":{"fieldPath":field}}}
           for key,field in (("POD_NAME","metadata.name"),("POD_UID","metadata.uid"))],"volumeMounts":mounts,
           "securityContext":{"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}}]})}}}
    job["spec"]["template"]["spec"].pop("nodeSelector")
    if part == "rebind":
        # A terminated coordinator can be replaced. A refusal (including stale
        # observer evidence) must stop immediately. Never retry opening access.
        job["spec"].update(backoffLimit=2, podReplacementPolicy="Failed", podFailurePolicy={
            "rules": [{"action": "FailJob", "onExitCodes": {
                "containerName": "worker", "operator": "NotIn", "values": [137, 143]}}]})
    return [job]
