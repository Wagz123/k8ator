"""Render the trusted controller and private read-only claims for a two-node handoff."""
import json
import re
from pathlib import PurePosixPath

from .image_pull import worker_spec
from .cutover_api import k8s_subdomain
from .group_cutover import journal_config_name
from .handoff_guard import RESOURCE_TYPES, pair_policies
from .guard_probe import instrument, config_map, probe_name
from .nfs4_binding import receipt_digest
from .remote_block import CONTRACT as STAGE_CONTRACT, DEVICE, FILE_CONTRACT, dedicated_path

CONTRACT = "k8ator.split-block-handoff.v1"
SIDES = ("source", "destination")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def plan(binding, verified, *, namespace, account, image, uid, gid, device_gid, exclusive):
    files = binding.get("contract") == FILE_CONTRACT
    require((files or binding.get("contract") == STAGE_CONTRACT) and exclusive is True,
            "Select a captured two-node pair and confirm exclusive host access to both volumes")
    require(verified.get("generation") == receipt_digest(binding) and verified.get("matched") is True
            and verified.get("mode") == "verify" and verified.get("bytesDifferent") == verified.get("bytesWritten") == 0,
            "A matching independent read-only verification for this captured pair is required")
    digest = verified.get("sourceSha256", "")
    require(re.fullmatch("[0-9a-f]{64}", digest) and digest == verified.get("destinationSha256"), "Invalid volume digests")
    require(namespace != binding["namespace"] and all(k8s_subdomain(v) for v in (namespace, account)),
            "Use a separate trusted executor namespace and service account")
    require(bool(image) and not any(v.isspace() for v in image) and min(uid, gid, device_gid)>0,
            "A worker image and non-root device reader identity are required")
    for side in SIDES:
        pin, device = binding[side], verified[side]
        path = pin["localPath"]
        if files:
            require(dedicated_path(path) and k8s_subdomain(pin["node"]) and pin.get("claimUid") and pin.get("pvUid")
                    and 0 <= device["bytes"] <= pin["bytes"] and device["files"] >= 0, "Invalid local file binding or proof")
            continue
        require(path.startswith("/dev/") and str(PurePosixPath(path)) == path and ".." not in PurePosixPath(path).parts,
                "Each local PV must point to a named device under /dev")
        require(k8s_subdomain(pin["node"]) and pin.get("claimUid") and pin.get("pvUid")
                and device["bytes"] == pin["bytes"] > 0
                and device["sector"] in (512,1024,2048,4096), "Invalid node, capacity or logical sector evidence")
    src_size, dst_size = (binding[s]["bytes"] for s in SIDES)
    if files:
        require(src_size == dst_size > 0 and not {"transferProtocol","blockGeometry"}.intersection(binding)
                and binding["source"]["node"] != binding["destination"]["node"]
                and verified["source"] == verified["destination"] and verified["bytesCompared"] == verified["source"]["bytes"],
                "Mismatched filesystem readback, node or capacity")
    else:
        _block_geometry(binding, verified, src_size, dst_size)
    return {"contract":CONTRACT,"binding":binding,"verification":verified,"executorNamespace":namespace,"executorAccount":account,
            "image":image,"readerUid":uid,"readerGid":gid,"deviceGid":device_gid,"exclusiveHostAccess":True}


def _block_geometry(binding, verified, src_size, dst_size):
    require(verified["bytesCompared"] == src_size, "Verification did not cover the entire source")
    if binding.get("blockGeometry") == "zero-tail":
        require(dst_size > src_size and verified.get("zeroTailBytes") == dst_size - src_size,
                "The larger destination has no complete zero-tail readback")
    else:
        require(src_size == dst_size, "Exact geometry requires equal capacities")
    require(binding["source"]["node"] != binding["destination"]["node"] and verified["source"]["wwid"] != verified["destination"]["wwid"]
            and verified["source"]["sector"] == verified["destination"]["sector"], "The two nodes and device identities must be distinct and geometry compatible")


def prefix(p):
    return "k8ator-rh-"+receipt_digest(p)[:18]


def alias(p, side):
    return prefix(p)+"-"+side


# The aliases give the verifier a separate read-only view. Carry the original volume mode
# through both sides so a raw device is never requested as a mounted filesystem.
def private_aliases(p):
    mode = "Filesystem" if p["binding"]["contract"] == FILE_CONTRACT else "Block"
    result=[]
    for side in SIDES:
        pin=p["binding"][side]
        name=alias(p,side)
        claim={"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":name,"namespace":p["executorNamespace"]},
               "spec":{"volumeName":name,"volumeMode":mode,"storageClassName":"","accessModes":["ReadOnlyMany"],
                       "resources":{"requests":{"storage":str(pin["bytes"])}}}}
        pv={"apiVersion":"v1","kind":"PersistentVolume","metadata":{"name":name},"spec":{
            "persistentVolumeReclaimPolicy":"Retain","capacity":{"storage":str(pin["bytes"])},"accessModes":["ReadOnlyMany"],
            "storageClassName":"","volumeMode":mode,"local":{"path":pin["localPath"]},
            "nodeAffinity":{"required":{"nodeSelectorTerms":[{"matchExpressions":[{"key":"kubernetes.io/hostname","operator":"In","values":[pin["node"]]}]}]}},
            "claimRef":{"apiVersion":"v1","kind":"PersistentVolumeClaim","namespace":p["executorNamespace"],"name":name}}}
        result.extend([pv,claim])
    return result


def guards(p):
    b=p["binding"];docs=pair_policies(b,p["executorNamespace"],p["executorAccount"])
    policy=next(x for x in docs if x["kind"]=="ValidatingAdmissionPolicy" and x["metadata"]["name"].endswith("-pv"))
    cond=policy["spec"]["matchConditions"][0]
    # Local PVs with either underlying path and a potentially overlapping node selector
    # are held as well. An explicit hostname that excludes this node stays out of scope.
    clauses=[]
    for side in SIDES:
        pin=b[side]; node=json.dumps(pin["node"]); path=json.dumps(pin["localPath"])
        overlaps=("(!has(v.spec.nodeAffinity) || !has(v.spec.nodeAffinity.required) || "
                  "v.spec.nodeAffinity.required.nodeSelectorTerms.exists(t, !has(t.matchExpressions) || "
                  "!t.matchExpressions.exists(e, e.key == 'kubernetes.io/hostname' && e.operator == 'In' && !("+node+" in e.values))))")
        if b["contract"] == FILE_CONTRACT:
            for kind in ("local", "hostPath"):
                field = "v.spec." + kind
                test = "(" + field + ".path == " + path + " || " + field + ".path.startsWith(" + path + " + '/') || " + path + ".startsWith(" + field + ".path + '/') || " + field + ".path == '/')"
                clauses.append("(has("+field+") && "+test+" && "+overlaps+")")
        else:
            clauses.append("(has(v.spec.local) && v.spec.local.path == "+path+" && "+overlaps+")")
    expr="("+" || ".join(clauses)+")"
    cond["expression"]+=" || "+" || ".join("("+key+" != null && "+expr.replace("v.spec",key+".spec")+")" for key in ("object","oldObject"))
    return instrument(docs, p["executorNamespace"])


def pod_security(p):
    return {"runAsNonRoot":True,"runAsUser":p["readerUid"],"runAsGroup":p["readerGid"],"seccompProfile":{"type":"RuntimeDefault"}}


def container_security():
    return {"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}


def probe(p, side, nonce):
    pin=p["binding"][side]
    data={"name":"device","persistentVolumeClaim":{"claimName":alias(p,side),"readOnly":True}}
    security=pod_security(p);security["supplementalGroups"]=[p["deviceGid"]]
    name=alias(p,side)+"-"+nonce
    obj = {"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":p["executorNamespace"]},
            "spec":worker_spec({"restartPolicy":"Never","automountServiceAccountToken":False,"nodeSelector":{"kubernetes.io/hostname":pin["node"]},
                    "securityContext":security,"volumes":[data],"containers":[{"name":"reader","image":p["image"],"imagePullPolicy":"IfNotPresent",
                    "command":["python","-m","k8ator.split_block_handoff","hash","--bytes",str(pin["bytes"]),"--nonce",nonce]+(["--prefix-bytes",str(p["binding"]["source"]["bytes"])] if side=="destination" and p["binding"].get("blockGeometry")=="zero-tail" else []),
                    "securityContext":container_security(),"volumeDevices":[{"name":"device","devicePath":DEVICE}]}]})}

    if p["binding"]["contract"] == FILE_CONTRACT:
        worker = obj["spec"]["containers"][0]
        del worker["volumeDevices"]
        if p["binding"].get("fileOwners") is True:
            from .fidelity import file_access
            worker["securityContext"] = file_access(writing=False)
        obj["spec"]["volumes"].append({"name":"index","emptyDir":{"sizeLimit":"16Gi"}})
        worker.update(command=["python","-m","k8ator.split_block_handoff","hash-files","--nonce",nonce],
                      volumeMounts=[{"name":"device","mountPath":"/data","readOnly":True},{"name":"index","mountPath":"/tmp"}])
    return obj


def render(p, part):
    ns,tenant,account=p["executorNamespace"],p["binding"]["namespace"],p["executorAccount"]
    key=prefix(p);guard=guards(p);b=p["binding"];sa={"kind":"ServiceAccount","name":account,"namespace":ns}
    if part == "prepare":
        def rule(group,resources,verbs,names=()):
            return {"apiGroups":[group],"resources":resources,"verbs":verbs,**({"resourceNames":names} if names else {})}
        def roles(kind,scope,rules):
            meta={"name":key,**({"namespace":scope} if scope else {})};api="rbac.authorization.k8s.io/v1"
            return [{"apiVersion":api,"kind":kind,"metadata":meta,"rules":rules},
                    {"apiVersion":api,"kind":kind+"Binding","metadata":meta,"subjects":[sa],"roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":kind,"name":key}}]
        pvs=[b[s]["pv"] for s in SIDES]; claims=[b[s]["claim"] for s in SIDES]
        cluster=[rule("",["namespaces"],["get"],[tenant]),rule("",["nodes"],["get"],[b["destination"]["node"]]),rule("",["persistentvolumes"],["list"]),rule("",["persistentvolumes"],["get","update"],pvs),
                 rule("",["persistentvolumes"],["get"],[alias(p,s) for s in SIDES]),rule("storage.k8s.io",["volumeattachments"],["list"])]
        for kind,resource in RESOURCE_TYPES.items():
            cluster.append(rule("admissionregistration.k8s.io",[resource],["get","delete"],[x["metadata"]["name"] for x in guard if x["kind"]==kind]))
        tenant_rules=[rule("",["pods","persistentvolumeclaims"],["list"]),rule("",["persistentvolumeclaims"],["get","delete"],claims),
                      rule("",["persistentvolumeclaims"],["create"]),rule("apps",["deployments","replicasets","statefulsets","daemonsets"],["list"]),
                      rule("batch",["jobs","cronjobs"],["list"]),rule("autoscaling",["horizontalpodautoscalers"],["list"])]
        own=[rule("",["pods"],["get","list","create","delete"]),rule("",["persistentvolumeclaims"],["get"],[alias(p,s) for s in SIDES]),
             rule("",["configmaps"],["get","update"],[journal_config_name(tenant,b["runId"]), probe_name(guard)]),rule("",["configmaps"],["create"])]
        return [*private_aliases(p),*guard,config_map(guard,ns),{"apiVersion":"v1","kind":"ServiceAccount","metadata":{"namespace":ns,"name":account}},
                {"apiVersion":"v1","kind":"ConfigMap","immutable":True,"metadata":{"name":key,"namespace":ns},"data":{"plan.json":json.dumps(p,sort_keys=True)}},
                *roles("ClusterRole",None,cluster),*roles("Role",tenant,tenant_rules),*roles("Role",ns,own)]
    require(part in ("rebind","finish","abort"),"Expected prepare, rebind, finish or abort")
    worker={"name":"controller","image":p["image"],"imagePullPolicy":"IfNotPresent",
            "command":["python","-m","k8ator.split_block_handoff",part,"--plan","/plan/plan.json"],
            "securityContext":container_security(),"volumeMounts":[{"name":"plan","mountPath":"/plan","readOnly":True}],
            "env":[{"name":name,"valueFrom":{"fieldRef":{"fieldPath":path}}} for name,path in (("POD_NAME","metadata.name"),("POD_UID","metadata.uid"))]}
    return [{"apiVersion":"batch/v1","kind":"Job","metadata":{"namespace":ns,"name":key+"-"+part},
             "spec":{"backoffLimit":0,"template":{"spec":worker_spec({"serviceAccountName":account,"restartPolicy":"Never","securityContext":pod_security(p),
             "volumes":[{"name":"plan","configMap":{"name":key}}],"containers":[worker]}, coordinator=True)}}}]
