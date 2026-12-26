"""Render private two-node staging resources and issue short-lived, per-run TLS keys."""
import ipaddress
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .image_pull import worker_spec
from .cutover_api import k8s_subdomain
from .nfs4_binding import receipt_digest
from .remote_block import CONTRACT, DEVICE, FILE_CONTRACT


def names(plan):
    if plan.get("contract") not in (CONTRACT, FILE_CONTRACT):
        raise ValueError("Expected a captured two-node binding")
    tag=receipt_digest(plan)[:24]
    return tag,"k8ator-stream-"+tag


def issue(plan, directory):
    tag,_=names(plan)
    directory=Path(directory)
    directory.mkdir(mode=0o700,parents=False,exist_ok=False)
    with tempfile.TemporaryDirectory(dir=directory) as private:
        work=Path(private)
        def openssl(*args):
            subprocess.run(["openssl",*args],cwd=work,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        openssl("req","-x509","-newkey","ed25519","-noenc","-days","1","-subj","/CN=k8ator transfer CA","-keyout","ca.key","-out","ca.crt",
                "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign")
        for role,usage in (("source","serverAuth"),("sink","clientAuth")):
            name=role+"-"+tag
            (work/"extensions").write_text(f"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage={usage}\nsubjectAltName=DNS:{name}\n")
            openssl("req","-new","-newkey","ed25519","-noenc","-subj","/CN="+name,"-keyout","tls.key","-out","request")
            openssl("x509","-req","-days","1","-in","request","-CA","ca.crt","-CAkey","ca.key","-CAcreateserial","-extfile","extensions","-out","tls.crt")
            leaf=directory/role
            leaf.mkdir(mode=0o700)
            for filename in ("tls.key","tls.crt","ca.crt"):
                shutil.copyfile(work/filename,leaf/filename)
                os.chmod(leaf/filename,0o600)


# Transport credentials identify the peer. A separate admission policy protects the
# destination claim against other consumers during the transfer.
def target_guard(plan, operator):
    from .guard_probe import instrument
    tag,prefix=names(plan)
    ns,claim=plan["namespace"],plan["destination"]["claim"]
    if not operator or any(c.isspace() for c in operator):
        raise ValueError("A named migration operator identity is required")
    rules={"apiGroups":[""],"apiVersions":["v1"],"resources":["pods"],"operations":["CREATE","UPDATE"]}
    conditions=[{"name":"target-namespace","expression":"request.namespace == "+json.dumps(ns)},
                {"name":"target-claim","expression":"has(object.spec.volumes) && object.spec.volumes.exists(v, has(v.persistentVolumeClaim) && v.persistentVolumeClaim.claimName == "+json.dumps(claim)+")"}]
    allowed=[prefix+"-copy",prefix+"-verify"]
    if plan["contract"] == FILE_CONTRACT:
        conditions[1]["expression"] = ("has(object.spec.volumes) && object.spec.volumes.exists(v, has(v.persistentVolumeClaim) && "
                                        "v.persistentVolumeClaim.claimName in " + json.dumps([claim, plan["source"]["claim"]]) + ")")
        allowed.append(prefix+"-serve")
    policy={"apiVersion":"admissionregistration.k8s.io/v1","kind":"ValidatingAdmissionPolicy","metadata":{"name":prefix},
            "spec":{"matchConstraints":{"matchPolicy":"Equivalent","resourceRules":[rules]},"failurePolicy":"Fail","matchConditions":conditions,
            "validations":[{"expression":"request.userInfo.username == "+json.dumps(operator)+" && object.metadata.name in "+json.dumps(allowed),
                            "message":"The selected staging PVC is reserved for this transfer"}]}}
    return instrument([policy,{"apiVersion":policy["apiVersion"],"kind":"ValidatingAdmissionPolicyBinding","metadata":{"name":prefix},
                    "spec":{"policyName":prefix,"validationActions":["Deny"]}}], ns)


def render(plan, part, *, image, uid, gid, device_gid, operator, api_addresses=(), dns_addresses=()):
    tag,prefix=names(plan);ns=plan["namespace"];labels={"k8ator.example/stream":tag}
    if not all(k8s_subdomain(x) for x in (ns,plan["source"]["node"],plan["destination"]["node"])) or min(uid,gid,device_gid)<=0:
        raise ValueError("Select a valid binding and non-root worker UID, GID and device group")
    if not image or any(c.isspace() for c in image):
        raise ValueError("Expected a worker image")
    guards=target_guard(plan,operator)
    def meta(name):
        return {"name":name,"namespace":ns}
    def match(role):
        return {"matchLabels":{**labels,"role":role}}
    def rule(resources,names,verbs=("get",),group=""):
        return {"apiGroups":[group],"resources":resources,"verbs":list(verbs),**({"resourceNames":names} if names else {})}
    def role(kind,metadata,rules):
        api="rbac.authorization.k8s.io/v1"
        return [{"apiVersion":api,"kind":kind,"metadata":metadata,"rules":rules},
                {"apiVersion":api,"kind":kind+"Binding","metadata":metadata,
                 "roleRef":{"apiGroup":"rbac.authorization.k8s.io","kind":kind,"name":prefix},
                 "subjects":[{"kind":"ServiceAccount","name":prefix,"namespace":ns}]}]
    if part=="prepare":
        def targets(addresses):
            if not addresses:
                raise ValueError("Supply the cluster API and DNS IPs for the egress policy")
            return [{"ipBlock":{"cidr":ipaddress.ip_network(ipaddress.ip_address(ip)).with_prefixlen}} for ip in addresses]
        db=[plan[s] for s in ("source","destination")]
        from .guard_probe import config_map, probe_name
        result=[*guards,config_map(guards,ns),{"apiVersion":"v1","kind":"ServiceAccount","metadata":meta(prefix)},
                {"apiVersion":"v1","kind":"ConfigMap","metadata":meta(prefix),"immutable":True,
                 "data":{"binding.json":json.dumps(plan,sort_keys=True),"operator":operator}},
                {"apiVersion":"v1","kind":"Service","metadata":meta(prefix),"spec":{"selector":match("source")["matchLabels"],
                 "ports":[{"port":8443,"targetPort":8443}]}}]
        result+=role("Role",meta(prefix),[rule(["configmaps"],[probe_name(guards)],("get","update")),rule(["persistentvolumeclaims"],[s["claim"] for s in db]),rule(["pods"],None,("get","list"))])
        cluster=[rule(["namespaces"],[ns]),rule(["persistentvolumes"],[s["pv"] for s in db])]
        if plan["contract"] == FILE_CONTRACT:
            cluster.append(rule(["persistentvolumes"],None,("list",)))
        for resource in ("validatingadmissionpolicies","validatingadmissionpolicybindings"):
            cluster.append(rule([resource],[prefix],group="admissionregistration.k8s.io"))
        result+=role("ClusterRole",{"name":prefix},cluster)
        infra=[{"to":targets(api_addresses),"ports":[{"protocol":"TCP","port":port} for port in (443,6443)]},
               {"to":targets(dns_addresses),"ports":[{"protocol":proto,"port":53} for proto in ("TCP","UDP")]}]
        data_port=[{"protocol":"TCP","port":8443}]
        for role_name in ("source","sink"):
            spec={"podSelector":match(role_name),"policyTypes":["Egress"],"egress":list(infra)}
            if role_name=="source":
                spec["policyTypes"].append("Ingress")
                spec["ingress"]=[{"from":[{"podSelector":match("sink")}],"ports":data_port}]
            else:
                spec["egress"].append({"to":[{"podSelector":match("source")}],"ports":data_port})
            result.append({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":meta(prefix+"-"+role_name),"spec":spec})
        return result
    if part not in ("serve","copy","verify"):
        raise ValueError("Expected prepare, serve, copy or verify")
    role_name="source" if part=="serve" else "sink"
    side=plan["source" if part=="serve" else "destination"]
    command=["python","-m","k8ator.remote_block",part,"--binding","/plan/binding.json","--operator-file","/plan/operator"]
    if part!="serve":command+=["--service",prefix]
    spec=worker_spec({"restartPolicy":"Never","serviceAccountName":prefix,"nodeSelector":{"kubernetes.io/hostname":side["node"]},
          "securityContext":{"runAsNonRoot":True,"runAsUser":uid,"runAsGroup":gid,"supplementalGroups":[device_gid],
                             "seccompProfile":{"type":"RuntimeDefault"}},
          "volumes":[{"name":"data","persistentVolumeClaim":{"claimName":side["claim"],"readOnly":part!="copy"}},
                     {"name":"plan","configMap":{"name":prefix}},{"name":"tls","secret":{"secretName":prefix+"-"+role_name}}],
          "containers":[{"name":"worker","image":image,"imagePullPolicy":"IfNotPresent","command":command,
                         "volumeDevices":[{"name":"data","devicePath":DEVICE}],
                         "volumeMounts":[{"name":key,"mountPath":"/"+key,"readOnly":True} for key in ("plan","tls")],
                         "env":[{"name":key,"valueFrom":{"fieldRef":{"fieldPath":path}}} for key,path in
                                (("POD_NAME","metadata.name"),("POD_UID","metadata.uid"))],
                         "securityContext":{"allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True,"capabilities":{"drop":["ALL"]}}}]})
    if plan["contract"] == FILE_CONTRACT:
        worker = spec["containers"][0]
        del worker["volumeDevices"]
        if plan.get("fileOwners") is True:
            from .fidelity import file_access
            worker["securityContext"] = file_access(writing=part == "copy")
        spec["volumes"].append({"name":"index","emptyDir":{"sizeLimit":"16Gi"}})
        worker["volumeMounts"].append({"name":"index","mountPath":"/tmp"})
        worker["volumeMounts"].append({"name":"data","mountPath":"/data","readOnly":part!="copy"})
    return [{"apiVersion":"v1","kind":"Pod","metadata":{**meta(prefix+"-"+part),"labels":match(role_name)["matchLabels"]},"spec":spec}]
