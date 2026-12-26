"""Guarded same-name handoff for manually stopped classless local claims on two dedicated nodes."""
import argparse
import json
import os
import time
import uuid
from pathlib import Path

from .block_cutover import CutoverError, _digest_fd, _meta, delete_options, in_cluster_execution, kubernetes_client, q
from .guarded_pair import GuardedPair
from .group_cutover import _pod_spec
from .guard_probe import prove_enforcement
from .handoff_guard import verify_guard
from .nfs4_binding import receipt_digest
from .quantity import quantity_bytes
from .remote_block import DEVICE, FILE_CONTRACT, device_info
from .split_block_setup import CONTRACT, SIDES, alias, guards, plan as validate_plan, probe
from .static_volume import required_hostname


def need(ok, message):
    if not ok:
        raise CutoverError([message])


def hash_device(size, nonce, prefix_bytes=None):
    fd = os.open(DEVICE, os.O_RDONLY | os.O_CLOEXEC)
    try:
        geometry = device_info(fd, size)
        from .remote_block import inspect_tail
        prefix = size if prefix_bytes is None else prefix_bytes
        need(0 < prefix <= size, "Invalid verification prefix")
        digest = _digest_fd(fd, prefix)
        need(inspect_tail(fd, prefix, size) == 0, "Destination tail changed during readback")
        need(device_info(fd, size) == geometry, "raw device identity changed during verification")
        return {"nonce":nonce, "geometry":geometry, "sha256":digest, **({"zeroTailBytes": size-prefix} if prefix < size else {})}
    finally:
        os.close(fd)


def dormant_deployment_revision(obj, parents):
    if obj["kind"] != "ReplicaSet" or obj["spec"].get("replicas") != 0 or obj.get("status",{}).get("replicas",0) != 0:
        return False
    owners = [ref for ref in _meta(obj).get("ownerReferences",[]) if ref.get("controller") is True]
    if len(owners) != 1 or owners[0].get("kind") != "Deployment" or owners[0].get("apiVersion") != "apps/v1":
        return False
    parent = parents.get(owners[0].get("uid"))
    if not parent or owners[0].get("name") != _meta(parent)["name"] or _meta(parent).get("deletionTimestamp"):
        return False
    return (parent["spec"].get("replicas") == 0 and not parent["spec"].get("paused")
            and _meta(parent).get("generation") is not None
            and parent.get("status",{}).get("observedGeneration") == _meta(parent)["generation"])


def tolerates(rule, taint):
    if rule.get("effect") not in (None, "", taint["effect"]) or rule.get("tolerationSeconds") is not None:
        return False
    if rule.get("operator") == "Exists":
        return rule.get("key", "") in ("", taint["key"])
    return (rule.get("operator", "Equal") == "Equal" and rule.get("key") == taint["key"]
            and rule.get("value", "") == taint.get("value", ""))


def check_placement(pod, node):
    name = node["metadata"]["name"]
    labels = node["metadata"].get("labels",{})
    need(not pod.get("nodeName") or pod["nodeName"]==name, "an application template is pinned to a different node")
    need(all(labels.get(key)==value for key,value in pod.get("nodeSelector",{}).items()), "application node selector excludes the target node")
    need(pod.get("schedulerName","default-scheduler")=="default-scheduler" and not pod.get("schedulingGates")
         and not pod.get("runtimeClassName") and not any(v.get("whenUnsatisfiable")=="DoNotSchedule" for v in pod.get("topologySpreadConstraints",[])),
         "application scheduling needs an independent placement review")
    affinity=pod.get("affinity",{})
    need(not any(affinity.get(key,{}).get("requiredDuringSchedulingIgnoredDuringExecution") for key in ("podAffinity","podAntiAffinity")),
         "required inter-Pod affinity needs a placement review")
    terms=affinity.get("nodeAffinity",{}).get("requiredDuringSchedulingIgnoredDuringExecution")
    if terms is not None:
        def matches(term):
            expressions=term.get("matchExpressions",[])
            fields=term.get("matchFields",[])
            if not expressions and not fields:
                return False
            for req in expressions+fields:
                op=req["operator"]
                if op!="In":
                    return False
            return (all(labels.get(r["key"]) in r.get("values",[]) for r in expressions)
                    and all(r["key"]=="metadata.name" and name in r.get("values",[]) for r in fields))
        need(any(matches(term) for term in terms.get("nodeSelectorTerms",[])), "required node affinity is unproven on the target node")
    for taint in node.get("spec",{}).get("taints",[]):
        if taint.get("effect") not in ("NoSchedule","NoExecute"):
            continue
        need(any(tolerates(t, taint) for t in pod.get("tolerations", [])), "the target has a taint the application does not tolerate")


class SplitBlockHandoff(GuardedPair):
    split_local_block = True
    volume_mode = "Block"

    def __init__(self, api, stage, pod_name, pod_uid):
        b = stage["binding"]
        expected = validate_plan(b, stage["verification"], namespace=stage["executorNamespace"], account=stage["executorAccount"],
                                 image=stage["image"], uid=stage["readerUid"], gid=stage["readerGid"],
                                 device_gid=stage["deviceGid"], exclusive=stage["exclusiveHostAccess"])
        need(stage == expected, "invalid protected two-node handoff configuration")
        self.controller_pod = {"apiVersion":"v1","kind":"Pod","name":pod_name,"uid":pod_uid}
        self.stage = stage
        self.binding = b
        self.actor_namespace = stage["executorNamespace"]
        self.guard = guards(stage)
        self.guard_uids = None
        self.alias_uids = None
        self.pod_root = "/api/v1/namespaces/"+q(self.actor_namespace)+"/pods"
        pod = api.get(self.pod_root+"/"+q(pod_name))
        need(pod_uid and _meta(pod)["uid"] == pod_uid and pod["spec"]["serviceAccountName"] == stage["executorAccount"]
             and not _meta(pod).get("deletionTimestamp"), "controller Pod identity changed")
        self.split_local_files = b["contract"] == FILE_CONTRACT
        self.split_local_block = not self.split_local_files
        self.volume_mode = "Filesystem" if self.split_local_files else "Block"
        member = {"targetStorageClass":"","volumeMode":self.volume_mode,"expected":{}}
        for side in SIDES:
            member[side+"Claim"] = b[side]["claim"]
            member[side+"Pv"] = b[side]["pv"]
            member["expected"][side] = {key:b[side][key] for key in ("claimUid","pvUid")}
        if b.get("blockGeometry") == "zero-tail":
            member.update(blockGeometry="zero-tail", blockCapacities={"source": b["source"]["bytes"], "target": b["destination"]["bytes"]})
        super().__init__(api, {"runId":b["runId"],"namespace":b["namespace"],"fidelity":"posix" if self.split_local_files else "block","quiesce":"manual",
                               "externalWriterExclusion":"operator-asserted","members":[member]}, pod_uid)

    def verify_volumes(self):
        pinned = self.alias_uids
        deadline = time.monotonic() + 60
        while True:
            observed, ready = self._volume_bindings()
            need(pinned is None or observed == pinned, "a private verification PV or PVC was replaced")
            if ready:
                self.alias_uids = observed
                return
            need(self.alias_uids is None, "the private read-only claim lost its reciprocal binding")
            need(time.monotonic() < deadline, "timed out waiting for private read-only claims to bind")
            pinned = observed
            time.sleep(1)

    def _volume_bindings(self):
        b=self.binding
        ns=self.api.get("/api/v1/namespaces/"+q(self.namespace))
        need(_meta(ns)["uid"]==b["namespaceUid"] and not _meta(ns).get("deletionTimestamp"),"application namespace identity changed")
        expected_aliases={}
        ready = True
        for side in SIDES:
            pin=b[side]
            for name,private in ((pin["pv"],False),(alias(self.stage,side),True)):
                pv=self.pv(name)
                need(pv and not _meta(pv).get("deletionTimestamp"),"expected a retained local PV")
                spec=pv["spec"]
                need(spec.get("local",{}).get("path")==pin["localPath"] and required_hostname(pv)==(pin["node"],None)
                     and spec.get("volumeMode","Filesystem")==self.volume_mode and not spec.get("storageClassName")
                     and quantity_bytes(spec["capacity"]["storage"])==pin["bytes"] and spec.get("persistentVolumeReclaimPolicy")=="Retain",
                     "local PV node, path, mode, capacity, class or retention changed")
                if private:
                    claim=self.api.get("/api/v1/namespaces/"+q(self.actor_namespace)+"/persistentvolumeclaims/"+q(name))
                    ref=spec.get("claimRef") or {}
                    uid = _meta(claim)["uid"]
                    claim_spec = claim["spec"]
                    phase = claim.get("status", {}).get("phase")
                    need(spec.get("accessModes") == ["ReadOnlyMany"] and claim_spec.get("accessModes") == ["ReadOnlyMany"]
                         and claim_spec.get("volumeMode","Filesystem") == self.volume_mode and not claim_spec.get("storageClassName")
                         and (ref.get("namespace"), ref.get("name")) == (self.actor_namespace, name)
                         and uid and ref.get("uid") in (None, uid) and claim_spec.get("volumeName") == name
                         and phase in (None, "Pending", "Bound") and not _meta(claim).get("deletionTimestamp"),
                         "the private read-only claim lost its reciprocal binding")
                    ready = ready and phase == "Bound" and ref.get("uid") == uid
                    expected_aliases[side] = [_meta(pv)["uid"], uid]
                else:
                    need(_meta(pv)["uid"]==pin["pvUid"] and spec.get("accessModes")==["ReadWriteOnce"],"application PV UID or access modes changed")
        return expected_aliases, ready

    def verify_application_placement(self):
        destination=self.binding["destination"]["node"]
        node=self.api.get("/api/v1/nodes/"+q(destination))
        need(not node.get("spec",{}).get("unschedulable") and any(c["type"]=="Ready" and c["status"]=="True"
             for c in node.get("status",{}).get("conditions",[])), "the proposed destination node must be Ready and schedulable")
        source=self.binding["source"]["claim"]
        lookup=None
        workloads = self.list_objects()
        parents = {_meta(obj)["uid"]:obj for obj in workloads if obj["kind"] == "Deployment"}
        for obj in workloads:
            if dormant_deployment_revision(obj, parents):
                continue
            if obj["kind"]=="Pod" and obj.get("status",{}).get("phase") in ("Succeeded","Failed"):
                continue
            spec=_pod_spec(obj)
            uses={v["persistentVolumeClaim"]["claimName"] for v in spec.get("volumes",[]) if "persistentVolumeClaim" in v}
            if obj["kind"]=="StatefulSet":
                for t in obj.get("spec",{}).get("volumeClaimTemplates",[]):
                    base=t["metadata"]["name"]+"-"+_meta(obj)["name"]+"-"
                    need(not (source.startswith(base) and source[len(base):].isdigit()), "StatefulSet ordinal storage requires a separate group plan")
            if source not in uses:
                continue
            need(obj["kind"]!="DaemonSet", "a DaemonSet consumer needs a separate placement review")
            check_placement(spec,node)
            for other in uses-{source}:
                if lookup is None:
                    lookup=({_meta(c)["name"]:c for c in self.list_pvcs()},
                            {_meta(pv)["name"]:pv for pv in self.api.get("/api/v1/persistentvolumes")["items"]})
                claim=lookup[0].get(other)
                need(claim and claim.get("status",{}).get("phase")=="Bound" and not _meta(claim).get("deletionTimestamp"),
                     "a sibling application claim is unavailable")
                pv=lookup[1].get(claim["spec"]["volumeName"])
                need(pv and pv["spec"].get("claimRef",{}).get("uid")==_meta(claim)["uid"], "a sibling claim lost its reciprocal binding")
                if pv["spec"].get("nodeAffinity"):
                    need(required_hostname(pv)==(destination,None),"a sibling volume has incompatible or unproven node affinity")

    def verify_initial_claims(self):
        for side in SIDES:
            pin = self.binding[side]
            claim = self.pvc(pin["claim"])
            ref = self.pv(pin["pv"])["spec"].get("claimRef", {})
            need(claim and _meta(claim).get("uid") == pin["claimUid"] and not _meta(claim).get("deletionTimestamp")
                 and claim["spec"].get("volumeName") == pin["pv"] and claim["status"].get("phase") == "Bound"
                 and (ref.get("namespace"),ref.get("name"),ref.get("uid")) == (self.namespace,pin["claim"],pin["claimUid"]),
                 "an original PVC UID or reciprocal PV reservation changed")
            if side == "destination":
                need(_meta(claim).get("annotations",{}).get("k8ator.example/stream-target") == self.binding["runId"],
                     "destination dedication was revoked")

    def verify_fence(self):
        """Check guard enforcement, overlapping local paths and live claim users together."""
        self.verify_volumes()
        self.guard_uids=verify_guard(self.api.get,self.guard,self.guard_uids)
        prove_enforcement(self.api, self.guard, self.actor_namespace)
        names={self.binding[s]["pv"] for s in SIDES}|{alias(self.stage,s) for s in SIDES}
        for pv in self.api.get("/api/v1/persistentvolumes")["items"]:
            if _meta(pv)["name"] in names:
                continue
            local=pv["spec"].get("local") or {}
            if self.split_local_files and (local or pv["spec"].get("hostPath")):
                from .remote_files import disjoint
                need(disjoint(self.binding, pv), "another PV may overlap a selected local directory")
            node,reason=required_hostname(pv) if local else (None,None)
            for s in SIDES:
                side=self.binding[s]
                need(not (local.get("path")==side["localPath"] and (reason or node==side["node"])),
                     "another local PV may reference a selected disk")
        pins={self.binding[s]["claim"] for s in SIDES}
        for pod in self.api.get("/api/v1/namespaces/"+q(self.namespace)+"/pods")["items"]:
            if pod.get("status",{}).get("phase") not in ("Succeeded","Failed"):
                need(not any(v.get("persistentVolumeClaim",{}).get("claimName") in pins for v in pod["spec"].get("volumes",[])),
                     "stop all source and destination consumers before handing off the local pair")

    def readbacks(self):
        """Check both reader reports against this nonce and the staged digest."""
        self.verify_fence()
        nonce=uuid.uuid4().hex[:16]
        created={}
        try:
            for side in SIDES:
                body=probe(self.stage,side,nonce)
                body["metadata"]["ownerReferences"]=[self.controller_pod]
                live=self.api.create(self.pod_root,body)
                created[side]=(_meta(live)["name"],_meta(live)["uid"])
            reports={}
            timeout=180+max(self.binding[s]["bytes"] for s in SIDES)//(1024*1024)
            if self.split_local_files:
                files = self.stage["verification"]["source"]["files"]
                timeout = min(24 * 3600, max(timeout, 600 + files // 100))
            deadline=time.monotonic()+timeout
            while len(reports)<2:
                need(time.monotonic()<deadline,"volume verification Pods did not complete before the read deadline")
                for side,(name,uid) in created.items():
                    if side in reports:
                        continue
                    pod=self.api.get(self.pod_root+"/"+q(name))
                    need(_meta(pod)["uid"]==uid and not _meta(pod).get("deletionTimestamp"),"fresh volume verification Pod was replaced")
                    phase=pod.get("status",{}).get("phase")
                    need(phase!="Failed","volume verification Pod failed for "+side)
                    if phase!="Succeeded":
                        continue
                    spec=pod["spec"];worker=spec["containers"][0];expected=probe(self.stage,side,nonce)["spec"]
                    need(len(spec["containers"])==1 and spec["nodeName"]==self.binding[side]["node"]
                         and worker.get("command")==expected["containers"][0]["command"] and worker["image"]==self.stage["image"]
                         and worker.get("volumeDevices")==expected["containers"][0].get("volumeDevices")
                         and worker.get("volumeMounts")==expected["containers"][0].get("volumeMounts")
                         and spec["automountServiceAccountToken"] is False and spec["volumes"]==expected["volumes"],
                         "the admitted reader differs from its selected node, image or read-only device")
                    if self.split_local_files:
                        from .remote_files import check_mount
                        check_mount(spec, "device", True)
                    term=pod["status"]["containerStatuses"][0]["state"]["terminated"]
                    result=json.loads(term["message"])
                    need(term["exitCode"]==0 and result["nonce"]==nonce and result["geometry"]==self.stage["verification"][side],
                         "a hardware ID, byte count, logical sector or readback generation changed")
                    if side == "destination" and self.binding.get("blockGeometry") == "zero-tail":
                        need(result.get("zeroTailBytes") == self.binding[side]["bytes"] - self.binding["source"]["bytes"],
                             "Fresh verification did not cover the target tail")
                    reports[side]={"podUid":uid,"node":spec["nodeName"],**result}
                if len(reports)<2:
                    time.sleep(1)
            digest=self.stage["verification"]["sourceSha256"]
            need(all(reports[s]["sha256"]==digest for s in SIDES),"fresh volume digests differ from the staged verification")
            self.verify_fence()
            return reports
        finally:
            for name,uid in created.values():
                current=self.api.get(self.pod_root+"/"+q(name))
                need(_meta(current)["uid"]==uid,"refusing to delete a replacement reader Pod")
                self.api.delete(self.pod_root+"/"+q(name),delete_options(uid,_meta(current)["resourceVersion"]))

    def run(self):
        existing=self.read_config()
        saved=json.loads(existing["data"]["journal"]) if existing else {}
        generation=receipt_digest(self.stage)
        if saved:
            need(saved.get("phase") not in ("aborting","aborted"),"the aborted handoff requires a new run")
            need(saved.get("nativeStage")==generation or (saved.get("nativeStage") is None and
                 not any(m.get("sourceUid") for m in saved.get("members",{}).values())),"journal belongs to a different handoff")
        self.guard_uids=saved.get("guardUids")
        self.alias_uids=saved.get("readerAliases")
        if saved.get("reopenAuthorized"):
            self.journal=saved
            self.verify_volumes()
            return {"phase":saved["phase"],"binding":self.audit_bindings()}
        self.verify_fence()
        self.verify_application_placement()
        if not saved.get("frozenReadback"):
            self.verify_initial_claims()
        reasons=self.read_only_preflight()
        if reasons:raise CutoverError(reasons)
        self.adopt_writer()
        if self.split_local_files:
            self.journal["transferContract"] = FILE_CONTRACT
        self.journal.update(nativeStage=generation,guardUids=self.guard_uids,readerAliases=self.alias_uids)
        self.journal=self.save_journal(self.journal)
        member=self.journal["members"][self.binding["source"]["claim"]]
        self.reconcile_request(member)
        if not member.get("sourcePvUid"):
            self.ensure_identified()
        self.acquire_locks()
        self.ensure_retain()
        self.quiesce_and_wait()
        # Persist the stopped pair's proof before changing any binding. During replay the
        # original claim names may already refer to replacement objects.
        pre=self.readbacks()
        self.journal.update(nativeStage=generation,guardUids=self.guard_uids,readerAliases=self.alias_uids,frozenReadback=pre)
        self.journal=self.save_journal(self.journal)
        self.before_write()
        self.swap_all()
        self.before_write()
        audit=self.audit_bindings()
        after=self.readbacks()
        self.journal.update(phase="ready-to-reopen",reopenAuthorized=True,postBindReadback=after,restartAudit=audit)
        self.journal=self.save_journal(self.journal)
        return {"phase":"ready-to-reopen","binding":audit,"sourceRetained":True}

    def abort(self):
        """Release protection only while the original bindings are still provably intact."""
        existing=self.read_config()
        previous=json.loads(existing["data"]["journal"]) if existing else {}
        generation=receipt_digest(self.stage)
        def check_intact(journal):
            need(journal.get("nativeStage") in (None,generation), "abort refused for another handoff generation")
            need(not journal.get("reopenAuthorized") and not journal.get("destinationWritten"), "abort refused after handoff")
            for member in journal.get("members",{}).values():
                need(not member.get("rebuiltUid") and not member.get("intent") and member.get("step") not in
                     ("source-released","rebuilt-created","destination-released","rebound"), "abort refused after a binding mutation began")

        check_intact(previous)
        if previous.get("phase")=="aborted":
            return {"phase":"aborted","originalBindingsPreserved":True}
        self.alias_uids=previous.get("readerAliases")
        self.verify_volumes()
        self.verify_initial_claims()
        if previous.get("phase")=="aborting":
            stamp=previous["guardUids"]
        else:
            stamp=verify_guard(self.api.get,self.guard,previous.get("guardUids"))
        self.adopt_writer()
        # Another writer could have recorded a mutation intent since the first read.
        # Recheck the adopted journal before removing any guards.
        check_intact(self.journal)
        need(self.journal.get("guardUids", stamp)==stamp, "the admission guards changed while adopting the journal")
        self.verify_initial_claims()
        self.journal.update(phase="aborting",nativeStage=generation,guardUids=stamp,readerAliases=self.alias_uids)
        self.journal=self.save_journal(self.journal)
        self.remove_guards_and_locks(stamp)
        self.verify_initial_claims()
        self.journal["phase"]="aborted"
        self.journal=self.save_journal(self.journal)
        return {"phase":"aborted","originalBindingsPreserved":True}

    def finish(self):
        self.journal=self.read_journal()
        need(self.journal.get("nativeStage")==receipt_digest(self.stage) and self.journal.get("reopenAuthorized")
             and self.journal.get("postBindReadback"),"a protected post-bind readback must precede release")
        self.alias_uids=self.journal["readerAliases"]
        self.verify_volumes()
        audit=self.audit_bindings()
        if self.journal["phase"]=="complete":
            return {"phase":"complete","sourceRetained":True,"binding":audit}
        need(self.journal["phase"] in ("ready-to-reopen","releasing"),"unexpected raw handoff release phase")
        self.adopt_writer()
        self.guard_uids=self.journal["guardUids"]
        if self.journal["phase"]!="releasing":
            self.verify_application_placement()
            self.journal["releaseReadback"]=self.readbacks()
            self.journal=self.save_journal(self.journal)
        return self.release_guards(audit)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    read=sub.add_parser("hash");read.add_argument("--bytes",type=int,required=True);read.add_argument("--nonce",required=True)
    read.add_argument("--prefix-bytes",type=int)
    sub.add_parser("hash-files").add_argument("--nonce", required=True)
    for action in ("rebind","finish","abort"):
        sub.add_parser(action).add_argument("--plan",type=Path,required=True)
    args=parser.parse_args()
    if args.action in ("hash", "hash-files"):
        if args.action == "hash-files":
            from . import link_stage, remote_files
            result = dict(nonce=args.nonce, **remote_files.report(link_stage.verify("/data")))
        else:
            result=hash_device(args.bytes,args.nonce,args.prefix_bytes)
        Path("/dev/termination-log").write_text(json.dumps(result))
    else:
        if not in_cluster_execution():parser.error("use the rendered trusted executor Job")
        p=json.loads(args.plan.read_text())
        need(p.get("contract")==CONTRACT and Path("/var/run/secrets/kubernetes.io/serviceaccount/namespace").read_text().strip()==p["executorNamespace"],
             "wrong protected executor namespace")
        engine=SplitBlockHandoff(kubernetes_client(),p,os.environ["POD_NAME"],os.environ["POD_UID"])
        result={"rebind":engine.run,"finish":engine.finish,"abort":engine.abort}[args.action]()
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    main()
