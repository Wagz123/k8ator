"""Run one operator-approved handoff inside a dedicated Kubernetes Pod. No commands, credentials or paths from the console."""
import argparse
import base64
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from . import handoff_queue as queue, handoff_slots, remote_block, smb_binding, split_block_setup
from .group_cutover import journal_config_name
from .nfs4_binding import receipt_digest
from .run_state import save
from .smb_handoff import kubectl_read
from .smb_streams import require


def kubectl(*args, body=None, raw=False):
    from .block_cutover import in_cluster_execution
    require(in_cluster_execution(), "Private handoffs require a Kubernetes ServiceAccount")
    # Keep the timeout on the process. A global kubectl request-timeout
    # override can bypass automatic in-cluster configuration on first use.
    result = subprocess.run(["kubectl", *args], check=True,
                            input=None if body is None else json.dumps(body).encode(),
                            stdout=subprocess.PIPE, timeout=90)
    return result.stdout if raw else json.loads(result.stdout)


def load(path):
    return json.loads(path.read_bytes())


# The directory lock serializes this executor's local receipts. Kubernetes ownership and
# pair guards still have to exclude competing cluster operations.
@contextmanager
def exclusive(folder):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not folder.is_symlink() and folder.stat().st_uid==os.geteuid() and folder.stat().st_mode & 0o077 == 0,
            "State requires a private, operator-owned folder")
    with (folder/".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def verify_selection(binding):
    ns=binding["namespace"]
    live=kubectl_read("/api/v1/namespaces/"+ns)["metadata"]
    require(live["uid"]==binding["namespaceUid"] and not live.get("deletionTimestamp"),"Application namespace changed")
    for side in ("source","destination"):
        pin=binding[side]
        a=kubectl_read(f"/api/v1/namespaces/{ns}/persistentvolumeclaims/"+pin["claim"])
        b=kubectl_read("/api/v1/persistentvolumes/"+pin["pv"])
        ref=b["spec"]["claimRef"]
        require(a["metadata"]["uid"]==pin["claimUid"]==ref["uid"] and b["metadata"]["uid"]==pin["pvUid"]
                and a["spec"]["volumeName"]==pin["pv"] and (ref["namespace"],ref["name"])==(ns,pin["claim"])
                and all(not obj["metadata"].get("deletionTimestamp") and obj["status"]["phase"]=="Bound" for obj in (a,b)),
                "Selected PVC or PV changed")


def drain(b):
    claims={b[s]["claim"] for s in ("source","destination")}
    for _ in range(120):
        pods=kubectl_read("/api/v1/namespaces/"+b["namespace"]+"/pods")
        require(not pods.get("metadata",{}).get("continue"),"Incomplete consumer list")
        if not any(v.get("persistentVolumeClaim",{}).get("claimName") in claims
                   for pod in pods["items"] if pod.get("status",{}).get("phase") not in ("Succeeded","Failed")
                   for v in pod["spec"].get("volumes",[])):
            return
        time.sleep(2)
    raise ValueError("Writers have not drained")


class Runner:
    def __init__(self, settings, folder):
        from .block_cutover import in_cluster_execution
        require(in_cluster_execution(), "Run the coordinator inside a Kubernetes Pod with its ServiceAccount")
        self.p, self.folder = settings,folder
        self.binding=settings["binding"]
        self.namespace=settings["console"]
        self.identity=queue.approval(settings)
        self.key=receipt_digest(settings)
        self.remote=self.binding["contract"] in (remote_block.CONTRACT,remote_block.FILE_CONTRACT)
        self.smb=self.binding["contract"]==smb_binding.CONTRACT
        self.ops=settings["executor"]
        self.group = None
        self.portable = None
        if self.identity["profile"] == queue.PORTABLE:
            from .smb_dashboard import Portable
            self.portable = Portable(self)
        self.ledger=folder/"resources.json"
        self.resources=load(self.ledger) if self.ledger.exists() else {}
        self.state=folder/"progress.json"

    def mailbox(self):
        return kubectl("-n",self.namespace,"get","configmap",queue.NAME,"-o","json")

    def send(self, previous, desired):
        for _ in range(6):
            cm=self.mailbox()
            if self.state.exists():
                require(load(self.state)["mailbox"]==cm["metadata"]["uid"],"Queue identity changed")
            entries={k:json.loads(v) for k,v in (cm.get("data") or {}).items()}
            if entries.get(self.key)==desired:
                return
            require(entries.get(self.key)==previous,"Queue changed. Inspect the registered approval.")
            if previous is None:
                ids={desired["sourceUid"],desired["destinationUid"]}
                require(not any((row["namespace"],row["runId"])==(desired["namespace"],desired["runId"])
                                or (row["status"]!="Released" and ids.intersection([row["sourceUid"],row["destinationUid"]]))
                                for row in entries.values()),"This run or claim already has an approval")
            patch=dict(metadata={k:cm["metadata"][k] for k in ("uid","resourceVersion")},
                       data={self.key:json.dumps(desired)})
            try:
                kubectl("-n",self.namespace,"patch","configmap",queue.NAME,"--type=merge","--patch-file=/dev/stdin",
                        "-o","json",body=patch)
                return
            except subprocess.CalledProcessError:
                time.sleep(1)
        raise RuntimeError("Could not publish the private executor state")

    def register(self):
        require(not self.state.exists(),"A private state directory can only belong to one approval")
        verify_selection(self.binding)
        meta=kubectl_read("/api/v1/namespaces/"+self.ops)["metadata"]
        require(not meta.get("deletionTimestamp"),"Executor namespace terminating")
        require(self.p.get("exclusive") is True and self.namespace not in (self.ops,self.binding["namespace"]),
                "Confirm exclusive access and select three distinct namespaces")
        if self.portable:
            self.portable.register()
        status=queue.stamp(self.identity,"Ready")
        cm=self.mailbox()
        state=dict(key=self.key,mailbox=cm["metadata"]["uid"],opsUid=meta["uid"],row=status)
        save(self.state,dict(state,registering=True))
        self.send(None,status)
        save(self.state,state)

    def deployment(self):
        return kubectl_read("/apis/apps/v1/namespaces/"+self.binding["namespace"]+"/deployments/"+self.p["deployment"])

    def recover(self):
        """Operator-only reconciliation. Never repeat a partial copy or a binding mutation."""
        record=load(self.state)
        require(record["key"]==self.key,"The approved private settings changed")
        row=record["row"]
        if record.get("publish"):
            self.send(record["publish"],row)
            record.pop("publish")
            save(self.state,record)
        if row["status"]=="Ready":
            current=self.mailbox().get("data",{}).get(self.key)
            if current is None and row["step"]=="stage" and not self.resources:
                verify_selection(self.binding)
                self.send(None,row)
                return
        require(row["status"] in ("Blocked","Working"),"No interrupted executor operation")
        meta=kubectl_read("/api/v1/namespaces/"+self.ops)["metadata"]
        require(not meta.get("deletionTimestamp") and meta["uid"]==record["opsUid"],"Executor namespace changed")
        if not self.portable and row["step"]=="stage" and not self.resources and not (self.folder/"stage.json").exists():
            verify_selection(self.binding)
            new=queue.stamp(row,"Ready")
        else:
            require(row["step"]=="switch","Inspect the interrupted worker and retained volumes before further writes")
            stage=load(self.folder/"stage.json")
            uid=self.audit(stage,"ready-to-reopen")
            save(self.folder/"switch.json",dict(stage=receipt_digest(stage),uid=uid))
            new=queue.stamp(dict(row,step="release"),"Ready")
        self.send(row,new)
        save(self.state,dict(record,row=new))

    def once(self):
        record=load(self.state)
        require(record["key"]==self.key,"The approved private settings changed")
        prior=record["row"]
        if record.pop("registering",False):
            self.send(None,prior)
            save(self.state,record)
        if record.get("publish"):
            self.send(record["publish"],prior)
            record.pop("publish")
            save(self.state,record)
        if self.portable and prior["status"]=="Working":
            blocked=queue.stamp(dict(prior,issue="interrupted"),"Blocked")
            save(self.state,dict(record,row=blocked,publish=prior))
            self.send(prior,blocked)
            save(self.state,dict(record,row=blocked))
            return False
        if prior["status"] in ("Released","Blocked"):
            return False
        cm=self.mailbox()
        require(cm["metadata"]["uid"]==record["mailbox"],"Queue was replaced")
        managed = (cm["metadata"].get("annotations") or {}).get(handoff_slots.ENABLED) == "v1"
        self.pool_queue = record["mailbox"] if self.portable and managed else None
        current=json.loads(cm["data"][self.key])
        if current==prior and current["status"]=="Ready":
            return True
        require((prior["status"]=="Queued" and prior==current)
                or prior["status"]=="Ready" and current==queue.request(prior,current["step"],current.get("notBefore"),
                                                           group=current.get("group")),
                "Unexpected executor state. Inspect the local journal before recovering.")
        step=current["step"]
        if current.get("notBefore") and step != "seed":
            from .schedule import start_window
            window = start_window(current["notBefore"], time.time())
            if window == "waiting":
                return True
            if window == "missed":
                ready = queue.stamp(dict(current, issue="expired"), "Ready")
                ready.pop("notBefore")
                save(self.state,dict(record,row=ready,publish=current))
                self.send(current,ready)
                save(self.state,dict(record,row=ready))
                return True
        working=queue.stamp(current,"Working")
        if self.portable:
            working["issue"] = ""
        save(self.state,dict(record,row=working,publish=current))
        self.send(current,working)
        save(self.state,dict(record,row=working))
        self.deadline = current.get("notBefore")
        try:
            meta=kubectl_read("/api/v1/namespaces/"+self.ops)["metadata"]
            require(not meta.get("deletionTimestamp") and meta["uid"]==record["opsUid"],"Executor namespace changed")
            if "group" in working:
                from .smb_group import Group
                self.portable.issue = "group"
                self.group = Group(self, cm, working)
            print(step,flush=True)
            self.execute(step)
        except Exception:
            blocked=queue.stamp(working,"Blocked")
            if self.portable:
                blocked["issue"] = self.portable.issue
            save(self.state,dict(record,row=blocked,publish=working))
            self.send(working,blocked)
            raise
        done=step=="release"
        result=queue.stamp(working,"Released" if done else "Ready")
        if self.portable and step in ("stage","seed","final"):
            result["summary"] = self.portable.summary
        if step=="seed":
            result["step"]="final"
            if result.get("notBefore"):
                result["status"]="Queued"
        elif not done:
            result.pop("notBefore",None)
            result["step"]="switch" if step=="final" else queue.STEPS[queue.STEPS.index(step)+1]
        save(self.state,dict(record,row=result,publish=working))
        self.send(working,result)
        save(self.state,dict(record,row=result))
        return not done

    def create(self,obj):
        meta=obj["metadata"]
        name,ns=meta["name"],meta.get("namespace","")
        key="/".join([obj["kind"],ns,name])
        require(key not in self.resources,"Refusing a repeated resource in a handoff")
        result=kubectl("create","-f","-","-o","json",body=obj)
        self.resources[key]=result["metadata"]["uid"]
        save(self.ledger,self.resources)
        return key

    def read(self,key):
        kind,ns,name=key.split("/")
        obj=kubectl("-n",ns,"get",kind,name,"-o","json")
        require(obj["metadata"]["uid"]==self.resources[key] and not obj["metadata"].get("deletionTimestamp"),
                "Executor object identity changed")
        return obj

    def drop(self,key):
        kind,ns,name=key.split("/")
        paths={"Service":f"/api/v1/namespaces/{ns}/services",
               "Pod":f"/api/v1/namespaces/{ns}/pods","Secret":f"/api/v1/namespaces/{ns}/secrets",
               "ValidatingAdmissionPolicy":"/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies",
               "ValidatingAdmissionPolicyBinding":"/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicybindings"}
        path=paths[kind]+"/"+name
        kubectl("delete","--raw",path,"-f","-",body=dict(apiVersion="v1",kind="DeleteOptions",
                preconditions=dict(uid=self.resources[key]),**(dict(gracePeriodSeconds=1) if kind=="Pod" else {})))
        if kind=="Pod":
            subprocess.run(["kubectl","-n",ns,"wait","--for=delete","pod/"+name,"--timeout=120s"],check=True)

    def complete(self,key):
        kind,ns,name=key.split("/")
        deadline=time.monotonic()+86400
        while time.monotonic()<deadline:
            status=self.read(key).get("status") or {}
            if status.get("phase")=="Succeeded" or status.get("succeeded")==1:
                break
            require(status.get("phase")!="Failed" and not any(
                c["type"]=="Failed" and c["status"]=="True" for c in status.get("conditions",[])),
                "Private worker stopped. Check "+key)
            time.sleep(2)
        else:
            raise TimeoutError(key)
        result=kubectl("-n",ns,"logs",kind.lower()+"/"+name)
        self.read(key)
        return result

    def bundle(self, objects):
        jobs=[]
        for obj in objects:
            key=self.create(obj)
            if obj["kind"]=="Job":
                jobs.append(key)
        if jobs:
            require(len(jobs)==1,"Expected one phase job")
            return self.complete(jobs[0])
        return None

    def stream(self):
        from . import remote_block_setup as peers
        from .handoff_guard import verify_guard
        b=self.binding
        args=dict(self.p["peer"],image=self.p["image"])
        def render(part):
            return peers.render(b,part,**args)
        _,prefix=peers.names(b)
        keys=[]
        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            folder=Path(tmp)/"keys"
            peers.issue(b,folder)
            for role in ("source","sink"):
                data={file:base64.b64encode((folder/role/file).read_bytes()).decode()
                      for file in ("tls.key","tls.crt","ca.crt")}
                keys.append(self.create(dict(apiVersion="v1",kind="Secret",immutable=True,data=data,
                                            metadata=dict(name=prefix+"-"+role,namespace=b["namespace"]))))
        docs=render("prepare")
        self.bundle(docs)
        for attempt in range(30):
            try:
                verify_guard(kubectl_read,docs[:2])
                break
            except ValueError:
                if attempt==29:
                    raise
                time.sleep(1)
        server=self.create(render("serve")[0])
        for _ in range(180):
            status=self.read(server).get("status",{})
            require(status.get("phase")!="Failed","Source worker failed")
            if any(c["type"]=="Ready" and c["status"]=="True" for c in status.get("conditions",[])):
                break
            time.sleep(1)
        else:
            raise TimeoutError("Source worker did not start")
        time.sleep(3)
        pods=[server]
        for part in ("copy","verify"):
            pods.append(self.create(render(part)[0]))
            result=self.complete(pods[-1])
            require(result["matched"] is True and result["generation"]==receipt_digest(b)
                    and result["mode"]==part,"Peer proof mismatch")
            save(self.folder/(part+".json"),result)
        stage=split_block_setup.plan(b,load(self.folder/"verify.json"),namespace=self.ops,account=self.p["account"],
                image=self.p["image"],exclusive=True,**{k:args[k] for k in ("uid","gid","device_gid")})
        for key in pods+keys:
            self.drop(key)
        return stage

    def stage(self):
        b,p=self.binding,self.p
        verify_selection(b)
        if self.smb:
            from . import smb_workload
            obj=self.deployment()
            shape=dict(obj["spec"])
            ledger=self.folder/"workload.json"
            if ledger.exists():
                shape["replicas"]=load(ledger)["replicas"]
            approved = load(self.folder/"approved-deployment.json")
            require(dict(uid=obj["metadata"]["uid"],shape=receipt_digest(shape))==approved,
                    "The SMB application changed after registration")
            if self.portable and getattr(self, "deadline", None):
                from .schedule import start_window
                self.portable.issue = "expired"
                require(start_window(self.deadline, time.time()) == "due", "Missed the approved stop window")
                self.portable.issue = "workload"
            if self.group:
                self.portable.check_consumers(obj["metadata"]["uid"])
            if self.portable and p.get("kubernetesOnly"):
                self.portable.protect(seed=False)
                self.wait_peers("protected")
                if getattr(self, "deadline", None):
                    require(start_window(self.deadline, time.time()) == "due", "Missed the approved stop window")
                self.portable.issue = "workload"
            smb_workload.reconcile("stop",b,self.folder,p["deployment"],approved=approved)
        drain(b)
        if self.remote:
            return self.stream()
        if self.portable:
            self.wait_peers("drained")
            return self.portable.copy()
        raise ValueError("Unsupported handoff type")

    def manifests(self,stage,part):
        if self.remote:
            return split_block_setup.render(stage,part)
        from .nfs4_executor import render
        p=self.p
        return render(stage,namespace=self.ops,account=p["account"],secret=p["secret"],image=p["image"],
                      node=None,uid=p.get("uid",65532),gid=p.get("gid",65532),part=part)

    def audit(self, stage, phase):
        b=self.binding
        path=f"/api/v1/namespaces/{self.ops}/configmaps/"+journal_config_name(b["namespace"],b["runId"])
        record=kubectl_read(path)
        j=json.loads(record["data"]["journal"])
        require(j["nativeStage"]==receipt_digest(stage) and j["phase"]==phase and j["reopenAuthorized"] is True
                and j["restartAudit"]["ok"] is True,"Missing successful handoff audit")
        if self.portable and phase=="ready-to-reopen":
            require(bool(j.get("guardUids")), "Missing handoff guard identities")
            from .smb_kubernetes import check_hold
            require(check_hold(self, kubectl_read) == j["guardUids"] == stage["guardUids"], "SMB holds changed")
        claim=kubectl_read("/api/v1/namespaces/"+b["namespace"]+"/persistentvolumeclaims/"+b["source"]["claim"])
        pin=b["destination"]
        pv=kubectl_read("/api/v1/persistentvolumes/"+pin["pv"])
        require(claim["metadata"]["uid"]==j["restartAudit"]["rebuiltUid"]==pv["spec"]["claimRef"]["uid"]
                and pv["metadata"]["uid"]==pin["pvUid"] and claim["spec"]["volumeName"]==pin["pv"]
                and all(x["status"]["phase"]=="Bound" and not x["metadata"].get("deletionTimestamp") for x in (claim,pv)),
                "The rebound destination changed")
        return record["metadata"]["uid"]

    def wait_peers(self, point):
        if self.group:
            previous, self.portable.issue = self.portable.issue, "group"
            self.group.wait(point)
            self.portable.issue = previous

    def execute(self, step):
        stage_file=self.folder/"stage.json"
        if self.portable:
            self.portable.preflight(step)
            self.wait_peers("checked")
        if step=="seed" and self.portable:
            self.portable.seed()
            return
        if step=="stage" or step=="final" and self.portable:
            save(stage_file,self.stage())
            return
        stage=load(stage_file)
        if self.portable:
            from .smb_kubernetes import CONTRACT as KUBERNETES_SMB
            require((stage.get("contract") == KUBERNETES_SMB) == self.p.get("kubernetesOnly", False),
                    "SMB stage protection changed")
        if step=="switch":
            verify_selection(self.binding)
            drain(self.binding)
            self.wait_peers("switchable")
            with handoff_slots.admission(self, "switch"):
                self.bundle(self.manifests(stage,"prepare"))
                result=self.bundle(self.manifests(stage,"rebind"))
                require(result["phase"]=="ready-to-reopen","Incomplete switch")
                save(self.folder/"switch.json",dict(stage=receipt_digest(stage),uid=self.audit(stage,"ready-to-reopen")))
            return
        require(step=="release" and load(self.folder/"switch.json")==dict(
            stage=receipt_digest(stage),uid=self.audit(stage,"ready-to-reopen")),"Switch audit changed")
        if self.portable:
            self.wait_peers("audited")
            self.portable.open_destination(stage)
        result=self.bundle(self.manifests(stage,"finish"))
        require(result["phase"]=="complete","Release incomplete")
        self.audit(stage,"complete")
        if self.remote:
            from .remote_block_setup import names
            _,prefix=names(self.binding)
            for kind in ("ValidatingAdmissionPolicyBinding","ValidatingAdmissionPolicy"):
                self.drop(kind+"//"+prefix)
        if self.smb:
            from .smb_workload import reconcile
            if self.portable:
                self.wait_peers("released")
                self.portable.issue = "restart"
            reconcile("start",self.binding,self.folder,self.p["deployment"],stage=stage,ops=self.ops)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["register","serve","once","recover"])
    parser.add_argument("profile",type=Path)
    parser.add_argument("state",type=Path)
    args=parser.parse_args()
    os.umask(0o077)
    with exclusive(args.state):
        runner=Runner(load(args.profile),args.state)
        if args.action=="register":
            runner.register()
            print(runner.key)
        elif args.action=="recover":
            runner.recover()
        elif args.action=="once":
            runner.once()
        else:
            while runner.once():
                time.sleep(3)


if __name__=="__main__":
    main()
