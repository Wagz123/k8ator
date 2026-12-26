"""Read-only reconciliation of journal identities, live reservations and leftover run storage."""
import json
from . import journal_codec
import re

from . import clone_seed, group_cutover as group
from .cutover_api import k8s_subdomain

PAGE = 12


def check(obj, uid):
    if obj is None:
        return "missing"
    if obj.get("code") or not obj.get("metadata",{}).get("uid"):
        return "unreadable"
    if not uid or uid != obj["metadata"]["uid"]:
        return "replaced"
    if obj["metadata"].get("deletionTimestamp"):
        return "terminating"
    return "present"


def reference(pv, namespace, name, uid):
    ref = ((pv or {}).get("spec") or {}).get("claimRef") or {}
    return bool(uid and (ref.get("namespace"), ref.get("name"), ref.get("uid")) == (namespace,name,uid))


def pair(read, namespace, m):
    src, stage = m["sourceClaim"], m["destinationClaim"]
    old, new = m.get("sourcePv"), m.get("destinationPv")
    row = dict(claim=src, staging=stage, oldPv=old, targetPv=new, step=m.get("step","pending"))
    if not all(m.get(k) for k in ("sourceUid","sourcePvUid","destinationUid","destinationPvUid")) or not old or not new:
        return dict(row,state="unrecorded",action="Check provisioning and the saved plan before continuing.")
    a,b = read("persistentvolumeclaims",src),read("persistentvolumeclaims",stage)
    x,y = read("persistentvolumes",old),read("persistentvolumes",new)
    live_a = check(a,m["sourceUid"])
    live_b = check(b,m["destinationUid"])
    same_x, same_y = check(x,m["sourcePvUid"]),check(y,m["destinationPvUid"])
    row.update(stagingStatus=live_b,oldStatus=same_x,targetStatus=same_y)
    if same_x!="present" or same_y!="present" or live_b not in ("missing","present","terminating"):
        return dict(row,state="inspect",action="Storage is missing, replaced or unreadable. Keep writers stopped and inspect identities.")
    old_retained = x["spec"].get("persistentVolumeReclaimPolicy")=="Retain"
    target_retained = y["spec"].get("persistentVolumeReclaimPolicy")=="Retain"
    row.update(oldRetained=old_retained,targetRetained=target_retained)
    original_ref = reference(x,namespace,src,m["sourceUid"])
    stage_ref = reference(y,namespace,stage,m["destinationUid"])
    def bound(claim, pv):
        return (claim and claim["spec"].get("volumeName")==pv and claim.get("status",{}).get("phase")=="Bound")
    if (original_ref and stage_ref and live_a==live_b=="present" and bound(a,old) and bound(b,new)):
        return dict(row,state="original",action="Both original bindings are intact. Keep the staging claim for verification or recovery.")
    if original_ref and old_retained and target_retained:
        if check(a,m.get("rebuiltUid"))=="present" and a["spec"].get("volumeName")==new:
            if reference(y,namespace,src,m["rebuiltUid"]) and live_b=="missing" and bound(a,new):
                return dict(row,state="switched",currentUid=m["rebuiltUid"],currentPvUid=m["destinationPvUid"],
                            originalClass=x["spec"].get("storageClassName",""),action="The app uses its original claim name on the new disk. No staging claim needs deletion. Keep the old disk until you verify the app and review your retention policy.")
            if stage_ref:
                return dict(row,state="binding",action="Replacement exists. Resume the saved run to finish reserving the destination.")
        if stage_ref and live_a in ("missing","terminating") and live_b=="present":
            return dict(row,state="released",action="Source name released. Resume the saved run to reconstruct it. Do not create a new PVC.")
    return dict(row,state="inspect",action="Live reservations differ from the journal. Keep both volumes and inspect before further changes.")


# This view can race the executor and the Kubernetes binder. Report disagreements for
# review without inferring that a temporarily unreferenced volume is disposable.
def review(kube, token, body):
    ns, rid = body["namespace"], body["runId"]
    offset = body.get("offset",0)
    if (not k8s_subdomain(ns) or not re.fullmatch("[a-z0-9][-a-z0-9.]{0,39}",rid)
            or type(offset) is not int or offset<0):
        raise ValueError("Choose a namespace and run")
    base = "/api/v1/namespaces/"+ns+"/"
    def read(resource, name):
        if not k8s_subdomain(name):
            raise ValueError("Invalid journal identity")
        if resource=="volumegroupsnapshots":
            path=f"/apis/groupsnapshot.storage.k8s.io/v1/namespaces/{ns}/volumegroupsnapshots/{name}"
        elif resource=="volumesnapshots":
            path=f"/apis/snapshot.storage.k8s.io/v1/namespaces/{ns}/volumesnapshots/{name}"
        else:
            path=("/api/v1/" if resource=="persistentvolumes" else base)+resource+"/"+name
        value=kube("GET",path,None,token)
        return None if value.get("code")==404 else value
    cm=read("configmaps",group.journal_config_name(ns,rid))
    if not cm or cm.get("code"):
        raise ValueError("The named migration journal is unavailable")
    j=journal_codec.decode(cm["data"]["journal"])
    if j.get("namespace")!=ns or j.get("runId")!=rid or j.get("contract")!=group.CONTRACT:
        raise ValueError("The saved migration identity differs")
    members=j["members"]
    if not members or offset>=len(members):
        raise ValueError("No recorded members on this page")
    page=sorted(members)[offset:offset+PAGE]
    pairs=[pair(read,ns,members[k]) for k in page]
    extras=[]
    def extra(kind,name,record):
        status=check(read("persistentvolumeclaims",name),record.get("uid"))
        resource = dict(kind=kind,name=name,state=status)
        if kind == "Online clone" and status == "missing" and record.get("uid") and record.get("deleted") is True:
            resource["cleanupConfirmed"] = True
        extras.append(resource)
    if j.get("groupSnapshot"):
        ref = j["groupSnapshot"]
        point = read("volumegroupsnapshots", ref["name"])
        status = check(point, ref.get("uid"))
        if status == "present":
            status = "ready" if (point.get("status") or {}).get("readyToUse") is True else "not ready"
        extras.append(dict(kind="Group recovery snapshot", name=ref["name"], state=status))
    if j.get("stateClaimIdentity"):
        record=j["stateClaimIdentity"]
        extra("Run state",record["name"],record)
    for name in page:
        seed=(j.get("onlineSeeds") or {}).get(name)
        if seed:
            extra("Online clone",clone_seed.name_for(j,name),seed)
            if seed.get("snapshot") and not seed.get("deleted"):
                status=check(read("volumesnapshots",seed["snapshot"]),seed.get("snapshotUid"))
                extras.append(dict(kind="Active snapshot",name=seed["snapshot"],state=status))
    for key,record in (j.get("snapshotCleanup") or {}).items():
        if record["claim"] in page:
            status=check(read("volumesnapshots",key),record.get("uid"))
            extras.append(dict(kind="CSI snapshot",name=key,state=status))
    partial = any(m.get("step") in ("source-released","rebuilt-created","destination-released","rebound")
                  or m.get("intent") in ("delete-source","create-rebuilt","delete-destination","reserve-destination")
                  for m in members.values()) and j.get("phase")!="complete"
    blocked = any(m.get("progress",{}).get("writeAttempted") for m in members.values())
    after=read("configmaps",group.journal_config_name(ns,rid))
    if not after or after.get("metadata",{}).get("resourceVersion")!=cm["metadata"]["resourceVersion"]:
        raise ValueError("This run advanced while checking storage. Refresh the review.")
    return dict(rows=pairs,resources=extras,total=len(members),offset=offset,
                journalUid=cm["metadata"].get("uid"), version=cm["metadata"].get("resourceVersion"),
                partial=partial,blocked=blocked,completed=j.get("phase")=="complete",
                observedGeneration=j.get("generation"),hasMore=offset+PAGE<len(members))


def untracked(api, namespace, records):
    """Return only names of marked storage missing a journal reference. Never imply deletion is safe."""
    claims=set()
    for cm in records:
        for field in ("plan.json","journal"):
            raw=cm.get("data",{}).get(field)
            if not raw:
                continue
            try:
                j=(journal_codec.decode if field == "journal" else json.loads)(raw)
                if j.get("namespace")!=namespace:
                    continue
                members=j["members"]
                for m in (members.values() if isinstance(members,dict) else members):
                    claims.update([m.get("sourceClaim"),m.get("destinationClaim")])
                claims.add(j.get("stateClaim"))
                claims.add((j.get("stateClaimIdentity") or {}).get("name"))
                claims.update(clone_seed.name_for(j,k) for k in (j.get("onlineSeeds") or {}))
            except (ValueError,KeyError,TypeError,AttributeError):
                continue
    result=[]
    cursor=""
    from urllib.parse import quote
    while True:
        path="/api/v1/namespaces/"+namespace+"/persistentvolumeclaims?limit=200"
        page=api.get(path+("&continue="+quote(cursor,safe="") if cursor else ""))
        for pvc in page["items"]:
            meta=pvc["metadata"]
            ann=meta.get("annotations",{})
            kind=("Run state" if "k8ator.example/state-token" in ann else "Online clone" if clone_seed.TOKEN in ann
                  else "Manual reservation" if group.RESERVATION_MARK in ann else
                  "Staging claim" if group.STAGING_MARK in ann or "k8ator.example/staging-source" in ann else "")
            if kind and meta["name"] not in claims:
                result.append(dict(namespace=namespace,name=meta["name"],kind=kind))
        cursor=page.get("metadata",{}).get("continue")
        if not cursor:
            return result
