"""Manage a disposable snapshot before each online pass, using the existing read-only identity checks."""
from . import snapshot_seed as seed
from .block_cutover import ApiStatusError, delete_options, q
from .clone_seed import TOKEN, require, persist
from .cutover_api import CutoverAdmissionError


SLOTS=4


def name(plan, member, slot=0):
    return seed.hashed_name("k8ator-ss",plan["runId"],plan["namespace"],plan["runId"],
                            member.get("sourceUid") or member["expected"]["source"]["claimUid"],plan["snapshotClass"],*([str(slot)] if slot else []))


def collection(engine):
    return seed.BASE+"/namespaces/"+q(engine.namespace)+"/volumesnapshots"


def fetch(engine, resource):
    try:
        return engine.api.get(collection(engine)+"/"+q(resource))
    except ApiStatusError as err:
        if err.http_code!=404:
            raise
        return None


def inspect(engine, member, record, action):
    p=engine.plan
    def read(method,path,body,token):
        require(method=="GET" and body is None,"Unexpected snapshot evidence operation")
        return engine.api.get(path)
    request=dict(namespace=engine.namespace,runId=p["runId"],sourceClaim=member["sourceClaim"],
                 sourceUid=member["sourceUid"],snapshotClass=p["snapshotClass"],action=action)
    if action=="restore":
        request.update(snapshotUid=record["snapshotUid"])
    try:
        target=name(p,member,record.get("slot",0))
        result=seed.plan_with_reader(read,None,request,pinned_name=target)
    except CutoverAdmissionError as err:
        if err.code=="snapshot-not-ready" and not record.get("snapshotContentUid"):
            return None
        require(False,str(err))
    require(result["driver"]==p["cloneDriver"] and result["sourcePvUid"]==member["sourcePvUid"]
            and result["snapshot"]==target,"Snapshot source or driver changed")
    meta=result["manifest"]["metadata"]
    require(meta["annotations"][seed.PREFIX+"snapshot-class-uid"]==p["snapshotClassUid"],
            "Snapshot class identity changed")
    meta["annotations"][TOKEN]=record["token"]
    return result


def owned(obj,expected,record):
    meta=obj["metadata"]
    require(not meta.get("ownerReferences") and meta.get("uid")
            and (not record.get("snapshotUid") or record["snapshotUid"]==meta["uid"])
            and meta["namespace"]==expected["metadata"]["namespace"]
            and meta["name"]==expected["metadata"]["name"] and seed._annotations_match(meta,expected["metadata"]["annotations"])
            and obj["spec"]==expected["spec"],"Unexpected snapshot identity or origin. Keep it for review.")


def prepare(engine, member, record):
    source=member["sourceClaim"]
    if "slot" not in record and not record.get("snapshotUid"):
        retained=engine.journal.setdefault("snapshotCleanup",{})
        for slot in range(SLOTS):
            candidate=name(engine.plan,member,slot)
            snap=fetch(engine,candidate)
            if not snap:
                retained.pop(candidate,None)
                record=dict(record,slot=slot)
                persist(engine,source,record)
                break
            require(candidate in retained and retained[candidate]["uid"]==snap["metadata"]["uid"]
                    and snap["metadata"].get("deletionTimestamp"),"A foreign snapshot occupies the reserved name")
        else:
            require(False,"Four prior snapshots still have pending deletes. Check the CSI driver and retention policy.")
    wanted=inspect(engine,member,record,"snapshot")["manifest"]
    resource=wanted["metadata"]["name"]
    cls=engine.api.get(seed.BASE+"/volumesnapshotclasses/"+q(engine.plan["snapshotClass"]))
    require(cls["metadata"]["uid"]==engine.plan["snapshotClassUid"] and cls["deletionPolicy"]=="Delete",
            "A dedicated snapshot class with Delete retention is required")
    snap=fetch(engine,resource)
    if not snap:
        require(not record.get("snapshotUid"),"Snapshot disappeared during copy")
        engine.assert_writer()
        snap=engine.api.create(collection(engine),wanted)
    owned(snap,wanted,record)
    require(not snap["metadata"].get("deletionTimestamp"),"The snapshot is terminating")
    if not record.get("snapshotUid"):
        record=dict(record,snapshotUid=snap["metadata"]["uid"],snapshot=resource)
        persist(engine,source,record)
    deadline=engine.now()+240
    while True:
        snap=fetch(engine,resource)
        require(snap and not snap["metadata"].get("deletionTimestamp") and not snap.get("status",{}).get("error"),
                "The snapshot disappeared, failed or is terminating")
        owned(snap,wanted,record)
        if snap.get("status",{}).get("readyToUse"):
            proof=inspect(engine,member,record,"restore")
            if proof:
                break
        require(engine.now()<deadline,"Snapshot is not ready. Inspect controller events.")
        engine.sleep(2)
        engine.assert_writer()
    require(not record.get("snapshotContentUid") or record["snapshotContentUid"]==proof["snapshotContentUid"],
            "Snapshot content identity changed")
    record=dict(record,snapshotContentUid=proof["snapshotContentUid"])
    persist(engine,source,record)
    return record


def origin(engine,member,record):
    proof=inspect(engine,member,record,"restore")
    require(proof and proof["snapshotContentUid"]==record.get("snapshotContentUid"),"Snapshot changed after restore")
    return proof["manifest"]["spec"]["dataSource"]


# The snapshot name is deterministic and can be reused. Match the recorded snapshot and
# content before cleaning up a temporary seed.
def release(engine,member,record):
    wanted=inspect(engine,member,record,"snapshot")["manifest"]
    resource=wanted["metadata"]["name"]
    require(record.get("snapshot")==resource and record.get("snapshotUid") and record.get("snapshotContentUid"),
            "Snapshot identity incomplete")
    snap=fetch(engine,resource)
    if snap and not snap["metadata"].get("deletionTimestamp"):
        owned(snap,wanted,record)
        origin(engine,member,record)
        engine.assert_writer()
        engine.api.delete(collection(engine)+"/"+resource,delete_options(record["snapshotUid"],snap["metadata"]["resourceVersion"]))
    # A driver can retain a deleted clone and hold the parent snapshot for days.
    # Require an acknowledged deletion and record it. Never clear driver finalizers.
    snap=fetch(engine,resource)
    if snap:
        owned(snap,wanted,record)
        require(snap["metadata"].get("deletionTimestamp"),"Snapshot deletion was not acknowledged")
        engine.journal.setdefault("snapshotCleanup",{})[resource]=dict(uid=record["snapshotUid"],
                                                        claim=member["sourceClaim"],contentUid=record["snapshotContentUid"])
