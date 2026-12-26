"""Use a fresh, disposable CSI clone or snapshot restore per online pass. Never use it at cutover."""
import hashlib
import uuid

from .block_cutover import CutoverError, _meta, delete_options, hashed_name, parse_quantity, q

TOKEN = "k8ator.example/online-seed"


def require(value, reason):
    if not value:
        raise CutoverError([reason])


def name_for(plan, source):
    return hashed_name("k8ator-seed", plan["runId"], plan["namespace"], plan["runId"], source)


def active(plan, member):
    return plan.get("cloneSeed") is True and member.get("copyPass") in ("initial", "warm")


def source_profile(claim, pv, driver):
    spec = claim["spec"]
    volume = pv["spec"]
    csi = volume.get("csi") or {}
    sc = spec.get("storageClassName")
    require(driver and sc and sc == volume.get("storageClassName")
            and spec.get("volumeName") == _meta(pv)["name"]
            and spec.get("accessModes") in (["ReadWriteOnce"], ["ReadWriteOncePod"])
            and (spec["accessModes"] != ["ReadWriteOncePod"] or volume.get("accessModes") == spec["accessModes"])
            and spec.get("volumeMode", "Filesystem") == "Filesystem"
            and volume.get("volumeMode", "Filesystem") == "Filesystem"
            and csi.get("driver") == driver and csi.get("fsType") in ("ext4","xfs")
            and isinstance(csi.get("volumeHandle"), str) and csi["volumeHandle"].strip()
            and _meta(pv).get("name") and _meta(pv).get("uid")
            and (volume.get("claimRef") or {}).get("namespace") == _meta(claim).get("namespace")
            and (volume.get("claimRef") or {}).get("name") == _meta(claim).get("name")
            and (_meta(pv).get("annotations") or {}).get("pv.kubernetes.io/provisioned-by") == driver
            and (volume.get("claimRef") or {}).get("uid") == _meta(claim)["uid"],
            "Online clones require dynamically provisioned RWO or RWOP ext4 or XFS sources from the approved CSI driver")
    return sc


def reference(source):
    return {"kind": "PersistentVolumeClaim", "name": source}


def desired(engine, member, record):
    source = member["sourceClaim"]
    claim = engine.pvc(source)
    pv = engine.pv(member["sourcePv"])
    require(claim and pv and _meta(claim)["uid"] == member["sourceUid"]
            and _meta(pv)["uid"] == member["sourcePvUid"] and not _meta(claim).get("deletionTimestamp"),
            "Original volume changed before online cloning")
    sc = source_profile(claim, pv, engine.plan.get("cloneDriver"))
    ref = reference(source)
    if engine.plan.get("snapshotClass"):
        from .online_snapshot import origin
        ref=origin(engine,member,record)
    return request(engine.namespace, name_for(engine.plan, source), record["token"], sc, claim, pv, ref)


def request(namespace, name, token, sc, claim, pv, ref):
    size = pv["spec"]["capacity"]["storage"]
    return {"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": name, "namespace": namespace,
                         "annotations": {TOKEN: token}},
            "spec": {"storageClassName": sc, "volumeMode": "Filesystem", "accessModes": list(claim["spec"]["accessModes"]),
                     "resources": {"requests": {"storage": size}}, "dataSource": ref}}


def identity(claim, expected, record):
    meta = _meta(claim)
    spec = claim.get("spec", {})
    want = expected["spec"]
    ref = want["dataSource"]
    require(meta.get("uid") and meta.get("name") == expected["metadata"]["name"]
            and meta.get("namespace") == expected["metadata"]["namespace"]
            and (meta.get("annotations") or {}).get(TOKEN) == record["token"]
            and (not record.get("uid") or meta["uid"] == record["uid"])
            and not meta.get("ownerReferences") and not spec.get("selector")
            and all(spec.get(k) == want[k] for k in ("storageClassName", "volumeMode", "accessModes"))
            and all({k: v for k, v in (spec.get(field) or {}).items() if v is not None} == ref
                    for field in ("dataSource", "dataSourceRef"))
            and parse_quantity(spec["resources"]["requests"]["storage"]) ==
                parse_quantity(want["resources"]["requests"]["storage"]),
            "Online clone identity or origin changed. Leave the claim in place for inspection.")


# A Bound condition alone cannot distinguish a fresh clone from a recycled claim name. Tie
# the restore to its request and rule out reuse of a protected volume.
def verify_binding(claim, expected, record, get_pv, driver, protected):
    """The first protected PV is the source. Every original volume must be distinct."""
    identity(claim, expected, record)
    uid = _meta(claim)["uid"]
    volume = claim["spec"].get("volumeName")
    require(not _meta(claim).get("deletionTimestamp") and claim["status"]["phase"] == "Bound"
            and uid and record.get("uid") == uid and volume
            and (not record.get("pv") or record["pv"] == volume)
            and volume not in protected,
            "Online clone does not have a distinct binding")
    pv = get_pv(volume)
    require(pv and pv["status"]["phase"] == "Bound" and not _meta(pv).get("deletionTimestamp")
            and _meta(pv).get("uid") and (not record.get("pvUid") or _meta(pv)["uid"] == record["pvUid"])
            and pv["spec"].get("persistentVolumeReclaimPolicy") == "Delete"
            and pv["spec"]["claimRef"].get("namespace") == expected["metadata"]["namespace"]
            and pv["spec"]["claimRef"].get("name") == _meta(claim)["name"]
            and parse_quantity(pv["spec"]["capacity"]["storage"]) >=
                parse_quantity(expected["spec"]["resources"]["requests"]["storage"]),
            "Online clone PV identity, capacity, reclaim policy or binding changed")
    source_profile(claim, pv, driver)
    handle = pv["spec"]["csi"]["volumeHandle"]
    original = next(iter(protected.values()))
    source_csi = ((original or {}).get("spec") or {}).get("csi") or {}
    require(source_csi.get("driver") == driver and source_csi.get("fsType") == pv["spec"]["csi"]["fsType"],
            "Clone filesystem or driver differs from original")
    for other_pv in protected.values():
        other = other_pv["spec"].get("csi") or {}
        require(other.get("driver") != driver or other.get("volumeHandle") != handle,
                "Clone aliases an application volume")
    digest = hashlib.sha256(handle.encode()).hexdigest()
    require(not record.get("handleDigest") or record.get("handleDigest")==digest,"Seed volume handle changed")
    return {"uid": uid, "pvUid": _meta(pv)["uid"], "pv": volume, "handleDigest": digest}


def verify(engine, member, claim, expected, record):
    names = dict.fromkeys([member["sourcePv"]] + [m[key] for m in engine.plan["members"]
                                                  for key in ("sourcePv", "destinationPv")])
    proof = verify_binding(claim, expected, record, engine.pv, engine.plan.get("cloneDriver"),
                           {name: engine.pv(name) for name in names})
    require(all(source == member["sourceClaim"] or seed.get("deleted") or seed.get("handleDigest") != proof["handleDigest"]
                for source, seed in engine.journal.get("onlineSeeds", {}).items()), "Clone handles overlap")
    return proof


def persist(engine, source, record):
    engine.assert_writer()
    engine.journal.setdefault("onlineSeeds", {})[source] = record
    engine.journal = engine.save_journal(engine.journal)


def preflight(engine):
    """Check name collisions before changing controller state or PV policies."""
    recorded = engine.journal.get("onlineSeeds", {})
    for member in engine.plan["members"]:
        source = member["sourceClaim"]
        name = name_for(engine.plan, source)
        claim = engine.pvc(name)
        if claim is None:
            continue
        record = recorded.get(source) or {}
        require(record.get("token") and not record.get("deleted")
                and (not record.get("uid") or _meta(claim).get("uid") == record["uid"])
                and (_meta(claim).get("annotations") or {}).get(TOKEN) == record["token"],
                f"Online clone identity or origin changed. Leave {name} in place and choose another run ID.")


def prepare(engine):
    engine._require_expected()
    engine.assert_locks()
    for source in sorted(engine.journal["members"]):
        member = engine.journal["members"][source]
        if member.get("digest") and member.get("step") == "copied":
            continue
        generation = engine.journal["passGeneration"]
        record = engine.journal.get("onlineSeeds", {}).get(source)
        if not record or record["pass"] != generation:
            require(not record or record.get("deleted"), "Previous online clone is still in use")
            record = {"pass": generation, "token": uuid.uuid4().hex}
            persist(engine, source, record)
        if engine.plan.get("snapshotClass"):
            from .online_snapshot import prepare as prepare_snapshot
            record=prepare_snapshot(engine,member,record)
        body = desired(engine, member, record)
        name = body["metadata"]["name"]
        claim = engine.pvc(name)
        if claim is None:
            require(not record.get("uid"), "The recorded online clone disappeared")
            engine.assert_writer()
            claim = engine.api.create(f"/api/v1/namespaces/{q(engine.namespace)}/persistentvolumeclaims", body)
        identity(claim, body, record)
        if not record.get("uid"):
            record = dict(record, uid=_meta(claim)["uid"])
            persist(engine, source, record)
        deadline = engine.now() + 120
        while claim.get("status", {}).get("phase") != "Bound":
            require(engine.now() < deadline and not _meta(claim).get("deletionTimestamp"),
                    f"Online clone {name} did not bind. Check provisioning and quota before retrying.")
            engine.sleep(2)
            engine.assert_writer()
            claim = engine.pvc(name)
            require(claim, "Online clone disappeared before binding")
            identity(claim, body, record)
        persist(engine, source, {**record, **verify(engine, member, claim, body, record)})


def check(engine, member):
    source = member["sourceClaim"]
    record = engine.journal["onlineSeeds"][source]
    require(record.get("pvUid") and record["pass"] == engine.journal["passGeneration"] and not record.get("deleted"),
            "No active clone for this copy pass")
    expected = desired(engine, member, record)
    claim = engine.pvc(expected["metadata"]["name"])
    require(claim, "The online clone disappeared")
    verify(engine, member, claim, expected, record)


def release(engine):
    """Let CSI reclaim the group's clones concurrently before exposing finalization."""
    from .clone_cleanup import Reclaim
    from .group_cutover import helper_pod_name
    records = engine.journal.get("onlineSeeds", {})
    members = engine.journal["members"]
    require(records and records.keys() == members.keys(), "Missing online clone records. Preserve the group for review.")
    pending = {}
    for source, record in records.items():
        member = members[source]
        require(member.get("digest") and member.get("step") == "copied"
                and record.get("pass") == engine.journal["passGeneration"]
                and all(record.get(k) for k in ("uid", "pv", "pvUid", "handleDigest")),
                "Missing online receipt. Preserve the clone for recovery.")
        if not record.get("deleted"):
            pending[source] = record
    if not pending:
        return
    reclaim = Reclaim(engine.api.get, engine.now, engine.sleep)
    deadline = engine.now() + 120
    for source in pending:
        while engine.pod(helper_pod_name(engine.namespace, engine.plan["runId"], source)):
            require(engine.now() < deadline, "Online helper still holds its clone")
            engine.sleep(1)
    volumes = {record["pv"] for record in pending.values()}
    require(len(volumes) == len(pending), "Online clone volumes overlap")
    reclaim.wait_detached(volumes, deadline)
    engine.assert_locks()
    paths = {}
    for source, record in pending.items():
        name = name_for(engine.plan, source)
        paths[source] = f"/api/v1/namespaces/{q(engine.namespace)}/persistentvolumeclaims/{q(name)}"
        claim = engine.pvc(name)
        if claim is None:
            continue  # A resumed pass must still prove that the recorded PV disappeared.
        meta = _meta(claim)
        require(meta.get("uid") == record["uid"], "Online clone was replaced")
        if not meta.get("deletionTimestamp"):
            check(engine, members[source])
            engine.assert_writer()
            engine.api.delete(paths[source], delete_options(record["uid"], meta["resourceVersion"]))

    # The PVC can disappear before CSI has finished deleting its PV.
    deadline = engine.now() + 120
    for source, record in pending.items():
        reclaim.wait_reclaimed(paths[source], record, deadline)
    reclaim.wait_detached(volumes, deadline)
    engine.assert_writer()
    if engine.plan.get("snapshotClass"):
        from .online_snapshot import release as release_snapshot
        for source, record in pending.items():
            release_snapshot(engine, members[source], record)
    engine.assert_writer()
    engine.journal["onlineSeeds"] = {source: dict(record, deleted=True) for source, record in records.items()}
    engine.journal = engine.save_journal(engine.journal)
