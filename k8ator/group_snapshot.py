"""Optional retained CSI recovery point, taken after the final writer fence."""
import re

from .block_cutover import CutoverError, _meta, hashed_name, q

GROUP = "groupsnapshot.storage.k8s.io"
VERSION = GROUP + "/v1"
BASE = "/apis/" + VERSION


def name(plan):
    return hashed_name("k8ator-point", plan["runId"], plan["namespace"], plan["runId"])


def normalize(plan):
    item = plan.get("groupSnapshot")
    if item is None:
        return None
    if (not isinstance(item, dict) or set(item) != {"className", "classUid", "driver", "labels"}
            or not all(isinstance(item[k], str) and re.fullmatch(r"[a-z0-9][-a-z0-9.]{0,252}", item[k])
                       for k in ("className", "classUid", "driver"))
            or not isinstance(item["labels"], dict) or not 1 <= len(item["labels"]) <= 16
            or not all(isinstance(k, str) and 0 < len(k) <= 317 and isinstance(v, str) and len(v) <= 63
                       for k, v in item["labels"].items())
            or len(plan["members"]) < 2 or not all(m.get("expected") and m.get("sourcePv") for m in plan["members"])):
        raise CutoverError(["Select at least two pinned volumes, a group snapshot class and an exact shared label"])
    return item


def admission(request, sources, claims, get):
    if not isinstance(request, str) or not re.fullmatch(r"[a-z0-9][-a-z0-9.]{0,252}", request):
        raise CutoverError(["Enter a valid VolumeGroupSnapshotClass name"])
    cls = get(BASE + "/volumegroupsnapshotclasses/" + q(request))
    if not isinstance(cls, dict) or not _meta(cls).get("uid") or _meta(cls).get("deletionTimestamp") or not cls.get("driver"):
        raise CutoverError(["The group snapshot class is missing, unavailable or unreadable"])
    matching = [o for o in claims if _meta(o)["name"] in sources]
    if len(matching) != len(sources) or len(sources) < 2:
        raise CutoverError(["A group snapshot needs at least two distinct source claims"])
    labels = dict(_meta(matching[0]).get("labels") or {})
    for claim in matching[1:]:
        labels = {k: v for k, v in labels.items() if (_meta(claim).get("labels") or {}).get(k) == v}
    selector = {}
    others = [o for o in claims if _meta(o)["name"] not in sources]
    for key in sorted(labels):
        subset = [o for o in others if (_meta(o).get("labels") or {}).get(key) == labels[key]]
        if not selector or len(subset) < len(others):
            selector[key] = labels[key]
            others = subset
        if not others:
            break
    if not selector or others or len(selector) > 16:
        raise CutoverError(["Give just the selected source PVCs a shared label, for example migration-set=orders. Leave targets out"])
    return dict(className=request, classUid=_meta(cls)["uid"], driver=cls["driver"], labels=selector)


def rules(plan, local, cluster):
    item = plan["groupSnapshot"]
    local.extend([dict(apiGroups=[GROUP], resources=["volumegroupsnapshots"], verbs=["create"]),
                  dict(apiGroups=[GROUP], resources=["volumegroupsnapshots"], verbs=["get"], resourceNames=[name(plan)])])
    cluster.extend([dict(apiGroups=[GROUP], resources=["volumegroupsnapshotclasses"], verbs=["get"],
                         resourceNames=[item["className"]]),
                    dict(apiGroups=[GROUP], resources=["volumegroupsnapshotcontents"], verbs=["get"])])


def validate(worker):
    item = worker.plan["groupSnapshot"]
    cls = worker.api.get(BASE + "/volumegroupsnapshotclasses/" + q(item["className"]))
    if (_meta(cls).get("uid") != item["classUid"] or cls.get("driver") != item["driver"]
            or _meta(cls).get("deletionTimestamp")):
        raise CutoverError(["Group snapshot class changed"])
    selected = {(_meta(o)["name"], _meta(o)["uid"]) for o in worker.list_pvcs()
                if item["labels"].items() <= (_meta(o).get("labels") or {}).items()}
    members = worker.plan["members"]
    if selected != {(m["sourceClaim"], m["expected"]["source"]["claimUid"]) for m in members}:
        raise CutoverError(["Group label now selects different PVCs. No switch is allowed"])
    handles = set()
    for member in members:
        pv = worker.pv(member["sourcePv"])
        csi = ((pv or {}).get("spec") or {}).get("csi") or {}
        handle = csi.get("volumeHandle")
        if (not handle or handle in handles or csi.get("driver") != item["driver"]
                or _meta(pv).get("uid") != member["expected"]["source"]["pvUid"]):
            raise CutoverError(["Group snapshots need distinct pinned CSI volumes on the class driver"])
        handles.add(handle)
    return handles


def verified(content, ref, namespace, driver, handles):
    spec, status = content.get("spec", {}), content.get("status", {})
    actual = spec.get("volumeGroupSnapshotRef") or {}
    assigned = (spec.get("source") or {}).get("volumeHandles", [])
    if (any(actual.get(k) != v for k, v in (("name", ref["name"]), ("uid", ref["uid"]), ("namespace", namespace)))
            or spec.get("driver") != driver or _meta(content).get("deletionTimestamp")
            or len(assigned) != len(handles) or set(assigned) != handles or status.get("error")):
        raise CutoverError(["CSI group content does not match this migration"])
    if status.get("readyToUse") is not True:
        return False
    infos = status.get("volumeSnapshotInfoList") or []
    if (not status.get("volumeGroupSnapshotHandle") or len(infos) != len(handles)
            or {i.get("volumeHandle") for i in infos} != handles
            or len({i.get("snapshotHandle") for i in infos if i.get("snapshotHandle")}) != len(handles)
            or any(i.get("readyToUse") is not True for i in infos)):
        raise CutoverError(["Incomplete or duplicate CSI group member snapshots"])
    return True


# A recovery point is useful only for the selected source incarnation. Take it behind the
# writer fence so its contents correspond to the stopped application.
def capture(worker):
    item = worker.plan["groupSnapshot"]
    worker.before_write()
    handles = validate(worker)
    path = BASE + "/namespaces/" + q(worker.namespace) + "/volumegroupsnapshots"
    key = name(worker.plan)
    spec = dict(volumeGroupSnapshotClassName=item["className"], source=dict(selector=dict(matchLabels=item["labels"])))
    ref = worker.journal.get("groupSnapshot")
    if not ref:
        obj = worker.api.create(path, dict(apiVersion=VERSION, kind="VolumeGroupSnapshot",
                                          metadata=dict(name=key, namespace=worker.namespace), spec=spec))
        worker.journal["groupSnapshot"] = dict(name=key, uid=_meta(obj)["uid"])
        worker.journal = worker.save_journal(worker.journal)
        ref = worker.journal["groupSnapshot"]
    deadline = worker.now() + worker.idle_wait
    while True:
        worker.assert_writer()
        obj = worker.api.get(path + "/" + q(key))
        state = obj.get("status") or {}
        if (ref["name"] != key or _meta(obj).get("uid") != ref["uid"] or _meta(obj).get("deletionTimestamp")
                or obj.get("spec") != spec or state.get("error")):
            raise CutoverError([f"Check VolumeGroupSnapshot/{key}. Snapshot failed or changed"])
        content = state.get("boundVolumeGroupSnapshotContentName")
        if content and state.get("readyToUse") is True:
            obj = worker.api.get(BASE + "/volumegroupsnapshotcontents/" + q(content))
            if verified(obj, ref, worker.namespace, item["driver"], handles):
                worker.before_write()
                if validate(worker) != handles or ref.get("contentUid", _meta(obj)["uid"]) != _meta(obj)["uid"]:
                    raise CutoverError(["Group snapshot or volumes changed during capture"])
                ref.update(contentUid=_meta(obj)["uid"], ready=True, count=len(handles))
                worker.journal = worker.save_journal(worker.journal)
                return
        if worker.now() >= deadline:
            raise CutoverError([f"Waiting for VolumeGroupSnapshot/{key}. Check the snapshot controller and CSI driver"])
        worker.sleep(2)
