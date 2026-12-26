"""Keep a raw source attached until Kubernetes finishes releasing its paired target."""
import http.client

from .block_cutover import ApiStatusError, CutoverError, _meta, delete_options, inventory_items, q
from .block_ready import pod_name
from .bounded_io import poll_delays
from .mount_gate import arm, review_and_release

ATTACHMENTS = "/apis/storage.k8s.io/v1/volumeattachments"


def pending(engine, names):
    attachments = inventory_items(engine.api, ATTACHMENTS)
    return any(item["spec"]["source"].get("persistentVolumeName") in names for item in attachments)


def follow_reader(engine, deadline):
    """Spend part of a blocked guard waiting on one read-only attachment.

    True means retry the entire guard immediately, never permission to write.
    No wait or evidence carries across admissions, claims or coordinator epochs.
    """
    check = (engine.journal or {}).get("deviceCheck") or {}
    readers = check.get("readers") or {}
    if (len(readers) != 1 or check.get("state") != "checking" or check.get("recovery")
            or engine.plan.get("parallelCopies") != "auto" or engine.pressure.holding()):
        return False
    name, uid = next(iter(readers.items()))
    if not uid or uid != check.get("readerUid") or name != check.get("claim"):
        return False
    member = engine.journal["members"][name]
    if (member.get("step") != "rebound" or not member.get("blockNode")
            or member.get("deviceRetries") or member.get("workerFailover")):
        return False
    pv = member["destinationPv"]
    try:
        item, = [a for a in inventory_items(engine.api, ATTACHMENTS)
                 if a["spec"]["source"].get("persistentVolumeName") == pv]
        key, identity = item["metadata"]["name"], item["metadata"]["uid"]
        if not key or not identity:
            return False
    except (CutoverError, OSError, http.client.HTTPException, KeyError, TypeError, ValueError):
        return False
    until = min(deadline, engine.now() + 12)
    while engine.now() < until and not engine.pressure.holding():
        spec, status = item.get("spec") or {}, item.get("status") or {}
        if (_meta(item).get("uid") != identity or _meta(item).get("name") != key
                or (spec.get("source") or {}).get("persistentVolumeName") != pv
                or spec.get("nodeName") != member["blockNode"]
                or spec.get("attacher") != member.get("destinationDriver")
                or status.get("attachError") or status.get("detachError")
                or status.get("attached") is not True):
            return False
        engine.sleep(max(0, min(.5, until - engine.now())))
        engine.assert_writer()
        try:
            item = engine.api.get(ATTACHMENTS + "/" + q(key))
        except ApiStatusError as error:
            return error.http_code == 404
        except (CutoverError, OSError, http.client.HTTPException):
            return False
        if not isinstance(item, dict):
            return False
    return False


def drain_probes(engine):
    """Do this while the application can still serve requests."""
    targets = {row["destinationPv"] for row in engine.journal["members"].values()
               if row.get("volumeMode") == "Block" and row.get("blockNode")
               and row.get("step") in ("pending", "identified") and row.get("destinationPv")}
    if not targets:
        return
    deadline = engine.now() + engine.idle_wait
    for delay in poll_delays():
        if not pending(engine, targets):
            return
        if engine.now() >= deadline:
            raise CutoverError(["The block destination is still attached. Check its Pods and storage events."])
        engine.sleep(min(delay, max(0, deadline - engine.now())))


def requested(engine, row, helper):
    from .cutover_api import block_probe_pod
    from .group_cutover import RUN_LABEL, same_node_affinity
    plan = engine.plan
    run, claim = plan["runId"], row["sourceClaim"]
    name = pod_name(engine.namespace, run, claim)
    pod = block_probe_pod(engine.namespace, name, claim, plan["image"], plan.get("supplementalGroup"))
    # Reuse the run's exact reader RBAC name. This Pod never opens the device.
    pod["metadata"].update(labels={RUN_LABEL: run, "app.kubernetes.io/name": "k8ator-block-hold"},
                           ownerReferences=[dict(apiVersion="v1", kind="Pod", name=helper, uid=row["helperUid"])])
    spec = pod["spec"]
    spec["affinity"] = same_node_affinity(row["blockNode"])
    spec["terminationGracePeriodSeconds"] = 1
    spec["containers"][0]["command"] = ["python", "-c", "import signal; signal.pause()"]
    return arm(pod)


def remove(engine, row):
    uid = row.get("sourceHoldUid")
    if not uid:
        return
    name = pod_name(engine.namespace, engine.plan["runId"], row["sourceClaim"])
    obj = engine.pod(name)
    if obj is None:
        return
    meta = _meta(obj)
    if meta.get("uid") != uid:
        raise CutoverError(["A different Pod replaced the block source hold. It was left untouched."])
    if not meta.get("deletionTimestamp"):
        path = f"/api/v1/namespaces/{q(engine.namespace)}/pods/{q(name)}"
        engine.api.delete(path, delete_options(uid, meta["resourceVersion"]))


def finish(engine, row, *, ordered=False):
    """Yield during ordered detach, releasing the source hold even on timeout."""
    if not row.get("sourceHoldUid"):
        return
    try:
        if ordered:
            deadline = engine.now() + engine.idle_wait
            while pending(engine, {row["destinationPv"]}):
                if engine.now() >= deadline:
                    raise CutoverError(["The destination did not detach after copying. Check storage events."])
                yield
    finally:
        remove(engine, row)
        row = engine.journal["members"][row["sourceClaim"]]
        row.pop("sourceHoldUid", None)
        engine.journal = engine.save_journal(engine.journal)


def start(engine, row, helper):
    if (not row.get("blockNode") or row.get("volumeMode") != "Block" or engine.plan.get("copyNode")
            or any(row.get(side + "Classification") not in ("dynamic-csi", "manual-csi")
                   for side in ("source", "destination"))):
        return
    name = row["sourceClaim"]
    pod = requested(engine, row, helper)
    engine.assert_writer()
    engine.assert_locks()
    result = engine.api.create(f"/api/v1/namespaces/{q(engine.namespace)}/pods", pod)
    uid = _meta(result).get("uid")
    if not uid or _meta(result).get("name") != _meta(pod)["name"]:
        raise CutoverError(["Cannot identify the read-only block source hold"])
    # Record the Pod UID while scheduling is still gated. Cleanup by reader name alone
    # could delete a probe that took its place.
    row = engine.journal["members"][name]
    row["sourceHoldUid"] = uid
    engine.journal = engine.save_journal(engine.journal)
    review_and_release(engine.api, engine.namespace, pod, uid)
    deadline = engine.now() + engine.idle_wait
    while True:
        current = engine.pod(_meta(pod)["name"])
        if not current or _meta(current).get("uid") != uid or _meta(current).get("deletionTimestamp"):
            raise CutoverError(["The read-only block source hold disappeared or changed"])
        phase = (current.get("status") or {}).get("phase")
        if phase == "Running" and current["spec"].get("nodeName") == row["blockNode"]:
            engine.assert_writer()
            engine.assert_locks()
            engine._require_expected()
            return
        if phase in ("Failed", "Succeeded", "Running") or engine.now() >= deadline:
            raise CutoverError(["Cannot keep the source on its selected worker. Check Pod placement and events."])
        yield
