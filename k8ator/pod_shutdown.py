"""Gracefully stop explicitly chosen standalone writers at the final pass."""
import re

from .block_cutover import CutoverError, _meta, _missing, q


def normalize(plan):
    selected = plan.get("evictPods", [])
    if not isinstance(selected, list) or len(selected) > 200:
        raise CutoverError(["Choose at most 200 individual pods"])
    names = set()
    for ref in selected:
        if (not isinstance(ref, dict) or set(ref) != {"name", "uid"}
                or not all(isinstance(x, str) and re.fullmatch(r"[a-z0-9][-a-z0-9.]{0,252}", x)
                           for x in ref.values()) or ref["name"] in names):
            raise CutoverError(["Choose each standalone pod once, with its current name and UID"])
        names.add(ref["name"])
    return sorted(selected, key=lambda ref: ref["name"])


def check(pod, uid, sources):
    meta = _meta(pod)
    spec = pod.get("spec") or {}
    name = meta.get("name")
    if meta.get("uid") != uid:
        raise CutoverError([f"Pod/{name} was replaced. Review the current writers again"])
    if (meta.get("ownerReferences") or "kubernetes.io/config.mirror" in (meta.get("annotations") or {})
            or any(v.get("ephemeral") for v in spec.get("volumes", []))):
        raise CutoverError([f"Pod/{name} is managed, static or owns temporary storage. Stop its owner separately"])
    if not any((v.get("persistentVolumeClaim") or {}).get("claimName") in sources
               for v in spec.get("volumes", [])):
        raise CutoverError([f"Pod/{name} no longer uses a selected source claim"])


# A standalone Pod has no controller to scale back up. Stop only explicitly selected
# instances and never transfer that authorization to a replacement with the same name.
def stop(worker, *, dry_run):
    sources = {m["sourceClaim"] for m in worker.plan["members"]}
    for ref in worker.plan.get("evictPods", []):
        worker.assert_writer()
        worker.assert_locks()
        worker._require_expected()
        name, uid = ref["name"], ref["uid"]
        path = f"/api/v1/namespaces/{q(worker.namespace)}/pods/{q(name)}"
        try:
            pod = worker.api.get(path)
        except CutoverError as exc:
            if _missing(exc):
                continue
            raise
        check(pod, uid, sources)
        if _meta(pod).get("deletionTimestamp"):
            continue
        version = _meta(pod)["resourceVersion"]
        body = {"apiVersion": "policy/v1", "kind": "Eviction",
                "metadata": {"name": name, "namespace": worker.namespace},
                "deleteOptions": {"preconditions": {"uid": uid, "resourceVersion": version}}}
        if not dry_run:
            worker.journal.setdefault("podShutdown", {})[name] = {"uid": uid, "requested": True}
            worker.journal = worker.save_journal(worker.journal)
            worker.assert_writer()
        try:
            worker.api.create(path + "/eviction" + ("?dryRun=All" if dry_run else ""), body)
        except CutoverError as exc:
            if getattr(exc, "http_code", None) == 429:
                raise CutoverError([f"Kubernetes delayed eviction of Pod/{name}. Check the disruption budget and retry when allowed"]) from exc
            raise
