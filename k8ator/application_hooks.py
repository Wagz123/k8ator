"""Activate administrator-provisioned Jobs for a single migration phase."""
import re
import uuid

from .block_cutover import CutoverError, q

PHASES = {"flush", "health"}
TOKEN = "k8ator.example/hook-intent"


def normalize(hooks):
    if not isinstance(hooks, dict) or set(hooks) - PHASES:
        raise CutoverError(["applicationHooks accepts flush and health Job references"])
    result = {}
    for phase, ref in hooks.items():
        if (not isinstance(ref, dict) or set(ref) != {"name", "uid"}
                or not isinstance(ref["name"], str) or len(ref["name"]) > 63
                or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9-]*[a-z0-9])?", ref["name"])
                or not isinstance(ref["uid"], str) or not ref["uid"]):
            raise CutoverError([f"{phase} requires a Kubernetes Job name and UID"])
        result[phase] = dict(ref)
    if len({ref["uid"] for ref in result.values()}) != len(result):
        raise CutoverError(["each application hook needs its own Job"])
    return result


# A flush is only useful if the writers then stop. A replacement coordinator cannot infer a
# continuous quiet period from an earlier Job's completion alone.
def run_hook(engine, phase):
    ref = engine.plan.get("applicationHooks", {}).get(phase)
    if ref is None:
        return None
    path = f"/apis/batch/v1/namespaces/{q(engine.namespace)}/jobs/{q(ref['name'])}"
    receipts = engine.journal.setdefault("applicationHooks", {})
    receipt = receipts.get(phase)
    if receipt and (receipt.get("uid") != ref["uid"] or receipt.get("name") != ref["name"]):
        raise CutoverError([f"{phase} hook identity changed since it was recorded"])
    if (phase == "flush" and receipt and receipt.get("writer") != engine.journal.get("writerPodUid")
            and not receipt.get("drained")):
        raise CutoverError(["The migration was interrupted before writers stopped. Require a new flush before copying."])
    if receipt and receipt.get("state") == "complete":
        return receipt
    deadline = None
    while True:
        engine.assert_writer()
        if phase == "flush":
            engine.assert_locks()
        job = engine.api.get(path)
        meta, spec, status = job["metadata"], job["spec"], job.get("status") or {}
        labels = meta.get("labels") or {}
        timeout = spec.get("activeDeadlineSeconds")
        if (meta.get("uid") != ref["uid"] or meta.get("deletionTimestamp")
                or labels.get("k8ator.example/group-cutover-run") != engine.plan["runId"]
                or labels.get("k8ator.example/application-hook") != phase
                or spec.get("backoffLimit") != 0 or spec.get("parallelism", 1) != 1
                or spec.get("completions", 1) != 1 or type(timeout) is not int
                or not 1 <= timeout <= 600
                or spec.get("template", {}).get("spec", {}).get("restartPolicy") != "Never"):
            raise CutoverError([f"{phase} hook requires its original bounded, single-completion Job"])
        if deadline is None:
            deadline = engine.now() + timeout + 15
        token = (meta.get("annotations") or {}).get(TOKEN)
        if spec.get("suspend") is True:
            if token or any(status.get(k) for k in ("startTime", "active", "succeeded", "failed", "completionTime")):
                raise CutoverError([f"{phase} hook was already started or suspended again"])
            if not receipt:
                receipt = {**ref, "intent": uuid.uuid4().hex, "state": "requested",
                           "writer": engine.journal.get("writerPodUid")}
                receipts[phase] = receipt
                engine.journal = engine.save_journal(engine.journal)
            engine.api.patch(path, {"metadata": {"uid": ref["uid"], "resourceVersion": meta["resourceVersion"],
                                                 "annotations": {TOKEN: receipt["intent"]}}, "spec": {"suspend": False}})
        else:
            if not receipt or token != receipt["intent"]:
                raise CutoverError([f"{phase} hook started outside this migration"])
            conditions = {c.get("type") for c in status.get("conditions") or [] if c.get("status") == "True"}
            if "Failed" in conditions or "Complete" in conditions:
                success = "Complete" in conditions and "Failed" not in conditions and status.get("succeeded") == 1
                receipt = {**receipt, "state": "complete" if success else "failed",
                           "resourceVersion": meta["resourceVersion"], "completedAt": status.get("completionTime")}
                engine.journal["applicationHooks"][phase] = receipt
                engine.journal = engine.save_journal(engine.journal)
                if not success:
                    raise CutoverError([f"{phase} application hook failed"])
                return receipt
        if engine.now() >= deadline:
            raise CutoverError([f"{phase} hook deadline elapsed without a successful Job condition"])
        engine.sleep(1)
