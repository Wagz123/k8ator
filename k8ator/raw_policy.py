"""Use only Kubernetes Downward API permits and Pod-reported failures."""
import json
import os

MODE = "K8ATOR_RAW_COPY_GATE"


def configure(job, enabled):
    """Replace any inherited gate setting so each Job has one explicit permit policy."""
    container, = job["spec"]["template"]["spec"]["containers"]
    env = container.setdefault("env", [])
    env[:] = [e for e in env if e["name"] != MODE]
    env.append({"name": MODE, "value": "1" if enabled else "0"})


def gated():
    return os.getenv(MODE) == "1"


def record(engine, stage):
    """Do not silently switch a half-finished worker's permit protocol on resume."""
    from .block_cutover import CutoverError
    if not any(m.get("volumeMode") == "Block" for m in engine.plan["members"]):
        return
    state = engine.journal
    mode = os.getenv(MODE)
    enabled = mode == "1"
    if state.get("rawRecoveryStage") == stage:
        if state.get("rawBlockRecovery") is not enabled:
            raise CutoverError(["Raw disk recovery policy changed during this stage. Review the interrupted run before resuming."])
        return
    if mode in ("0", "1"):
        engine.journal = engine.save_journal(dict(state, rawBlockRecovery=enabled, rawRecoveryStage=stage,
                                                 monitoredReader=gated()))
        print(json.dumps({"rawBlockRecovery": enabled, "stage": stage}), flush=True)
