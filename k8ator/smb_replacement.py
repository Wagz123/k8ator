"""Rebuild a copy from a verifier-held checkpoint after independently fenced worker loss."""
import hashlib
import re
import secrets

from .nfs4_binding import receipt_digest
from .smb_streams import require

PROTOCOL = "smb-worker-replacement/v1"


def file_pin(current):
    source, target, original, security, inherited = current
    return receipt_digest([source.hex(), target.hex(), original, security, inherited])


def scope(request, settings):
    require(request["binding"] == settings["binding"] and request["phase"] in ("freeze", "seed")
            and re.fullmatch("[a-z0-9-]{1,128}", request["worker"])
            and all(re.fullmatch("[0-9a-f]{64}", request[k]) for k in ("grant", "challenge")),
            "Invalid SMB worker scope")
    return {k: request[k] for k in ("phase", "worker", "grant", "binding")}


def remember(settings, request):
    """One constant-size marker per phase in the independent verifier. No file names or contents."""
    owner = scope(request, settings)
    data = request["record"]
    fields = {"source", "path", "pin", "seed", "changes"}
    if settings.get("kubernetesOnly"):
        from .smb_reboot import session_identity
        fields.update(("targetId", "targetSession"))
        session_identity(data["targetSession"])
        require(re.fullmatch("[0-9a-f]{16}", data["targetId"]), "Missing target file identity")
    require(set(request) == set(owner) | {"record", "challenge"} and
            set(data) == fields and
            all(re.fullmatch("[0-9a-f]{64}", data[k]) for k in ("source", "path", "pin", "seed"))
            and set(data["changes"]) in (set(), {"filesReused", "entriesRemoved", "entriesReplaced"})
            and all(type(n) is int and n >= 0 for n in data["changes"].values()),
            "Invalid SMB worker checkpoint")
    journal = settings.setdefault("_progress", {})
    previous = journal.get(request["phase"])
    require(not previous or previous["owner"] == owner and
            all(previous["record"][k] == data[k] for k in ("source", "seed", "changes")),
            "Worker or baseline changed")
    journal[request["phase"]] = dict(owner=owner, record=data)
    return dict(challenge=request["challenge"], saved=receipt_digest(data))


def recall(settings, request):
    owner = scope(request, settings)
    require(set(request) == set(owner) | {"lookup", "challenge"} and request["lookup"] is True,
            "Invalid checkpoint request")
    entry = settings["_progress"][request["phase"]]
    require(entry["owner"] == owner, "Different SMB worker or grant")
    return dict(request, record=entry["record"])


def track(recovery, original, seed, changes):
    """Bind file progress to this pass without disclosing the path to the verifier."""
    if recovery is None or not recovery.worker:
        return

    def publish(key, current):
        record = dict(source=original["sha256"], path=hashlib.sha256(key).hexdigest(),
                      seed=receipt_digest(seed), changes=changes, pin=file_pin(current))
        if hasattr(recovery, "check_target"):
            record["targetId"] = current[1].hex()
            record["targetSession"] = recovery.target_session
        req = dict(recovery.scope, worker=recovery.worker, record=record, challenge=secrets.token_hex(32))
        require(recovery.client.post(req, timeout=20) == dict(challenge=req["challenge"], saved=receipt_digest(record)),
                "Independent verifier did not accept the SMB checkpoint")

    recovery.publish = publish


def restore_file(marker, current, sizes):
    from .smb_resume import MAIN, Prefix
    require(file_pin(current) == marker["pin"] and sizes == marker["sizes"],
            "SMB checkpoint file or stream layout changed")
    original = current[2]["streams"]
    # Mirror smb_streams.copy_open_file exactly. Streams form a prefix of this order and
    # only its last member can be short.
    order = [MAIN, *sorted(original.keys() - {MAIN})]
    require(sizes and set(sizes) == set(order[:len(sizes)]) and
            all(0 <= sizes[k] <= original[k] for k in sizes) and
            all(sizes[k] == original[k] for k in order[:len(sizes)-1]),
            "Unrecognized partial stream set")
    progress = {}
    for name in sizes:
        prefix = progress[name] = Prefix()
        prefix.rebuild = True
    return progress


def retain(index, marker):
    """Accept only source directories, exact files and the one recorded open file. Never delete."""
    found = False
    rows = index.db.execute("""SELECT dst.key,dst.directory,src.directory,dst.signature=src.signature
        FROM entries dst LEFT JOIN entries src ON src.side=0 AND src.key=dst.key WHERE dst.side=1""")
    for key, directory, expected, same in rows:
        require(directory == expected, "Unexpected entry on interrupted SMB destination")
        current = hashlib.sha256(key).hexdigest() == marker["path"]
        if current:
            require(not directory, "Checkpoint entry is not a file")
            found = True
        if not directory and not same:
            require(current, "Changed SMB file outside the checkpoint")
            marker["key"] = key
            # Drop only the scratch index row. The live file stays in place for a pinned
            # reopen and byte-for-byte prefix verification.
            index.db.execute("DELETE FROM entries WHERE side=1 AND key=?", (key,))
    require(found, "Checkpoint file is missing")


def resume(source, destination, domains, live, seed, recovery):
    import json
    from . import smb_tree, smb_delta
    from .smb_portable import stage_tree
    marker = recovery.restore
    require(marker["seed"] == receipt_digest(seed), "Different SMB pass")
    with smb_tree.survey_index() as db:
        index = smb_delta.Index(db)
        projection = None
        if live:
            original, projection = smb_delta.seed_scan(source, domains, record=index.collect(0))
        else:
            original = smb_tree.scan(source, domains, portable=True, record=index.collect(0))
        require(original["sha256"] == marker["source"], "Source changed since SMB worker loss")
        collect = index.collect(1)

        checkpoint_path = None

        def partial(key, path, directory, data):
            nonlocal checkpoint_path
            collect(key, path, directory, data)
            if hashlib.sha256(key).hexdigest() == marker["path"]:
                checkpoint_path = path
                marker["sizes"] = {k: v[0] for k, v in json.loads(data)["streams"].items()}

        smb_tree.scan(destination, [], portable=True, record=partial, seed_dirs=True)
        retain(index, marker)
        if hasattr(recovery, "check_target"):
            recovery.check_target(destination, checkpoint_path, marker)
        stage_tree(source, destination, index=index, defer_dirs=live, recovery=recovery)
        return original, projection, marker["changes"]

def copy_pod(objects):
    """Only the trusted operator may replace this worker. No Job controller retries."""
    config, job = objects
    spec = job["spec"]["template"]["spec"]
    spec["containers"][0]["env"] = [dict(name="K8ATOR_SMB_WORKER_UID",
        valueFrom=dict(fieldRef=dict(fieldPath="metadata.uid")))]
    spec.setdefault("affinity", {}).update(podAntiAffinity=dict(preferredDuringSchedulingIgnoredDuringExecution=[
        dict(weight=100, podAffinityTerm=dict(topologyKey="kubernetes.io/hostname",
             labelSelector=dict(matchLabels={"app.kubernetes.io/name": "smb-verify"})))]))
    return config, dict(apiVersion="v1", kind="Pod", metadata=job["metadata"], spec=spec)


def available(node):
    return not node["metadata"].get("deletionTimestamp") and any(
        c["type"] == "Ready" and c["status"] == "True" for c in node["status"]["conditions"])


def monitor(runner, objects, *, reboot=False, exclude=None):
    """Return either the worker result or the last observed identity for isolation checks."""
    import json
    import time
    from .private_executor import kubectl
    config, pod = copy_pod(objects)
    runner.create(config)
    key = runner.create(pod)
    ns, name = runner.ops, pod["metadata"]["name"]
    worker = None
    deadline = time.monotonic() + 86400
    while time.monotonic() < deadline:
        raw = kubectl("-n", ns, "get", "pod", name, "--ignore-not-found", "-o", "json", raw=True)
        if not raw:
            require(worker, "Lost unscheduled SMB Pod")
            return None, worker
        item = json.loads(raw)
        meta = item["metadata"]
        require(meta["uid"] == runner.resources[key], "SMB Pod identity changed")
        status = item.get("status", {})
        phase = status.get("phase")
        node_name = item["spec"].get("nodeName")
        if exclude:
            require(node_name != exclude, "Replacement must run on another node")
        if phase == "Succeeded":
            runner.read(key)
            result = kubectl("-n", ns, "logs", "pod/"+name)
            runner.read(key)
            return result, None
        if phase == "Failed":
            require(worker and (status.get("reason") in ("Evicted", "NodeLost", "Shutdown")
                    or (reboot and status.get("reason") in ("PodFailedDueToNodeReboot", "NodeRebooted"))),
                    "SMB worker failed without confirmed infrastructure loss")
            return None, worker
        if node_name:
            node = kubectl("get", "node", node_name, "-o", "json")
            observed = dict(uid=meta["uid"], node=node_name, nodeUid=node["metadata"]["uid"])
            if reboot:
                from .smb_reboot import node_boot, shutdown_marks
                if worker is None:
                    require(not shutdown_marks(node), "SMB copy assigned to an out-of-service node")
                observed["boot"] = node_boot(node)
                if worker and worker["boot"] != observed["boot"]:
                    require(worker["nodeUid"] == observed["nodeUid"] and worker["node"] == node_name,
                            "SMB worker node changed")
                    return None, worker
            require(worker is None or worker == observed, "SMB worker node changed")
            if not available(node):
                require(worker, "Unavailable SMB node before copy")
                return None, worker
            worker = observed
        time.sleep(2)
    raise TimeoutError("SMB worker did not complete")


def replacement(objects, record, node):
    config, job = objects
    name = job["metadata"]["name"] + "-retry"
    config["metadata"]["name"] = job["metadata"]["name"] = name
    spec = job["spec"]["template"]["spec"]
    spec["volumes"][0]["configMap"]["name"] = name
    import json
    config["data"]["checkpoint.json"] = json.dumps(record)
    spec["affinity"] = dict(nodeAffinity=dict(requiredDuringSchedulingIgnoredDuringExecution=dict(
        nodeSelectorTerms=[dict(matchFields=[dict(key="metadata.name", operator="NotIn", values=[node])])])))
    return objects
