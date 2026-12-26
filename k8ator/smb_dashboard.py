"""Trusted portable SMB executor. Only phase approvals cross the dashboard boundary."""
import argparse
import base64
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from . import handoff_queue as queue, replica_handoff, smb_binding, smb_portable
from .cutover_api import k8s_subdomain
from .image_pull import worker_spec
from .nfs4_binding import receipt_digest
from .run_state import save
from .smb_handoff import check_bindings, kubectl_read
from .smb_streams import require
from . import smb_kubernetes as cluster


def read(path):
    return json.loads(path.read_bytes())


def capture(route):
    """Resolve an operator allowlist once. Persist this exact selection across restarts."""
    ns = route["namespace"]
    require(all(k8s_subdomain(route[k]) for k in ("namespace", "deployment", "console", "account",
                                                  "executor", "secret", "moverSecret"))
            and len({ns, route["executor"], route["console"]}) == 3
            and route["moverSecret"] != route["secret"] and route["exclusive"] is True,
            "Invalid SMB route or private namespace")
    claims = {}
    for side in replica_handoff.SIDES:
        pin = route[side]
        name = pin["claim"]
        require(k8s_subdomain(name), "Invalid approved claim")
        pvc = kubectl_read(f"/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}")
        claims[side] = name, pvc["metadata"]["uid"]
    binding = smb_binding.capture(kubectl_read, ns, route["runId"], claims)
    for side in replica_handoff.SIDES:
        pin = route[side]
        live = binding[side]
        require(all(pin[k] == live["endpoint"][k] for k in ("host", "share"))
                and all(pin[k] == live[k] for k in ("pvUid", "claimUid") if k in pin),
                "Approved SMB share or volume identity changed")
    return binding


def copy_job(settings, *, live=False, seed=None, checkpoint=None):
    b = settings["binding"]
    name = "k8ator-smb-copy-" + receipt_digest(b)[:20]
    if live:
        name += "-seed"
    meta = dict(name=name, namespace=settings["executor"])
    config = dict(apiVersion="v1", kind="ConfigMap", metadata=meta, immutable=True,
                  data={"binding.json": json.dumps(b), "domains.json": json.dumps(settings["excludeLocalDomains"])})
    if live or seed is not None:
        require(queue.smb_two_stage(settings),
                "Online copy requires site approval")
        config["data"]["pass.json"] = json.dumps(dict(live=live, seed=seed))
    items = [dict(key="credentials.json", path="credentials.json")]
    if checkpoint is not None:
        require(settings.get("automatic") and settings.get("kubernetesOnly") and settings.get("rebootRecovery"), "Unexpected local checkpoint")
        config["data"]["attempt.json"] = json.dumps(checkpoint)
        items.append(dict(key="checkpoint.json", path="checkpoint.json"))
    security = dict(runAsNonRoot=True, runAsUser=65532, runAsGroup=65532, seccompProfile=dict(type="RuntimeDefault"))
    worker = dict(name="copy", image=settings["smbImage"], imagePullPolicy="IfNotPresent",
                  command=["python", "-m", "k8ator.smb_dashboard", "worker"],
                  securityContext=dict(readOnlyRootFilesystem=True, allowPrivilegeEscalation=False,
                                       capabilities={"drop": ["ALL"]}),
                  volumeMounts=[dict(name=n, mountPath=p, readOnly=n != "scratch")
                                for n, p in (("plan", "/plan"), ("login", "/login"), ("scratch", "/tmp"))])
    spec = worker_spec(dict(restartPolicy="Never", automountServiceAccountToken=False, securityContext=security,
                            containers=[worker], volumes=[
                                dict(name="plan", configMap=dict(name=name)),
                                dict(name="login", secret=dict(secretName=settings["moverSecret"], defaultMode=0o444,
                                    items=items)),
                                dict(name="scratch", emptyDir=dict(sizeLimit="256Mi"))]))
    if settings.get("automatic"):
        from .smb_auto import SERVICE
        spec["serviceAccountName"] = SERVICE
    return [config, dict(apiVersion="batch/v1", kind="Job", metadata=meta, spec=dict(
        backoffLimit=0, podReplacementPolicy="Failed", template=dict(spec=spec)))]


def copy_worker():
    """Emit only a receipt or a known issue code. Never log SMB exceptions or paths."""
    try:
        policy = dict(sourceFrozen=True, destinationExclusive=True, sameSecurityDomain=True,
                      fullEnumeration=True, distinctBacking=True, excludeLocalDomains=read(Path("/plan/domains.json")))
        marker = Path("/plan/pass.json")
        options = read(marker) if marker.exists() else {}
        policy["sourceFrozen"] = not options.get("live")
        binding = read(Path("/plan/binding.json"))
        attempt = Path("/plan/attempt.json")
        if attempt.exists():
            from .smb_reboot import Checkpoint
            recovery = Checkpoint(read(Path("/login/checkpoint.json")), receipt_digest(binding),
                                  options.get("live", False), read(attempt))
            marker = Path("/plan/checkpoint.json")
            recovery.start(os.environ.get("K8ATOR_SMB_WORKER_UID"), read(marker) if marker.exists() else None)
            options["recovery"] = recovery
        proof = smb_portable.stage(binding, read(Path("/login/credentials.json")),
                                   policy, **options)
    except Exception as error:
        issue = "copy"
        if isinstance(error, ValueError):
            for word, code in (("audit rule", "audit"), ("empty", "nonempty"), ("Server-local SID", "identity"),
                               ("descriptor", "metadata"), ("security", "metadata"), ("attributes", "metadata")):
                if word in str(error):
                    issue = code
                    break
        print(json.dumps({"issue": issue}))
        return 1
    print(json.dumps(proof))
    return 0


STATES = {"seed": ("ready", "exclusive"), "closeSeed": ("ready", "ready"), "inspect": ("ready", "ready"), "freeze": ("fenced", "exclusive"),
          "seal": ("fenced", "fenced"), "open": ("fenced", "writable")}


class Portable:
    def __init__(self, runner):
        self.runner = runner
        self.b = runner.binding
        self.p = runner.p
        self.folder = runner.folder
        self.issue = "setup"
        self.summary = {}
        require(self.p.get("kubernetesOnly") is True and self.p.get("automatic") is True, "Kubernetes-only SMB required")
        self.trust_shutdown = False

    def credentials(self):
        ids = {}
        configs = {}
        for key, filename in (("secret", "observer.json"), ("moverSecret", "credentials.json")):
            secret = kubectl_read(f"/api/v1/namespaces/{self.runner.ops}/secrets/{self.p[key]}")
            require(secret.get("immutable") is True and not secret["metadata"].get("deletionTimestamp"),
                    "Expected immutable SMB executor Secrets")
            ids[key] = secret["metadata"]["uid"]
            configs[key] = json.loads(base64.b64decode(secret["data"][filename], validate=True))
        smb_portable.endpoints(self.b, configs["moverSecret"])
        from .smb_auto import LocalObserver, protected
        site = protected(Path(self.p["site"]))
        require(self.p.get("automatic") is True and cluster.enabled(site)
                and receipt_digest(site) == self.p["siteDigest"]
                and not {"control", "status", "nativeAccess"}.intersection(self.p),
                "Kubernetes-only SMB site policy changed")
        self.trust_shutdown = site.get("trustOutOfService") is True
        self.observer = LocalObserver(self.runner, configs["secret"])
        return dict(ids, control=receipt_digest({"kubernetesOnly": True, "site": self.p["siteDigest"]}))

    def workload(self, *, stopped):
        obj = self.runner.deployment()
        spec = dict(obj["spec"])
        require(not obj["metadata"].get("deletionTimestamp") and
                (spec["replicas"] == 0 if stopped else spec["replicas"] > 0),
                "Unexpected Deployment state")
        if stopped:
            spec["replicas"] = read(self.folder/"workload.json")["replicas"]
        claims = {(v.get("persistentVolumeClaim") or {}).get("claimName")
                  for v in spec["template"]["spec"].get("volumes", [])}
        require(self.b["source"]["claim"] in claims and self.b["destination"]["claim"] not in claims,
                "Deployment must use only the source of this pair")
        return dict(uid=obj["metadata"]["uid"], shape=receipt_digest(spec))

    def check_consumers(self, uid):
        """Do not stop the application if other live writers or an autoscaler can race it."""
        ns = self.b["namespace"]

        def listing(path, resource):
            result = kubectl_read(path + "/namespaces/" + ns + "/" + resource)
            require(not result.get("metadata", {}).get("continue"), "Incomplete workload list")
            return result["items"]

        for hpa in listing("/apis/autoscaling/v2", "horizontalpodautoscalers"):
            ref = hpa["spec"]["scaleTargetRef"]
            require((ref["kind"].lower(), ref["name"]) != ("deployment", self.p["deployment"]),
                    "Pause autoscaling before handoff")
        owned = {rs["metadata"]["uid"] for rs in listing("/apis/apps/v1", "replicasets")
                 if any(r.get("controller") and r["uid"] == uid for r in rs["metadata"].get("ownerReferences", []))}
        for pod in listing("/api/v1", "pods"):
            if pod.get("status", {}).get("phase") in ("Succeeded", "Failed"):
                continue
            claims = {v.get("persistentVolumeClaim", {}).get("claimName") for v in pod["spec"].get("volumes", [])}
            require(self.b["destination"]["claim"] not in claims and
                    (self.b["source"]["claim"] not in claims or any(r.get("controller") and r["uid"] in owned
                     for r in pod["metadata"].get("ownerReferences", []))), "Other consumers of these claims")

    def register(self):
        domains = self.p["excludeLocalDomains"]
        require(isinstance(domains, list) and all(isinstance(d, str) and d for d in domains)
                and self.p["sameSecurityDomain"] is True and self.p["fullEnumeration"] is True,
                "Verify complete enumeration and shared identity scope")
        check_bindings(kubectl_read, self.b)
        keys = self.credentials()
        pins = cluster.pins(self.b)
        app = self.workload(stopped=False)
        if self.p.get("automatic"):
            require(self.p["deploymentUid"] == app["uid"] and read(self.folder/"inspection.json")
                    == dict(pins=pins, control=keys["control"]), "Storage or application changed")
            self.observer.initial()
        save(self.folder/"approved-deployment.json", app)
        save(self.folder/"storage.json", dict(keys=keys, pins=pins))

    def preflight(self, step):
        self.issue = "setup"
        original = read(self.folder/"storage.json")
        require(original["keys"] == self.credentials(), "Executor credentials changed")
        self.pins = original["pins"]
        self.issue = "workload"
        before_stop = step in ("stage", "seed", "final")
        require(self.workload(stopped=not before_stop) == read(self.folder/"approved-deployment.json"),
                "Approved Deployment changed")
        if step != "release":
            check_bindings(kubectl_read, self.b)
        if before_stop:
            self.check_consumers(read(self.folder/"approved-deployment.json")["uid"])
            self.issue = "setup"
            self.issue = "cluster"
            require(self.pins == cluster.pins(self.b), "SMB volume identities changed")
            cluster.check_inventory(self.b, kubectl_read, stopped=False)
            self.baseline = None
            if step == "final":
                from .smb_delta import validate
                self.baseline = read(self.folder/"seed.json")
                validate(self.b, self.baseline)
                self.observer.initial(seed=self.baseline["sha256"])
            elif self.p.get("automatic"):
                require(not (self.folder/"seed.json").exists(), "Resume the matching seed")
                self.observer.initial()
            self.issue = "workload"
        else:
            self.issue = step
            self.check_cluster()
            stage = read(self.folder/"stage.json")
            require(stage["contract"] == cluster.CONTRACT and stage["guardUids"] == self.guards,
                    "SMB protection changed since final copy")

    def protect(self, *, seed):
        self.issue = "cluster"
        self.guards = cluster.install(self.runner, kubectl_read, seed=seed)
        check_bindings(kubectl_read, self.b)
        self.check_consumers(self.p["deploymentUid"])
        nodes = cluster.check_inventory(self.b, kubectl_read, stopped=False)
        if not seed:
            save(self.folder/"writer-nodes.json", nodes)

    def check_cluster(self, *, seed=False):
        self.issue = "cluster"
        self.guards = cluster.check_hold(self.runner, kubectl_read, seed=seed)
        cluster.check_inventory(self.b, kubectl_read, stopped=not seed)
        if not seed:
            nodes = read(self.folder/"writer-nodes.json")
            require(cluster.ready_nodes(nodes, kubectl_read) == nodes, "Original SMB writer node changed")

    # The shared pool coordinates demand across plans. The executor must still establish
    # the correct writer state for a seed or a stopped final copy.
    def run_copy(self, *, live=False, seed=None):
        from .handoff_slots import admission
        with admission(self.runner, "copy", live=live):
            return self._run_admitted(live, seed)

    def _run_admitted(self, live, seed):
        docs = copy_job(self.p, live=live, seed=seed)
        try:
            if self.p.get("rebootRecovery"):
                from .smb_reboot import run
                proof = run(self, live, seed)
            else:
                proof = self.runner.bundle(docs)
        except Exception:
            name = docs[-1]["metadata"]["name"]
            self.copy_issue(name)
            raise
        self.summary = {k: proof[k] for k in queue.COUNTS if k in proof}
        return proof

    def seed(self):
        from .smb_delta import validate
        require(queue.smb_two_stage(self.p)
                and not (self.folder/"seed.json").exists(), "Online SMB copy not approved")
        self.issue = "freeze"
        self.protect(seed=True)
        try:
            self.issue = "copy"
            proof = self.run_copy(live=True)
            validate(self.b, proof)
        finally:
            previous, self.issue = self.issue, "seal"
            self.check_cluster(seed=True)
            self.issue = previous
        self.issue = "readback"
        self.observer.initial(seed=proof["sha256"])
        check_bindings(kubectl_read, self.b)
        require(self.workload(stopped=False) == read(self.folder/"approved-deployment.json"),
                "Deployment changed while seeding")
        self.check_consumers(self.p["deploymentUid"])
        cluster.remove_seed(self.runner, kubectl_read)
        save(self.folder/"seed.json", proof)

    def copy(self):
        check_bindings(kubectl_read, self.b)
        require(self.workload(stopped=True) == read(self.folder/"approved-deployment.json"),
                "Deployment changed during shutdown")
        self.issue = "freeze"
        stage = None
        try:
            self.check_cluster()
            self.issue = "copy"
            proof = self.run_copy(seed=getattr(self, "baseline", None))
            stage = smb_portable.prepare(kubectl_read, self.b, self.pins, proof)
            stage.update(contract=cluster.CONTRACT, guardUids=self.guards)
            replica_handoff.validate_stage(stage)
            save(self.folder/"proof.json", proof)
        finally:
            previous, self.issue = self.issue, "seal"
            self.check_cluster()
            self.issue = previous
        self.issue = "readback"
        self.observer.check(stage, full=True)
        return stage

    def copy_issue(self, name):
        from .private_executor import kubectl
        # A recoverable copy uses a directly owned Pod. Consult only the
        # latest recorded attempt and never expose arbitrary logs to the UI.
        for kind, attempt in (("Pod", name + "-retry"), ("Pod", name), ("Job", name)):
            key = "/".join((kind, self.runner.ops, attempt))
            if key not in self.runner.resources:
                continue
            try:
                worker = self.runner.read(key)
                if kind == "Pod" and worker.get("status", {}).get("phase") != "Failed":
                    return
                report = kubectl("-n", self.runner.ops, "logs", kind.lower() + "/" + attempt)
                self.runner.read(key)
                if (isinstance(report, dict) and set(report) == {"issue"}
                        and report["issue"] in queue.ISSUES):
                    self.issue = report["issue"]
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                pass
            return

    # Recheck the switch and independent readback after draining the copy. A successful
    # seed alone says nothing about changes made while writers were still active.
    def open_destination(self, stage):
        from .private_executor import drain
        self.issue = "readback"
        drain(self.b)
        self.observer.check(stage, full=True)
        require(self.runner.audit(stage, "ready-to-reopen") == read(self.folder/"switch.json")["uid"],
                "Switch changed before release")
        require(self.workload(stopped=True) == read(self.folder/"approved-deployment.json"),
                "Deployment changed before opening storage")
        self.runner.wait_peers("verified")
        self.issue = "release"
        self.check_cluster()


def serve(route_file, folder, once=False):
    """A route is captured only once, including when a service restarts after the switch."""
    from .private_executor import Runner, exclusive
    with exclusive(folder):
        route = read(route_file)
        selection = folder/"selection.json"
        if selection.exists():
            saved = read(selection)
            require(saved["route"] == receipt_digest(route), "Use a new approval for changed settings")
            binding = saved["binding"]
        else:
            binding = capture(route)
            save(selection, dict(route=receipt_digest(route), binding=binding))
        runner = Runner(dict(route, portable=True, binding=binding), folder)
        if not runner.state.exists():
            if route.get("automatic"):
                from .smb_auto import provision
                provision(runner)
            runner.register()
        while runner.once() and not once:
            time.sleep(3)
        if route.get("automatic") and read(runner.state)["row"]["status"] in ("Released", "Blocked"):
            from .smb_auto import retire
            retire(runner)


def watch(routes, folder, site=None):
    """One long-lived service for administrator-approved routes, one process per live pair."""
    from .private_executor import exclusive
    with exclusive(folder):
        if site:
            routes.mkdir(mode=0o700, exist_ok=True)
        require(routes.is_dir() and not routes.is_symlink() and routes.stat().st_uid == os.geteuid()
                and routes.stat().st_mode & 0o077 == 0, "Use a private, operator-owned route directory")
        children = {}
        finished = set()
        next_scan = 0
        while True:
            if site and time.monotonic() >= next_scan:
                from .smb_auto import discovery
                try:
                    discovery(site, routes)
                except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                    print("Could not refresh SMB discovery. Review site policy.", flush=True)
                next_scan = time.monotonic() + 30
            for name, process in list(children.items()):
                if process.poll() is not None:
                    del children[name]
                    if process.returncode == 0:
                        finished.add(name)
            for path in sorted(routes.glob("*.json")):
                name = path.stem
                if name in children or name in finished or not k8s_subdomain(name) or path.is_symlink():
                    continue
                if not path.is_file() or path.stat().st_uid != os.geteuid() or path.stat().st_mode & 0o077:
                    continue
                children[name] = subprocess.Popen([sys.executable, "-m", "k8ator.smb_dashboard", "serve",
                                                   "--route", str(path), "--state", str(folder/name)])
            time.sleep(10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("worker", "serve", "watch", "discover"))
    parser.add_argument("--route", type=Path)
    parser.add_argument("--state", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "worker":
        from .smb_kubernetes import require_data_pod
        require_data_pod()
        # Kubernetes merges stdout and stderr in Pod logs. A transport warning
        # must neither leak diagnostics nor precede the one JSON receipt.
        import logging
        logging.disable(logging.CRITICAL)
        sys.exit(copy_worker())
    if not (args.route and args.state):
        parser.error("Select a protected route and a private state directory")
    from .block_cutover import in_cluster_execution
    require(in_cluster_execution(), "Use a Kubernetes coordinator Pod and ServiceAccount")
    if args.action == "discover":
        watch(args.state/"approved", args.state, args.route.absolute())
    elif args.action == "watch":
        watch(args.route, args.state)
    else:
        serve(args.route, args.state)


if __name__ == "__main__":
    main()
