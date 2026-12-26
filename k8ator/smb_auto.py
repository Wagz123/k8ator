"""In-cluster SMB discovery under a trusted site policy."""
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from . import replica_handoff, smb_binding
from .cutover_api import k8s_subdomain
from .image_pull import worker_spec
from .nfs4_binding import receipt_digest
from .private_executor import kubectl
from .run_state import save
from .smb_handoff import app_login, check_bindings, kubectl_read
from .smb_streams import require
from . import smb_kubernetes as cluster

SIDES = replica_handoff.SIDES
SERVICE = "smb-verify"


def protected(path):
    require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.geteuid()
            and path.stat().st_mode & 0o077 == 0, "Expected private operator configuration")
    return json.loads(path.read_bytes())


def candidates(claims, deployments):
    """Exactly one in-use source, one unused target and no guessing across ambiguous sets."""
    groups = {}
    for claim in claims:
        meta = claim["metadata"]
        annotations = meta.get("annotations", {})
        if annotations.get("k8ator.example/group-cutover") == "opt-in":
            groups.setdefault(annotations.get("k8ator.example/smb-pair", ""), []).append(meta)
    for members in groups.values():
        if len(members) != 2 or any(m.get("deletionTimestamp") for m in members):
            continue
        apps = {}
        for m in members:
            apps[m["name"]] = [d for d in deployments if any(
                v.get("persistentVolumeClaim", {}).get("claimName") == m["name"]
                for v in d["spec"]["template"]["spec"].get("volumes", []))]
        left, right = members
        if apps[right["name"]]:
            left, right = right, left
        if len(apps[left["name"]]) != 1 or apps[right["name"]]:
            continue
        deployment = apps[left["name"]][0]
        if deployment["metadata"].get("deletionTimestamp") or deployment["spec"]["replicas"] < 1:
            continue
        yield deployment["metadata"], {s: (m["name"], m["uid"]) for s, m in zip(SIDES, (left, right))}


def scope(binding):
    return dict(namespace=binding["namespace"], **{
        s: {k: binding[s]["endpoint"][k] for k in ("host", "share")} for s in SIDES})


def allowed(site, binding):
    cluster.enabled(site)
    require(all(site.get(k) is True for k in ("exclusive", "fullEnumeration", "sameSecurityDomain")),
            "Site policy must authorize exclusive migration with complete identity visibility")
    require(site["namespaces"].get(binding["namespace"]) == binding["namespaceUid"], "Namespace changed")
    for side in SIDES:
        ep = binding[side]["endpoint"]
        server = site["servers"].get(ep["host"], {})
        require(ep["share"] in server.get("shares", {}).get(binding["namespace"], []),
                "Share outside approved namespace scope")


def discovery(site_path, routes):
    site = protected(site_path)
    cluster.enabled(site)
    for ns, uid in site["namespaces"].items():
        require(k8s_subdomain(ns) and ns != site["console"], "Invalid discovery scope")
        try:
            if kubectl_read("/api/v1/namespaces/"+ns)["metadata"]["uid"] != uid:
                continue
            claims = kubectl_read(f"/api/v1/namespaces/{ns}/persistentvolumeclaims")
            deps = kubectl_read(f"/apis/apps/v1/namespaces/{ns}/deployments")
            if any(obj["metadata"].get("continue") for obj in (claims, deps)):
                continue
            from . import smb_targets
            smb_targets.provision(site, ns, claims["items"], deps["items"], kubectl_read, kubectl)
            for app, pair in candidates(claims["items"], deps["items"]):
                name = "smb-" + receipt_digest([uid, pair])[:20]
                path = routes/(name+".json")
                if path.exists():
                    continue
                try:
                    binding = smb_binding.capture(kubectl_read, ns, name, pair)
                    allowed(site, binding)
                    smb_targets.confirm(site, binding)
                except (ValueError, KeyError, subprocess.SubprocessError):
                    continue
                profile = dict(console=site["console"], executor="k8ator-"+name, namespace=ns,
                               runId=name, deployment=app["name"], deploymentUid=app["uid"],
                               site=str(site_path), siteDigest=receipt_digest(site), automatic=True,
                               approvedBinding=receipt_digest(binding), account="switcher",
                               secret="observer", moverSecret="transport",
                               image=site["image"], smbImage=site["smbImage"], exclusive=True,
                               fullEnumeration=True, sameSecurityDomain=True,
                               excludeLocalDomains=site["excludeLocalDomains"])
                profile["kubernetesOnly"] = True
                if site.get("workerRecovery", True) is True:
                    profile["rebootRecovery"] = True
                if site.get("twoStage") is True:
                    profile["twoStage"] = True
                for side in SIDES:
                    profile[side] = dict(scope(binding)[side], **{
                        k: binding[side][k] for k in ("claim", "claimUid", "pvUid")})
                save(path, profile)
        except (KeyError, ValueError, subprocess.SubprocessError):
            print("Could not inventory SMB namespace", ns, flush=True)


def logins(site, binding):
    mover, accounts = {}, {}
    for side in SIDES:
        ep = scope(binding)[side]
        server = site["servers"][ep["host"]]
        clients = {"application": app_login(kubectl_read, binding[side])}
        for role in ("mover", "auditor", "denied"):
            user = server[role]
            require(user["username"] and user["password"], "Missing SMB identity")
            clients[role] = dict(ep, username=user["username"], password=user["password"],
                                 authProtocol=user.get("authProtocol", "negotiate"))
        require(len({v["username"].strip().casefold() for v in clients.values()}) == len(clients),
                "Use distinct application, observer, negative test and mover accounts")
        mover[side] = clients.pop("mover")
        accounts[side] = clients
    return mover, accounts


def manifests(route, binding, pins, site, mover, accounts, cert, key, token):
    ns = route["executor"]
    host = f"{SERVICE}.{ns}.svc"
    observer = dict(url=f"https://{host}:8443/verify", ca=cert, token=token)
    settings = dict(accounts=accounts, token=token, pins=pins, binding=receipt_digest(binding),
                    pair=scope(binding), domains=route["excludeLocalDomains"])
    local = cluster.enabled(site)
    require(local == route.get("kubernetesOnly", False), "SMB protection policy changed")
    settings["kubernetesOnly"] = True
    login = {"credentials.json": json.dumps(mover)}
    if route.get("rebootRecovery"):
        require(local and site.get("workerRecovery", True) is True, "Unexpected worker recovery setting")
        settings["checkpointToken"] = secrets.token_hex(32)
        login["checkpoint.json"] = json.dumps(dict(url=f"https://{host}:8443/checkpoint", ca=cert,
                                                    token=settings["checkpointToken"]))
    def obj(kind, name, **args):
        return dict(apiVersion="v1", kind=kind, metadata=dict(name=name, namespace=ns), **args)

    def secret(name, data):
        return obj("Secret", name, immutable=True, stringData=data)

    labels = {"app.kubernetes.io/name": SERVICE}
    pod = obj("Pod", SERVICE, spec=worker_spec(dict(
        restartPolicy="Always", serviceAccountName=SERVICE, automountServiceAccountToken=False, enableServiceLinks=False,
        securityContext=dict(runAsNonRoot=True, runAsUser=65532, runAsGroup=65532,
                             seccompProfile=dict(type="RuntimeDefault")),
        volumes=[dict(name="private", secret=dict(secretName=SERVICE)),
                 dict(name="scratch", emptyDir=dict(sizeLimit="256Mi"))],
        containers=[dict(name="observer", image=route["smbImage"], imagePullPolicy="IfNotPresent",
                         command=["python", "-m", "k8ator.smb_verify"],
                         securityContext=dict(readOnlyRootFilesystem=True, allowPrivilegeEscalation=False,
                                              capabilities=dict(drop=["ALL"])),
                         volumeMounts=[dict(name="private", mountPath="/private", readOnly=True),
                                       dict(name="scratch", mountPath="/tmp")],
                         readinessProbe=dict(tcpSocket=dict(port=8443), periodSeconds=3))])))
    pod["metadata"]["labels"] = labels
    service = obj("Service", SERVICE, spec=dict(selector=labels, ports=[dict(port=8443, targetPort=8443)]))
    return [secret(route["moverSecret"], login),
            secret(route["secret"], {"observer.json": json.dumps(observer)}),
            secret(SERVICE, {"settings.json": json.dumps(settings), "tls.crt": cert, "tls.key": key}),
            service, pod]


def identity(runner):
    for key in ("Namespace//"+runner.ops, "Pod/"+runner.ops+"/"+SERVICE,
                "Service/"+runner.ops+"/"+SERVICE, "Secret/"+runner.ops+"/"+SERVICE):
        runner.read(key)


class LocalObserver(replica_handoff.Observer):
    """Connect directly to the pinned verifier Service inside this cluster."""
    def __init__(self, runner, config):
        self.runner = runner
        require(config["url"] == f"https://{SERVICE}.{runner.ops}.svc:8443/verify", "Wrong verifier Service")
        super().__init__(config)

    def post(self, payload, *, timeout):
        identity(self.runner)
        return super().post(payload, timeout=timeout)

    def initial(self, *, seed=None):
        request = dict(stage=receipt_digest(self.runner.binding), full=True, challenge=secrets.token_hex(32))
        if seed is not None:
            request['seed'] = seed
        require(self.post(request, timeout=3600) == dict(request, ready=True), "Independent setup check failed")


# Discovery can find a different pair after a site configuration change. Revalidate both
# approved inputs before materializing the temporary verification resources.
def provision(runner):
    p, binding = runner.p, runner.binding
    site = protected(Path(p["site"]))
    require(receipt_digest(site) == p["siteDigest"] and receipt_digest(binding) == p["approvedBinding"],
            "Approved site or claim changed")
    allowed(site, binding)
    check_bindings(kubectl_read, binding)
    app = runner.portable.workload(stopped=False)
    require(app["uid"] == p["deploymentUid"], "Deployment replaced")
    runner.portable.check_consumers(app["uid"])
    local = cluster.enabled(site)
    require(local == p.get("kubernetesOnly", False), "SMB protection policy changed")
    cluster.check_inventory(binding, kubectl_read, stopped=False)
    control = {"kubernetesOnly": True, "site": p["siteDigest"]}
    pins = cluster.pins(binding)
    mover, accounts = logins(site, binding)
    agreed = dict(pins=pins, control=receipt_digest(control))
    ns = runner.ops
    if runner.resources:
        require(protected(runner.folder/"inspection.json") == agreed, "Initial inspection changed")
        runner.read("Namespace//"+ns)
    else:
        save(runner.folder/"inspection.json", agreed)
        runner.create(dict(apiVersion="v1", kind="Namespace", metadata=dict(name=ns)))

    def ensure(obj):
        resource = "/".join([obj["kind"], ns, obj["metadata"]["name"]])
        if resource in runner.resources:
            runner.read(resource)
        else:
            runner.create(obj)

    # Never assume the namespace controller has populated a default account yet.
    ensure(dict(apiVersion="v1", kind="ServiceAccount", metadata=dict(name=SERVICE, namespace=ns),
                automountServiceAccountToken=False))
    server_key = "Secret/"+ns+"/"+SERVICE
    if server_key in runner.resources:
        secret = runner.read(server_key)
        require(secret["immutable"] is True, "Verifier Secret changed")
        data = {k: base64.b64decode(v, validate=True).decode() for k, v in secret["data"].items()}
        settings = json.loads(data["settings.json"])
        require(settings["pins"] == pins and settings["binding"] == receipt_digest(binding),
                "Verifier belongs to another inspection")
        objects = manifests(p, binding, pins, site, mover, accounts,
                            data["tls.crt"], data["tls.key"], settings["token"])
    else:
        require("Secret/"+ns+"/"+p["secret"] not in runner.resources, "Interrupted trust configuration")
        with tempfile.TemporaryDirectory() as tmp:
            key, cert = Path(tmp)/"key", Path(tmp)/"cert"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
                            "-subj", "/CN=smb-verify", "-addext", f"subjectAltName=DNS:{SERVICE}.{ns}.svc",
                            "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
            objects = manifests(p, binding, pins, site, mover, accounts, cert.read_text(),
                                key.read_text(), secrets.token_hex(32))
    # Persist the server key before the matching client material. Only reuse resources by UID.
    for i in (2, 0, 1, 3, 4):
        ensure(objects[i])
    subprocess.run(["kubectl", "-n", ns, "wait", "--for=condition=Ready", "pod/"+SERVICE,
                    "--timeout=180s"], check=True)


def retire(runner):
    """Keep receipts and journals. Remove short-lived credentials and the verification endpoint."""
    if (runner.folder/"retired.json").exists():
        return
    runner.read("Namespace//"+runner.ops)
    for kind, name in [("Pod", SERVICE), ("Service", SERVICE), ("Secret", SERVICE),
                       ("Secret", runner.p["moverSecret"]), ("Secret", runner.p["secret"])]:
        key = "/".join((kind, runner.ops, name))
        if key in runner.resources and kubectl("-n", runner.ops, "get", kind, name,
                                               "--ignore-not-found", "-o", "name", raw=True).strip():
            runner.drop(key)
    save(runner.folder/"retired.json", {"removed": True})
