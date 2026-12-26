"""Start private SMB discovery inside a dedicated Kubernetes Pod."""
import json
import os
from pathlib import Path
import shutil

from .block_cutover import in_cluster_execution
from .smb_dashboard import watch
from .smb_kubernetes import enabled
from .smb_streams import require


def check_site(site, console, namespaces):
    """Restrict the policy to watched tenant namespaces and data-plane SMB accounts."""
    enabled(site)
    allowed = {"namespaces", "servers", "exclusive", "fullEnumeration", "sameSecurityDomain", "targets",
               "console", "excludeLocalDomains", "image", "smbImage", "workerRecovery", "twoStage",
               "trustOutOfService", "kubernetesOnly"}
    require(set(site) <= allowed and console and site["console"] == console and
            site["namespaces"] and set(site["namespaces"]) <= set(namespaces) - {console},
            "Use the watched namespaces and the in-cluster SMB policy only")
    for server in site["servers"].values():
        require(set(server) == {"shares", "mover", "auditor", "denied"}, "Only SMB data access is permitted")
        for key in ("mover", "auditor", "denied"):
            require(set(server[key]) <= {"username", "password", "authProtocol"}, "Unsupported SMB account setting")


def main():
    require(in_cluster_execution() and not os.getenv("KUBERNETES_MASTER") and os.geteuid() != 0,
            "Use a non-root Kubernetes Pod with a ServiceAccount")
    require(shutil.which("kubectl") and shutil.which("openssl"), "Missing coordinator dependencies")
    os.umask(0o077)
    site = json.loads(Path("/policy/site.json").read_bytes())
    check_site(site, os.environ["K8ATOR_CONSOLE_NAMESPACE"], os.environ["K8ATOR_WATCH"].split(","))
    # Refuse to start if the projected API identity cannot read the approved scope.
    from .smb_handoff import kubectl_read
    for namespace, uid in site["namespaces"].items():
        meta = kubectl_read("/api/v1/namespaces/" + namespace)["metadata"]
        require(meta["uid"] == uid and not meta.get("deletionTimestamp"), "Watched namespace changed")
    # Copy the projected Secret once into an owner-only file on tmpfs. Never
    # follow links or change the mode of a volume provided by the kubelet.
    path = Path("/tmp/site.json")
    path.unlink(missing_ok=True)
    with path.open("x") as f:
        json.dump(site, f)
    root = Path("/state/coordination")
    print("Starting Kubernetes-only SMB discovery", flush=True)
    watch(root/"approved", root, path)


if __name__ == "__main__":
    main()
