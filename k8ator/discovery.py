"""Separate live cluster visibility from identity-bound migration operations."""
import os
import re
import time
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock
from urllib.parse import unquote, urlsplit


# Keep in sync with the quickstart Helm exclusions. An explicit scoped install
# has its own policy and never inherits grants from this discovery mechanism.
PROTECTED = frozenset({
    "default", "openshift", "cert-manager", "ingress-nginx", "local-path-storage",
    "metallb-system", "longhorn-system", "rook-ceph", "cattle-system", "calico-system",
    "tigera-operator", "istio-system", "trident", "flux-system", "argocd", "monitoring",
    "storage-system", "kube-system",
})
PREFIXES = ("kube-", "openshift-", "cattle-", "k8ator-", "calico-", "cilium-", "istio-",
            "knative-", "rook-", "rancher-")
NAME = re.compile(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?")
UID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
CHANGED = "Namespace identity or access changed. Reload the dashboard."


def configured_names():
    """Cluster discovery never inherits the pod's own namespace or a static list."""
    if (os.environ["K8ATOR_DISCOVERY"] not in ("inventory", "quickstart")
            or os.getenv("K8ATOR_NAMESPACES") != "" or os.getenv("K8ATOR_SCHEDULE_NAMESPACE") != ""
            or "K8ATOR_NAMESPACE_UIDS" in os.environ or os.getenv("K8ATOR_CONTROLLER") != "scoped"):
        raise ValueError("Invalid cluster discovery configuration")
    return []


class Discovery:
    def __init__(self, scope, controller_namespace):
        if list(scope) != configured_names() or os.getenv("K8ATOR_HANDOFF_QUEUE") == "enabled":
            raise ValueError("Invalid discovery controller configuration")
        self.mode = os.environ["K8ATOR_DISCOVERY"]
        self.controller_namespace = controller_namespace
        self._workloads = {}
        self._refresh_after = 0
        self._lock = Lock()
        if self.mode == "inventory" and os.getenv("K8ATOR_RECONCILE") == "1":
            raise ValueError("Inventory cannot run scheduled migrations")

    def protected(self, ns):
        return ns == self.controller_namespace or ns in PROTECTED or ns.startswith(PREFIXES)

    def reason(self, ns):
        if self.protected(ns):
            return "Protected namespace"
        if self.mode == "inventory":
            return "Inventory only"
        return CHANGED

    def eligible(self, ns):
        return (self.mode == "quickstart" and isinstance(ns, str) and NAME.fullmatch(ns) is not None
                and not self.protected(ns))

    def identity(self, ns, item):
        """Only a live, active Namespace can supply an operation's identity."""
        if not self.eligible(ns) or not isinstance(item, dict) or item.get("code"):
            return None
        meta, status = item.get("metadata") or {}, item.get("status") or {}
        if (not isinstance(meta, dict) or not isinstance(status, dict) or meta.get("name") != ns
                or meta.get("deletionTimestamp") or status.get("phase") != "Active"):
            return None
        uid = meta.get("uid")
        return uid if isinstance(uid, str) and UID.fullmatch(uid) else None

    def roster(self, api):
        """Retain only the name and, for eligible namespaces, the observed UID."""
        names = {}
        for item in api.items("/api/v1/namespaces"):
            ns = item["metadata"]["name"]
            if not NAME.fullmatch(ns) or ns in names:
                raise ValueError("Invalid namespace list")
            names[ns] = self.identity(ns, item)
        return names

    def describe(self, names, ready=True):
        uids = {ns: uid for ns, uid in names.items() if uid and ready}
        return {"discoveryMode": self.mode, "namespaceUids": uids, "writableNamespaces": sorted(uids)}

    def workloads(self, api, *, background=False):
        """Avoid polling empty namespaces or listing ConfigMaps cluster-wide.

        Keep watching an observed workload through a transient PVC gap during
        a switch. A replacement namespace never inherits the old identity.
        Background scans can share a single pass. Dashboard requests always
        refresh and writes require a fresh check of the selected UID.
        """
        if self.mode != "quickstart":
            return {}
        with self._lock:
            if not background or time.monotonic() >= self._refresh_after:
                present = {obj["metadata"]["namespace"] for obj in api.items("/api/v1/persistentvolumeclaims")}
                self._workloads = {ns: uid for ns, uid in self.roster(api).items()
                                   if uid and (ns in present or self._workloads.get(ns) == uid)}
                self._refresh_after = time.monotonic() + 1.5
            return self._workloads

    def request_allowed(self, payload, uid):
        """Reject stale identity hints or nested references to another namespace."""
        ns = payload.get("namespace") if isinstance(payload, dict) else None
        if not self.eligible(ns) or not uid:
            return False
        pending = [payload]
        while pending:
            value = pending.pop()
            if isinstance(value, list):
                pending.extend(value)
            elif isinstance(value, dict):
                if value.get("namespace", ns) != ns or value.get("namespaceUid", uid) != uid:
                    return False
                pending.extend(value.values())
        return True


# Admission, recovery and scheduler helpers share the same Kubernetes client.
# Scope the guard to this request/thread, including each cluster-scoped write.
# Workers, local previews and legacy scoped controllers do not use this context.
_operation = ContextVar("k8ator_discovery_operation", default=None)


@contextmanager
def operation(access, namespace, uid):
    if not getattr(access, "discovery", None):
        yield
        return
    marker = _operation.set((access, namespace, uid))
    try:
        yield
    finally:
        _operation.reset(marker)


def namespace_path(path):
    match = re.fullmatch(r"/(?:api/v1|apis/[^/]+/[^/]+)/namespaces/([^/]+)/.+", unquote(urlsplit(path).path))
    return match.group(1) if match else None


def operation_uid(ns):
    context = _operation.get()
    return context[2] if context and context[1] == ns else None


def matches_operation(item):
    """Check identities already present in saved plans and group journals."""
    context = _operation.get()
    return context is None or (context[1] == item.get("namespace")
                               and item.get("namespaceUid", context[2]) == context[2])


def permitted(method, path):
    context = _operation.get()
    if context is None:
        return True
    access, ns, uid = context
    if namespace_path(path) not in (None, ns):
        return False
    if method == "GET" or path.startswith("/apis/authorization.k8s.io/") or path.startswith("/apis/authentication.k8s.io/"):
        return True
    return access.live(ns, uid)
