"""Private controller console. Access is granted by Kubernetes pods/portforward RBAC."""
import json
from . import journal_codec
from .discovery import Discovery
import os
import re
import time
from threading import Lock, Thread
from urllib.parse import parse_qs, quote

from .group_cutover import RUN_LABEL, journal_config_name, plan_config_name
from .progress import can_cancel_seed, group_status, online_ready
from .provision import PreparationError, check_quota, placement, bind_targets
from .schedule import LABEL, ScheduleError, schedule_name


def local_request(headers, write=False):
    """Reject ambient browser credentials, forwarded hosts and cross-site requests."""
    host = headers.get("Host", "")
    if not re.fullmatch(r"(?:127\.0\.0\.1|localhost|\[::1\])(?::[1-9][0-9]{0,4})?", host):
        return False
    if any(name in headers for name in ("Authorization", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host")):
        return False
    if headers.get("Sec-Fetch-Site", "none") not in ("same-origin", "none"):
        return False
    origin = headers.get("Origin")
    if origin is not None and origin != "http://" + host:
        return False
    if write:
        return (bool(origin) and headers.get("X-K8ator-Request") == "console"
                and headers.get("Content-Type", "").split(";")[0].strip() == "application/json")
    return True


def in_scope(path, scope, payload=None, query=""):
    if path == "/api/group-status":
        fields = parse_qs(query, keep_blank_values=True)
        return (len(fields.get("namespace", [])) == 1 and fields["namespace"][0] in scope
                and all(value in scope for value in fields.get("executorNamespace", [])))
    if path == "/api/migration-plan":
        return True
    if not isinstance(payload, dict) or payload.get("namespace") not in scope:
        return False
    if path == "/api/schedule":
        request = payload.get("request")
        return isinstance(request, dict) and request.get("namespace") == payload["namespace"]
    return path in {"/api/handoff", "/api/group-review", "/api/untracked", "/api/cutover-cancel", "/api/prepare", "/api/manual-pv-stage", "/api/cutover-eligibility", "/api/cutover", "/api/cutover-resume",
                    "/api/cutover-restore", "/api/cutover-rollback", "/api/group-warm", "/api/group-control",
                    "/api/group-readback", "/api/schedule/cancel", "/api/schedule/reconcile", "/api/nfs-binding-plan",
                    "/api/remote-block-plan", "/api/remote-files-plan", "/api/smb-binding-plan", "/api/snapshot-source-plan"}


def attributes(group, resource, verb, namespace="", name=""):
    resource, _, subresource = resource.partition("/")
    result = {"resource": resource, "verb": verb, "group": group}
    if namespace:
        result["namespace"] = namespace
    if name:
        result["name"] = name
    if subresource:
        result["subresource"] = subresource
    return result


# Include cluster-scoped objects even for a single-namespace install. A namespaced claim
# can still require inspection and reservation of a cluster-scoped volume.
def required_access(scope, discovery=None):
    if discovery:
        yield attributes("", "namespaces", "list")
        yield attributes("", "persistentvolumeclaims", "list")
        if discovery.mode == "inventory":
            for verb in ("get", "list"):
                yield attributes("storage.k8s.io", "storageclasses", verb)
            return
        # The quickstart ClusterRole grants the same workload permissions
        # cluster-wide. Ask once per permission, never once per discovered ns.
        scope = ("",)
    for group, resource, verbs in [
        ("", "persistentvolumes", "get update patch"),
        ("storage.k8s.io", "storageclasses", "get list"),
        ("storage.k8s.io", "volumeattachments", "get list watch"),
        ("rbac.authorization.k8s.io", "clusterroles", "get create"),
        ("rbac.authorization.k8s.io", "clusterrolebindings", "get create"),
    ]:
        for verb in verbs.split():
            yield attributes(group, resource, verb)
    if not discovery:
        yield attributes("", "namespaces", "get", name="kube-system")
    for ns in scope:
        yield attributes("", "namespaces", "get", name=ns)
        for group, resources, verbs in [
            ("", "persistentvolumeclaims", "get list watch create update patch delete"),
            ("", "pods", "get list watch create patch delete"),
            ("", "resourcequotas", "list"),
            ("", "pods/log", "get"), ("", "serviceaccounts", "get create"),
            ("", "configmaps", "get list create update patch"),
            ("apps", "deployments statefulsets replicasets daemonsets", "get list watch"),
            ("apps", "deployments statefulsets", "update patch"),
            ("apps", "deployments/scale statefulsets/scale", "get patch update"),
            ("batch", "jobs cronjobs", "get list watch"), ("batch", "jobs", "create patch delete"),
            ("autoscaling", "horizontalpodautoscalers", "get list watch"),
            ("rbac.authorization.k8s.io", "roles rolebindings", "get list create delete"),
        ]:
            for resource in resources.split():
                for verb in verbs.split():
                    yield attributes(group, resource, verb, ns)


class Access:
    """Cache startup checks. Every actual operation still passes Kubernetes authorization."""

    def __init__(self, scope, mode, executor, kube, token):
        discovering = "K8ATOR_DISCOVERY" in os.environ
        if mode not in ("scoped", "lab") or (mode != "scoped" if discovering else not scope) or not re.fullmatch(
                r"system:serviceaccount:[a-z0-9-]+:k8ator-controller", executor):
            raise ValueError("Invalid controller identity, scope or mode")
        self.discovery = Discovery(scope, executor.split(":")[2]) if discovering else None
        if set(scope).intersection({"default", "kube-system", "kube-public", "kube-node-lease", executor.split(":")[2]}):
            raise ValueError("Use a separate trusted namespace for migration targets")
        self.scope, self.mode, self.executor = tuple(scope), mode, executor
        self.kube, self.token = kube, token
        self.lock, self.expires = Lock(), 0
        self.state = {"ready": False, "problems": ["Checking access"]}
        self.probe_lock = Lock()
        self.checking = False

    def live(self, ns, uid):
        """A stale client or previous discovery pass cannot act on a replacement."""
        if not self.discovery:
            return ns in self.scope
        if not self.discovery.eligible(ns) or not uid:
            return False
        try:
            item = self.kube("GET", "/api/v1/namespaces/" + ns, None, self.token())
            return self.discovery.identity(ns, item) == uid
        except (OSError, ValueError, AttributeError, TypeError):
            return False

    def probe(self):
        """Never make the short HTTP readiness probe wait for Kubernetes reviews."""
        if not self.discovery:
            return self.check()

        def refresh():
            try:
                self.check(force=True)
            finally:
                with self.probe_lock:
                    self.checking = False

        with self.probe_lock:
            remaining = self.expires - time.monotonic()
            if remaining <= (30 if self.state["ready"] else 0) and not self.checking:
                self.checking = True
                Thread(target=refresh, name="k8ator-access", daemon=True).start()
            if remaining <= 0:
                return {"ready": False, "problems": ["Checking access"]}
            return self.state

    def check(self, *, force=False):
        with self.lock:
            if not force and self.expires > time.monotonic():
                return self.state
            problems = []
            try:
                token = self.token()
                identity = self.kube("POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews",
                                     {"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"}, token)
                if identity.get("status", {}).get("userInfo", {}).get("username") != self.executor:
                    problems.append("Unexpected controller identity")
                else:
                    for attr in required_access(self.scope, self.discovery):
                        review = self.kube("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews",
                                           {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
                                            "spec": {"resourceAttributes": attr}}, token)
                        if review.get("status", {}).get("allowed") is not True or review["status"].get("denied"):
                            resource = attr["resource"] + ("/" + attr["subresource"] if "subresource" in attr else "")
                            problems.append(f"{attr.get('namespace', 'cluster')} · {attr['verb']} {resource}")
            except (OSError, ValueError, AttributeError, TypeError):
                problems.append("Could not verify Kubernetes access")
            self.state = {"mode": self.mode, "account": "k8ator-controller", "namespaces": self.scope,
                          "ready": not problems, "problems": problems}
            maximum = os.getenv("K8ATOR_PARALLEL_COPIES", "auto")
            self.state["planCopyMax"] = int(maximum) if maximum != "auto" else 200
            from .fidelity import file_owner_enabled
            self.state["fileOwnerNamespaces"] = [ns for ns in self.scope if file_owner_enabled(ns)]
            from .unix_nfs import dashboard_settings
            self.state["unixNfsNamespaces"] = [ns for ns in self.scope if dashboard_settings(ns)]
            if os.getenv("K8ATOR_VERIFY_VOLUME_LABELS") == "1":
                self.state["labelNamespaces"] = self.state["fileOwnerNamespaces"]
            self.state["workloads"] = [
                {"namespace":r["namespace"],"kind":r["kind"],"name":r["name"],
                 "manager": (r.get("manager") or {}).get("kind")}
                for r in json.loads(os.getenv("K8ATOR_WORKLOAD_POLICIES") or "[]") if r["namespace"] in self.scope
            ]
            self.expires = time.monotonic() + (180 if not problems else 8)
            return self.state


def next_control(data, namespace, run_id, action, not_before=None, now=None):
    """Only the waiting worker may take another request. A pending final is irrevocable."""
    try:
        journal = journal_codec.decode(data["journal"])
        previous = json.loads(data.get("control") or "{}")
        number = previous.get("n", 0)
        if action == "cancel":
            if (journal.get("namespace") != namespace or journal.get("runId") != run_id
                    or type(number) is not int or number < 0 or number != journal.get("refreshNumber", 0)
                    or journal.get("scheduleKind") != "final" or journal.get("finalRequested")):
                raise ScheduleError("This run cannot be cancelled here.", status=409)
            if previous.get("action") == "cancel":
                return data["control"]  # Idempotent after a lost HTTP response.
            if not can_cancel_seed(journal) or previous.get("action") not in (None, "refresh"):
                raise ScheduleError("Cancellation requires a verified online copy still waiting for cutover.", status=409)
            return json.dumps({"action": "cancel", "n": number})
        if action in ("schedule", "unschedule"):
            from .schedule import group_time
            kind = journal.get("scheduleKind")
            waiting = (kind == "offline" and journal.get("phase") == "waiting-start"
                       and not journal.get("startClaimed")) or (
                       kind == "final" and journal.get("phase") in ("adopted", "copying", "warm", "refreshing")
                       and not journal.get("finalRequested"))
            if (not waiting or journal.get("namespace") != namespace or journal.get("runId") != run_id
                    or previous.get("action") not in (None, "refresh")):
                raise ScheduleError("The scheduled step has already started or cannot be changed", status=409)
            if action == "schedule":
                previous["notBefore"] = group_time(not_before, now if now is not None else time.time())
            elif not previous.pop("notBefore", None):
                raise ScheduleError("No pending schedule", status=409)
            elif kind == "offline":
                previous["action"] = "cancel"
            return json.dumps(previous)
        ready = (journal.get("namespace") == namespace and journal.get("runId") == run_id
                 and online_ready(journal) and previous.get("action") in (None, "refresh")
                 and type(number) is int and number >= 0 and number == journal.get("refreshNumber", 0))
    except (TypeError, AttributeError, KeyError, ValueError):
        ready = False
    if not ready or action not in ("refresh", "finalize"):
        raise ScheduleError("Reload the run. It is not waiting for a new copy or switch.", status=409, code="conflict")
    request = {"action": action, "n": number + (1 if action == "refresh" else 0)}
    if action == "refresh" and previous.get("notBefore"):
        request["notBefore"] = previous["notBefore"]
    return json.dumps(request)


def timed_status(journal, data, get=None):
    report = group_status(journal)
    if report.get("deviceCheck", {}).get("state") == "failed":
        from .reader_diagnostics import retry_state
        report["coordinatorRetry"] = retry_state(journal, get)
    kind = journal.get("scheduleKind")
    if report["status"] in ("Running", "Staged"):
        if journal.get("finalRequested") or journal.get("phase") == "finalizing":
            report["transferStep"] = "final"
        elif journal.get("phase") == "swapping":
            report["transferStep"] = "switch"
        elif kind == "final":
            report["transferStep"] = "online"
        elif kind != "offline" or journal.get("startClaimed"):
            report["transferStep"] = "offline"
    if journal.get("cancelledSchedule"):
        report.update(status="Cancelled", operation="Scheduled copy cancelled")
    elif kind in ("final", "offline") and not journal.get("finalRequested") and not journal.get("startClaimed"):
        from .schedule import start_window
        control = json.loads(data.get("control") or "{}")
        if control.get("action") in ("finalize", "start", "cancel"):
            report.pop("canFinalize", None)
            report["transferStep"] = {"finalize": "final", "start": "offline", "cancel": "cancelling"}[control["action"]]
        elif journal.get("phase") in ("adopted", "copying", "warm", "refreshing", "waiting-start"):
            report["scheduleKind"] = kind
            if control.get("notBefore"):
                when = control["notBefore"]
                report.update(scheduledFor=when, window=start_window(when, time.time()))
            if control.get("n", 0) != journal.get("refreshNumber", 0):
                report.pop("canFinalize", None)
    if report.get("canFinalize") and can_cancel_seed(journal):
        report["canCancelSeed"] = True
    return report


def _records(api, namespace, selector):
    cursor = ""
    while True:
        url = f"/api/v1/namespaces/{namespace}/configmaps?labelSelector={quote(selector, safe='')}&limit=100"
        page = api.get(url + "&continue=" + quote(cursor, safe=""))
        yield from page["items"]
        cursor = page.get("metadata", {}).get("continue", "")
        if not cursor:
            return


def activity(api, scope):
    """Return an allowlisted view. Never return ConfigMap data or arbitrary labels."""
    rows = {}
    unreadable = 0
    for ns in scope:
        grouped = list(_records(api, ns, RUN_LABEL))
        for selector, key, name_for in ((LABEL+"=true", "schedule", schedule_name),
                                         (RUN_LABEL, "plan.json", plan_config_name),
                                         (RUN_LABEL, "journal", journal_config_name)):
            for obj in (grouped if selector == RUN_LABEL else _records(api, ns, selector)):
                if key not in (obj.get("data") or {}):
                    continue
                try:
                    meta = obj["metadata"]
                    data = (journal_codec.decode if key == "journal" else json.loads)(obj["data"][key])
                    rid = data["runId"]
                    if (data["namespace"] != ns or not re.fullmatch(r"[a-z0-9][-a-z0-9.]{0,39}", rid)
                            or meta["name"] != name_for(ns, rid)):
                        continue
                    row = {"namespace": ns, "runId": rid, "created": meta.get("creationTimestamp"),
                           "stage": "Starting", "claims": [], "schedule": None}
                    if key == "schedule":
                        row.update(schedule=data.get("notBefore"), stage=data["status"])
                    elif key == "plan.json":
                        row.update(claims=[m["sourceClaim"] for m in data["members"]])
                    else:
                        report = timed_status(data, obj["data"], api.get)
                        stage = report["status"]
                        if report.get("coordinatorRetry"):
                            stage = {"active": "Disk check failed · retry running",
                                     "waiting": "Disk check failed · waiting for retry",
                                     "unknown": "Disk check failed · retry unknown",
                                     "ended": "Disk check failed · job ended"}[report["coordinatorRetry"]]
                        elif stage == "Complete":
                            scale = data.get("scale") or {}
                            if report.get("ownership") and report["ownership"].get("resumed"):
                                stage = "Reconciled"
                            elif report.get("ownership") and report["ownership"].get("phase") in ("Git updated","Template saved","Template updated","Resuming"):
                                stage = report["ownership"]["phase"]
                            elif scale and all(v.get("restored") for v in scale.values()):
                                stage = "Replicas restored"
                            elif (report.get("freshClient") or {}).get("matched") is False:
                                stage = "Verification failed"
                            elif (report.get("freshClient") or {}).get("matched") is True:
                                stage = "Verified"
                            else:
                                stage = "Claims switched"
                        elif report.get("scheduledFor"):
                            row["scheduledFor"] = report["scheduledFor"]
                            stage = ("Window missed" if report["window"] == "missed" else
                                     "Final sync scheduled" if report["scheduleKind"] == "final" else "Copy scheduled")
                        elif report.get("canFinalize"):
                            stage = "Ready for final sync"
                        elif report.get("transferStep") == "final" and stage in ("Running", "Staged"):
                            stage = "Final sync"
                        row.update(stage=stage, claims=list(data["members"]))
                    if not isinstance(row["stage"], str) or not all(isinstance(x, str) for x in row["claims"]):
                        raise ValueError("malformed history")
                    prior = rows.get((ns, rid))
                    if prior:
                        if key == "plan.json":
                            prior["claims"] = row["claims"]
                            continue
                        row["schedule"] = prior["schedule"]
                        row["created"] = prior["created"]
                        if prior["stage"] == "NeedsReview":
                            row["stage"] = "NeedsReview"
                    rows[ns, rid] = row
                except (ValueError, TypeError, AttributeError, KeyError):
                    unreadable += 1
    return {"items": sorted(rows.values(), key=lambda x: str(x["created"]), reverse=True), "unreadable": unreadable}


def prepare(payload, snapshot, kube, token):
    """Validate the whole batch, then create or approve exactly the reviewed objects."""
    from .cutover_api import k8s_subdomain
    from .inventory import replacement_risk
    from .group_cutover import OPT_IN, OPT_IN_VALUE
    ns, action, rows = payload.get("namespace"), payload.get("action"), payload.get("rows")
    if (set(payload) != {"namespace", "action", "rows"} or action not in ("provision", "approve")
            or not isinstance(rows, list) or not 1 <= len(rows) <= 200):
        raise PreparationError("Review the claims again before preparing them.")
    inventory = {item["name"]: item for item in snapshot["inventory"]["claims"]
                 if item["ns"] == ns and not item.get("readOnly")}
    classes = {item["name"]: item for item in snapshot["classes"]}
    collection = "/api/v1/namespaces/" + ns + "/persistentvolumeclaims"
    tasks = []
    names, destinations = set(), set()
    for row in rows:
        fields = {"name", "uid", "destination", "storageClass"} if action == "provision" else {"name", "uid"}
        if not isinstance(row, dict) or set(row) != fields or not k8s_subdomain(row["name"]):
            raise PreparationError("Unexpected claim details. Refresh inventory.")
        name = row["name"]
        claim = inventory.get(name)
        if (name in names or not claim or claim["uid"] != row["uid"] or claim.get("risk")
                or claim["phase"] != "Bound" or not claim.get("pv") or not claim.get("capacity")):
            raise PreparationError(f"{name} changed, was repeated or is no longer bound. Refresh inventory.")
        names.add(name)
        if action == "approve":
            obj = kube("GET", collection + "/" + name, None, token)
            meta = obj.get("metadata", {})
            if (replacement_risk(meta) or meta.get("uid") != row["uid"] or not meta.get("resourceVersion") or meta.get("deletionTimestamp")
                    or obj.get("spec", {}).get("volumeName") != claim["pv"] or obj.get("status", {}).get("phase") != "Bound"):
                raise PreparationError(f"{name} changed before approval. Refresh inventory.")
            current = (meta.get("annotations") or {}).get(OPT_IN)
            if current not in (None, OPT_IN_VALUE):
                raise PreparationError(f"{name} has an explicit migration policy. Resolve it before approval.")
            if current is None:
                body = {"metadata": {"resourceVersion": meta["resourceVersion"], "uid": row["uid"],
                                     "annotations": {OPT_IN: OPT_IN_VALUE}}}
                tasks.append(("PATCH", collection + "/" + name, name, body))
        else:
            target, storage = row["destination"], row["storageClass"]
            if (not k8s_subdomain(target) or target in destinations or target in inventory
                    or not isinstance(storage, str) or storage not in classes
                    or not claim.get("accessModes") or claim.get("mode") not in ("Filesystem", "Block")):
                raise PreparationError(f"{name} needs a valid unused destination and an existing StorageClass.")
            destinations.add(target)
            obj = {"apiVersion": "v1", "kind": "PersistentVolumeClaim", "metadata": {
                "namespace": ns, "name": target, "annotations": {OPT_IN: OPT_IN_VALUE, "k8ator.example/staging-source":row["uid"]}},
                "spec": {"storageClassName": storage, "volumeMode": claim["mode"], "accessModes": claim["accessModes"],
                         "resources": {"requests": {"storage": claim["capacity"]}}}}
            tasks.append(("POST", collection, target, obj))
    affinities = {}
    image = os.environ.get("K8ATOR_CUTOVER_IMAGE")
    if action == "provision":
        try:
            quotas = kube("GET", f"/api/v1/namespaces/{ns}/resourcequotas", None, token)
            check_quota(quotas, [body for _, _, _, body in tasks])
            for row in rows:
                if classes[row["storageClass"]].get("volumeBindingMode") != "WaitForFirstConsumer":
                    continue
                if not image:
                    raise PreparationError("A controller worker image is required for delayed binding.")
                source = inventory[row["name"]]
                pv = kube("GET", "/api/v1/persistentvolumes/" + source["pv"], None, token)
                affinities[row["destination"]] = placement(source, pv)
        except (OSError, KeyError) as error:
            raise PreparationError("Unable to confirm quota or placement before provisioning.") from error
    done, delayed, identities = [], [], {}
    for method, path, name, body in tasks:
        try:
            result = kube(method, path, body, token)
        except OSError:
            result = {}
        meta = result.get("metadata", {})
        if (not meta.get("uid") or meta.get("name") != name or meta.get("namespace") != ns
                or (meta.get("annotations") or {}).get(OPT_IN) != OPT_IN_VALUE
                or (method == "PATCH" and meta["uid"] != body["metadata"]["uid"])):
            raise PreparationError(f"Stopped at {name} after {len(done)} confirmed changes. Refresh inventory before retrying.")
        done.append(name)
        identities[name] = meta['uid']
        if name in affinities and result.get("status", {}).get("phase") != "Bound":
            delayed.append((name, meta["uid"], affinities[name]))
    warnings = bind_targets(ns, delayed, kube, token, image) if delayed else []
    return {"action": action, "updated": done, "placementWarnings": warnings, "claimUids": identities}
