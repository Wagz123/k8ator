"""Namespaced cutover schedules with compare-and-swap status changes.

A record lives in the target namespace and is keyed by that namespace plus the
run id. The submitting principal is stored. Another caller cannot advance it.
Expected PVC and PV UIDs are read before the fire callback, which is the first
mutating cutover action. Bearer tokens are not stored.
"""

import hashlib
import json
from uuid import uuid4
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

MODES = {"cutover", "warm-sync"}
TERMINAL = {"NeedsReview", "Canceled", "Expired", "Complete", "Succeeded", "Failed"}
PLAN_KEYS = {"namespace", "runId", "sourceClaim", "destinationClaim", "targetStorageClass", "quiesce", "scale", "expected", "sourcePv", "destinationPv", "blockGeometry", "pauseManager"}
IDENTITY_KEYS = {"claimUid", "pvUid"}
SCALE_KEYS = {"apiVersion", "kind", "name"}
TRANSITIONS = {
    ("Scheduled", "Firing"),
    ("Scheduled", "Expired"),
    ("Scheduled", "Canceled"),
    ("Firing", "Submitted"),
    ("Firing", "Dispatching"),
    ("Dispatching", "Submitted"),
    ("Firing", "Expired"),
    ("Firing", "NeedsReview"),
    ("Dispatching", "NeedsReview"),
    ("Submitted", "NeedsReview"),
    ("Submitted", "Succeeded"),
    ("Submitted", "Failed"),
}
TOKEN_FIELDS = {"authorization", "token", "bearer", "password", "secret"}
LABEL = "k8ator.example/schedule"


class ScheduleError(ValueError):
    def __init__(self, message, status=400, code="invalid-request"):
        super().__init__(message)
        self.status = status
        self.code = code


def schedule_name(namespace, run_id):
    digest = hashlib.sha256(f"{namespace}\n{run_id}".encode()).hexdigest()[:20]
    return "k8ator-sch-" + digest


def _when(value):
    if not isinstance(value, str) or not value:
        raise ScheduleError("schedule.notBefore must be an RFC3339 timestamp", code="schedule")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ScheduleError("schedule.notBefore must be an RFC3339 timestamp", code="schedule") from error
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ScheduleError("schedule.notBefore must include a timezone", code="schedule")
    return parsed.astimezone(timezone.utc)


START_WINDOW = 900


def group_time(value, now=None):
    """Normalize a timezone-aware start and reject accidental immediate execution."""
    when = _when(value)
    if now is not None and when.timestamp() <= (now.timestamp() if isinstance(now, datetime) else now):
        raise ScheduleError("Choose a future time for the migration")
    return when.isoformat()


def start_window(value, now):
    # Treat a missed window as a manual decision. Never run a late cutover on restart.
    seconds = now - _when(value).timestamp()
    return "waiting" if seconds < 0 else "due" if seconds < START_WINDOW else "missed"


# Schedules outlive the request and can be read from a ConfigMap. Walk nested structures
# before persisting them so a credential cannot hide inside a plan or a member.
def _reject_tokens(value):
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in TOKEN_FIELDS:
                raise ScheduleError("The caller token must be an Authorization header, not part of the stored schedule", code="token-in-body")
            _reject_tokens(item)
    elif isinstance(value, list):
        for item in value:
            _reject_tokens(item)


def _identities(expected):
    if type(expected) is not dict or set(expected) != {"source", "destination"}:
        raise ScheduleError("expected must name source and destination identities")
    canonical = {}
    for side in ("source", "destination"):
        identity = expected[side]
        if type(identity) is not dict or set(identity) != IDENTITY_KEYS:
            raise ScheduleError(f"expected {side} must contain claimUid and pvUid")
        if any(type(value) is not str or not value for value in identity.values()):
            raise ScheduleError(f"expected {side} identities must be strings")
        canonical[side] = {"claimUid": identity["claimUid"], "pvUid": identity["pvUid"]}
    return canonical


def _plan(request, namespace, run_id):
    if isinstance(request, dict) and request.get("externalWriterExclusion") == "operator-asserted":
        raise ScheduleError("A manual SAN writer exclusion must be confirmed at cutover time")
    if type(request) is not dict or set(request) - PLAN_KEYS:
        raise ScheduleError("A scheduled cutover has an unsupported field")
    if request.get("namespace") != namespace or request.get("runId") != run_id:
        raise ScheduleError("The stored request must name the same namespace and runId")
    for field in ("sourceClaim", "destinationClaim", "targetStorageClass", "quiesce"):
        if type(request.get(field)) is not str:
            raise ScheduleError(f"{field} must be a string")
    scale = request.get("scale", [])
    if type(scale) is not list:
        raise ScheduleError("scale must be a list")
    actions = []
    for item in scale:
        if type(item) is not dict or set(item) != SCALE_KEYS:
            raise ScheduleError("scale actions only name apiVersion, kind, and name")
        if any(type(item[key]) is not str or not item[key] for key in SCALE_KEYS):
            raise ScheduleError("scale actions must be strings")
        actions.append({key: item[key] for key in ("apiVersion", "kind", "name")})
    for field in ("sourcePv", "destinationPv"):
        if type(request.get(field)) is not str or not request.get(field) or "/" in request[field]:
            raise ScheduleError(f"{field} must name the captured volume")
    if request["sourcePv"] == request["destinationPv"]:
        raise ScheduleError("sourcePv and destinationPv must differ")
    if "pauseManager" in request:
        from .ownership import valid_target
        if not valid_target(request["pauseManager"]):
            raise ScheduleError("Select a Deployment or StatefulSet for automatic reconciliation")
    geometry = request.get("blockGeometry")
    if "blockGeometry" in request and geometry not in ("exact", "zero-tail"):
        raise ScheduleError("Scheduled block geometry must be exact or zero-tail")
    return {
        "namespace": namespace,
        "runId": run_id,
        "sourceClaim": request["sourceClaim"],
        "destinationClaim": request["destinationClaim"],
        "sourcePv": request["sourcePv"],
        "destinationPv": request["destinationPv"],
        "targetStorageClass": request["targetStorageClass"],
        "quiesce": request["quiesce"],
        "scale": actions,
        **({"blockGeometry": geometry} if geometry is not None else {}),
        **({"pauseManager": request["pauseManager"]} if "pauseManager" in request else {}),
        "expected": _identities(request.get("expected")),
    }


def validate(payload):
    if type(payload) is not dict:
        raise ScheduleError("Schedule body must be a JSON object")
    allowed = {"namespace", "runId", "mode", "notBefore", "windowSeconds", "request"}
    if set(payload) - allowed:
        raise ScheduleError("Schedule body contains an unsupported field")
    _reject_tokens(payload)
    mode = payload.get("mode")
    if mode not in MODES:
        raise ScheduleError("mode must be cutover or warm-sync")
    namespace, run_id = payload.get("namespace"), payload.get("runId")
    if not isinstance(namespace, str) or not namespace or "/" in namespace:
        raise ScheduleError("namespace is required")
    if not isinstance(run_id, str) or not run_id or "/" in run_id:
        raise ScheduleError("runId is required")
    not_before = _when(payload.get("notBefore"))
    window = payload.get("windowSeconds", 900)
    if type(window) is not int or isinstance(window, bool) or not 1 <= window <= 86400:
        raise ScheduleError("windowSeconds must be an integer from 1 to 86400")
    request = payload.get("request")
    plan = None
    if mode == "cutover":
        plan = _plan(request, namespace, run_id)
    elif request is not None:
        raise ScheduleError("Warm resync is not given a cutover request. This process does not mount claims.")
    return {
        "namespace": namespace,
        "runId": run_id,
        "mode": mode,
        "notBefore": not_before.isoformat(),
        "windowSeconds": window,
        "owner": None,
        "plan": plan,
        "status": "Scheduled",
        "dispatchProtocol": 2,
    }


def plan_digest(plan):
    """Digest of the allowlisted plan. A stored Job manifest is not part of it."""
    body = {key: plan[key] for key in sorted(PLAN_KEYS) if key in plan}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def fixed_dispatch_job(plan, image):
    """Rebuild the one server Job. Callers must not post a stored pod spec."""
    from .group_cutover import normalize_plan, render_bundle
    group = normalize_plan({
        "namespace": plan["namespace"], "runId": plan["runId"], "fidelity": "posix",
        "quiesce": plan["quiesce"], "confirmOverwriteDestination": True, "allowSetRetain": True,
        "image": image, "scale": plan.get("scale") or [],
        "members": [{
            "sourceClaim": plan["sourceClaim"], "destinationClaim": plan["destinationClaim"],
            "targetStorageClass": plan["targetStorageClass"], "volumeMode": "Filesystem",
            "sourcePv": plan["sourcePv"], "destinationPv": plan["destinationPv"],
            "expected": plan["expected"],
        }],
    })
    job = next(obj for obj in render_bundle(group) if obj["kind"] == "Job")
    job["metadata"].setdefault("annotations", {})["k8ator.example/plan-digest"] = plan_digest(plan)
    container = job["spec"]["template"]["spec"]["containers"][0]
    if container.get("command") != ["python", "-m", "k8ator.group_cutover"] or container.get("image") != image:
        raise ScheduleError("Refusing to dispatch a Job that is not the fixed server command", code="noncanonical")
    if "sh" in (container.get("command") or []) or container.get("args") != ["execute", "--plan", "/plan/plan.json"]:
        raise ScheduleError("Refusing to dispatch a noncanonical command", code="noncanonical")
    return job


def observe_job(found, *, name, namespace, digest, job_uid=None, dispatch_id=None):
    """Identity is namespace, plan digest, and Job UID. Completion is separate from the name."""
    state = classify_job(found, name=name, namespace=namespace, digest=digest, job_uid=job_uid, dispatch_id=dispatch_id)
    if state != "ours":
        return state
    status = found.get("status", {})
    if not isinstance(status, dict):
        return "unknown"
    conditions = status.get("conditions", [])
    if not isinstance(conditions, list) or not all(isinstance(item, dict) for item in conditions):
        return "unknown"
    complete = any(item.get("type") == "Complete" and item.get("status") == "True" for item in conditions)
    failed = any(item.get("type") == "Failed" and item.get("status") == "True" for item in conditions)
    # status.failed counts a retry. It is not terminal while the Job can still succeed.
    terminal = "Succeeded" if complete else ("Failed" if failed else None)
    return {"state": "ours", "uid": found["metadata"]["uid"], "terminal": terminal}


def classify_job(found, *, name, namespace, digest, job_uid=None, dispatch_id=None):
    """A same name with a different UID or plan digest is a collision, not this run."""
    if not isinstance(found, dict):
        return "unknown"
    if "code" in found:
        return "absent" if found["code"] == 404 and "metadata" not in found else "unknown"
    meta = found.get("metadata")
    if not isinstance(meta, dict) or not isinstance(meta.get("annotations"), dict):
        return "unknown"
    if dispatch_id and meta["annotations"].get("k8ator.example/dispatch-id") != dispatch_id:
        return "collision"
    if meta.get("name") != name or meta.get("namespace") != namespace:
        return "collision"
    if (meta.get("annotations") or {}).get("k8ator.example/plan-digest") != digest or not meta.get("uid"):
        return "collision"
    if job_uid and meta.get("uid") != job_uid:
        return "collision"
    return "ours"


def delegation_matches(role, binding, spec, now):
    """ResourceNames does not restrict Job create. The create rule is namespace-scoped and must match exactly.

    The reconciler may create Jobs in this one namespace. It posts only the Job regenerated from the
    immutable plan. Separate observation grants can outlive the submission window.
    """
    if not isinstance(role, dict) or not isinstance(binding, dict) or role.get("code") or binding.get("code"):
        return False
    if (role.get("metadata") or {}).get("uid") != spec.get("roleUid"):
        return False
    if (binding.get("metadata") or {}).get("uid") != spec.get("bindingUid"):
        return False
    if (role.get("metadata") or {}).get("namespace") != spec.get("namespace") or (binding.get("metadata") or {}).get("namespace") != spec.get("namespace"):
        return False
    if binding.get("subjects") != [spec.get("subject")] or binding.get("roleRef") != spec.get("roleRef"):
        return False
    expires = _when(spec.get("expires"))
    if now >= expires:
        return False
    if "roleRules" in spec and role.get("rules") != spec["roleRules"]:
        return False
    creates = [rule for rule in role.get("rules") or [] if "create" in (rule.get("verbs") or [])]
    if len(creates) != 1 or creates[0].get("resourceNames") or creates[0].get("resources") != ["jobs"] or creates[0].get("apiGroups") != ["batch"]:
        return False
    return True


def grants_to_revoke(records, roles, bindings, now=None):
    """Close terminal grants immediately. Allow an in-flight setup to persist its record."""
    now = now or datetime.now(timezone.utc)
    live, closed = set(), set()
    for record in records:
        spec = record.get("delegation") or {}
        observer = spec.get("observer") or {}
        terminal = record.get("status") in TERMINAL
        expired = bool(spec.get("expires")) and now >= _when(spec["expires"])
        release = terminal or expired or (observer and record.get("status") == "Submitted")
        for grant, revoke in ((spec, release), (observer, terminal)):
            (closed if revoke else live).update(grant[key] for key in ("roleUid", "bindingUid") if grant.get(key))
    doomed = []
    for kind, objects in (("Role", roles), ("RoleBinding", bindings)):
        for obj in objects:
            meta = (obj or {}).get("metadata") or {}
            uid = meta.get("uid")
            if not uid or uid in live:
                continue
            created = meta.get("creationTimestamp")
            if uid not in closed and created and now - _when(created) < timedelta(minutes=5):
                continue
            doomed.append({"kind": kind, **{key: meta.get(key) for key in ("name", "namespace", "uid", "resourceVersion")}})
    return doomed


def identities_match(expected, live):
    if type(live) is not dict:
        return False
    for side in ("source", "destination"):
        observed = live.get(side) or {}
        wanted = expected[side]
        if (observed.get("uid"), observed.get("pvUid")) != (wanted["claimUid"], wanted["pvUid"]):
            return False
    return True


class MemoryScheduleStore:
    """Atomic stand-in for the namespace ConfigMap. resourceVersion is the CAS token."""

    def __init__(self):
        self.rows = {}

    def create(self, record):
        key = (record["namespace"], schedule_name(record["namespace"], record["runId"]))
        if key in self.rows:
            raise ScheduleError("A schedule for this namespace and run already exists", status=409, code="conflict")
        self.rows[key] = {"resourceVersion": "1", "record": json.loads(json.dumps(record))}
        return self._view(key)

    def list_namespace(self, namespace):
        return [self._view(key) for key in sorted(self.rows) if key[0] == namespace]

    def get(self, namespace, run_id):
        key = (namespace, schedule_name(namespace, run_id))
        if key not in self.rows:
            raise ScheduleError("Schedule is missing", status=404, code="missing")
        return self._view(key)

    def replace(self, namespace, run_id, record, resource_version):
        key = (namespace, schedule_name(namespace, run_id))
        current = self.rows.get(key)
        if current is None:
            raise ScheduleError("Schedule is missing", status=404, code="missing")
        if current["resourceVersion"] != resource_version:
            raise ScheduleError("Schedule resourceVersion changed", status=409, code="conflict")
        self._immutable(current["record"], record)
        if (current["record"]["status"], record["status"]) not in TRANSITIONS:
            raise ScheduleError("That status transition is closed", status=409, code="status")
        version = str(int(current["resourceVersion"]) + 1)
        self.rows[key] = {"resourceVersion": version, "record": json.loads(json.dumps(record))}
        return self._view(key)

    def _view(self, key):
        row = self.rows[key]
        return {"resourceVersion": row["resourceVersion"], "record": json.loads(json.dumps(row["record"]))}

    @staticmethod
    def _immutable(current, new):
        if current["owner"] != new["owner"] or current["plan"] != new["plan"] or current.get("job") != new.get("job") or current.get("delegation") != new.get("delegation") or current["namespace"] != new["namespace"] or current["runId"] != new["runId"]:
            raise ScheduleError("The authorized plan and owner are immutable", status=409, code="immutable")
        for key in ("mode", "notBefore", "windowSeconds", "dispatchId", "dispatchProtocol"):
            if current.get(key) is not None and new.get(key) != current[key]:
                raise ScheduleError("The schedule window and dispatch identity are immutable", status=409, code="immutable")
        if current.get("jobUid") and current.get("jobUid") != new.get("jobUid"):
            raise ScheduleError("The observed Job UID is immutable", status=409, code="immutable")


class ConfigMapScheduleStore:
    """Durable records in the target namespace. The key is not runId alone."""

    def __init__(self, kube, token, *, namespace_uid=None):
        self.kube = kube
        self.token = token
        self.namespace_uid = namespace_uid

    def _matches(self, namespace, record):
        # Quickstart follows new namespaces automatically. Never adopt a
        # delegation copied from the previous incarnation of the same name.
        if self.namespace_uid is None:
            return True
        delegation = record.get("delegation") or {}
        return (record.get("namespace") == namespace and (record.get("plan") or {}).get("namespace") == namespace
                and delegation.get("namespace") == namespace and delegation.get("namespaceUid") == self.namespace_uid)

    def create(self, record):
        namespace = record["namespace"]
        name = schedule_name(namespace, record["runId"])
        body = self._body(namespace, name, record)
        created = self.kube("POST", f"/api/v1/namespaces/{quote(namespace)}/configmaps", body, self.token)
        if isinstance(created, dict) and created.get("code") == 409:
            raise ScheduleError("A schedule for this namespace and run already exists", status=409, code="conflict")
        if isinstance(created, dict) and created.get("code"):
            raise ScheduleError("Caller cannot create the schedule record", status=403, code="forbidden")
        return {"resourceVersion": created["metadata"]["resourceVersion"], "record": json.loads(created["data"]["schedule"])}

    def list_namespace(self, namespace):
        found = self.kube("GET", f"/api/v1/namespaces/{quote(namespace)}/configmaps?labelSelector={quote(LABEL)}%3Dtrue", None, self.token)
        if isinstance(found, dict) and found.get("code"):
            raise ScheduleError("Caller cannot list schedule records in this namespace", status=403, code="forbidden")
        rows = []
        for item in (found or {}).get("items") or []:
            record = json.loads(item["data"]["schedule"])
            if self._matches(namespace, record):
                rows.append({"resourceVersion": item["metadata"]["resourceVersion"], "record": record})
        return rows

    def get(self, namespace, run_id):
        name = schedule_name(namespace, run_id)
        path = f"/api/v1/namespaces/{quote(namespace)}/configmaps/{quote(name)}"
        current = self.kube("GET", path, None, self.token)
        if isinstance(current, dict) and current.get("code") == 404:
            raise ScheduleError("Schedule is missing", status=404, code="missing")
        if isinstance(current, dict) and current.get("code"):
            raise ScheduleError("Caller cannot read the schedule record", status=403, code="forbidden")
        record = json.loads(current["data"]["schedule"])
        if not self._matches(namespace, record):
            raise ScheduleError("Scheduled namespace identity changed", status=409, code="conflict")
        return {"record": record, "resourceVersion": current["metadata"]["resourceVersion"]}

    def replace(self, namespace, run_id, record, resource_version):
        name = schedule_name(namespace, run_id)
        path = f"/api/v1/namespaces/{quote(namespace)}/configmaps/{quote(name)}"
        current = self.get(namespace, run_id)
        stored = current["record"]
        if current["resourceVersion"] != resource_version:
            raise ScheduleError("Schedule resourceVersion changed", status=409, code="conflict")
        MemoryScheduleStore._immutable(stored, record)
        if (stored["status"], record["status"]) not in TRANSITIONS:
            raise ScheduleError("That status transition is closed", status=409, code="status")
        body = self._body(namespace, name, record, resource_version)
        saved = self.kube("PUT", path, body, self.token)
        if isinstance(saved, dict) and saved.get("code") == 409:
            raise ScheduleError("Schedule resourceVersion changed", status=409, code="conflict")
        if isinstance(saved, dict) and saved.get("code"):
            raise ScheduleError("Caller cannot update the schedule record", status=403, code="forbidden")
        return {"resourceVersion": saved["metadata"]["resourceVersion"], "record": json.loads(saved["data"]["schedule"])}

    @staticmethod
    def _body(namespace, name, record, resource_version=None):
        metadata = {"name": name, "namespace": namespace, "labels": {LABEL: "true"}}
        if resource_version:
            metadata["resourceVersion"] = resource_version
        return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": metadata, "data": {"schedule": json.dumps(record, sort_keys=True)}}


def identify(kube, token):
    review = kube("POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", {
        "apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview", "metadata": {}, "spec": {},
    }, token)
    username = (((review or {}).get("status") or {}).get("userInfo") or {}).get("username") or ""
    if not isinstance(review, dict) or review.get("code") or not username:
        raise ScheduleError("Scheduling requires an authenticated Kubernetes principal", status=401, code="unauthenticated")
    return username


def allow_cutover(kube, token, principal, namespace):
    """The SSAR subject is the token holder. A named principal cannot borrow it."""
    if not isinstance(principal, str) or not principal:
        return False
    username = identify(kube, token)
    if username != principal:
        return False
    checks = (
        ("create", "batch", "jobs", namespace),
        ("create", "", "configmaps", namespace),
        ("get", "", "persistentvolumeclaims", namespace),
        ("get", "", "persistentvolumes", ""),
    )
    for verb, group, resource, scope in checks:
        attributes = {"verb": verb, "group": group, "resource": resource}
        if scope:
            attributes["namespace"] = scope
        review = kube("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", {
            "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
            "spec": {"resourceAttributes": attributes},
        }, token)
        if not ((review or {}).get("status") or {}).get("allowed"):
            return False
    return True


def _allowed(allow, principal, namespace, verb, group, resource, name=""):
    try:
        return bool(allow(principal, namespace, verb, group, resource, name))
    except TypeError:
        return bool(allow(principal, namespace, verb, group, resource))


def authorize_requested(principal, plan, allow, *, shared=True):
    """The caller must be allowed to perform the exact requested operations."""
    namespace = plan["namespace"]
    if shared and not _allowed(allow, principal, namespace, "create", "batch", "jobs"):
        raise ScheduleError("Caller cannot create the cutover Job in this namespace", status=403, code="forbidden")
    for name in (plan["sourcePv"], plan["destinationPv"]):
        for verb in ("get", "update", "patch"):
            if not _allowed(allow, principal, "", verb, "", "persistentvolumes", name):
                raise ScheduleError(f"Caller cannot {verb} persistentvolume {name}", status=403, code="forbidden")
    if not shared:
        return
    for action in plan.get("scale") or []:
        plural = {"Deployment":"deployments", "StatefulSet":"statefulsets", "ReplicaSet":"replicasets"}.get(action["kind"])
        if not plural:
            raise ScheduleError("Unsupported scale target")
        if not _allowed(allow, principal, namespace, "get", "apps", plural, action["name"]):
            raise ScheduleError(f"Caller cannot get {action['kind']} {action['name']}", status=403, code="forbidden")
        if not _allowed(allow, principal, namespace, "patch", "apps", plural + "/scale", action["name"]):
            raise ScheduleError(f"Caller cannot patch scale of {action['kind']} {action['name']}", status=403, code="forbidden")


def create_schedule(store, payload, principal, allow, job=None, delegation=None):
    record = validate(payload)
    if not isinstance(principal, str) or not principal:
        raise ScheduleError("Scheduling requires an authenticated Kubernetes principal", status=401, code="unauthenticated")
    if record["mode"] == "cutover":
        authorize_requested(principal, record["plan"], allow)
    record["owner"] = principal
    record["job"] = job
    record["delegation"] = delegation
    return store.create(record)


def _job_view(observed):
    if isinstance(observed, dict):
        return observed.get("state"), observed.get("uid"), observed.get("terminal")
    if observed is True or observed == "ours":
        return "ours", None, None
    if observed is False or observed == "absent":
        return "absent", None, None
    return observed, None, None


def submission_open(record, now):
    start = _when(record["notBefore"])
    end = start + timedelta(seconds=record["windowSeconds"])
    expiry = (record.get("delegation") or {}).get("expires")
    return start <= now < end and (not expiry or now < _when(expiry))


def _advance(store, item, status, **fields):
    """Use only the version on which the decision was made."""
    updated = dict(item["record"], status=status, **fields)
    return store.replace(updated["namespace"], updated["runId"], updated, item["resourceVersion"])


def _idle(item, reason):
    return {**item["record"], "fired": False, "reason": reason}


def _review(store, item, reason):
    return _idle(_advance(store, item, "NeedsReview", reviewReason=reason), reason)


def _observe(store, item, observed, now):
    """Return None only for a confirmed first submission. Never replay an uncertain POST."""
    record = item["record"]
    state, uid, terminal = _job_view(observed)
    pinned = record.get("jobUid")
    status = record["status"]
    if state == "ours" and status == "Firing" and record.get("dispatchProtocol") == 2 and not pinned:
        state = "collision"  # This protocol persists Dispatching before the first POST.
    if state == "ours" and (not pinned or uid == pinned):
        if status != "Submitted":
            item = _advance(store, item, "Submitted", **({"jobUid": uid} if uid else {}))
        if terminal in {"Succeeded", "Failed"}:
            item = _advance(store, item, terminal, **({"jobUid": uid} if uid else {}))
            return _idle(item, f"Job {terminal}.")
        return _idle(item, "Tracking the existing Job.")
    if now < _when(record["notBefore"]):
        return _idle(item, "Not due yet.")
    expired = not submission_open(record, now)
    if state != "absent":
        reason = ("A different Job already uses this name." if state in ("collision", "ours")
                  else "Could not verify the scheduled Job.")
        if state == "unknown" and status == "Submitted" and (record.get("delegation") or {}).get("observer"):
            return _idle(item, "Waiting for Kubernetes to report the submitted Job.")
        if expired:
            return _review(store, item, reason + " Check the run history before starting a new run.")
        return _idle(item, reason + " Will check again.")
    if status == "Submitted" or pinned:
        return _review(store, item, "The submitted Job disappeared. Retry permission revoked. Check the run journal.")
    if status == "Dispatching" or record.get("dispatchId"):
        if not expired:
            return _idle(item, "Submission is unconfirmed. Watching for the original Job only.")
        return _review(store, item, "Submission could not be confirmed. Check the Job and run journal.")
    if record.get("dispatchProtocol") != 2:
        return _review(store, item, "An older scheduler may have submitted this Job. Check the run journal.")
    if expired:
        return _idle(_advance(store, item, "Expired"), "The submission window closed.")
    return None


# A lost create response can leave a real Job behind. Preserve dispatch identity across
# reconciliation and resolve the existing Job before treating a delivery as missing.
def _deliver(store, item, now, read_identities, fire, job_exists, delegation_active, after_claim, prepare):
    record = item["record"]
    plan = record["plan"]
    if record["status"] == "Scheduled":
        if now < _when(record["notBefore"]):
            return _idle(item, "Not due yet.")
        if not submission_open(record, now):
            return _idle(_advance(store, item, "Expired"), "The schedule window elapsed.")
        if not identities_match(plan["expected"], read_identities(plan)):
            return _idle(item, "Captured PVC or PV UID changed. Nothing was submitted.")
        if delegation_active and not delegation_active(record):
            return _idle(item, "The delegation was revoked. Nothing was submitted.")
        item = _advance(store, item, "Firing", dispatchProtocol=2)
        record = item["record"]
        if after_claim:
            after_claim()
    observed = job_exists(plan) if job_exists else False
    result = _observe(store, item, observed, now)
    if result is not None:
        return result
    if delegation_active and not delegation_active(record):
        return _idle(item, "The delegation was revoked. Nothing was submitted.")
    if not identities_match(plan["expected"], read_identities(plan)):
        return _idle(item, "Captured PVC or PV UID changed. Nothing was submitted.")
    # Prepare performs read-only validation. The winner alone consumes the
    # durable attempt before making the potentially ambiguous API request.
    submit = prepare(record) if prepare else None
    if prepare and not callable(submit):
        return _idle(item, submit)
    attempt = _advance(store, item, "Dispatching", dispatchId=uuid4().hex)
    outcome = submit(attempt) if prepare else fire(plan)
    if not isinstance(outcome, dict) or outcome.get("created") is not True or outcome.get("httpStatus") != 201:
        detail = outcome.get("error") if isinstance(outcome, dict) else None
        return _idle(attempt, detail or "Submission unconfirmed.")
    uid = outcome.get("jobUid")
    try:
        submitted = _advance(store, attempt, "Submitted", **({"jobUid": uid} if uid else {}))
    except ScheduleError as error:
        if error.code not in {"conflict", "status"}:
            raise
        # A concurrent observer can already have pinned the matching Job.
        submitted = store.get(record["namespace"], record["runId"])
    return {**submitted["record"], "fired": True, "reason": "", "outcome": outcome}


def reconcile(store, principal, namespace, now, read_identities, fire, job_exists=None, delegation_active=None,
              *, after_claim=None, prepare=None):
    if now.tzinfo is None or now.utcoffset() is None:
        raise ScheduleError("The scheduler clock must be timezone-aware", code="clock")
    if not isinstance(namespace, str) or not namespace:
        raise ScheduleError("namespace is required")
    now = now.astimezone(timezone.utc)
    results = []
    for item in store.list_namespace(namespace):
        record = item["record"]
        delegated = (record.get("delegation") or {}).get("executor")
        if record["owner"] != principal and delegated != principal:
            result = _idle(item, "Another caller's plan was not submitted.")
        elif record["status"] in TERMINAL:
            result = _idle(item, record.get("reviewReason") or "The schedule is already closed.")
        elif record["mode"] != "cutover" or record["status"] not in {"Scheduled", "Firing", "Dispatching", "Submitted"}:
            result = _idle(item, "This record cannot start a scheduled cutover.")
        else:
            try:
                result = _deliver(store, item, now, read_identities, fire, job_exists, delegation_active, after_claim, prepare)
            except ScheduleError as error:
                if error.code not in {"conflict", "status"}:
                    raise
                result = _idle(item, "Another delivery owns this schedule.")
        results.append(result)
    return results


def cancel(store, principal, namespace, run_id):
    found = store.get(namespace, run_id)
    record = found["record"]
    if record["owner"] != principal:
        raise ScheduleError("Another caller's plan was not changed", status=403, code="forbidden")
    if record["status"] != "Scheduled":
        return {"canceled": False, "status": record["status"]}
    canceled = dict(record)
    canceled["status"] = "Canceled"
    stored = store.replace(namespace, run_id, canceled, found["resourceVersion"])
    return {"canceled": True, "status": stored["record"]["status"]}
