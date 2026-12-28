# The same image serves the dashboard and starts short-lived workers. Keep UI routing
# separate from worker entry points so launching a helper never starts the HTTP server.
import argparse
import json
from . import journal_codec
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlsplit

from .cutover_api import reservation_for_pair, CutoverAdmissionError, _live_claim, _namespace_uid, _object_path, _require_adoption, admit, admit_manual_stage, admit_resume, admit_restore, admit_rollback
from . import controller, ownership, console_auth, discovery
from .inventory import Cluster, cluster_inventory, inventory, migration_preview, namespaces, preview_permitted, storage_classes
from .progress import read_runs
from .schedule import (
    ConfigMapScheduleStore, ScheduleError, authorize_requested, cancel as cancel_schedule,
    classify_job, create_schedule, delegation_matches, fixed_dispatch_job, grants_to_revoke, identify,
    identities_match, submission_open, observe_job, plan_digest, reconcile as reconcile_schedules, schedule_name, validate as validate_schedule,
)
from .transfer import run_pass

UI = Path(__file__).resolve().parents[1] / "docs" / "k8ator-ui.html"
MAX_BODY = 65536
LOCAL_PREVIEW = {
    "kind": "MigrationPlanPreview", "writes": False, "progress": None, "status": "Blocked",
    "targetStorageClass": "", "target": None, "claims": [],
    "blockers": ["Local mode does not read Kubernetes StorageClasses or PVCs."], "unknowns": [],
}


def serve_ui():
    return UI.read_bytes().replace(b'data-runtime="preview"', b'data-runtime="server"', 1)


def snapshot(api, scope, access=None):
    current = {"inventory": (cluster_inventory(api, access) if getattr(access, "discovery", None)
                             else inventory(api, scope))}
    try:
        current["classes"] = storage_classes(api)
    except HTTPError as error:
        if error.code != 403:
            raise
        error.close()
        current.update(classes=[], classesForbidden=True)
    return current


def get_route(path, *, local, state, current, query="", api=None, scope=(), authorization=""):
    if path == "/api/group-status":
        from urllib.parse import parse_qs
        from .group_cutover import journal_config_name
        params = parse_qs(query)
        namespace = (params.get("namespace") or [""])[0]
        run_id = (params.get("runId") or [""])[0]
        if local or api is None:
            return HTTPStatus.FORBIDDEN, {"error": "Group status is disabled on this process"}, "application/json"
        if not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", namespace) or not run_id or "/" in run_id or len(run_id) > 40:
            return HTTPStatus.BAD_REQUEST, {"error": "A namespace and run ID are required"}, "application/json"
        executor = (params.get("executorNamespace") or [""])[0]
        if executor:
            if executor == namespace or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", executor):
                return HTTPStatus.BAD_REQUEST, {"error":"Select the distinct executor namespace"}, "application/json"
            if not authorization:
                return HTTPStatus.FORBIDDEN, {"error":"A caller token is required to read a private handoff"}, "application/json"
        name = journal_config_name(namespace, run_id)
        resource = f"/api/v1/namespaces/{executor or namespace}/configmaps/{quote(name)}"
        if authorization:
            if not authorization.startswith("Bearer ") or not authorization[7:].strip():
                return HTTPStatus.UNAUTHORIZED, {"error": "A bearer token is required"}, "application/json"
            item = _caller_kube("GET", resource, None, authorization[7:].strip())
        elif namespace in scope:
            try:
                item = api.get(resource)
            except HTTPError as error:
                error.close()
                item = {"code": error.code}
        else:
            return HTTPStatus.FORBIDDEN, {"error": "A caller token is required for this namespace"}, "application/json"
        if item.get("code"):
            return int(item["code"]), {"error": "Kubernetes could not return the named group journal"}, "application/json"
        try:
            journal = journal_codec.decode((item.get("data") or {}).get("journal") or "{}")
            if not isinstance(journal,dict):
                raise ValueError("invalid journal")
        except (TypeError, ValueError):
            return HTTPStatus.CONFLICT, {"error":"The saved journal is unreadable"}, "application/json"
        if journal.get("runId") != run_id or journal.get("namespace") != namespace or not discovery.matches_operation(journal):
            return HTTPStatus.NOT_FOUND, {"error": "No group journal for that namespace and run"}, "application/json"
        if executor:
            from .progress import private_handoff_status
            try:
                result = private_handoff_status(journal)
            except (ValueError, AttributeError, KeyError, TypeError):
                return HTTPStatus.CONFLICT, {"error":"The named journal has no private handoff status"}, "application/json"
            return HTTPStatus.OK, result, "application/json"
        def same_caller(path):
            if authorization:
                return _caller_kube("GET", path, None, authorization[7:].strip())
            return api.get(path)

        return HTTPStatus.OK, controller.timed_status(journal, item.get("data") or {}, same_caller), "application/json"
    if path in ("/", "/index.html"):
        return HTTPStatus.OK, serve_ui(), "text/html; charset=utf-8"
    if path == "/healthz":
        return HTTPStatus.OK, b"ok", "text/plain"
    if path == "/k8ator/help.js":
        return HTTPStatus.OK, Path(__file__).with_name("help.js").read_bytes(), "text/javascript; charset=utf-8"
    if path == "/live.js":
        return HTTPStatus.OK, Path(__file__).with_name("live.js").read_bytes(), "text/javascript; charset=utf-8"
    if path == "/progress-ui.js":
        return HTTPStatus.OK, Path(__file__).with_name("progress-ui.js").read_bytes(), "text/javascript; charset=utf-8"
    if path == "/api/runs":
        runs, unreadable = read_runs(state)
        return HTTPStatus.OK, {"runs": runs, "unreadable": unreadable}, "application/json"
    if path == "/api/inventory":
        if local:
            value = {"mode": "local", "claims": [], "namespaces": []}
        else:
            value = {**current()["inventory"], "mode": "cluster"}
        return HTTPStatus.OK, value, "application/json"
    if path == "/api/storageclasses":
        if local:
            value = {"mode": "local", "classes": []}
        else:
            data = current()
            if data.get("classesForbidden"):
                return HTTPStatus.FORBIDDEN, {"error":"The inventory account cannot list StorageClasses"}, "application/json"
            value = {"mode": "cluster", "classes": data["classes"]}
        return HTTPStatus.OK, value, "application/json"
    return HTTPStatus.NOT_FOUND, None, None


# Treat all browser values as requests. Dispatch by the allowed operation so a preview
# cannot be turned into an arbitrary API verb or resource path.
def post_route(path, payload, *, local, refresh, cutover=None, smb=None, authorization="", state=None, now=None, schedule=None):
    del state
    if path in ("/api/nfs-binding-plan","/api/remote-block-plan","/api/remote-files-plan","/api/smb-binding-plan"):
        if path == "/api/nfs-binding-plan":
            from .nfs4_binding import capture
        elif path == "/api/remote-files-plan":
            from functools import partial
            from .remote_block import binding as capture_files
            capture = partial(capture_files, files=True)
        elif path == "/api/smb-binding-plan":
            from .smb_binding import capture_caller as capture
        else:
            from .remote_block import binding as capture
        if local:
            return HTTPStatus.FORBIDDEN, {"error": "Binding capture requires a cluster"}
        token = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
        try:
            result = capture(_caller_kube, token, payload)
            if path == "/api/remote-files-plan":
                from .fidelity import file_owner_enabled
                if file_owner_enabled(result.get("namespace")):
                    result["fileOwners"] = True
            return HTTPStatus.OK, result
        except CutoverAdmissionError as error:
            return HTTPStatus(error.status), {"error": str(error), "code": error.code}
        except (KeyError, TypeError, ValueError) as error:
            return HTTPStatus.CONFLICT, {"error":str(error),"code":"binding-unavailable"}
    if path == "/api/snapshot-source-plan":
        from .snapshot_seed import seed_plan
        if local:
            return HTTPStatus.FORBIDDEN, {"error": "Snapshot planning needs a cluster"}
        token = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
        try:
            return HTTPStatus.OK, seed_plan(_caller_kube, token, payload)
        except CutoverAdmissionError as error:
            return HTTPStatus(error.status), {"error": str(error), "code": error.code}
    if path in {"/api/schedule", "/api/schedule/reconcile", "/api/schedule/cancel", "/api/group-warm", "/api/group-control", "/api/group-readback"}:
        if schedule is None:
            return HTTPStatus.FORBIDDEN, {"error": "Scheduling is disabled on this process", "code": "disabled"}
        try:
            return schedule(path, payload, authorization, now)
        except ScheduleError as error:
            return HTTPStatus(error.status), {"error": str(error), "code": error.code}
    if path in {"/api/cutover-cancel", "/api/manual-pv-stage", "/api/cutover-eligibility", "/api/cutover", "/api/cutover-restore", "/api/cutover-resume", "/api/cutover-rollback"}:
        token = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
        if cutover is None:
            return HTTPStatus.FORBIDDEN, {"error": "Cutover submission is disabled on this process", "code": "disabled"}
        try:
            if path == "/api/manual-pv-stage":
                return cutover(token, payload, reserve=True)
            if path == "/api/cutover-resume":
                return cutover(token, payload, resume=True)
            if path == "/api/cutover-cancel":
                return cutover(token,payload,restore=True,abort=True)
            if path == "/api/cutover-restore":
                return cutover(token, payload, restore=True)
            if path == "/api/cutover-rollback":
                return cutover(token, payload, rollback=True)
            return cutover(token, payload, execute=path == "/api/cutover")
        except CutoverAdmissionError as error:
            body = {"error": str(error), "code": error.code}
            if error.trace is not None:
                body["trace"] = error.trace
            return HTTPStatus(error.status), body
    if path == "/api/smb-stage":
        token = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
        if smb is None:
            return HTTPStatus.FORBIDDEN, {"error": "SMB stage is disabled on this process", "code": "disabled"}
        try:
            return smb(token, payload)
        except CutoverAdmissionError as error:
            return HTTPStatus(error.status), {"error": str(error), "code": error.code}
    if path != "/api/migration-plan":
        return HTTPStatus.NOT_FOUND, {"error": "Not found"}
    if not isinstance(payload, dict):
        return HTTPStatus.BAD_REQUEST, {"error": "Preview body must be a JSON object"}
    forbidden = {"path", "server", "hostPath", "volumeHandle"}
    present = forbidden.intersection(payload)
    nested = payload.get("destination")
    if isinstance(nested, dict):
        present |= forbidden.intersection(nested)
    if present:
        return HTTPStatus.BAD_REQUEST, {"error": "path, server, hostPath, and volumeHandle are not accepted"}
    if payload.get("classless") is True and payload.get("targetStorageClass"):
        return HTTPStatus.BAD_REQUEST, {"error": "classless requires an empty targetStorageClass"}
    if local:
        body = dict(LOCAL_PREVIEW)
        if isinstance(payload.get("targetStorageClass"), str):
            body["targetStorageClass"] = payload["targetStorageClass"]
        return HTTPStatus.OK, body
    try:
        data = refresh()
        if not preview_permitted(data["inventory"], payload):
            return HTTPStatus.FORBIDDEN, {"error": "Select current migration-eligible claims and refresh inventory"}
        if data.get("classesForbidden") and (payload.get("targetClasses") or payload.get("targetStorageClass") or isinstance(nested, dict) and nested.get("kind") == "storageClass"):
            return HTTPStatus.FORBIDDEN, {"error":"Cannot verify the selected StorageClass with the inventory account"}
        plan = migration_preview(
            data["inventory"], data["classes"], payload.get("uids"), payload.get("targetStorageClass"),
            payload.get("destination"), payload.get("targetClasses"), payload.get("destinationNames"),
        )
    except ValueError as error:
        return HTTPStatus.BAD_REQUEST, {"error": str(error)}
    return HTTPStatus.OK, plan


def make_handler(local, api, scope, state, cutover=None, smb=None, schedule=None, access=None):
    cache = {}
    lock = Lock()
    policy = getattr(access, "discovery", None)

    def refresh():
        value = snapshot(api, scope, access)
        if policy:
            return value
        with lock:
            cache["value"] = value
            cache["expires"] = time.monotonic() + 10
        return value

    def current():
        with lock:
            if time.monotonic() < cache.get("expires", 0) and "value" in cache:
                return cache["value"]
        return refresh()

    accounts = json.loads(os.getenv("K8ATOR_CONSOLE_USERS") or "[]") if access is not None else []
    console_namespace = os.getenv("K8ATOR_CONSOLE_NAMESPACE", "")
    sessions = console_auth.Sessions(accounts, console_namespace, _caller_kube, access.token) if accounts else None

    class Handler(BaseHTTPRequestHandler):
        def reply(self, body, status=200):
            self.send_data(status, json.dumps(body).encode(), "application/json")

        def credential(self):
            if access is not None:
                return "Bearer " + access.token()
            return self.headers.get("Authorization", "")

        def selected_uid(self):
            values = self.headers.get_all("X-K8ator-Namespace-Uid", [])
            return values[0] if len(values) == 1 else ""

        def do_GET(self):
            path = urlsplit(self.path).path
            selected = None
            query = urlsplit(self.path).query
            try:
                if access is not None:
                    if not controller.local_request(self.headers):
                        return self.reply({"error": "Use the authenticated local port forward"}, 403)
                    if sessions and path == "/readyz":
                        ready = access.probe()["ready"]
                        return self.reply({"ready":ready},200 if ready else 503)
                    if sessions and path.startswith("/api/") and not sessions.identity(self.headers):
                        return self.reply({"error":"Sign in to open the console"},401)
                    if path in ("/api/controller", "/readyz"):
                        info = access.probe() if path == "/readyz" else access.check()
                        if policy and path == "/api/controller":
                            roster = policy.describe(policy.roster(api), info["ready"])
                            info = {**info, **roster, "namespaces": roster["writableNamespaces"]}
                        return self.reply(info, 200 if path != "/readyz" or info["ready"] else 503)
                    if path == "/api/activity":
                        if policy:
                            watched = policy.workloads(api) if access.check()["ready"] else {}
                            result = controller.activity(api, watched)
                            for item in result["items"]:
                                item["namespaceUid"] = watched[item["namespace"]]
                            return self.reply(result)
                        return self.reply(controller.activity(api, scope))
                    if policy and path == "/api/storageclasses":
                        try:
                            return self.reply({"mode": "cluster", "classes": storage_classes(api)})
                        except HTTPError as error:
                            if error.code != 403:
                                raise
                            error.close()
                            return self.reply({"error": "The inventory account cannot list StorageClasses"}, 403)
                    if path == "/api/group-status":
                        selected = parse_qs(query, keep_blank_values=True).get("namespace", [""])[0]
                        if (not controller.in_scope(path, (selected,) if policy else scope, query=query)
                                or (policy and (not access.check()["ready"] or not access.live(selected, self.selected_uid())))):
                            return self.reply({"error": "Refresh the run and check its namespace"}, 403)
                with discovery.operation(access, selected, self.selected_uid()):
                    status, body, content_type = get_route(path, local=local, state=state, current=current, query=query,
                                                          api=api, scope=scope, authorization=self.credential())
            except HTTPError as error:
                error.close()
                return self.send_error(HTTPStatus.BAD_GATEWAY, "Kubernetes API returned HTTP " + str(error.code))
            except (OSError, ValueError, KeyError) as error:
                self.log_error("Unable to read route %s (%s)", path, type(error).__name__)
                return self.send_error(HTTPStatus.SERVICE_UNAVAILABLE, "Inventory or run state unavailable")
            if access is not None and path in ("/", "/index.html"):
                body = body.replace(b'data-runtime="server"', b'data-runtime="server" data-controller="true"', 1)
                if sessions:
                    body = body.replace(b'data-controller="true"',b'data-controller="true" data-signin="'+console_namespace.encode()+b'"',1)
                drivers=os.getenv("K8ATOR_CLONE_DRIVERS","").split(",")
                names=",".join(d for d in drivers if re.fullmatch(r"[a-z0-9][-a-z0-9.]{0,252}",d)).encode()
                body=body.replace(b'data-controller="true"',b'data-controller="true" data-clone-drivers="'+names+b'"',1)
                if os.environ.get("K8ATOR_HANDOFF_QUEUE") == "enabled":
                    body = body.replace(b'data-controller="true"',b'data-controller="true" data-handoffs="true"',1)
            if status == HTTPStatus.NOT_FOUND and not isinstance(body, dict):
                return self.send_error(HTTPStatus.NOT_FOUND)
            self.send_data(status, body if isinstance(body, bytes) else json.dumps(body).encode(), content_type)

        def do_POST(self):
            path = urlsplit(self.path).path
            try:
                if access is not None and not controller.local_request(self.headers, write=True):
                    return self.reply({"error": "Use the local console to submit this request"}, 403)
                length = int(self.headers.get("Content-Length", "0") or 0)
            except ValueError:
                return self.send_data(HTTPStatus.BAD_REQUEST, json.dumps({"error": "Invalid Content-Length"}).encode(), "application/json")
            limit = 512 * 1024 if path in {"/api/migration-plan", "/api/prepare", "/api/group-warm",
                                           "/api/manual-pv-stage", "/api/schedule"} else MAX_BODY
            if length < 0 or length > limit:
                return self.send_data(HTTPStatus.BAD_REQUEST, json.dumps({"error": "Preview body is too large"}).encode(), "application/json")
            raw = self.rfile.read(length) if length else b"{}"
            try:
                payload = json.loads(raw.decode())
            except (UnicodeError, json.JSONDecodeError):
                return self.send_data(HTTPStatus.BAD_REQUEST, json.dumps({"error": "Preview body must be JSON"}).encode(), "application/json")
            try:
                if access is not None:
                    actor = "port-forward"
                    if sessions:
                        if path == "/api/login":
                            login = sessions.login(payload, self.headers["Host"])
                            if not login:
                                return self.reply({"error":"Sign-in failed. Request a new console token for this installation."},401)
                            print(json.dumps({"operation": "login","actor":login["user"]}),flush=True)
                            return self.reply(login)
                        actor = sessions.identity(self.headers, logout=path=="/api/logout")
                        if not actor:
                            return self.reply({"error":"Sign in again"},401)
                        if path == "/api/logout":
                            return self.reply({"signedOut":True})
                ns = payload.get("namespace") if isinstance(payload, dict) else None
                uid = self.selected_uid()
                if access is not None:
                    if not controller.in_scope(path, (ns,) if policy else scope, payload):
                        return self.reply({"error": "This operation or namespace is outside the controller scope"}, 403)
                    if policy:
                        if (policy.mode != "quickstart" or path == "/api/handoff"
                                or (path != "/api/migration-plan" and not policy.request_allowed(payload, uid))):
                            return self.reply({"error": "Select a migration-eligible namespace and refresh inventory"}, 403)
                    if (policy or path != "/api/migration-plan") and not access.check()["ready"]:
                        return self.reply({"error": "Controller access is incomplete. Review the inventory warning."}, 503)
                    if policy and path != "/api/migration-plan" and not access.live(ns, uid):
                        return self.reply({"error": discovery.CHANGED}, 409)
                with discovery.operation(access, ns, uid):
                    if access is not None:
                        if path == "/api/handoff":
                            from .handoff_queue import enqueue
                            try:
                                request = enqueue(_caller_kube, access.token(), payload)
                            except (KeyError, TypeError, ValueError) as error:
                                return self.reply({"error":str(error)},409)
                            for item in request["items"] if request.get("queued") else ([request] if "id" in request else []):
                                print(json.dumps({"operation":path,"actor":actor,"id":item["id"],"step":item["step"]}),flush=True)
                            return self.reply(request)
                        if path == "/api/group-review":
                            from .recovery import review
                            try:
                                return self.reply(review(_caller_kube, access.token(), payload))
                            except ValueError as error:
                                return self.reply({"error":str(error)},409)
                        if path == "/api/untracked":
                            from .recovery import untracked
                            ns=payload["namespace"]
                            return self.reply({"items":untracked(api,ns,controller._records(api,ns,controller.RUN_LABEL))})
                        if path == "/api/prepare":
                            try:
                                latest = refresh()
                                if policy and latest["inventory"]["namespaceUids"].get(ns) != uid:
                                    return self.reply({"error": discovery.CHANGED}, 409)
                                change = controller.prepare(payload, latest, _caller_kube, access.token())
                            except controller.PreparationError as error:
                                return self.reply({"error": str(error)}, 409)
                            with lock:
                                cache.clear()
                            print(json.dumps({"operation": path, "actor": actor, "namespace": payload["namespace"], "action": change["action"],
                                              "updated": len(change["updated"])}), flush=True)
                            return self.reply(change)
                    status, body = post_route(
                        path, payload, local=local, refresh=refresh, cutover=cutover, smb=smb,
                        authorization=self.credential(), state=state, schedule=schedule,
                    )
            except HTTPError as error:
                error.close()
                return self.send_error(HTTPStatus.BAD_GATEWAY, "Kubernetes API returned HTTP " + str(error.code))
            except (TypeError, ValueError, AttributeError, KeyError):
                return self.reply({"error": "Invalid request or incomplete Kubernetes response"}, 400)
            except OSError as error:
                self.log_error("Unable to preview %s (%s)", path, type(error).__name__)
                return self.send_error(HTTPStatus.SERVICE_UNAVAILABLE, "Migration preview unavailable")
            if access is not None and path != "/api/migration-plan":
                print(json.dumps({"operation": path, "actor": actor, "namespace": payload.get("namespace"), "runId": str(payload.get("runId", ""))[:40], "status": int(status)}), flush=True)
            self.reply(body, status)

        def send_data(self, status, body, content_type):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            return

    return Handler


# Keep credentials explicit at this boundary. A denied caller request must never be retried
# under the dashboard's own ServiceAccount.
def _caller_kube(method, path, body, token):
    """Call as the supplied principal, chosen only by the server authentication mode."""
    if not discovery.permitted(method, path):
        return {"code": 403, "message": "Refresh the run and check its namespace"}
    import ssl
    from urllib.request import Request, urlopen
    data = None if body is None else json.dumps(body).encode()
    request = Request(
        "https://kubernetes.default.svc" + path, data=data, method=method,
        headers={"Authorization": "Bearer " + token, "Accept": "application/json",
                 "Content-Type": "application/merge-patch+json" if method == "PATCH" else "application/json"},
    )
    context = ssl.create_default_context(cafile="/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
    try:
        with urlopen(request, context=context, timeout=20) as response:
            raw = response.read().decode() or ""
            try:
                return json.loads(raw or "{}")
            except json.JSONDecodeError:
                return {"log": raw}
    except HTTPError as error:
        with error:
            detail = error.read(1200).decode(errors="replace")[:300]
        return {"code": error.code, "message": detail}


def _apply_delegated(kube, token, obj, created_grants=None):
    collection, name = _object_path(obj)
    path = collection + "/" + quote(name)
    current = kube("GET", path, None, token)
    if isinstance(current, dict) and current.get("code") == 404:
        created = kube("POST", collection, obj, token)
        if isinstance(created, dict) and (created.get("metadata") or {}).get("uid"):
            if created_grants is not None:
                created_grants.append(created)
            return created
        if not isinstance(created, dict) or created.get("code") != 409:
            raise ScheduleError("Caller cannot create " + obj["kind"], status=403, code="forbidden")
        current = kube("GET", path, None, token)
    if not isinstance(current, dict) or not (current.get("metadata") or {}).get("uid"):
        raise ScheduleError("Caller cannot inspect " + obj["kind"], status=403, code="forbidden")
    try:
        _require_adoption(current, obj)
    except CutoverAdmissionError as error:
        raise ScheduleError(str(error), status=error.status, code=error.code) from error
    return current


def _delegated_job_binding(namespace, job_name, executor, execution_plan_name=None, plan=None):
    if not executor.startswith("system:serviceaccount:") or executor.count(":") != 3:
        raise ScheduleError("K8ATOR_EXECUTOR must name the reconciler service account", status=403, code="disabled")
    _prefix, _system, account_namespace, account_name = executor.split(":")
    name = "k8ator-del-" + job_name[-20:]
    role = {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
        "metadata": {"name": name, "namespace": namespace, "labels": {"k8ator.example/delegation": "true"}},
        "rules": [
            {"apiGroups": ["batch"], "resources": ["jobs"], "resourceNames": [job_name], "verbs": ["get"]},
            {"apiGroups": ["batch"], "resources": ["jobs"], "verbs": ["create"]},
        ],
    }
    if execution_plan_name:
        role["rules"].append({"apiGroups": [""], "resources": ["configmaps"],
                              "resourceNames": [execution_plan_name], "verbs": ["get"]})
    if plan:
        role["rules"].extend([
            {"apiGroups": [""], "resources": ["configmaps"],
             "resourceNames": [schedule_name(namespace, plan["runId"])], "verbs": ["get", "update"]},
            {"apiGroups": [""], "resources": ["persistentvolumeclaims"],
             "resourceNames": [plan["sourceClaim"], plan["destinationClaim"]], "verbs": ["get"]},
            {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "rolebindings"],
             "resourceNames": [name], "verbs": ["get", "delete"]},
        ])
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
        "metadata": {"name": name, "namespace": namespace, "labels": {"k8ator.example/delegation": "true"}},
        "subjects": [{"kind": "ServiceAccount", "name": account_name, "namespace": account_namespace}],
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
    }
    return {"role": role, "binding": binding}


def _observation_binding(submission, plan, job_name):
    """Keep access to only one Job and its schedule after submission rights expire."""
    original = submission["role"]["metadata"]
    name = "k8ator-obs-" + job_name[-20:]
    meta = dict(original, name=name)
    role = {**submission["role"], "metadata": meta, "rules": [
        {"apiGroups": ["batch"], "resources": ["jobs"], "resourceNames": [job_name], "verbs": ["get"]},
        {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "update"],
         "resourceNames": [schedule_name(plan["namespace"], plan["runId"])]},
        {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles", "rolebindings"],
         "resourceNames": [original["name"], name], "verbs": ["get", "delete"]},
    ]}
    binding = submission["binding"]
    return {"role": role, "binding": dict(binding, metadata=meta.copy(), roleRef=dict(binding["roleRef"], name=name))}


def _install_grant(token, pair, created_grants):
    role = _apply_delegated(_caller_kube, token, pair["role"], created_grants)
    pair["binding"]["metadata"]["ownerReferences"] = [{
        "apiVersion": role["apiVersion"], "kind": "Role",
        "name": role["metadata"]["name"], "uid": role["metadata"]["uid"],
    }]
    bound = _apply_delegated(_caller_kube, token, pair["binding"], created_grants)
    return {"role": role["metadata"]["name"], "roleUid": role["metadata"]["uid"],
            "binding": bound["metadata"]["name"], "bindingUid": bound["metadata"]["uid"],
            "subject": bound["subjects"][0], "roleRef": bound["roleRef"], "roleRules": pair["role"]["rules"]}


def _delete_grant(kube, token, obj):
    meta = (obj or {}).get("metadata") or {}
    kind = (obj or {}).get("kind")
    if kind not in {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "ConfigMap", "ServiceAccount"}:
        return
    if not all(meta.get(key) for key in ("name", "uid", "resourceVersion")):
        return
    collection, name = _object_path(obj)
    kube("DELETE", collection + "/" + quote(name), {"preconditions": {"uid": meta["uid"], "resourceVersion": meta["resourceVersion"]}}, token)


def _revoke_finished_grants(store, namespace, token):
    """Delete labeled delegation grants that no live schedule still names."""
    selector = quote("k8ator.example/delegation=true")
    roles = _caller_kube("GET", f"/apis/rbac.authorization.k8s.io/v1/namespaces/{quote(namespace)}/roles?labelSelector={selector}", None, token)
    bindings = _caller_kube("GET", f"/apis/rbac.authorization.k8s.io/v1/namespaces/{quote(namespace)}/rolebindings?labelSelector={selector}", None, token)
    if not isinstance(roles, dict) or roles.get("code") or not isinstance(bindings, dict) or bindings.get("code"):
        return
    if not roles.get("items") and not bindings.get("items"):
        return
    records = [row["record"] for row in store.list_namespace(namespace)]
    # Remove submission Roles before observers lose their own cleanup privileges.
    # RoleBindings are also garbage-collected through their Role owner reference.
    doomed = grants_to_revoke(records, roles.get("items") or [], bindings.get("items") or [])
    for item in sorted(doomed, key=lambda grant: grant["name"].startswith("k8ator-obs-")):
        if discovery.operation_uid(namespace) and (item.get("namespace") != namespace
                or not item["name"].startswith(("k8ator-del-", "k8ator-obs-"))):
            continue
        _delete_grant(_caller_kube, token, {"kind": item["kind"], "metadata": item})


def _pod_token():
    return Path("/var/run/secrets/kubernetes.io/serviceaccount/token").read_text(encoding="utf-8").strip()


# A schedule can outlive a dashboard upgrade. Reconstruct the Job and verify the captured
# plan bytes and image before granting the scheduled worker access.
def _validated_dispatch_job(plan, spec, token):
    job = fixed_dispatch_job(plan, os.environ.get("K8ATOR_CUTOVER_IMAGE", ""))
    if spec.get("executionPlanUid"):
        from .group_cutover import plan_config_name
        import hashlib
        config_name = plan_config_name(plan["namespace"], plan["runId"])
        config = _caller_kube("GET", f"/api/v1/namespaces/{quote(plan['namespace'])}/configmaps/{quote(config_name)}", None, token)
        raw = (config.get("data") or {}).get("plan.json") if isinstance(config, dict) else None
        if (not isinstance(raw, str) or not config.get("immutable")
                or config["metadata"].get("uid") != spec["executionPlanUid"]
                or hashlib.sha256(raw.encode()).hexdigest() != spec.get("executionPlanDigest")
                or spec.get("executionImage") != os.environ.get("K8ATOR_CUTOVER_IMAGE")):
            return "Scheduled execution plan identity or configured image changed"
        from .cutover_api import _check_ownership_policy
        try:
            approved = json.loads(raw)
            if not discovery.matches_operation(approved):
                return "The stored plan has a different namespace identity"
            _check_ownership_policy(approved)
            if approved.get("ownership"):
                ownership.pod_access(job["spec"]["template"]["spec"], approved["ownership"])
        except (CutoverAdmissionError, ValueError):
            return "Stored worker policy needs review"
        job["metadata"]["annotations"]["k8ator.example/plan-sha256"] = spec["executionPlanDigest"]
    if job["metadata"]["name"] != spec.get("jobName") or job["metadata"]["annotations"]["k8ator.example/plan-digest"] != spec.get("planDigest"):
        return "Regenerated Job does not match the immutable plan"
    return job


def _reconcile_delegated(namespace, *, caller_token=None, now=None, check_owner=None):
    """Create the stored job with the pod identity. No user bearer token is read or saved."""
    token = caller_token or _pod_token()
    principal = identify(_caller_kube, token)
    store = ConfigMapScheduleStore(_caller_kube, token, namespace_uid=discovery.operation_uid(namespace))

    def read_identities(plan):
        try:
            result = {}
            for side in ("source", "destination"):
                current = _live_claim(_caller_kube, token, plan["namespace"], plan[side + "Claim"])
                if current["pv"] != plan[side + "Pv"]:
                    return {}
                result[side] = {"uid": current["uid"], "pvUid": current["pvUid"]}
            return result
        except CutoverAdmissionError:
            return {}

    def job_exists(plan):
        record = store.get(plan["namespace"], plan["runId"])["record"]
        spec = record.get("delegation") or {}
        found = _caller_kube("GET", f"/apis/batch/v1/namespaces/{quote(plan['namespace'])}/jobs/{quote(spec.get('jobName') or '')}", None, token)
        return observe_job(found, name=spec.get("jobName"), namespace=plan["namespace"], digest=spec.get("planDigest"), job_uid=record.get("jobUid"), dispatch_id=record.get("dispatchId"))

    def delegation_active(record):
        if check_owner and record.get("owner") == principal:
            try:
                authorize_requested(principal, record["plan"], check_owner)
            except ScheduleError:
                return False
        spec = record.get("delegation") or {}
        role = _caller_kube("GET", f"/apis/rbac.authorization.k8s.io/v1/namespaces/{quote(record['namespace'])}/roles/{quote(spec.get('role') or '')}", None, token)
        binding = _caller_kube("GET", f"/apis/rbac.authorization.k8s.io/v1/namespaces/{quote(record['namespace'])}/rolebindings/{quote(spec.get('binding') or '')}", None, token)
        from datetime import datetime, timezone
        try:
            return delegation_matches(role, binding, spec, datetime.now(timezone.utc))
        except ScheduleError:
            return False

    def after_claim():
        if os.environ.get("K8ATOR_CRASH_AFTER_CLAIM") == "1":
            os._exit(75)

    def prepare(record):
        plan = record["plan"]
        spec = record.get("delegation") or {}
        job = _validated_dispatch_job(plan, spec, token)
        if isinstance(job, str):
            return job
        path = f"/apis/batch/v1/namespaces/{quote(plan['namespace'])}/jobs"
        found = _caller_kube("GET", path + "/" + quote(job["metadata"]["name"]), None, token)
        state = classify_job(found, name=job["metadata"]["name"], namespace=plan["namespace"],
                             digest=spec.get("planDigest"), job_uid=record.get("jobUid"))
        if state != "absent":
            return "The last Job check did not confirm absence. Will check again."

        def submit(attempt):
            claimed = attempt["record"]
            if (not identities_match(plan["expected"], read_identities(plan))
                    or not delegation_active(claimed)
                    or store.get(plan["namespace"], plan["runId"]) != attempt
                    or not submission_open(claimed, datetime.now(timezone.utc))):
                return {"created": False, "error": "The claim, permission or start window changed. Check the run."}
            job["metadata"]["annotations"]["k8ator.example/dispatch-id"] = claimed["dispatchId"]
            created = _caller_kube("POST", path, job, token)
            if classify_job(created, name=spec["jobName"], namespace=plan["namespace"],
                            digest=spec["planDigest"], dispatch_id=claimed["dispatchId"]) == "ours":
                return {"httpStatus": 201, "created": True, "jobUid": created["metadata"]["uid"]}
            return {"created": False, "error": "Job creation unconfirmed. Watching for the original attempt only."}

        return submit

    try:
        return reconcile_schedules(store, principal, namespace, now or datetime.now(timezone.utc),
                                   read_identities, None, job_exists, delegation_active,
                                   after_claim=after_claim, prepare=prepare)
    finally:
        _revoke_finished_grants(store, namespace, token)


# Run history is also read during handoff. A missing or changing object in one observation
# must not be treated as permission to advance the journal.
def _group_readback(payload, token, principal, allow, image, recovery_uid):
    from . import fs_recovery, verification_mounts
    from .fresh_read import FreshReadError, issue_fresh_verifier, observe_fresh_read, verifier_job, verifier_members
    from .group_cutover import journal_config_name
    try:
        namespace, run_id = payload.get("namespace"), payload.get("runId")
        if not isinstance(namespace, str) or not namespace or "/" in namespace or not isinstance(run_id, str) or not run_id or "/" in run_id:
            raise FreshReadError("namespace and runId are required")
        if not payload.get("collect") and not allow(principal, namespace, "create", "batch", "jobs", ""):
            raise FreshReadError("Caller cannot create a verifier Job in this namespace")
        name = journal_config_name(namespace, run_id)
        if not allow(principal, namespace, "get", "", "configmaps", name) or not allow(principal, namespace, "update", "", "configmaps", name):
            raise FreshReadError("Caller cannot update the group journal in this namespace")
        current = _caller_kube("GET", f"/api/v1/namespaces/{quote(namespace)}/configmaps/{quote(name)}", None, token)
        if not isinstance(current, dict) or current.get("code") or not (current.get("data") or {}).get("journal"):
            raise FreshReadError("The warm journal is not readable")
        journal = journal_codec.decode(current["data"]["journal"])
        if journal.get("runId") != run_id or journal.get("namespace") != namespace or not discovery.matches_operation(journal):
            raise FreshReadError("The journal is for a different run")

        identities = verifier_members(journal)

        def owned_pods(job_name, job_uid):
            result = read_verifier(f"/api/v1/namespaces/{quote(namespace)}/pods?labelSelector=job-name%3D{quote(job_name)}")
            return [pod for pod in result.get("items", [])
                    if any(ref.get("controller") is True and ref.get("kind") == "Job" and ref.get("uid") == job_uid
                           for ref in pod["metadata"].get("ownerReferences", []))]

        from .group_cutover import binding_metadata_problems

        def live_member(claim_name, *, strict=False):
            claim = read_verifier(f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims/{quote(claim_name)}")
            volume = (claim.get("spec") or {}).get("volumeName")
            if volume != identities[claim_name]["pv"]:
                raise FreshReadError(f"The rebound claim {claim_name} has changed its bound PV")
            pv = read_verifier("/api/v1/persistentvolumes/" + quote(volume))
            claim_uid = claim["metadata"]["uid"]
            if (claim_uid != identities[claim_name]["claimUid"] or pv["metadata"]["uid"] != identities[claim_name]["pvUid"]
                    or ((pv.get("spec") or {}).get("claimRef") or {}).get("uid") != claim_uid):
                raise FreshReadError(f"The rebound claim or PV identity changed for {claim_name}")
            if strict:
                ref = pv["spec"]["claimRef"]
                if (ref.get("name") != claim_name or ref.get("namespace") != namespace
                        or any(obj["metadata"].get("deletionTimestamp")
                               or (obj.get("status") or {}).get("phase") != "Bound"
                               or (obj["spec"].get("volumeMode") or "Filesystem") != "Filesystem"
                               for obj in (claim, pv))):
                    raise FreshReadError(f"Unstable filesystem binding for {claim_name}")
            problems = binding_metadata_problems(journal["members"][claim_name], claim, pv, run_id)
            if problems:
                raise FreshReadError(", ".join(problems))
            return {"claimUid": claim_uid, "pvUid": pv["metadata"]["uid"], "pv": volume}

        def save(updated):
            nonlocal current
            if updated is journal:
                return journal
            stored = journal_codec.decode(current["data"]["journal"])
            if stored.get("generation") != journal.get("generation"):
                raise FreshReadError("journal generation changed; the stale result was not written")
            body_journal = dict(updated)
            body_journal["generation"] = int(stored.get("generation") or 0) + 1
            data = dict(current.get("data") or {})
            data["journal"] = journal_codec.encode(body_journal)
            body = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name, "namespace": namespace, "resourceVersion": current["metadata"]["resourceVersion"], "labels": current["metadata"].get("labels") or {}}, "data": data}
            saved = _caller_kube("PUT", f"/api/v1/namespaces/{quote(namespace)}/configmaps/{quote(name)}", body, token)
            if isinstance(saved, dict) and saved.get("code"):
                raise FreshReadError("The warm journal was not updated")
            current = saved
            return body_journal

        def read_verifier(path):
            result = _caller_kube("GET", path, None, token)
            if isinstance(result, dict) and result.get("code"):
                status = int(result["code"])
                raise ScheduleError(
                    f"Verifier read failed (HTTP {status}): GET {path}",
                    status=status, code="forbidden" if status == 403 else "verifier-read-failed",
                )
            return result

        def requested_reader(seq):
            from .fresh_read import prefer_copy_worker
            from .worker_policy import configure_reader
            job = verifier_job(namespace, run_id, seq, identities, image)
            prefer_copy_worker(job, journal)
            if journal.get("unixNfs"):
                job["spec"]["template"]["spec"]["containers"][0]["command"].extend(["--unix-nfs", journal["unixNfs"]])
                if journal.get("unixPosixAcl"):
                    job["spec"]["template"]["spec"]["containers"][0]["command"].append("--unix-posix-acl")
                if journal.get("nativeNfs4Acl"):
                    job["spec"]["template"]["spec"]["containers"][0]["command"].append("--native-nfs4-acl")
            if journal.get("linkAware") is True:
                job["spec"]["template"]["spec"]["containers"][0]["command"].append("--link-aware")
            from .run_access import reader_plan
            try:
                approved_plan = reader_plan(journal, image, read_verifier)
            except (ValueError, KeyError, TypeError) as error:
                raise FreshReadError("Unable to verify the saved volume approval for readback") from error
            configure_reader(namespace, job, startup=journal.get('filesystemStartupRecovery') is True, plan=approved_plan)
            return job

        if payload.get("collect"):
            verifier = journal.get("freshVerifier") or {}
            job_name = (payload.get("jobName") or "")
            found = read_verifier(f"/apis/batch/v1/namespaces/{quote(namespace)}/jobs/{quote(job_name)}")
            if not isinstance(found, dict) or found.get("metadata", {}).get("uid") != verifier.get("jobUid"):
                raise FreshReadError("the verifier Job is not the one issued for this run")
            items = owned_pods(job_name, verifier["jobUid"])
            owned = [item for item in items if verifier.get("podUid") == (item.get("metadata") or {}).get("uid")]
            if recovery_uid:
                fs_recovery.replace_reader(journal, found, items, recovery_uid, requested_reader(verifier["seq"]),
                                           read_verifier, live_member, save, _caller_kube, token)
                return HTTPStatus.OK, {"pending": True}
            if (verifier.get("stagger") and not verification_mounts.direct(verifier["stagger"], len(identities))
                    and len(owned) == 1
                    and owned[0].get("status", {}).get("phase") in ("Pending", "Running")
                    and not any(c.get("status") == "True" and c.get("type") in {"Failed", "FailureTarget"}
                                for c in (found.get("status") or {}).get("conditions", []))):
                pins = verifier["stagger"]["pins"]
                # Creating the next holder proves the previous one was ready.
                # The final batch belongs to the real reader.
                gated = bool(owned[0]["spec"].get("schedulingGates"))
                prepared = max(0, len(pins) - 1) if gated else len(pins)
                ready = sum(verification_mounts.batches(verifier["stagger"], len(identities))[:prepared])
                return HTTPStatus.OK, {"pending": True, "jobName": job_name, "recoveringFilesystem": True,
                                       "verificationMounts": {"ready": ready, "total": len(identities)}}
            if (verifier.get("startupRetry") and (not verifier.get("retryOf")
                    or (owned and owned[0].get("status", {}).get("phase") == "Pending"))
                    and (not owned or owned[0].get("status", {}).get("phase") in ("Pending", "Failed"))
                    and not any(c.get("status") == "True" and c.get("type") in {"Failed", "FailureTarget", "Complete"}
                                for c in (found.get("status") or {}).get("conditions", []))):
                return HTTPStatus.OK, {"pending": True, "jobName": job_name, "recoveringFilesystem": True}
            if len(owned) == 1 and (owned[0].get("status") or {}).get("phase") == "Failed":
                if (fs_recovery.has_retry(found) and not verifier.get("retryOf")
                        and fs_recovery.failure(owned[0], "read", "verify")
                        and not any(c.get("status") == "True" and c.get("type") in {"Failed", "FailureTarget"}
                                    for c in (found.get("status") or {}).get("conditions", []))):
                    return HTTPStatus.OK, {"pending": True, "jobName": job_name, "recoveringFilesystem": True}
                raise ScheduleError("The verifier Pod failed. Keep the app stopped and check the filesystem.",
                                    status=409, code="verifier-failed")
            terminal = any(c.get("status") == "True" and c.get("type") in {"Complete", "Failed"}
                           for c in (found.get("status") or {}).get("conditions", []))
            if terminal and not owned:
                raise ScheduleError("The finished verifier Job has no issued Pod to collect", status=409, code="missing-verifier")
            if len(owned) != 1 or (owned[0].get("status") or {}).get("phase") != "Succeeded":
                return HTTPStatus.OK, {"pending": True, "jobName": job_name, "podUid": verifier.get("podUid")}
            if (verifier.get("stagger") and verification_mounts.draining(
                    verifier, owned[0], requested_reader(verifier["seq"]), read_verifier, _caller_kube, token)):
                return HTTPStatus.OK, {"pending": True, "jobName": job_name, "recoveringFilesystem": True}
            statuses = (owned[0].get("status") or {}).get("containerStatuses") or []
            reader = next((container for container in statuses if container.get("name") == "read"), {})
            terminated = (reader.get("state") or {}).get("terminated") or {}
            log = terminated.get("message") or read_verifier(f"/api/v1/namespaces/{quote(namespace)}/pods/{quote(owned[0]['metadata']['name'])}/log")
            if isinstance(log, dict) and "mounts" in log:
                reported = log
            else:
                raw = log if isinstance(log, str) else (log or {}).get("log", "")
                try:
                    reported = json.loads(raw)
                except (json.JSONDecodeError, TypeError) as error:
                    raise FreshReadError("the verifier log is not a fresh-read report") from error
            mounts = reported.get("mounts") or {}
            members = {}
            fully = True
            metadata = "complete"
            for claim_name in journal.get("members") or {}:
                identity = live_member(claim_name)
                mount = mounts.get(claim_name) or {}
                if mount.get("complete") is not True or mount.get("metadata") != "complete" or not mount.get("sha256"):
                    fully = False
                    metadata = mount.get("metadata") or "incomplete"
                members[claim_name] = {
                    "digest": mount.get("sha256") or "",
                    "mtimeDigest": mount.get("mtimeDigest") or "",
                    **identity,
                }
            observation = {
                "runId": run_id, "seq": verifier.get("seq"), "generation": verifier.get("generation"),
                "jobUid": verifier.get("jobUid"), "podUid": verifier.get("podUid"),
                "fullyObserved": fully, "metadata": metadata, "fidelity": reported.get("profile") or "posix",
                "digest": "collected" if fully else "", "members": members,
            }
            updated = observe_fresh_read(journal, observation)
            saved = save(updated)
            shown = (saved.get("freshClient") or {})
            observed_digests = {claim: item["digest"] for claim, item in members.items()}
            if (not fully or shown.get("seq") != verifier.get("seq") or shown.get("client") != verifier.get("podUid")
                    or shown.get("claims") != observed_digests):
                raise ScheduleError("Readback did not produce a complete receipt for this verifier", status=409, code="incomplete-readback")
            if os.getenv("K8ATOR_CONTROLLER"):
                from .fresh_read import release_verified_job
                release_verified_job(_caller_kube, token, namespace, run_id, found, shown)
            return HTTPStatus.OK, {"collected": True, "matched": shown.get("matched"), "metadata": shown.get("metadata"), "seq": shown.get("seq")}
        seq = int(journal.get("freshSeq") or 0) + 1
        for claim_name in identities:
            live_member(claim_name)
        if journal.get("reopenAuthorized"):
            raise FreshReadError("Restart was already authorized. Do not verify a live destination as a stopped copy.")
        prior = journal.get("freshVerifier") or {}
        if not journal.get("freshClient") and (prior.get("stagger") or prior.get("startupRetry")):
            # A reconnect must not orphan an unscheduled Job or supersede the
            # pins while the controller is still working through this group.
            job_name = requested_reader(prior["seq"])["metadata"]["name"]
            previous = _caller_kube("GET", f"/apis/batch/v1/namespaces/{quote(namespace)}/jobs/{quote(job_name)}", None, token)
            if not isinstance(previous, dict):
                raise FreshReadError("Cannot confirm the current verification Job")
            if previous.get("code") != 404:
                if (previous.get("code") or not prior.get("jobUid") or prior["jobUid"] != previous.get("metadata", {}).get("uid")
                        or prior.get("runId") != run_id or prior.get("members") != identities
                        or prior.get("seq") != journal.get("freshSeq") or previous["metadata"].get("deletionTimestamp")):
                    raise FreshReadError("Cannot confirm the current verification Job")
                if not any(c.get("status") == "True" and c.get("type") in {"Failed", "FailureTarget"}
                           for c in (previous.get("status") or {}).get("conditions", [])):
                    return HTTPStatus.OK, {"issued": True, "resumed": True, "seq": prior["seq"], "jobName": job_name,
                                           "jobUid": prior["jobUid"], "podUid": prior["podUid"]}
            page = read_verifier(f"/api/v1/namespaces/{quote(namespace)}/pods")
            if (page.get("metadata", {}).get("continue") or not isinstance(page.get("items"), list)
                    or any(any(v.get("persistentVolumeClaim", {}).get("claimName") in identities
                               for v in pod["spec"].get("volumes", []))
                           and (pod["status"].get("phase") not in ("Failed", "Succeeded")
                                or verification_mounts.LABEL in pod["metadata"].get("labels", {}))
                           for pod in page["items"])):
                raise FreshReadError("Previous verification mounts are still present. Keep the apps stopped.")
        if journal.get("freshClient") or journal.get("freshVerifier"):
            from .fresh_read import supersede_verifier
            journal = save(supersede_verifier(journal))
            if not isinstance(current, dict) or not (current.get("metadata") or {}).get("resourceVersion"):
                raise FreshReadError("Cannot confirm the previous verifier was retired")
        job = requested_reader(seq)
        created = _caller_kube("POST", f"/apis/batch/v1/namespaces/{quote(namespace)}/jobs", job, token)
        if isinstance(created, dict) and created.get("code") == 409:
            # A simultaneous issue may be between Job creation and the
            # journal CAS. Never adopt a reader solely by its name.
            raise ScheduleError("A verification Job already exists for this attempt. Refresh Run history to check its status.",
                                status=409, code="verifier-conflict")
        if not isinstance(created, dict) or not (created.get("metadata") or {}).get("uid"):
            raise FreshReadError("Caller cannot create the verifier Job")
        pod_uid = ""
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and not pod_uid:
            for item in owned_pods(job["metadata"]["name"], created["metadata"]["uid"]):
                pod_uid = (item.get("metadata") or {}).get("uid") or ""
                if pod_uid:
                    break
            if not pod_uid:
                time.sleep(1)
        from .mount_gate import GateClient, MountGateRefusal
        from .worker_policy import release_reader
        stagger = (pod_uid and fs_recovery.has_retry(job, True)
                   and verification_mounts.plan(journal, pod_uid, api=GateClient(_caller_kube, token)))
        try:
            if not stagger:
                release_reader(_caller_kube, token, namespace, job, created["metadata"]["uid"], item if pod_uid else None)
        except MountGateRefusal as error:
            raise FreshReadError(str(error)) from error
        if not pod_uid:
            raise FreshReadError("the verifier Pod did not start")
        updated = issue_fresh_verifier(journal, job_uid=created["metadata"]["uid"], pod_uid=pod_uid)
        if stagger:
            updated["freshVerifier"]["stagger"] = stagger
        save(updated)
        return HTTPStatus.OK, {"issued": True, "seq": seq, "jobName": job["metadata"]["name"], "jobUid": created["metadata"]["uid"], "podUid": pod_uid}
    except FreshReadError as error:
        raise ScheduleError(str(error), code="refused") from error


def _group_control(payload, token, now):
    from .group_cutover import journal_config_name
    namespace, run_id, action = payload.get("namespace"), payload.get("runId"), payload.get("action")
    if action not in ("refresh", "finalize", "schedule", "unschedule", "cancel"):
        raise ScheduleError("Choose refresh, finalize, schedule, unschedule or cancel")
    name = journal_config_name(namespace, run_id)
    current = _caller_kube("GET", f"/api/v1/namespaces/{quote(namespace)}/configmaps/{quote(name)}", None, token)
    if not isinstance(current, dict) or current.get("code"):
        raise ScheduleError("The warm journal is not readable", status=404, code="missing")
    data = dict(current.get("data") or {})
    if discovery.operation_uid(namespace) and not discovery.matches_operation(journal_codec.decode(data.get("journal", "{}"))):
        raise ScheduleError(discovery.CHANGED, status=409, code="conflict")
    data["control"] = controller.next_control(data, namespace, run_id, action, payload.get("notBefore"), now)
    if action == "cancel" and data["control"] == current["data"].get("control"):
        return HTTPStatus.OK, {"updated": True, "action": action}
    if action in ("finalize", "refresh", "schedule") and discovery.operation_uid(namespace):
        from .run_access import control_plan
        from .cutover_api import _ssar
        journal = journal_codec.decode(data["journal"])
        try:
            plan = control_plan(journal, lambda path: _caller_kube("GET", path, None, token))
            if plan.get("runVolumeInventory"):
                _ssar(_caller_kube, token, "", "list", "", "persistentvolumes")
        except ValueError as error:
            raise ScheduleError(str(error), status=409, code="conflict") from error
    # Revoking permission must not itself prevent an operator from cancelling
    # or unscheduling a pending switch. Neither action grants new privileges.
    # The UID and resourceVersion race the coordinator and every other
    # control request. Preserve all journal identity annotations on PUT.
    body = dict(current, data=data)
    saved = _caller_kube("PUT", f"/api/v1/namespaces/{quote(namespace)}/configmaps/{quote(name)}", body, token)
    if (not isinstance(saved, dict) or saved.get("code")
            or saved.get("metadata", {}).get("uid") != current["metadata"]["uid"]
            or saved.get("data", {}).get("control") != data["control"]):
        raise ScheduleError("The warm journal was not updated", status=409, code="conflict")
    return HTTPStatus.OK, {"updated": True, "action": action}


def _group_warm(payload, token, principal, allow, image, now):
    from .group_cutover import CutoverError, normalize_plan, render_bundle
    try:
        members = payload.get("members")
        if not isinstance(members, list) or not 1 <= len(members) <= 200 or not all(isinstance(member, dict) for member in members):
            raise ScheduleError("A warm group requires a list of source and destination claims")
        if any((member or {}).get("volumeMode") == "Block" for member in members or []):
            raise ScheduleError("A static block claim is not a posix warm member. Raw block is not given a filesystem percent.", code="unqualified")
        copy_limit = payload.get("copyLimit", "auto")
        if copy_limit != "auto" and (type(copy_limit) is not int or not 1 <= copy_limit <= len(members)):
            raise ScheduleError("Choose Automatic or a whole number from 1 to the number of PVCs in this plan.")
        stop_first = payload.get("stopFirst", False)
        if not isinstance(stop_first, bool):
            raise ScheduleError("stopFirst must be true or false")
        links = payload.get("linkAware", False)
        if type(links) is not bool:
            raise ScheduleError("linkAware must be true or false")
        use_clone = payload.get("cloneSeed", bool(payload.get("snapshotClass")))
        candidates = []
        snapshot = payload.get("snapshotClass","")
        seed_options={}
        if not isinstance(snapshot,str) or (snapshot and (not use_clone or not re.fullmatch(r"[a-z0-9][-a-z0-9.]{0,252}",snapshot))):
            raise ScheduleError("Select a VolumeSnapshotClass for online seeding")
        if type(use_clone) is not bool or (use_clone and stop_first):
            raise ScheduleError("Online cloning requires two-stage copy")
        enriched = []
        parallel_volumes = []
        published = None
        namespace = payload.get("namespace")
        if not isinstance(namespace, str) or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", namespace):
            raise ScheduleError("A warm group requires a valid namespace")
        from . import unix_nfs
        try:
            from . import run_access
            approval = run_access.request(payload, run_access.FILES)
            inventory_approved = run_access.inventory(payload)
            if inventory_approved and not allow(principal, "", "list", "", "persistentvolumes"):
                raise ScheduleError("Cluster volume inventory is not authorized.", status=403, code="forbidden")
            nfs_options = unix_nfs.dashboard_request(payload, namespace, members, approval=approval)
            nfs_volumes = set()
        except ValueError as error:
            raise ScheduleError(str(error), code="unix-nfs") from error
        for member in members or []:
            def identity(claim_name, selected_uid):
                if not isinstance(claim_name, str) or len(claim_name) > 253 or not re.fullmatch(r"[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?", claim_name):
                    raise ScheduleError("Each group member needs a source and destination claim name")
                claim = _caller_kube("GET", f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims/{quote(claim_name)}", None, token)
                if not isinstance(claim, dict) or claim.get("code"):
                    raise ScheduleError(f"{claim_name} is not a readable claim", status=403, code="forbidden")
                from .inventory import replacement_risk
                risk = replacement_risk(claim.get("metadata") or {})
                if risk:
                    raise ScheduleError(f"{claim_name} · {risk}", status=409, code="protected-claim")
                if selected_uid is not None and selected_uid != (claim.get("metadata") or {}).get("uid"):
                    raise ScheduleError(f"{claim_name} changed since selection. Refresh the inventory.", status=409, code="stale-selection")
                if (claim.get("spec") or {}).get("volumeMode") == "Block":
                    raise ScheduleError("A static block claim is not a posix warm member. Raw block is not given a filesystem percent.", code="unqualified")
                volume = ((claim.get("spec") or {}).get("volumeName") or "")
                pv = _caller_kube("GET", "/api/v1/persistentvolumes/" + quote(volume), None, token) if volume else {}
                if not isinstance(pv, dict) or pv.get("code"):
                    raise ScheduleError(f"{claim_name} has no readable volume", status=403, code="forbidden")
                return claim, pv, volume
            source, source_pv, source_name = identity(member.get("sourceClaim"), member.get("sourceUid"))
            destination, destination_pv, destination_name = identity(member.get("destinationClaim"), member.get("destinationUid"))
            try:
                unix_nfs.dashboard_pair(nfs_options, source, destination, source_pv, destination_pv)
                if nfs_options:
                    unix_nfs.unique_volume(nfs_volumes, source_pv)
                    unix_nfs.unique_volume(nfs_volumes, destination_pv)
            except ValueError as error:
                raise ScheduleError(str(error), status=409, code="unix-nfs") from error
            for side, volume in (("source", source_pv), ("destination", destination_pv)):
                parallel_volumes.append(volume)
                if links and not nfs_options and (volume["spec"].get("csi") or {}).get("fsType") not in ("ext4", "xfs"):
                    raise ScheduleError("Link preservation requires declared ext4 or XFS on both CSI volumes")
                if stop_first or nfs_options:
                    declared = (volume.get("spec", {}).get("csi") or {}).get("fsType")
                    if declared not in ("ext4", "xfs") and not unix_nfs.network_side(nfs_options.get("unixNfs"), side):
                        raise ScheduleError(f"Stop-first copy requires declared ext4 or XFS on both CSI volumes ({side})")
                    if not member.get(side+"Uid") or not member.get(side+"PvUid"):
                        raise ScheduleError(f"Select the live {side} PVC and PV identities first")
                field = side + "PvUid"
                if field in member and member[field] != volume.get("metadata", {}).get("uid"):
                    raise ScheduleError("A selected PV changed. Refresh inventory.", status=409, code="stale-selection")
            from .inventory import published_claims, separate_online_mount
            candidates.append((member, source, source_pv))
            exclusive = source["spec"].get("accessModes") == ["ReadWriteOncePod"]
            if not stop_first and not use_clone and not nfs_options and (exclusive or separate_online_mount(source_pv["spec"])):
                if not exclusive and published is None:
                    pods = _caller_kube("GET", f"/api/v1/namespaces/{quote(namespace)}/pods", None, token)
                    if (not isinstance(pods, dict) or not isinstance(pods.get("items"), list)
                            or (pods.get("metadata") or {}).get("continue")):
                        raise ScheduleError("Could not check current mounts for online copy", status=409, code="mount-check")
                    published = published_claims(pods["items"])
                if exclusive or member["sourceClaim"] in published:
                    if "cloneSeed" in payload:
                        raise ScheduleError(
                            f"{member['sourceClaim']} needs an isolated first pass. "
                            "Review temporary CSI copies or choose one pass.",
                            status=409, code="online-mount-conflict")
                    use_clone = True
            actual_class = destination_pv.get("spec", {}).get("storageClassName") or ""
            if "targetStorageClass" in member and member["targetStorageClass"] != actual_class:
                raise ScheduleError(f"Destination class changed for {member['destinationClaim']}", status=409, code="stale-selection")
            enriched.append({
                "sourceClaim": member.get("sourceClaim"), "destinationClaim": member.get("destinationClaim"),
                "targetStorageClass": actual_class, "volumeMode": "Filesystem",
                "sourcePv": source_name, "destinationPv": destination_name,
                "expected": {
                    "source": {"claimUid": source["metadata"]["uid"], "pvUid": source_pv["metadata"]["uid"]},
                    "destination": {"claimUid": destination["metadata"]["uid"], "pvUid": destination_pv["metadata"]["uid"]},
                },
            })
            try:
                enriched[-1].update(reservation_for_pair(_caller_kube,token,namespace,enriched[-1],destination,destination_pv))
            except CutoverAdmissionError as error:
                raise ScheduleError(str(error),status=error.status,code=error.code) from error
        # A later member can require isolation for the entire group.
        # Validate every original candidate against the same approved driver.
        if use_clone:
            for member, source, source_pv in candidates:
                from .clone_seed import source_profile
                driver=source_pv["spec"].get("csi",{}).get("driver")
                if (not driver or driver not in os.getenv("K8ATOR_CLONE_DRIVERS","").split(",")
                        or seed_options.setdefault("cloneDriver",driver)!=driver):
                    raise ScheduleError("Select one administrator-approved CSI driver for the online pass")
                sc = source_profile(source, source_pv, driver)
                if snapshot and not seed_options.get("snapshotClass"):
                    cls=_caller_kube("GET","/apis/snapshot.storage.k8s.io/v1/volumesnapshotclasses/"+quote(snapshot),None,token)
                    if (cls.get("driver")!=driver or cls.get("deletionPolicy")!="Delete"
                            or cls.get("metadata",{}).get("deletionTimestamp") or not cls.get("metadata",{}).get("uid")):
                        raise ScheduleError("Select a matching VolumeSnapshotClass with Delete retention")
                    seed_options.update(snapshotClass=snapshot,snapshotClassUid=cls["metadata"]["uid"])
                profile = _caller_kube("GET", "/apis/storage.k8s.io/v1/storageclasses/" + quote(sc), None, token)
                if (not profile or profile.get("provisioner") != driver or
                        profile.get("volumeBindingMode", "Immediate") != "Immediate"
                        or profile.get("reclaimPolicy", "Delete") != "Delete"
                        or not all(member.get(k) for k in ("sourceUid", "destinationUid", "sourcePvUid", "destinationPvUid"))):
                    raise ScheduleError("Choose a CSI source with immediate binding, Delete reclaim policy and all four identities")
        try:
            cluster_uid = _namespace_uid(_caller_kube, token, "kube-system")
            namespace_uid = _namespace_uid(_caller_kube, token, namespace)
        except CutoverAdmissionError as error:
            raise ScheduleError(str(error), status=error.status, code=error.code) from error
        from . import pod_shutdown, group_snapshot
        chosen = pod_shutdown.normalize(payload)
        sources = {m["sourceClaim"] for m in enriched}
        for ref in chosen:
            if not allow(principal, namespace, "create", "", "pods/eviction", ref["name"]):
                raise ScheduleError("Caller cannot evict the selected pod", status=403, code="forbidden")
            pod = _caller_kube("GET", f"/api/v1/namespaces/{quote(namespace)}/pods/{quote(ref['name'])}", None, token)
            pod_shutdown.check(pod or {}, ref["uid"], sources)
        point = None
        if "groupSnapshotClass" in payload:
            if not allow(principal, namespace, "create", group_snapshot.GROUP, "volumegroupsnapshots"):
                raise ScheduleError("Caller cannot create a group snapshot", status=403, code="forbidden")
            def point_get(path):
                return _caller_kube("GET", path, None, token)
            inventory = point_get(f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims")
            if not inventory or not isinstance(inventory.get("items"), list) or (inventory.get("metadata") or {}).get("continue"):
                raise ScheduleError("Cannot verify the complete group snapshot selection")
            point = group_snapshot.admission(payload["groupSnapshotClass"], sources, inventory["items"], point_get)
            if any((pv["spec"].get("csi") or {}).get("driver") != point["driver"] for pv in parallel_volumes[::2]):
                raise ScheduleError("Choose a group snapshot class for the selected source driver")
        if (approval or inventory_approved) and namespace_uid != discovery.operation_uid(namespace):
            raise ScheduleError("Namespace changed during review.", status=409, code="plan-conflict")
        group = normalize_plan({
            **({"runVolumeInventory": True} if inventory_approved else {}),
            "namespace": namespace, "runId": payload.get("runId"), "fidelity": "posix",
            "evictPods": chosen, "groupSnapshot": point,
            "quiesce": payload.get("quiesce"), "confirmOverwriteDestination": True, "allowSetRetain": True,
            "clusterUid": cluster_uid, "namespaceUid": namespace_uid,
            **nfs_options, **({"linkAware": True} if links else {}),
            **({"fileOwners": True, "runFileAccess": True} if approval else {}),
            "warm": not stop_first, "cloneSeed": use_clone, **seed_options, "image": image, "scale": payload.get("scale") or [], "members": enriched,
        })
        if "notBefore" in payload:
            from .schedule import group_time
            group["notBefore"] = group_time(payload["notBefore"], now if now is not None else time.time())
        from .fidelity import file_owner_enabled
        if file_owner_enabled(namespace):
            group["fileOwners"] = True
        # A manual maximum can only reduce live admission. It never
        # selects a node or establishes storage independence.
        configured = os.getenv("K8ATOR_PARALLEL_COPIES", "auto")
        if configured != "auto" and copy_limit != "auto" and copy_limit > int(configured):
            raise ScheduleError("The copy maximum exceeds the administrator's per-plan limit.")
        group["parallelCopies"] = "auto"
        if copy_limit != "auto":
            group["copyLimit"] = copy_limit
        elif configured != "auto":
            group["copyLimit"] = int(configured)
        if os.getenv("K8ATOR_STATE_STORAGE_CLASS"):
            group["stateStorageClass"] = os.environ["K8ATOR_STATE_STORAGE_CLASS"]
        # These decisions apply to one group, not to each PVC in the group.
        # Evaluate every named PV and controller verb. Authorize the shared
        # workload and Job last, immediately before the dry runs. Never cache
        # results across requests or carry them into a retry.
        for member in group["members"]:
            authorize_requested(principal, {**group, "sourcePv": member["sourcePv"],
                                "destinationPv": member["destinationPv"]}, allow,
                                shared=member is group["members"][-1])
        if inventory_approved and not allow(principal, "", "list", "", "persistentvolumes"):
            raise ScheduleError("Cannot authorize PV inventory for this run", status=403, code="forbidden")
        ownership.pick(group, _caller_kube, token, payload.get("pauseManager"))
        from .worker_policy import check_admission, pin_restart_groups
        try:
            pin_restart_groups(group, _caller_kube, token)
            rendered = render_bundle(group)
            if inventory_approved:
                from .cutover_api import _require_named_pv_rules
                _require_named_pv_rules(rendered, [m[side + "Pv"] for m in group["members"]
                                                   for side in ("source", "destination")], inventory=True)
            check_admission(rendered, _caller_kube, token)
        except ValueError as error:
            raise ScheduleError(str(error), status=409, code="worker-admission") from error
        job = next(obj for obj in rendered if obj["kind"] == "Job")
        for obj in rendered:
            if obj["kind"] == "Job":
                continue
            _apply_delegated(_caller_kube, token, obj)
        created = _caller_kube("POST", f"/apis/batch/v1/namespaces/{quote(group['namespace'])}/jobs", job, token)
        if not isinstance(created, dict) or not (created.get("metadata") or {}).get("uid"):
            raise ScheduleError("Caller cannot create the group warm Job", status=403, code="forbidden")
        return HTTPStatus.OK, {"created": True, "jobUid": created["metadata"]["uid"], "jobName": created["metadata"]["name"], "warm": not stop_first}
    except CutoverError as error:
        raise ScheduleError(str(error), code="refused") from error


def _schedule_cutover(payload, token, principal, allow, image, store, cutover):
    from .group_cutover import plan_config_name, render_bundle
    request = payload.get("request") if isinstance(payload, dict) else None
    if not isinstance(request, dict):
        raise ScheduleError("A scheduled cutover needs the cutover request object")
    plan = validate_schedule(payload)["plan"]
    uid = discovery.operation_uid(plan["namespace"])
    if os.getenv("K8ATOR_RECONCILE") != "1" or (not uid and plan["namespace"] not in os.getenv("K8ATOR_SCHEDULE_NAMESPACE", "").split(",")):
        raise ScheduleError("The dashboard has no active scheduler for this namespace", status=409, code="scheduler-disabled")
    authorize_requested(principal, plan, allow)
    job = fixed_dispatch_job(plan, image)
    executor = os.environ.get("K8ATOR_EXECUTOR", "")
    binding = _delegated_job_binding(plan["namespace"], job["metadata"]["name"], executor,
                                     plan_config_name(plan["namespace"], plan["runId"]), plan)
    # Save the same worker plan used by immediate admission, including
    # measured block capacities and the configured device group.
    captured = []
    try:
        _, evidence = cutover(token, {key: value for key, value in plan.items()
                                      if key not in {"sourcePv", "destinationPv"}},
                              capture_plan=captured.append)
    except CutoverAdmissionError as error:
        raise ScheduleError(str(error), status=error.status, code=error.code) from error
    if (len(captured) != 1 or evidence.get("profile") not in {"posix", "block"}
            or any(evidence["identities"][side]["pv"] != plan[side + "Pv"] for side in ("source", "destination"))):
        raise ScheduleError("Scheduled cutover requires the same checked pair of bound claims")
    rendered = render_bundle(captured[0])
    saved_plan = next(obj for obj in rendered if obj["kind"] == "ConfigMap")
    saved_plan["immutable"] = True
    execution = next(obj for obj in rendered if obj["kind"] == "Job")
    created_grants = []
    try:
        for obj in rendered:
            if obj["kind"] == "Job":
                continue
            installed = _apply_delegated(_caller_kube, token, obj, created_grants)
            if obj["kind"] == "ConfigMap":
                installed_plan = installed
        watcher = _observation_binding(binding, plan, job["metadata"]["name"])
        observer = _install_grant(token, watcher, created_grants)
        submission = _install_grant(token, binding, created_grants)
        delegation = {
            "executionPlanDigest": execution["metadata"]["annotations"]["k8ator.example/plan-sha256"],
            "executionPlanUid": installed_plan["metadata"]["uid"],
            "executionImage": image,
            **submission, "observer": observer, "executor": executor, "namespace": plan["namespace"],
            "expires": (datetime.fromisoformat(str(payload.get("notBefore")).replace("Z", "+00:00")) + timedelta(seconds=int(payload.get("windowSeconds") or 900))).isoformat(),
            "jobName": job["metadata"]["name"],
            "planDigest": plan_digest(plan),
        }
        if uid:
            delegation["namespaceUid"] = uid
        return HTTPStatus.OK, {"stored": True, "fired": False, "schedule": create_schedule(store, payload, principal, allow, None, delegation)}
    except Exception:
        record_name = schedule_name(plan["namespace"], plan["runId"])
        record = _caller_kube("GET", f"/api/v1/namespaces/{quote(plan['namespace'])}/configmaps/{quote(record_name)}", None, token)
        if isinstance(record, dict) and record.get("code") == 404:
            for obj in reversed(created_grants):
                _delete_grant(_caller_kube, token, obj)
        raise


def _background_namespaces(access, api, configured):
    """Use one observation for a pass. Every subsequent write rechecks identity."""
    if access is not None:
        if not access.check()["ready"]:
            return {}
        if access.discovery:
            return access.discovery.workloads(api, background=True)
    return dict.fromkeys(configured)


def _pool_pass(access, api):
    watched = _background_namespaces(access, api, ())

    def publish(path, update):
        ns = discovery.namespace_path(path)
        if ns not in watched:
            raise ValueError("Copy grant outside observed workloads")
        with discovery.operation(access, ns, watched[ns]):
            return _caller_kube("PATCH", path, update, _pod_token())

    return watched, publish


def _reconcile_namespace(access, api, namespace, uid, resume_reader):
    if access is not None and access.discovery and not access.live(namespace, uid):
        return
    with discovery.operation(access, namespace, uid):
        _reconcile_delegated(namespace)
        if access is not None and os.environ.get("K8ATOR_POD_PREFLIGHT") == "1":
            from . import fs_recovery
            fs_recovery.reconcile(api, namespace, resume_reader)


def serve(args):
    if "K8ATOR_DISCOVERY" in os.environ and (args.local or os.getenv("K8ATOR_CONTROLLER") != "scoped"):
        raise ValueError("Discovery requires the scoped in-cluster controller")
    api = None if args.local else Cluster()
    scope = [] if args.local else namespaces()
    image = os.getenv("K8ATOR_CUTOVER_IMAGE", "")
    mode = os.getenv("K8ATOR_CONTROLLER")
    access = None
    if mode:
        if args.local or not image or api.proxied:
            raise ValueError("The controller requires an in-cluster Kubernetes identity and worker image")
        access = controller.Access(scope, mode, os.environ["K8ATOR_EXECUTOR"], _caller_kube, _pod_token)
        info = access.probe()
        print(json.dumps(info), flush=True)
    cutover = None
    if image and api is not None:
        def read_class(name, token):
            del name, token
            return {}

        def cutover(token, payload, execute=False, restore=False, rollback=False, reserve=False, resume=False, capture_plan=None, abort=False):
            if resume:
                body = admit_resume(token, payload, image=image, kube=_caller_kube)
                return (HTTPStatus.CREATED if body["created"] else HTTPStatus.OK), body
            if reserve:
                body = admit_manual_stage(token, payload, image=image, kube=_caller_kube)
                return (HTTPStatus.CREATED if body["created"] else HTTPStatus.OK), body
            if rollback:
                body = admit_rollback(token, payload, image=image, kube=_caller_kube)
                return (HTTPStatus.CREATED if body.get("created") else HTTPStatus.OK), body
            if restore:
                body = admit_restore(token, payload, image=image, kube=_caller_kube,abort=abort)
                return (HTTPStatus.CREATED if body["created"] else HTTPStatus.OK), body
            body = admit(token, payload, image=image, kube=_caller_kube, read_class=lambda name: read_class(name, token), execute=execute, capture_plan=capture_plan)
            return (HTTPStatus.CREATED if execute and body["created"] else HTTPStatus.OK), body
    smb_image = os.getenv("K8ATOR_SMB_IMAGE", "")
    smb = None
    if smb_image and api is not None:
        from .smb_admit import admit_warm

        def smb(token, payload, image=smb_image):
            body = admit_warm(token, payload, image=image, kube=_caller_kube, node=os.getenv("K8ATOR_SMB_NODE", ""),
                              index_bytes=os.getenv("K8ATOR_SMB_INDEX_BYTES") or None,
                              state_class=os.getenv("K8ATOR_STATE_STORAGE_CLASS", ""))
            return (HTTPStatus.CREATED if body.get("created") else HTTPStatus.OK), body
    schedule = None
    if cutover is not None:
        def schedule(path, payload, authorization, now, *, recovery_uid=None):
            token = authorization[7:].strip() if authorization.startswith("Bearer ") else ""
            if len(token) < 20:
                return HTTPStatus.UNAUTHORIZED, {"error": "Scheduling requires the caller bearer token", "code": "unauthenticated"}
            principal = identify(_caller_kube, token)

            def allow(principal_name, namespace, verb, group, resource, name=""):
                if principal_name != principal:
                    return False
                attributes = controller.attributes(group, resource, verb, namespace, name)
                review = _caller_kube("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", {
                    "apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
                    "spec": {"resourceAttributes": attributes},
                }, token)
                return bool(((review or {}).get("status") or {}).get("allowed"))

            operation_ns = payload.get("namespace") if isinstance(payload, dict) else None
            store = ConfigMapScheduleStore(_caller_kube, token, namespace_uid=discovery.operation_uid(operation_ns))
            if path == "/api/group-readback":
                return _group_readback(payload, token, principal, allow, image, recovery_uid)
            if path == "/api/group-control":
                return _group_control(payload, token, now)
            if path == "/api/group-warm":
                return _group_warm(payload, token, principal, allow, image, now)
            if path == "/api/schedule":
                return _schedule_cutover(payload, token, principal, allow, image, store, cutover)
            if path == "/api/schedule/cancel":
                if type(payload) is not dict:
                    raise ScheduleError("Schedule body must be a JSON object")
                return HTTPStatus.OK, cancel_schedule(store, principal, payload.get("namespace"), payload.get("runId"))
            namespace = payload.get("namespace") if isinstance(payload, dict) else None
            if not isinstance(namespace, str) or not namespace or "/" in namespace:
                raise ScheduleError("namespace is required")
            return HTTPStatus.OK, {"results": _reconcile_delegated(namespace, caller_token=token, now=now, check_owner=allow)}
    dynamic = access is not None and access.discovery and access.discovery.mode == "quickstart"
    if os.getenv("K8ATOR_RECONCILE") == "1" and (dynamic or os.getenv("K8ATOR_SCHEDULE_NAMESPACE")) and not args.local:
        import threading
        delegated_namespaces = [] if dynamic else os.environ["K8ATOR_SCHEDULE_NAMESPACE"].split(",")
        if access is not None and set(delegated_namespaces) != set(scope):
            raise ValueError("The scheduler must use the configured controller namespaces")

        def resume_reader(payload, uid):
            return schedule("/api/group-readback", payload, "Bearer " + _pod_token(), None, recovery_uid=uid)

        def loop():
            while True:
                try:
                    watched = _background_namespaces(access, api, delegated_namespaces)
                    for ns, uid in watched.items():
                        try:
                            _reconcile_namespace(access, api, ns, uid, resume_reader)
                        except Exception as error:
                            print(f"Schedule reconcile failed in {ns} ({type(error).__name__})", flush=True)
                except Exception as error:
                    print(f"Schedule discovery deferred ({type(error).__name__})", flush=True)
                time.sleep(2)

        if access is not None:
            from . import copy_pool
            import datetime as dt
            budget = json.loads(os.getenv("K8ATOR_COPY_BUDGET", "{}"))
            copy_pool.policy(budget, dt.datetime.now(dt.timezone.utc))
            def publish(path, update):
                return _caller_kube("PATCH", path, update, _pod_token())
            private = None
            if os.getenv("K8ATOR_HANDOFF_QUEUE") == "enabled":
                from . import handoff_queue
                ns = os.environ["K8ATOR_CONSOLE_NAMESPACE"]
                private = (f"/api/v1/namespaces/{ns}/configmaps/{handoff_queue.NAME}",
                           lambda path: api.get(path, accept="application/json;as=PartialObjectMetadata;g=meta.k8s.io;v=v1,application/json;q=0.9"))
            threading.Thread(target=copy_pool.run, name="k8ator-copy-pool", daemon=True,
                             args=(scope, api.metadata, publish, copy_pool.pool_id(), budget, private),
                             kwargs={"discover": (lambda: _pool_pass(access, api)) if dynamic else None}).start()
        threading.Thread(target=loop, name="k8ator-schedule", daemon=True).start()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.local, api, scope, args.state, cutover, smb, schedule, access))
    print(f"k8ator listening on http://127.0.0.1:{server.server_port}", flush=True)
    with server:
        server.serve_forever()


def _native_binding(payload):
    from .inventory import CREDENTIALS
    from .nfs4_binding import capture
    return capture(_caller_kube, (CREDENTIALS / "token").read_text().strip(), payload)


def main():
    parser = argparse.ArgumentParser(prog="python -m k8ator")
    commands = parser.add_subparsers(dest="command", required=True)
    web = commands.add_parser("serve", help="Serve inventory and recorded staging runs on loopback")
    web.add_argument("--port", type=int, default=8080)
    web.add_argument("--local", action="store_true", help="Show local worker runs without contacting Kubernetes")
    web.add_argument("--state", type=Path, default=Path(os.getenv("K8ATOR_STATE", "state")))
    probe = commands.add_parser("inspect-nfs4", help="Read NFSv4 metadata capabilities at an exact mounted root")
    probe.add_argument("mountpoint", type=Path)
    probe.add_argument("--server", help="Expected NFS server from the static binding")
    probe.add_argument("--export", help="Expected absolute export path")
    binding = commands.add_parser("capture-nfs4-binding", help="Capture the live UIDs and exports of two opted-in static NFS claims")
    split = commands.add_parser("render-split-block-handoff", help="Render a guarded handoff for one verified two-node block or filesystem pair")
    split.add_argument("binding", type=Path)
    split.add_argument("verification", type=Path)
    split.add_argument("part", choices=("prepare","rebind","finish","abort"))
    for name in ("executor-namespace","executor-account","image"):
        split.add_argument("--"+name,required=True)
    for name in ("uid","gid","device-gid"):
        split.add_argument("--"+name,type=int,required=True)
    split.add_argument("--exclusive-host-access",action="store_true",required=True,
                       help="Both volumes are dedicated and all writers outside Kubernetes have been stopped")
    stream_setup = commands.add_parser("render-remote-block", help="Render an isolated two-node transfer or verification")
    stream_setup.add_argument("binding", type=Path)
    stream_setup.add_argument("part", choices=("prepare","serve","copy","verify"))
    for name in ("image","operator"):
        stream_setup.add_argument("--" + name, required=True)
    for name in ("uid","gid","device-gid"):
        stream_setup.add_argument("--" + name, required=True, type=int)
    for name in ("api-address","dns-address"):
        stream_setup.add_argument("--" + name, action="append", default=[])
    certs = commands.add_parser("issue-remote-block-tls", help="Issue a private pair of short-lived transport certificates")
    certs.add_argument("binding", type=Path)
    certs.add_argument("new_directory", type=Path)
    remote = commands.add_parser("capture-remote-block", help="Capture opted-in exact-capacity local block bindings on different nodes")
    remote.add_argument("--block-geometry", choices=("exact", "zero-tail"), default="exact")
    files = commands.add_parser("capture-remote-files", help="Capture classless local ext4 claims on different nodes")
    for command in (binding, remote, files):
        for name in ("namespace", "run-id", "source-claim", "destination-claim"):
            command.add_argument("--" + name, required=True)
    guard = commands.add_parser("render-nfs4-guard", help="Render admission policies that hold the names and consumers of a bound native NFS pair")
    guard.add_argument("binding", type=Path)
    guard.add_argument("--executor-namespace", required=True)
    guard.add_argument("--executor-account", required=True)
    tree = commands.add_parser("read-nfs4-tree", help="Fingerprint content and native ACLs on one NFSv4 export")
    tree.add_argument("--hard-links", action="store_true", help="Preserve and verify regular-file hard-link topology within the export")
    tree.add_argument("--selinux-labels", action="store_true", help="Require enforcing NFSv4.2 per-file security labels")
    tree.add_argument("mountpoint", type=Path)
    tree.add_argument("--expected-export", required=True)
    stage = commands.add_parser("stage-nfs4-tree", help="Copy the supported native NFSv4 subset to an empty export")
    stage.add_argument("--hard-links", action="store_true", help="Preserve and verify regular-file hard-link topology within the export")
    stage.add_argument("--selinux-labels", action="store_true", help="Require enforcing NFSv4.2 per-file security labels")
    stage.add_argument("--binding", type=Path, help="Check live Kubernetes binding identities before and after staging")
    stage.add_argument("source", type=Path)
    stage.add_argument("target", type=Path)
    stage.add_argument("--source-export", required=True)
    stage.add_argument("--target-export", required=True)
    verify = commands.add_parser("verify-nfs4-stage", help="Compare two fresh read-only mounts against a staging receipt")
    verify.add_argument("source", type=Path)
    verify.add_argument("target", type=Path)
    verify.add_argument("receipt", type=Path)
    for operation in ("copy", "sync", "final"):
        command = commands.add_parser(operation, help="Stage supported content from operator-supplied mounted paths")
        command.add_argument("plan", type=Path)
        command.add_argument("--state", required=True, type=Path)
        command.add_argument("--staging", required=True, type=Path)
        command.add_argument("--fixture-content-only", action="store_true",
                             help="Allow the content-only profile for disposable local test data")
    args = parser.parse_args()
    if args.command == "serve":
        serve(args)
        return 0
    if args.command == "inspect-nfs4":
        from .nfs4_probe import inspect_mount
        print(json.dumps(inspect_mount(args.mountpoint, server=args.server, export=args.export), indent=2))
        return 0
    if args.command == "render-split-block-handoff":
        from .split_block_setup import plan, render
        p=plan(json.loads(args.binding.read_text()),json.loads(args.verification.read_text()),namespace=args.executor_namespace,
               account=args.executor_account,image=args.image,uid=args.uid,gid=args.gid,device_gid=args.device_gid,exclusive=args.exclusive_host_access)
        print(json.dumps({"apiVersion":"v1","kind":"List","items":render(p,args.part)},indent=2))
        return 0
    if args.command == "issue-remote-block-tls":
        from .remote_block_setup import issue, names
        plan = json.loads(args.binding.read_text())
        issue(plan,args.new_directory)
        print(json.dumps({"namespace":plan["namespace"],"secrets":{s:names(plan)[1]+"-"+s for s in ("source","sink")}}))
        return 0
    if args.command == "render-remote-block":
        from .remote_block_setup import render
        docs=render(json.loads(args.binding.read_text()),args.part,image=args.image,operator=args.operator,
                    uid=args.uid,gid=args.gid,device_gid=args.device_gid,api_addresses=args.api_address,dns_addresses=args.dns_address)
        print(json.dumps({"apiVersion":"v1","kind":"List","items":docs},indent=2))
        return 0
    if args.command in ("capture-remote-block", "capture-remote-files"):
        from .inventory import CREDENTIALS
        from .remote_block import binding
        payload = {"namespace":args.namespace,"runId":args.run_id,"sourceClaim":args.source_claim,"destinationClaim":args.destination_claim}
        is_files = args.command == "capture-remote-files"
        if not is_files:
            payload.update(transferProtocol="checksums-v2", blockGeometry=args.block_geometry)
        print(json.dumps(binding(_caller_kube,(CREDENTIALS / "token").read_text().strip(),payload,files=is_files),indent=2))
        return 0
    if args.command == "capture-nfs4-binding":
        print(json.dumps(_native_binding({"namespace": args.namespace, "runId": args.run_id,
                                         "sourceClaim": args.source_claim, "destinationClaim": args.destination_claim}), indent=2))
        return 0
    if args.command == "render-nfs4-guard":
        from .handoff_guard import render
        objects = render(json.loads(args.binding.read_text()), args.executor_namespace, args.executor_account)
        print(json.dumps({"apiVersion": "v1", "kind": "List", "items": objects}, indent=2))
        return 0
    if args.command == "read-nfs4-tree":
        from .nfs4_tree import read_tree
        print(json.dumps(read_tree(args.mountpoint, args.expected_export, labels=args.selinux_labels, hard_links=args.hard_links), indent=2))
        return 0
    if args.command == "stage-nfs4-tree":
        from .nfs4_tree import stage_tree
        exports = (args.source, args.target, args.source_export, args.target_export)
        options = {"labels": args.selinux_labels, "hard_links": args.hard_links}
        if args.binding:
            from .nfs4_binding import stage_bound
            result = stage_bound(*exports, json.loads(args.binding.read_text()), _native_binding, **options)
        else:
            result = stage_tree(*exports, **options)
        print(json.dumps(result, indent=2))
        return 0
    if args.command == "verify-nfs4-stage":
        from .nfs4_tree import verify_stage
        receipt = json.loads(args.receipt.read_text(encoding="utf-8"))
        if isinstance(receipt, dict) and "kubernetesBinding" in receipt:
            from .nfs4_binding import verify_bound
            result = verify_bound(args.source, args.target, receipt, _native_binding)
        else:
            result = verify_stage(args.source, args.target, receipt)
        print(json.dumps(result, indent=2))
        return 0 if result["matched"] else 1
    plan = json.loads(args.plan.read_text(encoding="utf-8"))
    result = run_pass(plan, args.staging, args.state, args.command, allow_fixtures=args.fixture_content_only)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "Complete" else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as error:
        sys.exit(str(error))
