"""Independent read-only SMB observer for automatically discovered whole-share pairs."""
import hmac
import json
import re
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from . import replica_handoff, smb_tree
from .smb_handoff import check_negative
from .smb_streams import require, session


def sample(account):
    """Find an ordinary file without following links, keeping the traversal on bounded scratch."""
    with smb_tree.survey_index() as index, session(account) as endpoint:
        for key, path, directory in smb_tree.visit_pending(index):
            if not directory:
                return path
            with smb_tree.opened(endpoint, path, True) as folder:
                smb_tree.add_children(index, key, smb_tree.children(folder))
    raise ValueError("An application file is required for independent access verification")


def check_access(accounts, path, *, writable):
    """Compare independent reads and test handle rights without changing file contents."""
    from smbprotocol.exceptions import AccessDenied

    app, auditor = accounts["application"], accounts["auditor"]
    require(smb_tree.application_read(app, path) == smb_tree.application_read(auditor, path),
            "Application and independent readback differ")
    check_negative(accounts["denied"], path)
    for account, allowed in ((auditor, False), (app, writable)):
        if allowed is None:
            continue
        # FILE_OPEN requests an existing handle. Never create, truncate or write a probe file.
        with session(account) as endpoint:
            try:
                with smb_tree.opened(endpoint, path, False, access=2):
                    require(allowed, "Unexpected write access")
            except AccessDenied:
                require(not allowed, "Application lacks destination write access")


def verify(settings, request):
    require(settings.get("kubernetesOnly") is True and not {"status", "resumeToken", "membership", "sharedServers"}.intersection(settings),
            "Only Kubernetes-managed SMB is supported")
    if settings.get("kubernetesOnly") and isinstance(request, dict) and ("arm" in request or "lookup" in request):
        from .smb_reboot import attempt
        return attempt(settings, request, operator=True)
    if isinstance(request, dict) and "lookup" in request:
        from .smb_replacement import recall
        return recall(settings, request)
    fields = {"stage", "challenge", "full"}
    require(isinstance(request, dict) and (set(request) == fields or (
            set(request) == fields | {"seed"} and request["stage"] == settings["binding"]
            and re.fullmatch("[a-f0-9]{64}", request["seed"])))
            and type(request["full"]) is bool
            and all(re.fullmatch("[a-f0-9]{64}", request[k]) for k in ("stage", "challenge")),
            "Malformed observation request")
    src, dst = replica_handoff.SIDES
    snap = {s: dict(settings["pins"][s]) for s in (src, dst)}
    accounts = settings["accounts"]
    # The binding identifies preflight. Require an empty share for first use, or match
    # the saved seed before reconciling a previously staged share.
    if request["stage"] == settings["binding"]:
        require(request["full"], "Unexpected initial state")
        from smbprotocol.file_info import FileStreamInformation
        from .smb_streams import query
        if "seed" in request:
            proof = smb_tree.scan(accounts[dst]["auditor"], settings["domains"], portable=True, seed_dirs=True)
            require(proof["sha256"] == request["seed"], "Seed content or metadata changed")
            check_access(accounts[dst], sample(accounts[dst]["auditor"]), writable=None)
        else:
            with session(accounts[dst]["auditor"]) as endpoint, smb_tree.opened(endpoint, "", True) as root:
                require(next(smb_tree.children(root), None) is None and not list(query(root, FileStreamInformation)), "Destination already contains files")
        path = sample(accounts[src]["auditor"])
        check_access(accounts[src], path, writable=None)
        return dict(request, ready=True)
    # A lightweight observation can report pins alone. Only a full observation can attest
    # content equality and file access.
    if request["full"]:
        path = sample(accounts[src]["auditor"])
        digests = {}
        for side in replica_handoff.SIDES:
            cfg = accounts[side]
            digest = smb_tree.scan(cfg["auditor"], settings["domains"], portable=True)["sha256"]
            # In Kubernetes-only mode the share ACL stays intact. Require application
            # write access on the destination and verify the read-only and denial accounts.
            access = True if side == dst else None
            check_access(cfg, path, writable=access)
            digests[side] = digest
        require(digests[src] == digests[dst], "Independent readback mismatch")
        for side in replica_handoff.SIDES:
            snap[side].update(sha256=digests[side], complete=True, accessVerified=True)
    snap.update(kubernetesOnly=True, binding=settings["binding"])
    return dict(request, **snap)


def serve():
    root = Path("/private")
    settings = json.loads((root/"settings.json").read_bytes())

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            from .smb_reboot import attempt
            # Keep checkpoint updates from the mover separate from operator requests that
            # can arm a pass or retrieve a sealed checkpoint.
            token, handler = {"/verify": (settings["token"], verify),
                              "/checkpoint": (settings.get("checkpointToken"), attempt)}.get(self.path, (None, None))
            if not token or not hmac.compare_digest(self.headers.get("Authorization", ""), "Bearer " + token):
                self.send_error(403)
                return
            try:
                size = int(self.headers.get("Content-Length", 0))
                require(0 < size <= 1024, "Invalid request size")
                response = json.dumps(handler(settings, json.loads(self.rfile.read(size)))).encode()
            except Exception as error:
                print("Verification refused", type(error).__name__, flush=True)
                self.send_error(409)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

    class Server(HTTPServer):
        def get_request(self):
            client, address = super().get_request()
            client.settimeout(15)
            try:
                return tls.wrap_socket(client, server_side=True), address
            except Exception:
                client.close()
                raise

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root/"tls.crt", root/"tls.key")
    with Server(("", 8443), Handler) as server:
        server.serve_forever()


if __name__ == "__main__":
    serve()
