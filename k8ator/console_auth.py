"""Optional named console sessions over an authenticated local port-forward.

A short-lived, audience-specific Kubernetes token signs in only once per process.
It is never forwarded as a worker credential or written to disk.
"""

import base64
import hashlib
import json
import re
import secrets
import time
from threading import Lock

HEADER = "X-K8ator-Session"


class Sessions:
    def __init__(self, users, namespace, kube, controller_token, clock=time.time):
        self.audience = "k8ator-console." + namespace
        self.users = {
            "system:serviceaccount:" + namespace + ":k8ator-login-" + x: x
            for x in users
        }
        self.kube = kube
        self.token = controller_token
        self.clock = clock
        self.sessions = {}
        self.spent = {}
        self.lock = Lock()

    @staticmethod
    def key(value):
        return hashlib.sha256(value.encode()).digest()

    # Keep the remote review outside the lock. Spending the login token and issuing the
    # host-bound session must share one critical section so simultaneous requests cannot
    # both succeed.
    def login(self, body, host):
        if not isinstance(body, dict) or set(body) != {"token"}:
            return
        raw = body["token"]
        if (
            not isinstance(raw, str)
            or len(raw) > 8192
            or not re.fullmatch(r"[\w-]+\.[\w-]+\.[\w-]+", raw, re.ASCII)
        ):
            return
        # Claims are untrusted until the API server has verified this exact token.
        review = {
            "kind": "TokenReview",
            "apiVersion": "authentication.k8s.io/v1",
            "spec": {"audiences": [self.audience], "token": raw},
        }
        response = self.kube(
            "POST", "/apis/authentication.k8s.io/v1/tokenreviews", review, self.token()
        )
        status = response.get("status") or {}
        username = (status.get("user") or {}).get("username")
        if (
            status.get("authenticated") is not True
            or self.audience not in (status.get("audiences") or [])
            or username not in self.users
        ):
            return
        try:
            claims = json.loads(base64.urlsafe_b64decode(raw.split(".")[1] + "==="))
            expiry = claims["exp"]
            if (
                type(expiry) is not int
                or claims.get("aud") != [self.audience]
                or claims.get("sub") != username
                or not self.clock() < expiry <= self.clock() + 3600
            ):
                return
        except (ValueError, TypeError, KeyError, RecursionError):
            return
        with self.lock:
            now = self.clock()
            self.sessions = {k: v for k, v in self.sessions.items() if v[0] > now}
            self.spent = {k: v for k, v in self.spent.items() if v > now}
            fingerprint = self.key(raw)
            if fingerprint in self.spent or len(self.spent) >= 1024:
                return
            self.spent[fingerprint] = expiry
            value = secrets.token_urlsafe(32)
            self.sessions[self.key(value)] = (expiry, host, self.users[username])
            return {"session": value, "user": self.users[username], "expires": expiry}

    def identity(self, headers, logout=False):
        value = headers.get(HEADER, "")
        if not re.fullmatch("[a-zA-Z0-9_-]{43}", value):
            return
        key = self.key(value)
        with self.lock:
            record = self.sessions.get(key)
            if record and record[0] > self.clock() and record[1] == headers.get("Host"):
                if logout:
                    self.sessions.pop(key, None)
                return record[2]
