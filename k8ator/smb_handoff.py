"""Capture Kubernetes claims and validate file-level SMB access."""
import base64
import json
import subprocess
from .smb_binding import capture
from .smb_streams import require, session
from .smb_tree import opened

def kubectl_read(path):
    from .block_cutover import in_cluster_execution
    require(in_cluster_execution(), "Private handoffs require a Kubernetes ServiceAccount")
    return json.loads(subprocess.check_output(["kubectl", "get", "--raw", path], text=True))


def app_login(read, side):
    """Resolve the captured CSI login in memory only after checking the Secret UID."""
    ep = side["endpoint"]
    ref = ep["login"]
    obj = read(f"/api/v1/namespaces/{ref['namespace']}/secrets/{ref['name']}")
    require(
        obj.get("immutable") is True
        and obj["metadata"]["uid"] == side["loginUid"]
        and not obj["metadata"].get("deletionTimestamp"),
        "The SMB CSI login Secret was replaced",
    )
    data = {
        k: base64.b64decode(v, validate=True).decode()
        for k, v in obj["data"].items()
        if k in ("username", "domain", "password")
    }
    user = data["username"]
    if data.get("domain"):
        require("\\" not in user and "@" not in user, "Ambiguous CSI login domain")
        user = data["domain"] + "\\" + user
    require(user.count("\\") == 1, "An explicit AD domain and application user are required")
    return {
        "username": user,
        "password": data["password"],
        "host": ep["host"],
        "share": ep["share"],
        "authProtocol": "ntlm",
    }


def check_negative(config, path):
    """Require denial at file open so a failed login cannot pass the access test."""
    from smbprotocol.exceptions import AccessDenied

    # Establish an authenticated SMB session before testing authorization.
    with session(config) as ep:
        try:
            with opened(ep, path.replace("/", "\\"), False, access=0x0001):
                pass
        except AccessDenied:
            return
    raise ValueError("The unauthorized test identity could open the application file")


def check_bindings(read, b):
    current = capture(
        read,
        b["namespace"],
        b["runId"],
        {k: (b[k]["claim"], b[k]["claimUid"]) for k in ("source", "destination")},
    )
    require(current == b, "SMB Kubernetes binding changed since capture")
