"""Private barriers for one approved set of SMB Deployments in a single namespace."""
import json
import os
import time

from .nfs4_binding import receipt_digest
from .smb_streams import require


def selection(rows):
    from .handoff_queue import PORTABLE, visible_row
    claims, apps = set(), set()
    require(2 <= len(rows) <= 200 and len({r["namespace"] for r in rows.values()}) == 1,
            "Choose two or more SMB applications in the same namespace")
    for row in rows.values():
        pair = {row["sourceUid"], row["destinationUid"]}
        require(visible_row(row) and row["profile"] == PORTABLE and row.get("canCoordinate") is True
                and len(pair) == 2 and not claims.intersection(pair) and row["deployment"] not in apps,
                "Use distinct applications and claim pairs managed by the same private SMB operator")
        claims.update(pair)
        apps.add(row["deployment"])
    return receipt_digest(sorted(rows))


class Group:
    """Only use the queue to select peers. Validate progress in each private, owner-only directory."""
    def __init__(self, runner, cm, current):
        from .cutover_api import k8s_subdomain
        self.runner = runner
        self.step = current["step"]
        self.group = current["group"]
        self.site = runner.p["siteDigest"]
        self.peers = {}
        self.mailbox = cm["metadata"]["uid"]
        rows = {k: json.loads(v) for k, v in cm["data"].items()}
        rows = {k: v for k, v in rows.items() if v.get("group") == self.group}
        require(runner.key in rows and selection(rows) == self.group, "SMB group changed")
        for key, row in rows.items():
            name = row["runId"]
            require(k8s_subdomain(name) and name not in self.peers and row["step"] == self.step
                    and row["status"] in ("Queued", "Working") and row.get("notBefore") == current.get("notBefore"),
                    "SMB applications need the same phase and maintenance window")
            self.peers[name] = key
        require(self.peers.get(runner.folder.name) == runner.key, "Shared private SMB operator required")

    def arrived(self, point):
        """Distinguish a peer still working from a stale or invalid barrier marker."""
        from .smb_auto import protected
        complete = True
        for name, key in self.peers.items():
            folder = self.runner.folder.parent/name
            require(folder.is_dir() and not folder.is_symlink() and folder.stat().st_uid == os.geteuid()
                    and not folder.stat().st_mode & 0o077, "Use one protected state directory for all SMB peers")
            progress = protected(folder/"progress.json")
            row = progress["row"]
            require(progress["mailbox"] == self.mailbox and progress["key"] == key and row["runId"] == name
                    and row["status"] != "Blocked" and not (row.get("group") == self.group and row.get("issue") == "expired"), "SMB peer unavailable")
            marker = folder/point
            if not marker.exists():
                complete = False
                continue
            require(row.get("group") == self.group and protected(marker) == self.marker(key, point),
                    "SMB peer approval changed")
        return complete

    def marker(self, key, point):
        return dict(key=key, group=self.group, step=self.step, point=point, mailbox=self.mailbox, site=self.site)

    def wait(self, checkpoint):
        from .run_state import save
        point = "group-" + self.step + "-" + checkpoint + ".json"
        file = self.runner.folder/point
        # An existing marker could be left by an interrupted attempt. Reusing it would
        # allow other members to proceed before this one repeated its checks.
        require(not file.exists(), "Review the interrupted SMB group before continuing")
        save(file, self.marker(self.runner.key, point))
        deadline = time.monotonic() + 86400
        while not self.arrived(point):
            require(time.monotonic() < deadline, "SMB group did not reach the same phase")
            time.sleep(1)
