"""Read-only Kubernetes checks for temporary CSI copies."""

from .block_cutover import ApiStatusError, CutoverError, q
from .block_release import ATTACHMENTS
from .bounded_io import poll_delays
from .clone_seed import require


class Reclaim:
    def __init__(self, get, now, sleep):
        self.get = get
        self.now = now
        self.sleep = sleep

    def wait_gone(self, path, uid, deadline, label):
        """Only a not-found response confirms removal. Never act on a replacement."""
        for delay in poll_delays():
            try:
                current = self.get(path)
            except ApiStatusError as error:
                if error.http_code == 404:
                    return
                raise
            except CutoverError as error:
                # KubectlApi reports the server's reason as text.
                if str(error).startswith("Error from server (NotFound):"):
                    return
                raise
            if isinstance(current, dict) and current.get("code") == 404:
                return
            require(isinstance(current, dict) and not current.get("code")
                    and (current.get("metadata") or {}).get("uid") == uid,
                    f"Could not verify the original {label}")
            left = deadline - self.now()
            require(left > 0, f"Still waiting for {label} removal. Check Kubernetes events and CSI status.")
            self.sleep(min(delay, left))

    def wait_detached(self, volumes, deadline):
        """Scan the group together. Poll only matching attachments, then recheck the list."""
        while True:
            listing = self.get(ATTACHMENTS)
            require(isinstance(listing, dict) and not listing.get("code")
                    and isinstance(listing.get("items"), list) and not (listing.get("metadata") or {}).get("continue"),
                    "Could not verify temporary volume attachments")
            matches = []
            for item in listing["items"]:
                source = (item.get("spec") or {}).get("source") if isinstance(item, dict) else None
                require(isinstance(source, dict), "Missing volume attachment source")
                if source.get("persistentVolumeName") in volumes:
                    matches.append(item.get("metadata") or {})
            if not matches:
                return
            require(self.now() < deadline, "A temporary volume is still attached")
            for meta in matches:
                require(meta.get("name") and meta.get("uid"), "Missing attachment identity")
                self.wait_gone(ATTACHMENTS + "/" + q(meta["name"]), meta["uid"], deadline,
                               "temporary volume attachment")

    # PVC removal and storage reclamation happen asynchronously. Wait for the captured PV
    # too when its identity is known, within the same cleanup deadline.
    def wait_reclaimed(self, path, record, deadline):
        self.wait_gone(path, record["uid"], deadline, "temporary claim")
        if record.get("pvUid"):
            self.wait_gone("/api/v1/persistentvolumes/" + q(record["pv"]), record["pvUid"],
                           deadline, "temporary PV " + record["pv"])
