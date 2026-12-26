"""Qualify a live filesystem through a temporary, read-only CSI clone."""

import os
import time
from urllib.parse import quote
from uuid import uuid4

from . import clone_seed
from .block_cutover import CutoverError, delete_options
from .clone_seed import require
from .clone_cleanup import Reclaim


def enabled(source):
    driver = source.get("driver")
    return bool(driver and driver in os.getenv("K8ATOR_CLONE_DRIVERS", "").split(",")
                and source.get("csiFsType") in {"ext4", "xfs"}
                and source.get("accessModes") in (["ReadWriteOnce"], ["ReadWriteOncePod"]))


# Use an isolated copy for the mount probe while the application still has its source open.
# Preflight results do not remove the need to recheck the original binding at cutover.
def inspect_active(kube, token, namespace, source, destination, image, run_id):
    """The clone is discarded before any schedule, scale operation or handoff."""
    from .cutover_api import CutoverAdmissionError, _ssar, cluster_probe
    base = f"/api/v1/namespaces/{quote(namespace)}/persistentvolumeclaims"
    name = "k8ator-preflight-" + uuid4().hex
    path = base + "/" + name
    record = {"token": uuid4().hex}
    driver = source["driver"]

    def read(url):
        obj = kube("GET", url, None, token)
        require(isinstance(obj, dict) and not obj.get("code") and (obj.get("metadata") or {}).get("uid"),
                "Kubernetes could not verify the temporary storage or its origin")
        return obj

    def pv(volume):
        return read("/api/v1/persistentvolumes/" + quote(volume, safe=""))

    def original(side):
        obj = pv(side["pv"])
        meta = obj["metadata"]
        spec = obj["spec"]
        csi = spec.get("csi") or {}
        require(meta["uid"] == side["pvUid"] and not meta.get("deletionTimestamp")
                and obj["status"]["phase"] == "Bound" and spec["claimRef"]["uid"] == side["uid"]
                and csi.get("driver", "") == side["driver"] and csi.get("volumeHandle", "") == side["handle"],
                "Application volume identity changed during online preflight")
        return obj

    def check(claim):
        clone_seed.identity(claim, expected, record)
        require(not claim["metadata"].get("deletionTimestamp"), "The temporary claim is terminating")
        if claim["spec"].get("volumeName"):
            proof = clone_seed.verify_binding(claim, expected, record, pv, driver,
                                              {source["pv"]: original(source), destination["pv"]: original(destination)})
            record.update(proof)
            return True
        return False

    def confirm():
        require(check(read(path)), "The temporary claim lost its binding")

    def cleanup():
        reclaim = Reclaim(lambda url: kube('GET', url, None, token), time.monotonic, time.sleep)
        deadline = time.monotonic() + 120
        current = read(path)
        if check(current):
            reclaim.wait_detached({record["pv"]}, deadline)
            current = read(path)
            require(check(current), "The temporary claim lost its binding during detach")
        meta = current["metadata"]
        result = kube("DELETE", path, delete_options(record["uid"], meta["resourceVersion"]), token)
        require(isinstance(result, dict) and result.get("code", 200) in (200, 202),
                "Temporary claim cleanup failed")
        reclaim.wait_reclaimed(path, record, deadline)

    try:
        require(enabled(source), "Online preflight needs an approved CSI clone driver")
        claim = read(base + "/" + quote(source["name"], safe=""))
        require(claim["metadata"]["uid"] == source["uid"] and not claim["metadata"].get("deletionTimestamp")
                and claim["status"]["phase"] == "Bound", "The active source claim changed")
        volume = original(source)
        sc = clone_seed.source_profile(claim, volume, driver)
        storage = read("/apis/storage.k8s.io/v1/storageclasses/" + quote(sc, safe=""))
        require(not storage["metadata"].get("deletionTimestamp") and storage.get("provisioner") == driver
                and storage.get("reclaimPolicy", "Delete") == "Delete"
                and storage.get("volumeBindingMode", "Immediate") == "Immediate",
                "Online preflight requires the matching CSI class with immediate binding and Delete reclaim policy")
        for verb in ("create", "get", "delete"):
            _ssar(kube, token, namespace, verb, "", "persistentvolumeclaims", None if verb == "create" else name)
        for verb in ("get", "list"):
            _ssar(kube, token, "", verb, "storage.k8s.io", "volumeattachments")
        expected = clone_seed.request(namespace, name, record["token"], sc, claim, volume,
                                      clone_seed.reference(source["name"]))
        try:
            current = kube("POST", base, expected, token)
        except OSError as error:
            raise CutoverError([f"Clone creation uncertain. Inspect {name} before retrying."]) from error
        require(isinstance(current, dict) and not current.get("code") and (current.get("metadata") or {}).get("uid"),
                f"Could not confirm creation of {name}. Check CSI clone support, quota and permissions.")
        record["uid"] = current["metadata"]["uid"]
        try:
            until = time.monotonic() + 120
            while True:
                clone_seed.identity(current, expected, record)
                if (current.get("status") or {}).get("phase") == "Bound":
                    require(check(current), "No volume for bound preflight claim")
                    break
                require(not current["metadata"].get("deletionTimestamp") and time.monotonic() < until,
                        "Temporary clone did not bind. Check CSI clone support and available storage.")
                time.sleep(1)
                current = read(path)
            report = cluster_probe(kube, token, namespace, name, image, run_id, record["uid"], confirm=confirm)
            confirm()
        finally:
            try:
                cleanup()
            except (CutoverError, KeyError, TypeError, ValueError, OSError) as error:
                reason = str(error) if isinstance(error, CutoverError) else "An identity or API check failed."
                raise CutoverError([f"Could not confirm cleanup of {name}. {reason} "
                                    "Inspect the temporary claim and PV before retrying."]) from error
        return dict(report, inspection="isolated-clone")
    except (CutoverError, KeyError, TypeError, ValueError, OSError) as error:
        if isinstance(error, CutoverAdmissionError):
            raise
        detail = str(error) if isinstance(error, CutoverError) else "An identity or API check failed."
        raise CutoverAdmissionError("Online preflight stopped. " + detail + " The application was left running.",
                                    status=409, code="online-preflight", trace={"writes": False}) from error
