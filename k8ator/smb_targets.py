"""Create only a PVC for a named, retained, already reserved whole SMB share."""

from . import smb_binding
from .cutover_api import k8s_subdomain
from .quantity import quantity_bytes
from .smb_streams import require

OPT = "k8ator.example/group-cutover"
GROUP = "k8ator.example/smb-pair"


def target(site, namespace, claim, slot, read):
    from .smb_auto import allowed
    meta, spec = claim["metadata"], claim["spec"]
    annotations = meta.get("annotations") or {}
    name, volume = slot["claim"], slot["pv"]
    require(k8s_subdomain(name) and k8s_subdomain(volume) and name != meta["name"]
            and meta["namespace"] == namespace and meta["uid"] == slot["sourceUid"]
            and not meta.get("deletionTimestamp") and annotations.get(OPT) == "opt-in"
            and claim["status"]["phase"] == "Bound", "Invalid SMB source approval")
    pv = read("/api/v1/persistentvolumes/" + volume)
    source = read("/api/v1/persistentvolumes/" + spec["volumeName"])
    endpoints = {}
    # The source must still have its bound UID. The reserved target must name the future
    # claim without a UID, since creating that PVC is the only action here.
    for side, obj, expected, pvc_name in (("source", source, slot["sourcePvUid"], meta["name"]),
                                          ("destination", pv, slot["pvUid"], name)):
        pm, ps = obj["metadata"], obj["spec"]
        ref = ps["claimRef"]
        require(expected and pm["uid"] == expected and not pm.get("deletionTimestamp")
                and ps["persistentVolumeReclaimPolicy"] == "Retain"
                and ref["name"] == pvc_name and ref["namespace"] == namespace
                and ((side == "source" and ref["uid"] == meta["uid"] and obj["status"]["phase"] == "Bound")
                     or (side == "destination" and not ref.get("uid") and obj["status"]["phase"] == "Available"))
                and spec["accessModes"] == ps["accessModes"] in (["ReadWriteMany"], ["ReadWriteOnce"])
                and spec.get("volumeMode", "Filesystem") == ps.get("volumeMode", "Filesystem") == "Filesystem"
                and quantity_bytes(ps["capacity"]["storage"]) == quantity_bytes(claim["status"]["capacity"]["storage"]),
                "SMB target reservation, source binding or capacity changed")
        endpoints[side] = {"endpoint": smb_binding.endpoint(obj)}
    uid = read("/api/v1/namespaces/" + namespace)["metadata"]
    require(not uid.get("deletionTimestamp"), "SMB namespace terminating")
    allowed(site, dict(namespace=namespace, namespaceUid=uid["uid"], **endpoints))
    left, right = (endpoints[k]["endpoint"] for k in ("source", "destination"))
    login = right["login"]
    require(login["namespace"] == namespace and left["host"] != right["host"]
            and left["handle"] != right["handle"] and left["mountOptions"] == right["mountOptions"],
            "Incompatible SMB endpoints")
    secret = read(f"/api/v1/namespaces/{namespace}/secrets/" + login["name"])
    require(secret.get("immutable") is True and not secret["metadata"].get("deletionTimestamp")
            and secret["metadata"]["uid"] == slot["loginUid"], "Target application login changed")
    size = spec["resources"]["requests"]["storage"]
    require(0 < quantity_bytes(size) <= quantity_bytes(pv["spec"]["capacity"]["storage"]), "Invalid request")
    return dict(apiVersion="v1", kind="PersistentVolumeClaim",
                metadata=dict(name=name, namespace=namespace,
                              annotations={OPT: "opt-in", GROUP: annotations.get(GROUP, "")}),
                spec=dict(accessModes=spec["accessModes"], volumeMode="Filesystem", volumeName=volume,
                          storageClassName=pv["spec"].get("storageClassName", ""),
                          resources=dict(requests=dict(storage=size))))


def provision(site, ns, claims, deployments, read, create):
    """Create a reserved claim only for one Deployment requesting replicas."""
    slots = site.get("targets", {}).get(ns, [])
    names = {c["metadata"]["name"] for c in claims}
    for slot in slots:
        if slot["claim"] in names:
            continue
        source = [c for c in claims if c["metadata"]["uid"] == slot["sourceUid"]]
        if len(source) != 1:
            continue
        source = source[0]
        annotations = source["metadata"].get("annotations") or {}
        if annotations.get(OPT) != "opt-in" or any(
                c is not source and (c["metadata"].get("annotations") or {}).get(OPT) == "opt-in"
                and (c["metadata"].get("annotations") or {}).get(GROUP, "") == annotations.get(GROUP, "")
                for c in claims):
            continue
        def uses(name):
            return [d for d in deployments if any(v.get("persistentVolumeClaim", {}).get("claimName") == name
                    for v in d["spec"]["template"]["spec"].get("volumes", []))]
        apps = uses(source["metadata"]["name"])
        if (len(apps) != 1 or apps[0]["spec"]["replicas"] < 1 or apps[0]["metadata"].get("deletionTimestamp")
                or uses(slot["claim"])):
            continue
        require(all(other is slot or all(slot[k] != other[k] for k in ("sourceUid", "claim", "pv", "pvUid"))
                    for other in slots), "Overlapping SMB target reservations")
        create("create", "-f", "-", "-o", "json", body=target(site, ns, source, slot, read))


def confirm(site, binding):
    left, right = binding["source"], binding["destination"]
    for slot in site.get("targets", {}).get(binding["namespace"], []):
        # Any partial match claims this reservation. Check every pinned identity to catch
        # reassignment of a name or volume to a different approved pair.
        if (slot["sourceUid"] == left["claimUid"] or slot["claim"] == right["claim"]
                or slot["pv"] == right["pv"]):
            require((slot["sourceUid"], slot["sourcePvUid"], slot["claim"], slot["pv"],
                     slot["pvUid"], slot["loginUid"]) ==
                    (left["claimUid"], left["pvUid"], right["claim"], right["pv"],
                     right["pvUid"], right["loginUid"]), "Registered SMB destination changed")
