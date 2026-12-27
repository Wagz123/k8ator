"""Inventory and previews with separate paths for visible and migration-eligible claims."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
import re
import ssl
from pathlib import Path
from urllib.parse import quote, urlencode
from urllib.error import HTTPError
from urllib.request import Request, urlopen

CREDENTIALS = Path("/var/run/secrets/kubernetes.io/serviceaccount")
API = "https://kubernetes.default.svc"
ACCESS = {"ReadWriteOnce": "RWO", "ReadWriteMany": "RWX", "ReadOnlyMany": "ROX", "ReadWriteOncePod": "RWOP"}
STORAGE_CLASSES = "/apis/storage.k8s.io/v1/storageclasses"
DEFAULT_CLASS = "storageclass.kubernetes.io/is-default-class"


class Cluster:
    def __init__(self):
        self.base = os.environ.get("K8ATOR_API", API)
        self.proxied = self.base.startswith("http://")
        self.tls = None if self.proxied else ssl.create_default_context(cafile=str(CREDENTIALS / "ca.crt"))

    def metadata(self, path):
        return self.get(path, accept="application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json;q=0.9")

    def get(self, path, *, accept="application/json"):
        headers = {"Accept": accept}
        if not self.proxied:
            headers["Authorization"] = "Bearer " + (CREDENTIALS / "token").read_text().strip()
        request = Request(self.base + path, headers=headers)
        opener = urlopen(request, context=self.tls, timeout=15) if self.tls is not None else urlopen(request, timeout=15)
        with opener as response:
            return json.load(response)

    def items(self, path):
        items = []
        cursor = ""
        while True:
            query = urlencode({"limit": 500, "continue": cursor})
            page = self.get(path + "?" + query)
            items.extend(page["items"])
            cursor = page["metadata"].get("continue", "")
            if not cursor:
                return items


def namespaces():
    if "K8ATOR_DISCOVERY" in os.environ:
        from .discovery import configured_names
        return configured_names()
    configured = os.environ.get("K8ATOR_NAMESPACES") or (CREDENTIALS / "namespace").read_text()
    values = list(dict.fromkeys(part.strip() for part in configured.split(",")))
    if not all(re.fullmatch(r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?", n) for n in values):
        raise ValueError("Invalid namespace configuration")
    return values


def controller(metadata):
    return next((ref for ref in metadata.get("ownerReferences", []) if ref.get("controller")), None)


# Keep both the immediate Pod and its owner chain. One tells the operator what uses a claim
# now, the other identifies which controller might recreate the writer.
def consumer_index(pods, parents):
    consumers = {}
    details = {}
    for pod in pods:
        meta, spec = pod["metadata"], pod["spec"]
        pod_ref = controller(meta)
        ref = pod_ref
        chain = []
        while ref and ref["uid"] not in {uid for uid, _ in chain}:
            chain.append((ref["uid"], ref["kind"] + "/" + ref["name"]))
            ref = controller(parents.get(ref["uid"], {}))
        labels = [label for _, label in chain] or ["Pod/" + meta["name"]]
        direct = chain[0][1] if chain else ""
        owner = chain[-1][1] if chain else "Pod/" + meta["name"]
        claims = {}
        aliases = {}
        for volume in spec.get("volumes", []):
            source = volume.get("persistentVolumeClaim")
            if source:
                name = source["claimName"]
            elif "ephemeral" in volume:
                name = meta["name"] + "-" + volume["name"]
            else:
                continue
            aliases[volume["name"]] = (name, bool(source and source.get("readOnly")))
            claims.setdefault(name, [])
        for group in ("containers", "initContainers", "ephemeralContainers"):
            for container in spec.get(group, []):
                for field, path_key in (("volumeMounts", "mountPath"), ("volumeDevices", "devicePath")):
                    for site in container.get(field, []):
                        if site["name"] not in aliases:
                            continue
                        claim, read_only = aliases[site["name"]]
                        claims[claim].append({
                            "volume": site["name"], "container": container["name"],
                            "containerGroup": group, "kind": field, "path": site[path_key],
                            "subPath": site.get("subPath", ""), "subPathExpr": site.get("subPathExpr", ""),
                            "readOnly": read_only or site.get("readOnly") is True,
                        })
        node = spec.get("nodeName") or "Unscheduled"
        phase = pod.get("status", {}).get("phase", "Unknown")
        if phase in {"Succeeded", "Failed"} and not meta.get("deletionTimestamp"):
            continue
        for claim, sites in claims.items():
            mounts = [s["container"] + " " + s["path"] for s in sites if s["kind"] == "volumeMounts"]
            devices = [s["container"] + " " + s["path"] for s in sites if s["kind"] == "volumeDevices"]
            access = "unknown"
            if sites:
                access = "read-only" if all(s["readOnly"] for s in sites) else "write-capable"
            consumers.setdefault(claim, []).append([
                meta["name"], owner, node, direct if direct != owner else "",
                ", ".join(mounts + devices) or "Referenced by pod spec",
            ])
            details.setdefault(claim, []).append({
                "pod": meta["name"], "podUID": meta.get("uid", ""), "node": node,
                "chain": labels, "owner": owner, "volumeMounts": mounts, "volumeDevices": devices,
                "phase": phase, "terminating": bool(meta.get("deletionTimestamp")),
                "declaredAccess": access, "sites": sites,
            })
    return consumers, details


def is_run_state(metadata):
    return (metadata.get("labels") or {}).get("app.kubernetes.io/name") == "k8ator-run-state"


CLONING_FINALIZER = "provisioner.storage.kubernetes.io/cloning-protection"


def pending_clones(claims):
    """Names still feeding a local clone. The CSI controller owns its finalizer."""
    pending = set()
    for claim in claims:
        if claim.get("status", {}).get("phase") == "Bound":
            continue
        for key in ("dataSource", "dataSourceRef"):
            ref = claim.get("spec", {}).get(key) or {}
            if ref.get("kind") == "PersistentVolumeClaim" and not ref.get("apiGroup") and ref.get("name"):
                pending.add(ref["name"])
    return pending


def replacement_risk(metadata):
    """Side effects tied to PVC deletion or recreation need an explicit external workflow."""
    if is_run_state(metadata):
        return "K8ator recovery data"
    if set(metadata.get("finalizers") or ()) - {"kubernetes.io/pvc-protection", CLONING_FINALIZER}:
        return "Custom PVC finalizer. Resolve its deletion policy with the owning controller."
    annotations = metadata.get("annotations") or {}
    if "k8ator.example/online-seed" in annotations:
        return "Temporary online clone. Its migration manages this PVC."
    if any(key.startswith(("cdi.kubevirt.io/", "k8s.io/CloneRequest", "clone.kubevirt.io/"))
           or key in {"kubernetes.io/clone-request", "volume.beta.kubernetes.io/storage-provisioner-source"}
           for key in annotations):
        return "Import or clone instructions. Review them with the owning storage controller before migration."
    if {"helm.sh/hook", "argocd.argoproj.io/hook", "helm.sh/hook-delete-policy",
        "argocd.argoproj.io/hook-delete-policy"}.intersection(annotations):
        return "Deployment hook. Use the release controller to manage this claim."
    return ""


def inventory(api, scope, *, claims_by_namespace=None):
    results = []
    for namespace in scope:
        ns = quote(namespace, safe="")
        prefix = "/api/v1/namespaces/" + ns
        parents = {}
        for group, resource in (("apps/v1", "replicasets"), ("batch/v1", "jobs")):
            for obj in api.items(f"/apis/{group}/namespaces/{ns}/{resource}"):
                meta = obj["metadata"]
                parents[meta["uid"]] = meta
        pods = list(api.items(prefix + "/pods"))
        usage, details = consumer_index(pods, parents)
        published = published_claims(pods)
        del pods
        pvc_list = (list(api.items(prefix + "/persistentvolumeclaims")) if claims_by_namespace is None
                    else claims_by_namespace[namespace])
        cloning = pending_clones(pvc_list)
        for obj in pvc_list:
            meta, spec, status = obj["metadata"], obj["spec"], obj.get("status", {})
            if is_run_state(meta):
                continue
            name = meta["name"]
            pv_name = spec.get("volumeName", "")
            warning = ""
            pv_missing = False
            try:
                pv_obj = _read_pv(api, pv_name) if pv_name else {}
            except HTTPError:
                raise
            if pv_name and pv_obj is None:
                pv_missing = True
                pv_obj = {}
                warning = f"PersistentVolume {pv_name} was named by the claim but GET returned 404."
            pv = pv_obj.get("spec", {}) if isinstance(pv_obj, dict) else {}
            if pv and pv.get("claimRef", {}).get("uid") != meta["uid"]:
                pv = {}  # Binding changed between independent API reads.
            pvc_present, pvc_class = _class_field(spec)
            pv_present, pv_class = (False, None) if pv_missing or not pv else _class_field(pv)
            # Verified class is the bound PV's storageClassName. Never substitute today's default.
            verified = pv_class if pv_present and pv_class else ""
            storage = status.get("capacity", {}).get("storage", "")
            state = status.get("phase", "Unknown")
            risk = "PV not found" if pv_missing else ("Binding changed" if pv_name and not pv else "")
            if state != "Bound" or meta.get("deletionTimestamp"):
                risk = "Terminating" if meta.get("deletionTimestamp") else state
            risk = risk or replacement_risk(meta)
            if name in cloning:
                risk = risk or "An outstanding PVC clone still needs this source"
            binding = _binding(pv_name, state, pv)
            results.append({
                "ns": namespace, "name": name, "uid": meta["uid"], "pv": pv_name, "sc": verified,
                "pvUid": pv_obj.get("metadata", {}).get("uid", "") if pv else "",
                "classDisplay": _class_display(verified, pv_present, pv_class, pvc_present, pvc_class),
                "volumeSource": _volume_source(pv),
                "publishedForWrite": name in published,
                "dynamicCSI": bool(pv.get("csi", {}).get("driver") and verified and
                                   (pv_obj.get("metadata", {}).get("annotations") or {}).get(
                                       "pv.kubernetes.io/provisioned-by") == pv["csi"]["driver"]),
                "affinity": _affinity(pv),
                "binding": binding,
                "pvcClassPresent": pvc_present, "pvcClass": pvc_class if pvc_present else None,
                "pvClassPresent": pv_present, "pvClass": pv_class if pv_present else None,
                "warning": warning,
                "mode": spec.get("volumeMode", "Filesystem"), "access": "/".join(ACCESS.get(a, a) for a in spec.get("accessModes", [])),
                "accessModes": list(spec.get("accessModes", [])),
                "capacity": storage, "request": spec.get("resources", {}).get("requests", {}).get("storage", ""),
                "phase": state, "driver": pv.get("csi", {}).get("driver", "Non-CSI or unknown"),
                "reclaim": pv.get("persistentVolumeReclaimPolicy", "Unknown"), "pods": usage.get(name, []),
                "consumers": details.get(name, []),
                "migrationOptIn": (meta.get("annotations") or {}).get("k8ator.example/group-cutover") == "opt-in",
                "risk": risk, "labels": sorted(meta.get("labels", {}).items()),
                "pvMetadataKeys": pv_key_summary(pv_obj) if pv else {},
                # Annotation values may include full manifests or credentials.
                "annotations": [[key, "(value omitted)"] for key in sorted(meta.get("annotations", {}))],
            })
    return {"namespaces": scope, "claims": sorted(results, key=lambda row: (row["ns"], row["name"]))}


def _visible_claim(obj, reason):
    """No PV lookup, workload details, labels, annotations or arbitrary spec fields."""
    meta, spec, status = obj["metadata"], obj["spec"], obj.get("status") or {}
    modes = list(spec.get("accessModes") or [])
    return {
        "ns": meta["namespace"], "name": meta["name"], "uid": meta["uid"],
        "phase": status.get("phase", "Unknown"), "mode": spec.get("volumeMode", "Filesystem"),
        "access": "/".join(ACCESS.get(a, a) for a in modes), "accessModes": modes,
        "capacity": (status.get("capacity") or {}).get("storage", ""),
        "request": ((spec.get("resources") or {}).get("requests") or {}).get("storage", ""),
        "sc": spec.get("storageClassName") or "",
        "readOnly": True, "readOnlyReason": reason, "risk": reason,
    }


def cluster_inventory(api, access):
    """List PVCs once. Resolve consumers and bound PVs only where migrations are enabled."""
    policy = access.discovery
    ready = access.check()["ready"]
    grouped = {}
    for claim in api.items("/api/v1/persistentvolumeclaims"):
        meta = claim["metadata"]
        if not is_run_state(meta):
            grouped.setdefault(meta["namespace"], []).append(claim)
    # A namespace may have vanished since listing claims. Keep those rows
    # read-only. Never infer namespace identity from a claim or from its name.
    names = policy.roster(api)
    uids = policy.describe(names, ready)["namespaceUids"]

    def resolve(ns):
        uid = uids[ns]
        try:
            if access.live(ns, uid):
                rows = inventory(api, [ns], claims_by_namespace=grouped)["claims"]
                return ns, [dict(row, namespaceUid=uid) for row in rows]
        except HTTPError as error:
            if error.code not in (401, 403, 404):
                raise
            error.close()
        return ns, None

    rows = []
    eligible = grouped.keys() & uids.keys()
    if eligible:
        # Bound fan-out independently of the number of namespaces on the cluster.
        with ThreadPoolExecutor(max_workers=4) as pool:
            for ns, resolved in pool.map(resolve, eligible):
                if resolved is None:
                    names[ns] = None
                else:
                    rows.extend(resolved)
    details = policy.describe(names, ready)
    for ns, claims in grouped.items():
        if ns not in details["namespaceUids"]:
            rows.extend(_visible_claim(obj, policy.reason(ns)) for obj in claims)
    return {**details, "namespaces": sorted(names.keys() | grouped.keys()),
            "claims": sorted(rows, key=lambda row: (row["ns"], row["name"]))}


def preview_permitted(snapshot, payload):
    """Validate selected UIDs against the refreshed writable rows, never browser flags."""
    if "discoveryMode" not in snapshot:
        return True
    if snapshot["discoveryMode"] != "quickstart":
        return False
    selected = _selection(payload.get("uids", []))
    allowed = snapshot.get("namespaceUids", {})
    claims = {row["uid"]: row for row in snapshot["claims"]
              if not row.get("readOnly") and row["ns"] in allowed
              and row.get("namespaceUid") == allowed[row["ns"]]}
    if not selected or any(uid not in claims for uid in selected):
        return False
    selected_ns = {claims[uid]["ns"] for uid in selected}
    if len(selected_ns) != 1 or ("namespace" in payload and selected_ns != {payload["namespace"]}):
        return False
    target = payload.get("destination")
    if isinstance(target, dict) and target.get("namespace") and selected_ns != {target["namespace"]}:
        return False
    if isinstance(target, dict) and target.get("kind") == "persistentVolumeClaim" and target.get("uid"):
        row = claims.get(target["uid"])
        if not row or (row["ns"], row["name"]) != (target.get("namespace"), target.get("name")):
            return False
    return True


def storage_classes(api):
    """List StorageClasses. Expose only allowlisted filesystem names from parameters."""
    rows = []
    for obj in api.items(STORAGE_CLASSES):
        meta = obj.get("metadata", {})
        annotations = meta.get("annotations", {})
        params = obj.get("parameters") or {}
        fs = params.get("csi.storage.k8s.io/fstype") or params.get("fsType")
        rows.append({
            **({"fsType": fs} if fs in ("ext4", "xfs", "nfs", "nfs4", "cifs", "smb", "smb3") else {}),
            "name": meta.get("name", ""),
            "provisioner": obj.get("provisioner", ""),
            "reclaimPolicy": obj.get("reclaimPolicy", "Delete"),
            "volumeBindingMode": obj.get("volumeBindingMode", "Immediate"),
            "allowVolumeExpansion": bool(obj.get("allowVolumeExpansion", False)),
            "default": annotations.get(DEFAULT_CLASS) == "true",
            "parameterKeys": sorted((obj.get("parameters") or {})),
        })
    return sorted(rows, key=lambda row: row["name"])


def _dedupe(items):
    return list(dict.fromkeys(items))


def _selection(uids):
    if not isinstance(uids, list) or len(uids) > 200:
        raise ValueError("uids must be a list of at most 200 PVC UIDs")
    if any(type(uid) is not str or not uid or len(uid) > 253 or "/" in uid for uid in uids):
        raise ValueError("Each PVC uid must be a non-empty string without slashes")
    if len(set(uids)) != len(uids):
        raise ValueError("Duplicate PVC uid")
    return uids


def _class_display(verified, pv_present, pv_class, pvc_present, pvc_class):
    """Name a class, or say no class. Never substitute the cluster default."""
    if pv_present and pv_class == "":
        return "no class"
    if verified:
        return verified
    if pvc_present and pvc_class == "":
        return "no class"
    return "unknown"


def separate_online_mount(spec):
    """RWO does not promise simultaneous read-only and writable CSI publications."""
    csi = spec.get("csi") or {}
    return (spec.get("volumeMode", "Filesystem") == "Filesystem"
            and bool(csi.get("driver"))
            and (csi.get("fsType") in {"ext4", "xfs"}
                 or (csi.get("volumeAttributes") or {}).get("protocol") == "block"))


def published_claims(pods):
    """Account for the CSI publication mode, even if a container reads a bind mount."""
    return {
        pvc["claimName"]
        for pod in pods if (pod.get("status") or {}).get("phase") not in {"Succeeded", "Failed"}
        for volume in (pod.get("spec") or {}).get("volumes", [])
        if (pvc := volume.get("persistentVolumeClaim")) and not pvc.get("readOnly")
    }


def _volume_source(spec):
    """Evidence only. CSI is distinct from local, nfs, and other non-CSI sources."""
    if not isinstance(spec, dict):
        return {"type": "unknown"}
    csi = spec.get("csi")
    if isinstance(csi, dict):
        source = {"type": "csi", "driver": str(csi.get("driver") or ""),
                  "manual": not spec.get("storageClassName")}
        if csi.get("fsType"):
            source["fsType"] = str(csi["fsType"])
        from .unix_nfs import SHARED, SHARED_DECLARATIONS
        attrs = csi.get("volumeAttributes") or {}
        if SHARED and csi.get("fsType") in SHARED_DECLARATIONS:
            source["sharedPosix"] = True
        if str(attrs.get("source", "")).startswith(("//", "\\\\")) and csi.get("nodeStageSecretRef"):
            source["protocol"] = "smb"
        elif attrs.get("server") and attrs.get("share"):
            source["protocol"] = "nfs"
        if separate_online_mount(spec):
            source["separateOnlineMount"] = True
        return source
    for key in ("local", "nfs", "hostPath", "iscsi", "fc"):
        src = spec.get(key)
        if not isinstance(src, dict):
            continue
        shown = {"type": key}
        if key in {"local", "hostPath"}:
            shown["path"] = str(src.get("path") or "")
        elif key == "nfs":
            shown["server"] = str(src.get("server") or "")
            shown["path"] = str(src.get("path") or "")
        elif key == "iscsi":
            shown["targetPortal"] = str(src.get("targetPortal") or "")
            shown["iqn"] = str(src.get("iqn") or "")
        return shown
    return {"type": "unknown"}


def _affinity(spec):
    terms = (((spec or {}).get("nodeAffinity") or {}).get("required") or {}).get("nodeSelectorTerms")
    count = len(terms) if isinstance(terms, list) else 0
    return {"requiredTerms": count, "summary": f"{count} required node selector term(s)" if count else "none"}


def _binding(volume_name, phase, spec):
    ref = spec.get("claimRef") if isinstance(spec, dict) else None
    ref = ref if isinstance(ref, dict) else {}
    return {
        "volumeName": volume_name,
        "phase": phase,
        "claimNamespace": str(ref.get("namespace") or ""),
        "claimName": str(ref.get("name") or ""),
        "claimUID": str(ref.get("uid") or ""),
    }


def _class_field(spec):
    """Preserve an explicit empty storageClassName. Absent is not the same as empty."""
    if not isinstance(spec, dict) or "storageClassName" not in spec:
        return False, None
    value = spec.get("storageClassName")
    return True, "" if value is None else str(value)


def _read_pv(api, name):
    """GET one PV. A 404 is a missing row; permission and other HTTP errors stay raised."""
    try:
        return api.get("/api/v1/persistentvolumes/" + quote(name, safe=""))
    except HTTPError as error:
        if error.code == 404:
            error.close()
            return None
        raise


def _source_class(claim, classes):
    """Use the bound PV class when it is present. Never substitute the cluster's current default."""
    del classes
    if "pvClassPresent" in claim or "pvcClassPresent" in claim:
        if claim.get("pvClassPresent") and claim.get("pvClass"):
            return claim["pvClass"], False, ""
        if claim.get("pvClassPresent"):
            return "", False, "Bound PV storageClassName is explicitly empty. Classless; the current default was not substituted."
        if claim.get("pvcClassPresent") and claim.get("pvcClass") == "":
            return "", False, "PVC storageClassName is explicitly empty and the bound PV has no class. Classless; the current default was not substituted."
        return "", False, "No verified StorageClass on the bound PV. Classless/unknown; the current default was not substituted."
    observed = claim.get("sc") or ""
    if observed:
        return observed, False, ""
    return "", False, "No verified StorageClass on the bound PV. Classless/unknown; the current default was not substituted."


def _fidelity_unknown(claim):
    if claim.get("mode") == "Block":
        return ["Raw block: native NFSv4 and SMB ACL verification does not apply. On-device bytes and geometry were not read. This is not copy progress."]
    return ["Filesystem: native NFSv4 ACLs and Windows SMB security descriptors were not read. A later copy must pick posix, nfs4, or smb and fail closed unless native readback matches. POSIX mode does not verify NFSv4 or SMB."]


def _workload_index(claims, selected_uids):
    by_owner = {}
    for claim in claims:
        for owner in {item["owner"] for item in claim.get("consumers") or []}:
            chosen, others = by_owner.setdefault((claim["ns"], owner), ([], []))
            (chosen if claim["uid"] in selected_uids else others).append(claim["name"])
    return by_owner


def _quiesce(claim, by_owner):
    blockers, unknowns = [], []
    consumers = claim.get("consumers") or []
    if not consumers:
        unknowns.append(f"No pod volumeMount or volumeDevice references {claim['ns']}/{claim['name']}. That is not proof the volume is idle.")
        return blockers, unknowns
    pods = ", ".join(sorted({row["pod"] for row in consumers}))
    blockers.append(f"Consumers are still mounted or attached ({pods}). Review leaves workloads running. Stop all writers before the final copy.")
    for owner in sorted({row["owner"] for row in consumers}):
        chosen, others = by_owner[claim["ns"], owner]
        if len(chosen) > 1:
            blockers.append(
                f"Quiescing {owner} in {claim['ns']} covers selected claims {', '.join(chosen)}. "
                "They share one workload, so they cannot be frozen independently while it keeps running.")
        if others:
            blockers.append(f"Quiescing {owner} in {claim['ns']} also interrupts unselected claims {', '.join(others)}.")
    if "RWX" in (claim.get("access") or "") or len(consumers) > 1:
        blockers.append(f"{claim['ns']}/{claim['name']} has shared or multiple consumers. Quiesce every writer, including any client this inventory cannot see.")
    return blockers, unknowns


DESTINATION_KINDS = {"storageClass", "persistentVolumeClaim", "persistentVolume"}


def _name_ok(value):
    return isinstance(value, str) and len(value) <= 253 and "/" not in value


def _normalize_destination(raw, target_name):
    """Public selection. storageClass keeps the existing targetStorageClass path."""
    if not isinstance(target_name, str) or len(target_name) > 253:
        raise ValueError("targetStorageClass must be a string")
    if raw is None:
        return {"kind": "storageClass", "namespace": "", "name": target_name, "uid": "", "resourceVersion": ""}, target_name
    if not isinstance(raw, dict):
        raise ValueError("destination must be an object")
    kind = raw.get("kind") or "storageClass"
    if kind not in DESTINATION_KINDS:
        raise ValueError("destination.kind must be storageClass, persistentVolumeClaim, or persistentVolume")
    name = raw.get("name", "") if _name_ok(raw.get("name", "")) else None
    namespace = raw.get("namespace", "") if _name_ok(raw.get("namespace", "")) else None
    uid = raw.get("uid", "") if _name_ok(raw.get("uid", "")) else None
    resource_version = raw.get("resourceVersion", "")
    if not _name_ok(resource_version):
        raise ValueError("destination resourceVersion must be a string without slashes")
    if name is None or namespace is None or uid is None:
        raise ValueError("destination name, namespace, and uid must be strings without slashes")
    if kind == "storageClass":
        chosen = name or target_name
        return {"kind": kind, "namespace": "", "name": chosen, "uid": "", "resourceVersion": ""}, chosen
    if kind == "persistentVolumeClaim" and (not namespace or not name):
        raise ValueError("destination PVC requires namespace and name")
    if kind == "persistentVolume" and not name:
        raise ValueError("destination PV requires name")
    if kind == "persistentVolume":
        namespace = ""
    return {"kind": kind, "namespace": namespace, "name": name, "uid": uid, "resourceVersion": resource_version}, ""


def _eligibility(destination):
    """A preview describes routes. Each mutating operation obtains its own live authorization."""
    rows = [
        {"capability": "read-only-preview", "eligible": True, "reason": ""},
        {"capability": "schedule", "eligible": False, "reason": "Scheduling requires an authorized, identity-checked cutover and an execution window."},
        {"capability": "warm-resync", "eligible": False, "reason": "Start a staged copy with bound destination claims. Use Existing run to copy subsequent changes."},
        {"capability": "final-cutover", "eligible": False, "reason": "Choose Check volumes to verify the source and destination before switching claims."},
        {"capability": "nfs4", "eligible": False, "reason": "Native NFSv4 handoff requires the private executor, server-side fencing and fresh ACL readback."},
        {"capability": "smb", "eligible": False, "reason": "Native SMB application handoff requires the qualified AD identities, share fencing and security readback."},
    ]
    if destination["kind"] == "persistentVolume":
        rows.append({
            "capability": "reserve-manual-pv",
            "eligible": False,
            "reason": "Use Reserve or check staging PVC with the PV UID and resourceVersion. The reservation Job verifies the live claimRef before binding.",
        })
    if destination["kind"] == "persistentVolumeClaim":
        rows.append({
            "capability": "use-existing-pvc",
            "eligible": True,
            "reason": "The named PVC is a destination selection only. This preview does not mount or copy it.",
        })
    return rows


def pv_key_summary(pv):
    from .block_cutover import _pv_fields
    fields, controls = _pv_fields(pv)
    return {"labels": sorted(fields.get("labels") or {}), "annotations": sorted(fields.get("annotations") or {}),
            "controls": sorted(controls)}


def metadata_preview(claim, target_driver):
    """Apply the same key rules as the handoff without returning annotation values."""
    from .block_cutover import classify_metadata_key
    drivers = ((claim.get("volumeSource") or {}).get("driver"), target_driver)
    pv = claim.get("pvMetadataKeys") or {}

    def split(labels, annotations):
        result = {"labels": [], "annotations": [], "controls": []}
        for field, keys in (("labels", labels), ("annotations", annotations)):
            for key in keys:
                kind = classify_metadata_key(key, drivers)
                result[field if kind == "transfer" else "controls"].append(key)
        return result

    pvc_keys = split([pair[0] for pair in claim.get("labels") or []],
                     [pair[0] for pair in claim.get("annotations") or []])
    for key in ("k8ator.example/group-cutover-rebuild", "k8ator.example/handoff-creation-id"):
        if key in pvc_keys["annotations"]:
            pvc_keys["annotations"].remove(key)
            pvc_keys["controls"].append(key)
    pv_keys = split(pv.get("labels", []), pv.get("annotations", []))
    pv_keys["controls"].extend(pv.get("controls", []))
    return {"finalClaim": pvc_keys, "targetVolume": pv_keys}


def _preview_claim(claim, classes, by_name, by_owner, target_name, target_classes, names, source_names):
    row_class = target_classes.get(claim["uid"], target_name)
    row_target = by_name.get(row_class)
    source, inferred, source_note = _source_class(claim, classes)
    claim_blockers, claim_unknowns = [], []
    if source_note:
        claim_unknowns.append(source_note)
    if claim.get("risk"):
        claim_blockers.append(f"Claim is not a stable binding ({claim['risk']}).")
    if target_classes and row_class and not row_target:
        claim_blockers.append(f"Unknown destination StorageClass {row_class}.")
    if target_classes and row_target and row_target.get("volumeBindingMode") == "WaitForFirstConsumer":
        claim_unknowns.append(f"{row_class} binds after a consumer is scheduled.")
    if source and row_class and source == row_class:
        other = names.get(claim["uid"])
        if other and _name_ok(other) and (claim["ns"], other) not in source_names:
            claim_unknowns.append(f"Both volumes use {source}. This replaces the underlying PV without changing the StorageClass.")
        else:
            claim_blockers.append(f"Source and destination StorageClass are both {source}. Staying on the same class is not a migration. Name a separate PVC to replace the underlying volume.")
    if source and source not in by_name:
        claim_unknowns.append(f"Source StorageClass {source} is not in the current list, so its provisioner is unknown.")
    source_obj = by_name.get(source)
    if row_target and source_obj and source_obj.get("provisioner") != row_target.get("provisioner"):
        claim_unknowns.append(
            f"Provisioner changes from {source_obj['provisioner']} to {row_target['provisioner']}. Preview does not create a snapshot or CSI clone.")
    quiesce_blockers, quiesce_unknowns = _quiesce(claim, by_owner)
    claim_blockers.extend(quiesce_blockers)
    claim_unknowns.extend(quiesce_unknowns)
    claim_unknowns.extend(_fidelity_unknown(claim))
    row = {
        "namespace": claim["ns"], "name": claim["name"], "uid": claim["uid"],
        "volumeMode": claim.get("mode") or "Filesystem",
        "sourceClass": source, "sourceClassObserved": claim.get("sc") or "",
        "sourceClassFromDefault": inferred, "destinationClass": row_class,
        "requested": claim.get("request") or "", "capacity": claim.get("capacity") or "",
        "accessModes": list(claim.get("accessModes") or []), "access": claim.get("access") or "",
        "classDisplay": claim.get("classDisplay") or ("no class" if source == "" else source),
        "volumeSource": claim.get("volumeSource") or {"type": "unknown"},
        "affinity": claim.get("affinity") or {"requiredTerms": 0, "summary": "unknown"},
        "binding": claim.get("binding") or {},
        "consumers": claim.get("consumers") or [],
        "blockers": _dedupe(claim_blockers), "unknowns": _dedupe(claim_unknowns),
    }
    return row


def migration_preview(snapshot, classes, uids, target_name, destination=None, target_classes=None, destination_names=None):
    """Read-only plan. No progress counters and no cluster writes."""
    uids = _selection(uids if uids is not None else [])
    destination, target_name = _normalize_destination(destination, target_name)
    if target_classes is not None:
        if (destination["kind"] != "storageClass" or not isinstance(target_classes, dict)
                or set(target_classes) != set(uids)
                or any(not _name_ok(value) for value in target_classes.values())):
            raise ValueError("Supply one target StorageClass for every selected PVC UID")
    target_classes = target_classes or {}
    classes = list(classes or [])
    by_name = {row["name"]: row for row in classes}
    claims = [row for row in snapshot.get("claims") or [] if not row.get("readOnly")]
    by_uid = {row["uid"]: row for row in claims}
    blockers = []
    unknowns = []
    target = by_name.get(target_name) if target_name else None
    if destination["kind"] == "storageClass":
        if target_classes:
            target_name, target = "", None
            destination = {**destination, "name": ""}
        elif not target_name:
            blockers.append("Choose a destination StorageClass.")
        elif target is None:
            blockers.append(f"Destination StorageClass {target_name!r} is not in the storage.k8s.io/v1 list.")
    elif destination["kind"] == "persistentVolumeClaim":
        unknowns.append(
            f"Destination PVC {destination['namespace']}/{destination['name']} is selected. "
            "This preview does not mount it or check that it is empty."
        )
    else:
        unknowns.append(
            f"Destination PV {destination['name']} is selected. "
            "It is not reserved, and an Available or foreign claimRef is not changed here."
        )
    if not uids:
        blockers.append("Select at least one PVC.")
    if target and target.get("volumeBindingMode") == "WaitForFirstConsumer":
        unknowns.append("Destination volumeBindingMode is WaitForFirstConsumer. The node for the new volume is unknown until a consumer is scheduled.")
    selected = []
    missing = []
    for uid in uids:
        claim = by_uid.get(uid)
        if claim is None:
            missing.append(uid)
            continue
        selected.append(claim)
    if missing:
        blockers.append("PVC UIDs not in the current inventory: " + ", ".join(missing) + ".")
    by_owner = _workload_index(claims, set(uids))
    source_names = {(row["ns"], row["name"]) for row in selected}
    names = destination_names if isinstance(destination_names, dict) else {}
    rows = [_preview_claim(claim, classes, by_name, by_owner, target_name, target_classes, names, source_names)
            for claim in selected]
    mapped = {(c["ns"], c["name"]): c for c in claims}
    for row, claim in zip(rows, selected):
        mapped_name = names.get(claim["uid"])
        if mapped_name is not None and not _name_ok(mapped_name):
            raise ValueError("Invalid staging claim name")
        if not mapped_name and destination["kind"] == "persistentVolumeClaim":
            mapped_name = destination.get("name")
        target_claim = mapped.get((claim["ns"], mapped_name))
        driver = ((target_claim or {}).get("volumeSource") or {}).get("driver")
        if not driver:
            driver = (by_name.get(row["destinationClass"]) or {}).get("provisioner")
        row["metadataPlan"] = metadata_preview(claim, driver)
    flat_blockers = _dedupe(blockers + [f"{row['namespace']}/{row['name']}: {item}" for row in rows for item in row["blockers"]])
    flat_unknowns = _dedupe(unknowns + [f"{row['namespace']}/{row['name']}: {item}" for row in rows for item in row["unknowns"]])
    return {
        "kind": "MigrationPlanPreview", "writes": False, "progress": None,
        "status": "Blocked" if flat_blockers else "Preview",
        "targetStorageClass": target_name, "target": target, "destination": destination,
        "classless": destination["kind"] != "storageClass" and not target_name,
        "destinationPv": destination["name"] if destination["kind"] == "persistentVolume" else "",
        "destinationPvUid": destination.get("uid") or "" if destination["kind"] == "persistentVolume" else "",
        "destinationPvResourceVersion": destination.get("resourceVersion") or "" if destination["kind"] == "persistentVolume" else "",
        "claims": rows,
        "eligibility": _eligibility(destination),
        "blockers": flat_blockers, "unknowns": flat_unknowns,
    }
