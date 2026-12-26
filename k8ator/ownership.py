"""Coordinate declared workload owners with the one journal writer.

Only the chart can authorize a resource or template replacement.
Never accept a repository, patch or custom resource path in a migration request.
"""

from copy import deepcopy
import hashlib
import json
import os
import re

from .block_cutover import CutoverError, _meta, _missing, delete_options


def require(value, reason):
    if not value:
        raise CutoverError([reason])


HELD = "k8ator.example/paused-by"
CREATED = "k8ator.example/template-run"
PROFILES = {
    "Kustomization": ("kustomize.toolkit.fluxcd.io", "v1", "kustomizations"),
    "HelmRelease": ("helm.toolkit.fluxcd.io", "v2", "helmreleases"),
    "Application": ("argoproj.io", "v1alpha1", "applications"),
}
FLUX = "kustomize.toolkit.fluxcd.io/"


def digest(obj):
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def object_name(value):
    return (
        isinstance(value, str)
        and len(value) <= 253
        and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p)
            for p in value.split(".")
        )
    )


def profile(manager):
    kind = manager["kind"]
    if kind in PROFILES:
        return PROFILES[kind]
    group, version, plural = manager["group"], manager["version"], manager["plural"]
    require(
        object_name(group)
        and "." in group
        and not group.endswith(".k8s.io")
        and group not in ("apps", "batch", "rbac.authorization.k8s.io")
        and re.fullmatch(r"v[0-9]+(?:(?:alpha|beta)[0-9]+)?", version)
        and re.fullmatch("[a-z][a-z0-9]*", plural),
        "Invalid operator resource policy",
    )
    return group, version, plural


def validate(rule):
    require(
        isinstance(rule, dict)
        and rule.get("kind") in ("Deployment", "StatefulSet")
        and object_name(rule.get("namespace"))
        and object_name(rule.get("name")),
        "Invalid workload policy",
    )
    manager = rule.get("manager")
    if manager:
        require(
            object_name(manager.get("name"))
            and re.fullmatch("[a-zA-Z0-9]+", manager.get("kind", "")),
            "Provide a concrete manager",
        )
        profile(manager)
        if manager["kind"] == "HelmRelease":
            require(manager.get("classPath", "").startswith("values."),
                    "The Helm storage class must be an explicit chart value")
        require(manager["kind"] not in ("Kustomization", "Application"),
                "Reconcile this Git-managed workload separately before migration")
        path = manager.get("classPath", "")
        require(
            re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", path)
            and path.split(".")[0] not in {"suspend", "paused"},
            "Supply the operator storage class field under spec",
        )
    require("git" not in rule, "External Git operations are unsupported")
    return rule


def manager_path(rule):
    manager = rule["manager"]
    group, version, plural = profile(manager)
    return f"/apis/{group}/{version}/namespaces/{rule['namespace']}/{plural}/{manager['name']}"


def valid_target(target):
    if not isinstance(target, str):
        return False
    kind, _, name = target.partition("/")
    return kind in ("Deployment", "StatefulSet") and bool(object_name(name))


def pick(plan, kube, token, pause_manager=None):
    """Only an explicit, approved workload may grant a reconciler write access."""
    from .group_cutover import claims_referenced

    configured = json.loads(os.getenv("K8ATOR_WORKLOAD_POLICIES") or "[]")
    ns = plan["namespace"]
    claims = {m["sourceClaim"] for m in plan["members"]}
    actions = [(s["kind"], s["name"]) for s in plan.get("scale", [])]
    selected = None
    if pause_manager is not None:
        require(valid_target(pause_manager), "Select an approved workload for automatic reconciliation")
        selected = tuple(pause_manager.split("/"))
        require(not actions or actions == [selected], "Use a separate run for each managed workload and its PVCs")
    policies = {}
    for r in configured:
        if r["namespace"] != ns:
            continue
        key = (r["kind"], r["name"])
        require(key not in policies, "Ambiguous workload policies")
        policies[key] = r
    if selected:
        require(policies.get(selected, {}).get("manager"), "No approved reconciler for the requested workload")
    for key in actions:
        require(key[0] != "StatefulSet" or key in policies,
                "Configure the StatefulSet template policy in Helm before selecting scale-down")

    for (kind, name), configured_rule in policies.items():
        key = (kind, name)
        observe = bool(configured_rule.get("manager")) and key != selected
        if not observe and key != selected and key not in actions:
            continue
        rule = deepcopy(validate(configured_rule))

        def read(path):
            obj = kube("GET", path, None, token)
            require(
                obj
                and _meta(obj).get("uid")
                and not _meta(obj).get("deletionTimestamp"),
                "An approved owner is missing, terminating or unreadable",
            )
            return obj

        path = f"/apis/apps/v1/namespaces/{ns}/{kind.lower()}s/{name}"
        if observe:
            obj = kube("GET", path, None, token)
            if not obj or not claims_referenced(obj, claims):
                continue
            require(_meta(obj).get("uid") and not _meta(obj).get("deletionTimestamp"),
                    "A managed workload is terminating or unreadable")
        else:
            obj = read(path)
            require(claims_referenced(obj, claims) == claims, "Selected claims must belong to the approved workload")
        require(
            not tracking_errors(obj, rule),
            "The configured manager differs from workload tracking metadata",
        )
        rule["uid"] = _meta(obj)["uid"]
        rule["shape"] = workload_digest(obj)
        manager = rule.get("manager")
        if manager:
            resource = read(manager_path(rule))
            if observe:
                # The worker may inspect a specific owner, never its Git credentials or source.
                plan.setdefault("observedOwners", []).append({
                    "namespace": ns, "kind": kind, "name": name, "uid": rule["uid"],
                    "shape": rule["shape"], "manager": manager, "managerUid": _meta(resource)["uid"],
                    "specHash": digest(resource["spec"]),
                })
                continue
            check_top_level(resource)
            check_destination(resource, rule)
            require(
                not (_meta(resource).get("annotations") or {}).get(HELD),
                "The manager already has a migration",
            )
            rule["managerUid"] = _meta(resource)["uid"]
            rule["specHash"] = digest(resource["spec"])
        require("ownership" not in plan and len(actions) <= 1,
                "Use a separate run for each managed workload and its PVCs")
        if not actions:
            rule["manualWriters"] = True
        plan["ownership"] = rule
    return plan


def workload_digest(obj):
    return digest({k: v for k, v in obj["spec"].items() if k != "replicas"})


def role_rules(rule):
    rules = []
    if rule["kind"] == "StatefulSet":
        rules.extend(
            [
                {
                    "apiGroups": ["apps"],
                    "resources": ["statefulsets"],
                    "verbs": ["delete"],
                    "resourceNames": [rule["name"]],
                },
                {
                    "apiGroups": ["apps"],
                    "resources": ["statefulsets", "controllerrevisions"],
                    "verbs": ["create"],
                },
                {
                    "apiGroups": ["apps"],
                    "resources": ["controllerrevisions"],
                    "verbs": ["get"],
                },
            ]
        )
    if rule.get("manager"):
        mgr = rule["manager"]
        group, _, plural = profile(mgr)
        rules.append(
            {
                "apiGroups": [group],
                "resources": [plural],
                "verbs": ["get", "patch"],
                "resourceNames": [mgr["name"]],
            }
        )
    return rules


def pod_access(spec, rule):
    # Recheck old, persisted plans before rendering a coordinator.
    require("git" not in rule, "External Git operations are unsupported")


def tracking_errors(obj, rule):
    """A manually scaled workload can still be reconciled by its owner."""
    meta = _meta(obj)
    labels, annotations = meta.get("labels") or {}, meta.get("annotations") or {}
    manager = rule.get("manager") or {}
    for kind, name, ns in (
        ("Kustomization", labels.get(FLUX + "name"), labels.get(FLUX + "namespace")),
        (
            "HelmRelease",
            labels.get("helm.toolkit.fluxcd.io/name"),
            labels.get("helm.toolkit.fluxcd.io/namespace"),
        ),
        (
            "Application",
            (annotations.get("argocd.argoproj.io/tracking-id") or "").partition(":")[0]
            or labels.get("argocd.argoproj.io/instance"),
            None,
        ),
    ):
        if name and (
            manager.get("kind") != kind
            or manager.get("name") != name
            or (ns and ns != rule.get("namespace"))
            or (obj["kind"], meta["name"]) != (rule.get("kind"), rule.get("name"))
        ):
            return [
                f"{obj['kind']}/{meta['name']} is reconciled by {kind}/{name}. Select its approved owner before switching claims."
            ]
    return []


def select_templates(obj, members, pvcs):
    """Change a template only if every current ordinal is accounted for."""
    name = _meta(obj)["name"]
    classes = {m["sourceClaim"]: m["targetStorageClass"] for m in members}
    changes = {}
    from .group_cutover import claims_referenced

    require(
        claims_referenced(obj, classes) == set(classes),
        "Selected claims must belong to the approved workload",
    )
    if obj["kind"] == "Deployment":
        for pvc in pvcs:
            claim = _meta(pvc)["name"]
            if (
                claim in classes
                and pvc["spec"].get("storageClassName", "") != classes[claim]
            ):
                changes[claim] = {
                    "old": pvc["spec"].get("storageClassName", ""),
                    "new": classes[claim],
                }
        return changes
    policy = obj["spec"].get("persistentVolumeClaimRetentionPolicy") or {}
    require(
        all(policy.get(k, "Retain") == "Retain" for k in ("whenScaled", "whenDeleted")),
        "Retain is required for StatefulSet scale and deletion policies",
    )
    require(
        not _meta(obj).get("ownerReferences"),
        "A nested StatefulSet must be replaced by its owning operator",
    )
    require(
        not _meta(obj).get("finalizers"),
        "Review custom StatefulSet finalizers before replacement",
    )
    accounted = set()
    for item in obj["spec"].get("volumeClaimTemplates", []):
        base = _meta(item)["name"]
        prefix = base + "-" + name + "-"
        claims = {
            _meta(p)["name"]
            for p in pvcs
            if re.fullmatch(re.escape(prefix) + r"[0-9]+", _meta(p)["name"])
        }
        selected = claims.intersection(classes)
        if not selected:
            continue
        start = (obj["spec"].get("ordinals") or {}).get("start", 0)
        active = {
            prefix + str(i)
            for i in range(start, start + obj["spec"].get("replicas", 1))
        }
        accounted.update(selected)
        targets = {classes[c] for c in selected}
        require(
            claims == selected and active.issubset(selected) and len(targets) == 1,
            f"Select every existing ordinal for {base} and one destination class",
        )
        old, new = item["spec"].get("storageClassName", ""), next(iter(targets))
        require(
            new and new != old,
            "The new ordinal template needs a different named StorageClass",
        )
        changes[base] = {"old": old, "new": new}
    require(
        changes and accounted == set(classes),
        "Every selected claim must be an ordinal of the approved workload",
    )
    return changes


def flags(kind):
    if kind == "Application":
        return ["syncPolicy", "automated", "enabled"], False
    return (
        ["suspend"] if kind in ("Kustomization", "HelmRelease") else ["paused"]
    ), True


def at(obj, fields):
    for key in fields:
        if not isinstance(obj, dict) or key not in obj:
            return None
        obj = obj[key]
    return obj


def put(obj, fields, value):
    for key in fields[:-1]:
        obj = obj.setdefault(key, {})
    if value is None:
        obj.pop(fields[-1], None)
    else:
        obj[fields[-1]] = value


def check_top_level(resource):
    meta = _meta(resource)
    labels = meta.get("labels") or {}
    annotations = meta.get("annotations") or {}
    require(
        not meta.get("ownerReferences")
        and not any(labels.get(key) for key in (
            FLUX + "name", "helm.toolkit.fluxcd.io/name", "argocd.argoproj.io/instance"))
        and not annotations.get("argocd.argoproj.io/tracking-id")
        and not annotations.get("meta.helm.sh/release-name"),
        "Configure the top-level owner. Another controller can undo this pause.",
    )
    require(str(annotations.get("argocd.argoproj.io/skip-reconcile")).lower() != "true",
            "Argo CD reconciliation is disabled outside this migration")


def check_destination(resource, rule):
    spec = resource["spec"]
    kind = rule["manager"]["kind"]
    ns = rule["namespace"]
    if kind == "Application":
        dest = spec.get("destination") or {}
        require(dest.get("namespace") == ns
                and dest.get("server") == "https://kubernetes.default.svc"
                and not dest.get("name"),
                "Argo CD must target the local cluster and the workload namespace")
    elif kind in ("HelmRelease", "Kustomization"):
        require(not spec.get("kubeConfig") and spec.get("targetNamespace", ns) == ns,
                "Flux must target the local cluster and the workload namespace")


def flux_ready(resource):
    generation = _meta(resource).get("generation")
    status = resource.get("status") or {}
    ready = [c for c in status.get("conditions", []) if c.get("type") == "Ready"]
    # A suspended HelmRelease can acknowledge the generation but keep an old Ready.
    return (generation is not None and generation == status.get("observedGeneration")
            and len(ready) == 1 and ready[0].get("status") == "True"
            and ready[0].get("observedGeneration") == generation
            and not manager_busy(resource))


def argo_ready(resource, rule, revision):
    status = resource.get("status") or {}
    sync = status.get("sync") or {}
    return (not manager_busy(resource)
            and sync.get("status") == "Synced" and sync.get("revision") == revision
            and (status.get("health") or {}).get("status") == "Healthy"
            and not any(c.get("type", "").endswith("Error") for c in status.get("conditions", []))
            and any(r.get("group") == "apps" and r.get("kind") == rule["kind"]
                    and r.get("name") == rule["name"] and r.get("namespace") == rule["namespace"]
                    and r.get("status") == "Synced" for r in status.get("resources", [])))


def manager_busy(obj):
    return (
        any(
            cond.get("type") == "Reconciling" and cond.get("status") == "True"
            for cond in obj.get("status", {}).get("conditions", [])
        )
        or obj.get("operation")
        or (obj.get("status", {}).get("operationState") or {}).get("phase")
        in ("Running", "Terminating")
    )


def save(engine, **kwargs):
    engine.assert_writer()
    engine.journal.setdefault("ownership", {}).update(kwargs)
    engine.journal = engine.save_journal(engine.journal)


def marker(engine):
    return engine.namespace + "/" + engine.plan["runId"]


def manager_read(engine, rule):
    obj = engine.api.get(manager_path(rule))
    require(
        obj and _meta(obj).get("uid") == rule["managerUid"]
        and not _meta(obj).get("deletionTimestamp"),
        "The approved manager was replaced or deleted",
    )
    check_top_level(obj)
    return obj


# Bind the hold marker and manager change to the same version. An administrator's
# concurrent update must trigger a new review before the coordinator touches reconciliation
# again.
def checked_patch(engine, rule, obj, spec, hold):
    engine.assert_writer()
    meta = _meta(obj)
    payload = {
        "metadata": {
            "uid": meta["uid"],
            "resourceVersion": meta["resourceVersion"],
            "annotations": {HELD: marker(engine) if hold else None},
        },
        "spec": spec,
    }
    return engine.api.patch(manager_path(rule), payload)


def validate_observation(rule, namespace):
    keys = {"namespace", "kind", "name", "uid", "shape", "manager", "managerUid", "specHash"}
    require(isinstance(rule, dict) and set(rule) == keys and rule["namespace"] == namespace
            and rule["kind"] in ("Deployment", "StatefulSet") and object_name(rule["name"])
            and all(isinstance(rule[k], str) and rule[k] for k in ("uid", "shape", "managerUid", "specHash"))
            and isinstance(rule["manager"], dict) and object_name(rule["manager"].get("name"))
            and isinstance(rule["manager"].get("kind"), str), "Invalid external workload policy")
    profile(rule["manager"])


def observation_grant(rule):
    manager = rule["manager"]
    group, _, plural = profile(manager)
    return {"apiGroups": [group], "resources": [plural], "verbs": ["get"], "resourceNames": [manager["name"]]}


def check_hold(engine):
    for watched in engine.plan.get("observedOwners", []):
        live = engine.workload(watched["kind"], watched["name"])
        require(_meta(live)["uid"] == watched["uid"] and not _meta(live).get("deletionTimestamp")
                and workload_digest(live) == watched["shape"] and not tracking_errors(live, watched),
                "An externally managed workload changed. Check the workload before continuing.")
        manager = manager_read(engine, watched)
        require(digest(manager["spec"]) == watched["specHash"] and not manager_busy(manager)
                and not (_meta(manager).get("annotations") or {}).get(HELD),
                "An external reconciler changed or is busy. Keep writers stopped and check the manager.")
    rule = engine.plan.get("ownership")
    record = (engine.journal or {}).get("ownership", {})
    if not rule or not record.get("paused") or record.get("resumed"):
        return
    if not record.get("archiveUid") or record.get("replacementUid"):
        live = engine.workload(rule["kind"], rule["name"])
        uid = record.get("replacementUid") or rule["uid"]
        shape = record.get("replacementShape") or rule["shape"]
        require(
            _meta(live)["uid"] == uid
            and not _meta(live).get("deletionTimestamp")
            and workload_digest(live) == shape,
            "Workload identity or template changed while paused",
        )
    if not rule.get("manager"):
        return
    obj = manager_read(engine, rule)
    require(
        (_meta(obj).get("annotations") or {}).get(HELD) == marker(engine)
        and digest(obj["spec"]) == record["pausedHash"]
        and not manager_busy(obj),
        "Reconciler drift or in-flight activity detected. Keep writers stopped and inspect ownership.",
    )


def activate(engine):
    pod_access(None, engine.plan.get("ownership") or {})
    rule = engine.plan.get("ownership")
    if not rule:
        return
    record = engine.journal.get("ownership", {})
    if record.get("paused"):
        check_hold(engine)
        return
    obj = engine.workload(rule["kind"], rule["name"])
    require(
        _meta(obj)["uid"] == rule["uid"] and workload_digest(obj) == rule["shape"],
        "Workload spec or identity changed after approval",
    )
    if not record:
        changes = select_templates(obj, engine.plan["members"], engine.list_pvcs())
        state = {
            "changes": changes,
            "workload": rule["kind"] + "/" + rule["name"],
            "phase": "Preparing",
        }
        if rule.get("manager"):
            manager = manager_read(engine, rule)
            kind = rule["manager"]["kind"]
            require(
                digest(manager["spec"]) == rule["specHash"]
                and not manager_busy(manager),
                "Manager changed or is reconciling. Retry after it settles.",
            )
            if rule["manager"].get("classPath"):
                values = list(changes.values())
                keys = rule["manager"]["classPath"].split(".")
                require(
                    values
                    and all(v == values[0] for v in values)
                    and at(manager["spec"], keys) == values[0]["old"],
                    "Approved operator field does not describe all selected storage classes",
                )
            fields, paused = flags(kind)
            original = at(manager["spec"], fields)
            require(
                original is None or type(original) is bool,
                "Unsupported manager pause field",
            )
            require(
                original is not paused,
                "Manager was already suspended. Its existing pause belongs to another operator.",
            )
            expected = deepcopy(manager["spec"])
            put(expected, fields, paused)
            state.update(
                manager=kind + "/" + rule["manager"]["name"],
                original=original,
                pausedHash=digest(expected),
            )
        save(engine, **state)
    if rule.get("manager"):
        resource = manager_read(engine, rule)
        fields, paused = flags(rule["manager"]["kind"])
        owner = (_meta(resource).get("annotations") or {}).get(HELD)
        if owner != marker(engine):
            require(
                not owner
                and digest(resource["spec"]) == rule["specHash"]
                and not manager_busy(resource),
                "The manager is busy or belongs to another migration",
            )
            kind = rule["manager"]["kind"]
            check_destination(resource, rule)
            if kind in ("Kustomization", "HelmRelease"):
                require(flux_ready(resource), "Wait for Flux to report Ready for its current generation")
            if kind == "Kustomization":
                require(resource["status"].get("lastAppliedRevision", "").endswith(":" + engine.journal["ownership"]["base"]),
                        "Flux is no longer at the approved revision")
            if kind == "Application":
                require(argo_ready(resource, rule, engine.journal["ownership"]["base"]),
                        "Wait for Argo CD to synchronize the approved workload")
            patch = {}
            put(patch, fields, paused)
            checked_patch(engine, rule, resource, patch, True)
    save(
        engine,
        paused=True,
        phase="Paused" if rule.get("manager") else "Template pinned",
    )
    check_hold(engine)


def _load(engine, path):
    try:
        return engine.api.get(path)
    except CutoverError as exc:
        if not _missing(exc):
            raise
        return None


def _template_body(engine, rule, obj):
    meta = _meta(obj)
    require(
        meta["uid"] == rule["uid"]
        and not meta.get("deletionTimestamp")
        and not meta.get("finalizers")
        and not meta.get("ownerReferences")
        and obj["spec"].get("replicas") == 0
        and workload_digest(obj) == rule["shape"],
        "StatefulSet identity, replicas, ownership or template changed",
    )
    annotations = deepcopy(meta.get("annotations") or {})
    require(
        CREATED not in annotations or annotations[CREATED] != marker(engine),
        "Duplicate template recreation",
    )
    annotations[CREATED] = marker(engine)
    annotations.pop("kubectl.kubernetes.io/last-applied-configuration", None)
    spec = deepcopy(obj["spec"])
    for template in spec["volumeClaimTemplates"]:
        change = engine.journal["ownership"]["changes"].get(_meta(template)["name"])
        if change:
            require(
                template["spec"].get("storageClassName", "") == change["old"],
                "Unexpected template class",
            )
            template["spec"]["storageClassName"] = change["new"]
    return {
        "apiVersion": "apps/v1",
        "kind": "StatefulSet",
        "metadata": {
            "name": rule["name"],
            "namespace": engine.namespace,
            "labels": meta.get("labels") or {},
            "annotations": annotations,
        },
        "spec": spec,
    }


def _check_idle(engine, rule):
    engine.assert_writer()
    check_hold(engine)
    for name in engine.journal["members"]:
        engine._require_rebuilt_claim(name, engine.pvc(name))
    for pod in engine.list_objects():
        if pod.get("kind") != "Pod" or pod.get("status", {}).get("phase") in (
            "Succeeded",
            "Failed",
        ):
            continue
        claims = {
            v.get("persistentVolumeClaim", {}).get("claimName")
            for v in pod.get("spec", {}).get("volumes", [])
        }
        require(
            not claims.intersection(engine.journal["members"])
            and not any(
                owner["uid"] == rule["uid"]
                for owner in _meta(pod).get("ownerReferences", [])
            ),
            "A pod returned before the template switch. Keep workloads stopped.",
        )


def replace_template(engine, rule):
    record = engine.journal["ownership"]
    root = f"/apis/apps/v1/namespaces/{engine.namespace}"
    path = root + "/statefulsets/" + rule["name"]
    archive = "k8ator-template-" + digest([marker(engine), rule["uid"]])[:32]
    revision_path = root + "/controllerrevisions/" + archive
    current = _load(engine, path)
    if not record.get("archiveUid"):
        require(current, "StatefulSet vanished before it could be archived")
        body = _template_body(engine, rule, current)
        # Store the workload spec in a namespaced ControllerRevision, never in the console's journal projection.
        rev = _load(engine, revision_path)
        data = {
            "replacement": body,
            "original": current["spec"],
            "sourceUid": rule["uid"],
        }
        if rev is None:
            _check_idle(engine, rule)
            rev = engine.api.create(
                root + "/controllerrevisions",
                {
                    "apiVersion": "apps/v1",
                    "kind": "ControllerRevision",
                    "metadata": {"name": archive, "namespace": engine.namespace},
                    "revision": 1,
                    "data": data,
                },
            )
        require(
            rev.get("data") == data and not _meta(rev).get("ownerReferences"),
            "Template backup conflict",
        )
        save(
            engine,
            archiveUid=_meta(rev)["uid"],
            archiveHash=digest(data),
            phase="Template saved",
        )
    record = engine.journal["ownership"]
    rev = engine.api.get(revision_path)
    require(
        _meta(rev)["uid"] == record["archiveUid"]
        and digest(rev.get("data")) == record["archiveHash"],
        "ControllerRevision changed before template handoff",
    )
    body = rev["data"]["replacement"]
    if (
        current
        and _meta(current)["uid"] == rule["uid"]
        and not _meta(current).get("deletionTimestamp")
    ):
        require(
            _template_body(engine, rule, current) == body,
            "StatefulSet changed after backup",
        )
        _check_idle(engine, rule)
        options = delete_options(rule["uid"], _meta(current)["resourceVersion"])
        options["propagationPolicy"] = "Orphan"
        engine.api.delete(path, options)
    for _ in range(90):
        current = _load(engine, path)
        if not current or _meta(current)["uid"] != rule["uid"]:
            break
        engine.sleep(1)
    if not current:
        _check_idle(engine, rule)
        current = engine.api.create(root + "/statefulsets", body)
    meta = _meta(current)
    require(
        meta["uid"] != rule["uid"]
        and not meta.get("deletionTimestamp")
        and (meta.get("annotations") or {}).get(CREATED) == marker(engine)
        and current["spec"] == body["spec"]
        and current["spec"].get("replicas") == 0,
        "Unexpected replacement StatefulSet. Refusing to restart it.",
    )
    if not rule.get("manualWriters"):
        entry = engine.journal["scale"]["apps/v1/StatefulSet/" + rule["name"]]
        require(entry["uid"] in (rule["uid"], meta["uid"]), "Scale record changed")
        entry["uid"] = meta["uid"]
    save(
        engine,
        replacementUid=meta["uid"],
        replacementShape=workload_digest(current),
        phase="Template updated",
    )


def prepare_restore(engine):
    pod_access(None, engine.plan.get("ownership") or {})
    rule = engine.plan.get("ownership")
    if not rule:
        return
    record = engine.journal.get("ownership", {})
    require(record.get("paused"), "No durable ownership record")
    check_hold(engine)
    if rule.get("manualWriters") and not record.get("replacementUid") and not record.get("archiveUid"):
        live = engine.workload(rule["kind"], rule["name"])
        require(live["spec"].get("replicas") == 0, "Keep writers stopped until reconciliation resumes")
        _check_idle(engine, rule)
    if rule["kind"] == "StatefulSet" and not record.get("replacementUid"):
        replace_template(engine, rule)
    check_hold(engine)


# A manager can begin reconciling as soon as its hold clears. Restore only the management
# state captured for this run and preserve any detected outside change.
def resume(engine, abort=False):
    rule = engine.plan.get("ownership")
    state = engine.journal.get("ownership", {})
    if not rule or state.get("resumed") or not state:
        return
    if not rule.get("manager"):
        save(engine, resumed=True, phase="Released")
        return
    manager = rule["manager"]
    resource = manager_read(engine, rule)
    fields, _ = flags(manager["kind"])
    owner = (_meta(resource).get("annotations") or {}).get(HELD)
    if owner == marker(engine):
        check_hold(engine)
        patch = {}
        put(patch, fields, True)
        parent = patch
        for k in fields[:-1]:
            parent = parent[k]
        parent[fields[-1]] = state["original"]
        expected = deepcopy(resource["spec"])
        put(expected, fields, state["original"])
        if not abort and manager.get("classPath"):
            keys = manager["classPath"].split(".")
            values = list(state["changes"].values())
            require(
                values
                and all(v == values[0] for v in values)
                and at(expected, keys) == values[0]["old"],
                "Operator storage setting has drifted",
            )
            put(expected, keys, values[0]["new"])
            put(patch, keys, values[0]["new"])
        save(engine, releasedHash=digest(expected), phase="Resuming")
        checked_patch(engine, rule, resource, patch, False)
    elif abort and not owner and digest(resource["spec"]) == rule["specHash"]:
        save(engine, resumed=True, phase="Released")
        return
    else:
        require(
            not owner and state.get("releasedHash"),
            "Pause ownership changed before restart",
        )
    for _ in range(70):
        resource = manager_read(engine, rule)
        require(
            not (_meta(resource).get("annotations") or {}).get(HELD)
            and digest(resource["spec"]) == engine.journal["ownership"]["releasedHash"],
            "Manager spec changed as reconciliation resumed",
        )
        status = resource.get("status", {})
        kind = manager["kind"]
        if abort:
            ok = not manager_busy(resource)
        elif kind == "Application":
            ok = argo_ready(resource, rule, state["commit"])
        elif kind == "Kustomization":
            ok = flux_ready(resource) and status.get("lastAppliedRevision", "").endswith(":" + state["commit"])
        elif kind == "HelmRelease":
            ok = flux_ready(resource)
        else:
            ok = (not manager_busy(resource) and status.get("observedGeneration") is not None
                  and status["observedGeneration"] == _meta(resource).get("generation"))
        if ok:
            save(engine, resumed=True, phase="Released" if abort else "Reconciled")
            return
        engine.sleep(2)
    raise CutoverError(
        [
            "Reconciliation resumed but the desired revision is still unconfirmed. Retry the status check."
        ]
    )
