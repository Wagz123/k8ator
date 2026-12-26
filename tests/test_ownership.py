"""Ownership, storage preparation and console regressions."""

import base64
from copy import deepcopy
import json
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from k8ator import (
    ownership as owner,
    group_cutover as gc,
    console_auth,
    provision,
)
from k8ator.block_cutover import CutoverError
from k8ator.cutover_api import qualify_pair
from k8ator.mount_gate import GATE
from k8ator.progress import group_status


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.sts = dict(
            kind="StatefulSet",
            metadata={"uid": "uid", "name": "bank", "namespace": "ns"},
            spec=dict(
                replicas=2,
                ordinals={"start": 2},
                volumeClaimTemplates=[
                    {"metadata": {"name": "db"}, "spec": {"storageClassName": "slow"}}
                ],
            ),
        )
        self.pvcs = [dict(metadata=dict(name="db-bank-" + str(i))) for i in (2, 3)]
        self.members = [
            dict(sourceClaim=p["metadata"]["name"], targetStorageClass="fast")
            for p in self.pvcs
        ]

    def test_scaling_and_reconciliation_are_independent(self):
        manager = dict(kind="HelmRelease", name="db", classPath="values.storageClass")
        rule = dict(namespace="ns", kind="StatefulSet", name="bank", manager=manager)
        obj = dict(metadata=dict(uid="db-owner"), spec=dict(suspend=False))
        self.sts["metadata"]["labels"] = {"helm.toolkit.fluxcd.io/name": "db"}

        def kube(verb, path, body, token):
            self.assertEqual(verb, "GET")
            return obj if path.endswith("/db") else self.sts

        with patch.dict("os.environ", K8ATOR_WORKLOAD_POLICIES=json.dumps([rule])):
            for scale in ([], [dict(kind="StatefulSet", name="bank", apiVersion="apps/v1")]):
                base = dict(namespace="ns", members=self.members, scale=scale,
                            quiesce="selected" if scale else "manual")
                for pause in (False, True):
                    plan = owner.pick(deepcopy(base), kube, "token", "StatefulSet/bank" if pause else None)
                    self.assertEqual(bool(plan.get("ownership")), pause)
                    self.assertEqual(bool(plan.get("observedOwners")), not pause)
                    self.assertEqual(plan["scale"], scale)
                    if pause:
                        self.assertEqual(bool(plan["ownership"].get("manualWriters")), not scale)
                    else:
                        watched = plan["observedOwners"][0]
                        self.assertNotIn("git", watched)
                        self.assertEqual(owner.observation_grant(watched)["verbs"], ["get"])
                        self.assertTrue(gc.workload_blockers(["db-bank-2"], [self.sts], plan, "write"))
                        quiet = deepcopy(self.sts)
                        quiet["spec"]["replicas"] = 0
                        self.assertFalse(gc.workload_blockers(["db-bank-2"], [quiet], plan, "write"))
                        engine = SimpleNamespace(plan=plan, journal={}, workload=lambda *_, current=quiet: current,
                                                 api=SimpleNamespace(get=lambda path: obj))
                        owner.check_hold(engine)
                        obj["spec"]["suspend"] = True
                        with self.assertRaisesRegex(CutoverError, "external reconciler"):
                            owner.check_hold(engine)
                        obj["spec"]["suspend"] = False
            for bad in (True, {}, "", "Deployment/web", "StatefulSet/wrong"):
                with self.assertRaises(CutoverError):
                    owner.pick(deepcopy(base), kube, "token", bad)
            with self.assertRaisesRegex(CutoverError, "Selected claims"):
                owner.pick(dict(base, members=[dict(sourceClaim="foreign")]), kube, "token", "StatefulSet/bank")

    def test_incomplete_family_mixed_targets_and_delete_policy_refused(self):
        self.assertEqual(
            owner.select_templates(self.sts, self.members, self.pvcs),
            {"db": {"old": "slow", "new": "fast"}},
        )
        for edits in (
            self.members[:1],
            [self.members[0], dict(self.members[1], targetStorageClass="other")],
            self.members + [dict(sourceClaim="foreign", targetStorageClass="fast")],
        ):
            with self.assertRaises(CutoverError):
                owner.select_templates(self.sts, edits, self.pvcs)
        self.sts["spec"]["persistentVolumeClaimRetentionPolicy"] = {
            "whenScaled": "Delete"
        }
        with self.assertRaises(CutoverError):
            owner.select_templates(self.sts, self.members, self.pvcs)

    def test_manager_mismatch_is_a_blocker_even_if_scaled_to_zero(self):
        self.sts["spec"]["replicas"] = 0
        self.sts["metadata"]["labels"] = {
            owner.FLUX + "name": "db",
            owner.FLUX + "namespace": "ns",
        }
        self.assertTrue(owner.tracking_errors(self.sts, {}))
        policy = dict(
            namespace="ns",
            kind="StatefulSet",
            name="bank",
            manager=dict(kind="Kustomization", name="db"),
        )
        self.assertFalse(owner.tracking_errors(self.sts, policy))
        self.assertTrue(
            owner.tracking_errors(self.sts, dict(policy, namespace="other"))
        )

    def test_flux_ready_requires_current_condition_and_no_operation(self):
        current = {"type": "Ready", "status": "True", "observedGeneration": 2}
        resource = dict(metadata=dict(generation=2), status=dict(observedGeneration=2, conditions=[current]))
        self.assertTrue(owner.flux_ready(resource))
        for value in (None, 1, 3):
            current["observedGeneration"] = value
            self.assertFalse(owner.flux_ready(resource))
        current["observedGeneration"] = 2
        resource["status"]["conditions"].append(dict(type="Reconciling", status="True"))
        self.assertFalse(owner.flux_ready(resource))

    def test_argo_health_revision_workload_and_destination(self):
        rule = dict(namespace="ns", name="bank", kind="StatefulSet", manager=dict(kind="Application"))
        ref = dict(group="apps", namespace="ns", name="bank", kind="StatefulSet", status="Synced")
        obj = dict(spec=dict(destination=dict(namespace="ns", server="https://kubernetes.default.svc")),
                   status=dict(health=dict(status="Healthy"), resources=[ref], sync=dict(status="Synced", revision="abc")))
        owner.check_destination(obj, rule)
        self.assertTrue(owner.argo_ready(obj, rule, "abc"))
        self.assertFalse(owner.argo_ready(obj, rule, "other"))
        for field, value in (("resources", []), ("resources", [dict(ref, namespace="other")]),
                             ("health", dict(status="Degraded")), ("conditions", [dict(type="ComparisonError")]),
                             ("sync", dict(status="OutOfSync", revision="abc"))):
            self.assertFalse(owner.argo_ready(dict(obj, status=dict(obj["status"], **{field: value})), rule, "abc"))
        obj["spec"]["destination"]["namespace"] = "another"
        with self.assertRaises(CutoverError):
            owner.check_destination(obj, rule)
        rule["manager"]["kind"] = "HelmRelease"
        with self.assertRaises(CutoverError):
            owner.check_destination(dict(spec=dict(kubeConfig={"secretRef": {"name": "remote"}})), rule)

    def test_parent_controller_can_be_present_without_owner_reference(self):
        for item in (dict(labels={owner.FLUX + "name": "parent"}),
                     dict(annotations={"argocd.argoproj.io/tracking-id": "parent:apps/StatefulSet:ns/bank"}),
                     dict(annotations={"argocd.argoproj.io/skip-reconcile": "true"})):
            with self.assertRaises(CutoverError):
                owner.check_top_level(dict(metadata=item))

    def test_pause_protocols(self):
        for kind, old in (
            ("Kustomization", {}),
            ("HelmRelease", {"suspend": False}),
            ("Application", {"syncPolicy": {"automated": {"prune": True}}}),
            ("Example", {"paused": False}),
        ):
            path, flag = owner.flags(kind)
            updated = deepcopy(old)
            owner.put(updated, path, flag)
            self.assertIs(owner.at(updated, path), flag)
            owner.put(updated, path, owner.at(old, path))
            self.assertEqual(updated, old)
        self.assertTrue(
            owner.manager_busy({"status": {"operationState": {"phase": "Running"}}})
        )

    def test_owner_drift_after_pause_stops_writes(self):
        obj = {
            "metadata": {"uid": "manager", "annotations": {owner.HELD: "ns/id"}},
            "spec": {"suspend": True},
        }
        rule = {
            "managerUid": "manager",
            "uid": "uid",
            "shape": owner.workload_digest(self.sts),
            "name": "bank",
            "kind": "StatefulSet",
            "namespace": "ns",
            "manager": {"kind": "HelmRelease", "name": "db"},
        }
        engine = SimpleNamespace(
            plan={"ownership": rule, "runId": "id"},
            namespace="ns",
            api=SimpleNamespace(get=lambda _: obj),
            journal={
                "ownership": {"paused": True, "pausedHash": owner.digest(obj["spec"])}
            },
            workload=lambda *_: self.sts,
        )
        owner.check_hold(engine)
        obj["spec"]["suspend"] = False
        with self.assertRaises(CutoverError):
            owner.check_hold(engine)
        obj["spec"]["suspend"] = True
        self.sts["spec"]["serviceName"] = "other"
        with self.assertRaises(CutoverError):
            owner.check_hold(engine)

    def test_no_credential_or_repository_in_history(self):
        public = group_status(
            dict(
                phase="warm",
                destinationWritten=True,
                ownership={
                    "manager": "Application/example",
                    "secret": "hidden",
                    "url": "hidden",
                },
                members={"x": {"written": True, "step": "copied", "total": 25}},
            )
        )
        self.assertEqual(public["ownership"], {"manager": "Application/example"})
        self.assertNotIn("hidden", json.dumps(public))

    def test_foreign_terminal_pod_still_holds_pvc_protection(self):
        pod = dict(
            kind="Pod",
            metadata={
                "name": "copy",
                "labels": {"app.kubernetes.io/name": "k8ator-group-cutover-helper"},
            },
            spec={
                "volumes": [{"persistentVolumeClaim": {"claimName": "db"}}],
                "restartPolicy": "Never",
            },
            status={"phase": "Failed"},
        )
        plan = {"quiesce": "manual", "scale": [], "runId": "id"}
        self.assertIn(
            "PVC protection", gc.workload_blockers({"db"}, [pod], plan, "write")[0]
        )
        pod["status"]["phase"] = "Running"
        self.assertTrue(gc.workload_blockers({"db"}, [pod], plan, "write"))


class ProvisionTests(unittest.TestCase):
    def test_quota_includes_combined_storage_and_class_specific_limits(self):
        spec = dict(
            storageClassName="fast", resources={"requests": {"storage": "512Mi"}}
        )
        claims = [{"spec": spec}] * 2
        for key, hard, used in (
            ("requests.storage", "1Gi", "1Mi"),
            ("fast.storageclass.storage.k8s.io/requests.storage", "768Mi", "0"),
            ("persistentvolumeclaims", "3", "2"),
            ("count/persistentvolumeclaims", "1", "0"),
        ):
            quota = {
                "spec": {"hard": {key: hard}},
                "metadata": {"name": "limit"},
                "status": {"hard": {key: hard}, "used": {key: used}},
            }
            provision.check_quota({"items": [quota]}, claims[:1])
            with self.assertRaises(provision.PreparationError):
                provision.check_quota({"items": [quota]}, claims)
            quota["status"]["used"] = {}
            with self.assertRaises(provision.PreparationError):
                provision.check_quota({"items": [quota]}, claims)

    def test_consumer_and_pv_affinity_intersection_is_scheduled_without_data_access(
        self,
    ):
        terms = [
            {"matchExpressions": [{"key": "zone", "operator": "In", "values": [z]}]}
            for z in ("a", "b")
        ]
        source = dict(
            uid="c1", pvUid="p1", consumers=[{"node": "worker-2"}], name="source"
        )
        pv = {
            "metadata": {"uid": "p1"},
            "spec": {
                "claimRef": {"uid": "c1"},
                "nodeAffinity": {"required": {"nodeSelectorTerms": terms}},
            },
        }
        affinity = provision.placement(source, pv)
        pod = provision.placement_pod("lab", "stage", "uid", "image", affinity)
        spec = pod["spec"]
        self.assertNotIn("nodeName", spec)
        self.assertNotIn("volumeMounts", spec["containers"][0])
        self.assertNotIn("volumeDevices", spec["containers"][0])
        self.assertEqual(spec["schedulingGates"], [{"name": GATE}])
        for term in affinity["nodeAffinity"][
            "requiredDuringSchedulingIgnoredDuringExecution"
        ]["nodeSelectorTerms"]:
            self.assertEqual(term["matchFields"][0]["values"], ["worker-2"])
            self.assertIn("matchExpressions", term)
        self.assertNotIn("matchFields", terms[0])
        pv["spec"]["claimRef"]["uid"] = "other"
        with self.assertRaises(provision.PreparationError):
            provision.placement(source, pv)

    def test_qualified_xfs_requires_real_mount_and_metadata_proof(self):
        a = {"volumeMode": "Filesystem", "csiFsType": "ext4"}
        b = dict(a, csiFsType="xfs")
        reports = qualify_pair(
            a, b, {"fstype": "ext4"}, {"fstype": "xfs", "rootMetadata": "inspected"}
        )
        self.assertTrue(all(x["result"] == "qualified" for x in reports))
        from k8ator.cutover_api import CutoverAdmissionError

        for evidence in (
            {"fstype": "ext4"},
            {"fstype": "xfs", "rootMetadata": "selinux"},
            {"fstype": "btrfs"},
            {},
        ):
            with self.assertRaises(CutoverAdmissionError):
                qualify_pair(a, b, {"fstype": "ext4"}, evidence)

    def test_terminal_job_cannot_restart_but_active_and_unfinished_jobs_block(self):
        job = {
            "kind": "Job",
            "metadata": {"name": "reader"},
            "spec": {
                "template": {
                    "spec": {
                        "volumes": [{"persistentVolumeClaim": {"claimName": "old"}}]
                    }
                }
            },
            "status": {"conditions": [{"type": "Complete", "status": "True"}]},
        }

        def blocked():
            return gc.workload_blockers({"old"}, [job], {"quiesce": "manual"}, "write")

        self.assertFalse(blocked())
        job["status"]["active"] = 1
        self.assertTrue(blocked())
        job["status"] = {}
        self.assertTrue(blocked())


class LoginTests(unittest.TestCase):
    def test_audience_specific_expiring_session(self):
        t = [100]
        name = "system:serviceaccount:system:k8ator-login-alice"
        audience = "k8ator-console.system"

        def kube(method, path, body, token):
            self.assertEqual(body["spec"]["audiences"], [audience])
            return {
                "status": {
                    "authenticated": True,
                    "audiences": [audience],
                    "user": {"username": name},
                }
            }

        s = console_auth.Sessions(
            ["alice"], "system", kube, lambda: "controller", clock=lambda: t[0]
        )

        def token(**changes):
            payload = dict(sub=name, aud=[audience], exp=420)
            payload.update(changes)
            return {
                "token": "head."
                + base64.urlsafe_b64encode(json.dumps(payload).encode())
                .decode()
                .rstrip("=")
                + ".sig"
            }

        for args in (
            dict(exp=100),
            dict(exp=9999),
            dict(aud=["untrusted"]),
            dict(sub="other"),
        ):
            self.assertIsNone(s.login(token(**args), "localhost"))
        login = s.login(token(), "localhost")
        self.assertIsNone(s.login(token(), "localhost"))
        headers = {"Host": "localhost", console_auth.HEADER: login["session"]}
        self.assertEqual(s.identity(headers), "alice")
        self.assertIsNone(s.identity({**headers, "Host": "localhost:9000"}))
        t[0] = 420
        self.assertIsNone(s.identity(headers))


class InterruptionTests(unittest.TestCase):
    def test_queue_drains_only_issued_helpers_after_worker_loss(self):
        for failed in ("a", "b"):
            events = []

            def copy(name, events=events, failed=failed):
                events.append(("start", name))
                yield
                if name == failed:
                    raise CutoverError(["worker lost during copy"])
                yield
                events.append(("finished", name))

            with self.assertRaises(CutoverError):
                gc.run_copy_queue(["a", "b", "c", "d"], 2, copy, lambda _: None)
            self.assertEqual(
                events,
                [
                    ("start", "a"),
                    ("start", "b"),
                    ("finished", "b" if failed == "a" else "a"),
                ],
            )

    def test_owner_resume_restores_absent_argo_flag_and_operator_class(self):
        for kind in ("Application", "HelmRelease"):
            is_git = kind == "Application"
            spec = (
                {"syncPolicy": {"automated": {"prune": True, "enabled": False}}}
                if is_git
                else {"suspend": True, "values": {"class": "slow"}}
            )
            manager = {"kind": kind, "name": "bank"}
            if not is_git:
                manager["classPath"] = "values.class"
            rule = {
                "kind": "Deployment",
                "name": "app",
                "namespace": "lab",
                "uid": "app-uid",
                "manager": manager,
                "managerUid": "m",
            }
            deployment = {"metadata": {"uid": "app-uid"}, "spec": {"replicas": 1}}
            rule["shape"] = owner.workload_digest(deployment)
            obj = {
                "metadata": {
                    "uid": "m",
                    "resourceVersion": "4",
                    "annotations": {owner.HELD: "lab/r"},
                    "generation": 2,
                },
                "spec": spec,
                "status": {
                    "observedGeneration": 2,
                    "sync": {"revision": "abc", "status": "Synced"},
                    "conditions": [{"type": "Ready", "status": "True", "observedGeneration": 2}],
                    "health": {"status": "Healthy"},
                    "resources": [dict(group="apps", kind="Deployment", name="app", namespace="lab", status="Synced")],
                },
            }
            state = {
                "changes": {"data": {"old": "slow", "new": "fast"}},
                "paused": True,
                "pausedHash": owner.digest(spec),
                "original": None,
            }
            if is_git:
                state["commit"] = "abc"

            def merge(original, patch):
                for k, v in patch.items():
                    if isinstance(v, dict):
                        merge(original[k], v)
                    elif v is None:
                        original.pop(k, None)
                    else:
                        original[k] = v

            def apply(path, body, obj=obj):
                self.assertEqual(body["metadata"]["resourceVersion"], "4")
                merge(obj, body)
                return obj

            eng = SimpleNamespace(
                plan={"ownership": rule, "runId": "r"},
                namespace="lab",
                journal={"ownership": state},
                api=SimpleNamespace(get=lambda _, obj=obj: obj, patch=apply),
                assert_writer=lambda: None,
                save_journal=lambda x: x,
                workload=lambda *_, deployment=deployment: deployment,
            )
            owner.resume(eng)
            self.assertTrue(state["resumed"])
            self.assertNotIn(owner.HELD, obj["metadata"]["annotations"])
            self.assertEqual(
                obj["spec"],
                {"syncPolicy": {"automated": {"prune": True}}}
                if is_git
                else {"values": {"class": "fast"}},
            )
            owner.resume(eng)


class ManagedRecoveryTests(unittest.TestCase):
    def test_explicit_cancel_is_limited_to_prebinding_failures(self):
        member = dict(
            sourceUid="a",
            sourcePvUid="ap",
            destinationUid="b",
            destinationPvUid="bp",
            sourceClaim="s",
            destinationClaim="d",
            step="copied",
            written=True,
            total=8,
            done=8,
        )
        j = dict(
            namespace="lab",
            runId="r",
            phase="copy-blocked",
            destinationWritten=True,
            ownership=dict(paused=True),
            members={"s": member, "other": dict(member, step="copying", written=False)},
        )
        self.assertTrue(group_status(j)["canCancel"])
        for k, v in (
            ("step", "source-released"),
            ("intent", "delete-source"),
            ("destinationUid", ""),
            ("rebuiltUid", "x"),
        ):
            changed = deepcopy(j)
            changed["members"]["s"][k] = v
            self.assertFalse(group_status(changed).get("canCancel"))
        for k, v in (
            ("phase", "complete"),
            ("phase", "swapping"),
            ("ownership", {"paused": True, "commit": "x"}),
        ):
            self.assertFalse(group_status(dict(j, **{k: v})).get("canCancel"))
        self.assertTrue(group_status(dict(j, phase="aborting"))["canCancel"])
        j["ownership"]["resumed"] = True
        j["phase"] = "aborted"
        self.assertEqual(group_status(j)["status"], "Cancelled")

    def test_deleted_helper_requires_uid_token_exit_and_writer(self):
        member = {"sourceClaim": "s", "helperToken": "ours", "helperUid": "abc"}
        eng = SimpleNamespace(
            namespace="lab", plan={"runId": "r"}, journal={"members": {"s": member}}
        )
        pod = {
            "metadata": {
                "uid": "abc",
                "annotations": {"k8ator.example/helper-token": "ours"},
                "resourceVersion": "12",
            },
            "status": {"phase": "Succeeded"},
        }
        events = []
        eng.pod = lambda _: pod
        eng.assert_writer = lambda: events.append("writer")
        eng.api = SimpleNamespace(
            delete=lambda p, opts: events.append(opts["preconditions"])
        )
        for uid, token, phase in (
            ("other", "ours", "Failed"),
            ("abc", "x", "Failed"),
            ("abc", "ours", "Pending"),
        ):
            pod["metadata"]["uid"] = uid
            pod["metadata"]["annotations"]["k8ator.example/helper-token"] = token
            pod["status"]["phase"] = phase
            with self.assertRaises(CutoverError):
                gc.GroupEngine._discard_exited_helpers(eng)
        self.assertFalse(events)
        pod["status"]["phase"] = "Failed"
        gc.GroupEngine._discard_exited_helpers(eng)
        self.assertEqual(events, ["writer", {"uid": "abc", "resourceVersion": "12"}])

    def test_stale_git_field_cannot_reauthorize_external_changes(self):
        import json
        from k8ator.cutover_api import _check_ownership_policy, CutoverAdmissionError
        policy = {"namespace": "lab", "kind": "Deployment", "name": "app"}
        with patch.dict("os.environ", K8ATOR_WORKLOAD_POLICIES=json.dumps([policy])):
            _check_ownership_policy({"ownership": policy})
            for value in (None, False, {"enabled": True}):
                with self.assertRaises(CutoverAdmissionError):
                    _check_ownership_policy({"ownership": dict(policy, git=value)})

    def test_only_scoped_file_workers_receive_metadata_access(self):
        from k8ator.fidelity import file_owner_enabled, file_access
        from k8ator.cutover_api import _check_ownership_policy, CutoverAdmissionError

        plan = dict(
            namespace="lab",
            runId="r",
            image="image",
            stateClaim="private-state",
            quiesce="manual",
            fidelity="posix",
            members=[
                dict(sourceClaim="s", destinationClaim="d", targetStorageClass="next")
            ],
        )
        standard = gc.normalize_plan(plan)
        p = gc.normalize_plan(dict(plan, fileOwners=True))
        with patch.dict("os.environ", K8ATOR_FILE_OWNER_NAMESPACES="other,lab2"):
            self.assertFalse(file_owner_enabled("lab"))
            with self.assertRaises(CutoverAdmissionError):
                _check_ownership_policy(p)
        with patch.dict("os.environ", K8ATOR_FILE_OWNER_NAMESPACES="other,lab"):
            _check_ownership_policy(p)
        default = gc.helper_pod("lab", "r", standard["members"][0], standard, "token")
        special = gc.helper_pod("lab", "r", p["members"][0], p, "token")
        spec = special["spec"]
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertFalse(
            default["spec"]["containers"][0]["securityContext"]["capabilities"].get(
                "add"
            )
        )
        self.assertEqual(
            spec["containers"][0]["securityContext"], file_access(writing=True)
        )
        self.assertIn("--file-owners", spec["initContainers"][0]["command"])
        self.assertEqual(
            file_access(writing=False)["capabilities"]["add"], ["DAC_OVERRIDE"]
        )
        self.assertFalse(gc.helper_trust_reasons(special, special))
        self.assertTrue(gc.helper_trust_reasons(special, default))
        changed = deepcopy(special)
        changed["spec"]["containers"][0]["securityContext"]["capabilities"][
            "add"
        ].append("SYS_ADMIN")
        self.assertTrue(gc.helper_trust_reasons(changed, special))
        with self.assertRaises(CutoverError):
            gc.normalize_plan(dict(plan, fileOwners="true"))

    def test_verifier_retention_only_changes_for_matched_job(self):
        from k8ator.fresh_read import release_verified_job

        changes = []
        job = {
            "metadata": {
                "uid": "own",
                "resourceVersion": "42",
                "namespace": "lab",
                "name": "k8ator-fr-example",
                "labels": {"k8ator.example/fresh-read": "test"},
            }
        }

        def kube(method, path, body, token):
            changes.append((method, path, body))
            return job

        def update(ok, uid):
            return release_verified_job(
                kube, "token", "lab", "test", job, {"matched": ok, "jobUid": uid}
            )

        self.assertFalse(update(False, "own"))
        self.assertFalse(update(True, "other"))
        self.assertTrue(update(True, "own"))
        self.assertEqual(
            changes,
            [
                (
                    "PATCH",
                    "/apis/batch/v1/namespaces/lab/jobs/k8ator-fr-example",
                    {
                        "metadata": {"uid": "own", "resourceVersion": "42"},
                        "spec": {"ttlSecondsAfterFinished": 1},
                    },
                )
            ],
        )


    def test_new_root_setup_does_not_adopt_existing_security(self):
        src = (2100, 0, 0o750, {"user.work": b"v"})
        for target in [
            (1, 2, 0o755, {}),
            (0, 0, 0o755, {"user.work": b"other"}),
            (0, 0, 0o755, {"system.posix_acl_access": b"foreign"}),
        ]:
            with (
                patch.object(gc, "capture", side_effect=[src, target]),
                patch.object(gc, "apply_security") as write,
            ):
                with self.assertRaises(ValueError):
                    gc._apply_target_root(1, 2, "posix")
                write.assert_not_called()
        with (
            patch.object(gc, "capture", side_effect=[src, (0, 0, 0o755, {}), src]),
            patch.object(gc, "apply_security") as write,
            patch("os.fsync"),
        ):
            gc._apply_target_root(1, 2, "posix")
            write.assert_called_once_with(2, "posix", src)
