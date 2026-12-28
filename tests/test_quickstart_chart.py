"""Offline chart regression tests, run with Python's unittest and the Helm CLI.

Set HELM to a specific Helm executable to exercise another supported version.
Helm renders only local files. Upgrade tests substitute the *response* of
lookup in a temporary chart, never an override in the shipped values.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


CHART = Path(__file__).resolve().parents[1] / "deploy" / "helm" / "k8ator"
HELM = shutil.which(os.environ.get("HELM", "helm"))
CONTROLLER = "k8ator-system"

# Use Helm's own YAML parser to read the manifests. Keep the Python suite
# dependency-free and make no Kubernetes discovery or authentication requests.
PROBE = r"""
{{- $objects := list -}}
{{- range $name := list "controller" "rbac" "logins" "handoffs" "device-owner" "smb-coordinator" -}}
  {{- $source := include (printf "%s/%s.yaml" $.Template.BasePath $name) $ | replace "\r\n" "\n" -}}
  {{- range $part := splitList "\n---\n" $source -}}
    {{- if trim $part -}}
      {{- $objects = append $objects (fromYaml $part) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- $data := dict "objects" (mustToJson $objects) "notes" (include "probe.notes" .) -}}
{{ dict "apiVersion" "v1" "kind" "ConfigMap" "metadata" (dict "name" "probe") "data" $data | mustToJson }}
"""


def rules_for(obj):
    """Expand shorthand rules into comparable group/resource/verb triples."""
    return {(g, r, v) for rule in obj["rules"] for g in rule["apiGroups"]
            for r in rule["resources"] for v in rule["verbs"]}


def select(objects, kind):
    return [obj for obj in objects if obj["kind"] == kind]


def one(objects, kind):
    (result,) = select(objects, kind)
    return result


def environment(objects):
    (container,) = one(objects, "Deployment")["spec"]["template"]["spec"]["containers"]
    return {row["name"]: row["value"] for row in container["env"]}


@unittest.skipUnless(HELM, "Install the Helm CLI to run the chart regression tests")
class QuickstartChartTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.chart = Path(temp.name) / "k8ator"
        shutil.copytree(CHART, self.chart)
        self.scope = self.chart / "templates" / "_scope.tpl"
        notes = (self.chart / "templates" / "NOTES.txt").read_text(encoding="utf-8")
        probe = '{{- define "probe.notes" -}}\n' + notes + '\n{{- end -}}\n' + PROBE
        (self.chart / "templates" / "probe.yaml").write_text(probe, encoding="utf-8")

    def render(self, *values, upgrade=False, reject=None, namespace=CONTROLLER):
        command = [HELM, "template", "demo", str(self.chart), "-n", namespace,
                   "--show-only", "templates/probe.yaml"]
        if upgrade:
            command.append("--is-upgrade")
        for value in values:
            command += ["--set", value]
        run = subprocess.run(command, env={**os.environ, "KUBECONFIG": os.devnull},
                             text=True, capture_output=True, timeout=30)
        if reject is not None:
            self.assertNotEqual(run.returncode, 0)
            self.assertIn(reject, run.stdout + run.stderr)
            return
        self.assertEqual(run.returncode, 0, run.stderr)
        data = json.loads(next(line for line in run.stdout.splitlines() if line.startswith("{")))["data"]
        self.notes = data["notes"]
        objects = json.loads(data["objects"])
        for obj in objects:
            self.assertIn("kind", obj, obj)
        return objects

    def prior_controller(self, mode, revision=2):
        """Feed the upgrade guard an old Deployment just as Helm lookup would."""
        old_env = [{"name": "K8ATOR_NAMESPACES", "value": "shop" if mode == "scoped" else ""}]
        if mode in ("quickstart", "inventory"):
            old_env.append({"name": "K8ATOR_DISCOVERY", "value": mode})
        containers = [{"name": "controller", "env": old_env}]
        existing = {"spec": {"template": {"spec": {"containers": containers}}}} if mode else {}
        original = (CHART / "templates" / "_scope.tpl").read_text(encoding="utf-8")
        lookup = 'lookup "apps/v1" "Deployment" $ns "k8ator-controller"'
        self.assertIn(lookup, original)
        fixture = original.replace(lookup, "mustFromJson " + json.dumps(json.dumps(existing)))
        fixture = fixture.replace('lookup "v1" "Namespace" "" "default"', 'dict "kind" "Namespace"')
        # helm template always gives revision 1, even with --is-upgrade.
        fixture = fixture.replace(".Release.Revision", str(revision))
        self.scope.write_text(fixture, encoding="utf-8")

    def test_quickstart_matches_combined_scoped_rules_without_namespace_snapshot(self):
        scoped = self.render("watchNamespaces[0]=shop")
        explicit = rules_for(one(scoped, "Role")) | rules_for(one(scoped, "ClusterRole"))
        default = self.render()
        self.assertEqual({o["kind"] for o in default},
                         {"ClusterRole", "ClusterRoleBinding", "ServiceAccount", "Deployment"})
        role = one(default, "ClusterRole")
        self.assertEqual(rules_for(role), explicit | {("", "namespaces", "list"), ("", "persistentvolumes", "list")})
        self.assertFalse(any("resourceNames" in r for r in role["rules"]))
        self.assertNotIn("*", json.dumps(role["rules"]))
        binding = one(default, "ClusterRoleBinding")
        self.assertEqual(binding["roleRef"]["name"], role["metadata"]["name"])
        self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": "k8ator-controller",
                                               "namespace": CONTROLLER}])
        self.assertNotIn("cluster-admin", json.dumps(default))
        env = environment(default)
        self.assertEqual(env["K8ATOR_CONTROLLER"], "scoped")
        self.assertEqual(env["K8ATOR_DISCOVERY"], "quickstart")
        self.assertEqual(env["K8ATOR_RECONCILE"], "1")
        self.assertEqual(env["K8ATOR_NAMESPACES"], "")
        self.assertEqual(env["K8ATOR_SCHEDULE_NAMESPACE"], "")
        self.assertNotIn("K8ATOR_NAMESPACE_UIDS", env)
        self.assertEqual(env["K8ATOR_HANDOFF_QUEUE"], "disabled")
        self.assertEqual(env["K8ATOR_WORKLOAD_POLICIES"], "[]")
        self.assertEqual(env["K8ATOR_CLONE_DRIVERS"], "")
        self.assertIn("current and future", self.notes)
        self.assertIn("protected", self.notes)
        self.assertIn("--address 127.0.0.1", self.notes)
        self.assertIn("http://127.0.0.1:18082/", self.notes)

    def test_inventory_grants_only_read_access(self):
        result = self.render("quickstart=false")
        self.assertEqual(rules_for(one(result, "ClusterRole")), {
            ("", "persistentvolumeclaims", "list"), ("", "namespaces", "list"),
            ("storage.k8s.io", "storageclasses", "get"), ("storage.k8s.io", "storageclasses", "list"),
        })
        self.assertEqual(select(result, "Role"), [])
        self.assertEqual(select(result, "RoleBinding"), [])
        env = environment(result)
        self.assertEqual(env["K8ATOR_DISCOVERY"], "inventory")
        self.assertEqual(env["K8ATOR_NAMESPACES"], "")
        self.assertEqual(env["K8ATOR_SCHEDULE_NAMESPACE"], "")
        self.assertNotIn("K8ATOR_RECONCILE", env)
        self.assertIn("Read-only inventory", self.notes)

    def test_optional_login_does_not_enable_inventory_writes(self):
        result = self.render("quickstart=false", "operators[0].kind=User",
                             "operators[0].name=staff", "consoleUsers[0]=staff")
        self.assertEqual({t for t in rules_for(one(result, "ClusterRole")) if t[-1] not in {"get", "list"}},
                         {("authentication.k8s.io", "tokenreviews", "create")})
        self.assertEqual({x["metadata"]["name"] for x in select(result, "Role")},
                         {"k8ator-login-staff", "k8ator-console"})
        self.assertIn("short-lived console token", self.notes)

    def test_nonempty_explicit_watch_list_wins(self):
        for option in ("quickstart=true", "quickstart=false"):
            result = self.render(option, "watchNamespaces[0]=staff", "watchNamespaces[1]=shop")
            for kind in ("Role", "RoleBinding"):
                self.assertEqual([x["metadata"]["namespace"] for x in select(result, kind)], ["staff", "shop"])
            role = one(result, "ClusterRole")
            self.assertNotIn(("", "persistentvolumeclaims", "list"), rules_for(role))
            self.assertNotIn(("", "namespaces", "list"), rules_for(role))
            self.assertEqual(next(r["resourceNames"] for r in role["rules"] if "namespaces" in r["resources"]),
                             ["staff", "shop", "kube-system"])
            env = environment(result)
            self.assertNotIn("K8ATOR_DISCOVERY", env)
            self.assertEqual(env["K8ATOR_NAMESPACES"], "staff,shop")
            self.assertEqual(env["K8ATOR_SCHEDULE_NAMESPACE"], "staff,shop")
            self.assertEqual(env["K8ATOR_RECONCILE"], "1")
            self.assertIn("staff, shop", self.notes)

    def test_no_implicit_scope_change_during_upgrade(self):
        for mode in ("scoped", "inventory", None):
            with self.subTest(prior=mode):
                self.prior_controller(mode)
                self.render(upgrade=True, reject="confirmScopeChangeForRevision=2")
        # Upgrade an existing 0.2.0 installation, keeping its original list.
        self.prior_controller("scoped")
        explicit = self.render("watchNamespaces[0]=shop", upgrade=True)
        self.assertNotIn("K8ATOR_DISCOVERY", environment(explicit))
        self.assertEqual(environment(explicit)["K8ATOR_NAMESPACES"], "shop")
        approved = self.render("confirmScopeChangeForRevision=2", upgrade=True)
        self.assertEqual(environment(approved)["K8ATOR_DISCOVERY"], "quickstart")
        self.prior_controller("scoped", revision=3)
        self.render("confirmScopeChangeForRevision=2", upgrade=True, reject="confirmScopeChangeForRevision=3")

    def test_unchanged_upgrades_and_inventory_transition(self):
        self.prior_controller("quickstart")
        self.render(upgrade=True)
        self.render("quickstart=false", upgrade=True, reject="confirmScopeChangeForRevision=2")
        self.prior_controller("inventory")
        self.render("quickstart=false", upgrade=True)

    def test_live_install_requires_dedicated_controller_namespace(self):
        self.prior_controller(None)
        for ns in ("default", "kube-system", "openshift-config", "cattle-system"):
            self.render(namespace=ns, reject="dedicated namespace")

    def test_optional_privileges_require_explicit_scope(self):
        for setting in ("privateHandoffs=true", "workloadPolicies[0].kind=Deployment",
                        "fileOwnerNamespaces[0]=shop", "verifySELinuxLabels=true",
                        "probeWorkerServiceAccount=probe", "rawDeviceOwnerNamespaces[0]=shop",
                        "cloneDrivers[0]=driver.test", "parallelDrivers[0]=driver.test",
                        "sharedFilesystems[0]=custom", "bulkVolumeInventory=true"):
            with self.subTest(setting=setting):
                self.render(setting, reject="watchNamespaces")
        self.render("watchNamespaces[0]=shop", "fileOwnerNamespaces[0]=shop",
                    "fileWorkerServiceAccount=file-worker", "probeWorkerServiceAccount=probe",
                    "verifySELinuxLabels=true", "privateHandoffs=true", "bulkVolumeInventory=true")

    def test_existing_safety_checks(self):
        self.render("lab.clusterAdmin=true", reject="Only scoped controller permissions")
        self.render("watchNamespaces[0]=default", reject="dedicated existing workload namespace")
        self.render("watchNamespaces[0]=k8ator-system", reject="dedicated existing workload namespace")
        self.render("watchNamespaces[0]=shop", "watchNamespaces[1]=shop", reject="Duplicate watch namespace")
        self.render("operators[0].kind=Group", "operators[0].name=system:authenticated", reject="explicit named")
        self.render("quickstart=false", "privateHandoffs=true", reject="watchNamespaces")


if __name__ == "__main__":
    unittest.main()
