import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from k8ator import smb_auto as auto, smb_verify as verifier
from k8ator import handoff_queue
from k8ator.smb_binding import CONTRACT


def claim(name, group=""):
    return dict(metadata=dict(name=name, uid=name+"-uid",
                              annotations={"k8ator.example/group-cutover": "opt-in",
                                           "k8ator.example/smb-pair": group}))


def deployment(name):
    return dict(metadata=dict(name="app", uid="app-uid"),
                spec=dict(replicas=1, template=dict(spec=dict(volumes=[
                    dict(persistentVolumeClaim=dict(claimName=name))]))))


class Discovery(unittest.TestCase):
    def setUp(self):
        check = patch("k8ator.block_cutover.in_cluster_execution", return_value=True)
        check.start()
        self.addCleanup(check.stop)
        self.a, self.b = claim("a"), claim("b")
        self.apps = [deployment("a")]
        self.bind = dict(namespace="billing", namespaceUid="approved", contract=CONTRACT, runId="run")
        self.site = dict(kubernetesOnly=True, namespaces=dict(billing="approved"), servers={}, exclusive=True,
                         fullEnumeration=True, sameSecurityDomain=True)
        for key in auto.SIDES:
            self.bind[key] = dict(endpoint=dict(host=key, share="documents"), claim=key, claimUid=key)
            self.site["servers"][key] = dict(shares=dict(billing=["documents"]), **{
                role: dict(username=role, password=role+"-private") for role in ("auditor", "mover", "denied")})


    def test_unique_source_in_either_order(self):
        for claims in [[self.a, self.b], [self.b, self.a]]:
            app, pair = next(auto.candidates(claims, self.apps))
            self.assertEqual(app["uid"], "app-uid")
            self.assertEqual(pair, dict(source=("a", "a-uid"), destination=("b", "b-uid")))

    def test_no_guessing(self):
        for claims, apps in [
            ([self.a, self.b, claim("c")], self.apps),
            ([self.a, self.b], []),
            ([self.a, self.b], self.apps * 2),
            ([self.a, self.b], self.apps + [deployment("b")]),
            ([self.a, claim("b", "other")], self.apps),
        ]:
            self.assertEqual(list(auto.candidates(claims, apps)), [])
        self.apps[0]["spec"]["replicas"] = 0
        self.assertFalse(list(auto.candidates([self.a, self.b], self.apps)))
        self.b["metadata"]["annotations"].clear()
        self.assertFalse(list(auto.candidates([self.a, self.b], [deployment("a")])))

    def test_allowlist_is_per_namespace_and_share(self):
        auto.allowed(self.site, self.bind)
        for key in ["namespaceUid", "namespace"]:
            with self.assertRaises(ValueError):
                auto.allowed(self.site, dict(self.bind, **{key: "other"}))
        for k in ["share", "host"]:
            with self.assertRaises(ValueError):
                changed = dict(self.bind["source"]["endpoint"], **{k: "unapproved"})
                auto.allowed(self.site, dict(self.bind, source=dict(endpoint=changed)))

    def test_protected_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"policy"
            p.write_text("{}")
            p.chmod(0o644)
            with self.assertRaises(ValueError):
                auto.protected(p)
            p.chmod(0o600)
            self.assertEqual(auto.protected(p), {})
            link = Path(tmp)/"link"
            link.symlink_to(p)
            with self.assertRaises(ValueError):
                auto.protected(link)

    def test_separate_worker_and_observer(self):
        with patch.object(auto, "app_login", return_value=dict(username="application", password="app-private")):
            mover, accounts = auto.logins(self.site, self.bind)
        p = dict(executor="private", secret="observer", moverSecret="transport", smbImage="worker",
                 excludeLocalDomains=[], binding=self.bind, automatic=True, portable=True, kubernetesOnly=True, siteDigest="policy", deployment="app")
        worker, client, verify, svc, pod = auto.manifests(
            p, self.bind, {}, self.site, mover, accounts, "public", "keydata", "token")
        self.assertNotIn("mover-private", json.dumps([client, verify, svc, pod]))
        self.assertNotIn("app-private", json.dumps([worker, client, svc, pod]))
        self.assertNotIn("keydata", json.dumps([worker, client, svc, pod]))
        self.assertNotIn("auditor-private", json.dumps([worker, client, svc, pod]))
        self.assertTrue(all(obj["immutable"] for obj in [worker, client, verify]))
        self.assertFalse(pod["spec"]["automountServiceAccountToken"])
        self.assertEqual(pod["spec"]["serviceAccountName"], auto.SERVICE)
        from k8ator.smb_dashboard import copy_job
        spec = copy_job(p)[1]["spec"]["template"]["spec"]
        self.assertEqual(spec["serviceAccountName"], auto.SERVICE)
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertTrue(pod["spec"]["securityContext"]["runAsNonRoot"])
        self.assertEqual(svc["spec"]["selector"], pod["metadata"]["labels"])
        row = handoff_queue.stamp(handoff_queue.approval(p), "Ready")
        self.assertTrue(row["automatic"] and handoff_queue.visible_row(row))
        self.assertFalse(handoff_queue.visible_row(dict(row, automatic="untrusted")))

    def test_replaced_verifier_object_is_rejected(self):
        from k8ator.private_executor import Runner
        with tempfile.TemporaryDirectory() as tmp:
            p = dict(binding=self.bind, deployment="app", console="managed", executor="private", automatic=True, portable=True, kubernetesOnly=True, siteDigest="policy")
            runner = Runner(p, Path(tmp))
            runner.resources = {"Namespace//private": "original"}
            with patch("k8ator.private_executor.kubectl", return_value=dict(metadata=dict(uid="other"))):
                with self.assertRaises(ValueError):
                    auto.identity(runner)

    def test_distinct_logins(self):
        with patch.object(auto, "app_login", return_value=dict(username="MOVER")), self.assertRaises(ValueError):
            auto.logins(self.site, self.bind)
