"""A second setup container is unnecessary only for a verified existing seed."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from k8ator import group_cutover as group
from test_large_cutover import plan


class PreparedState(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.owner = self.root / "owned"
        self.member = self.owner / "ledger"
        self.owner.mkdir(mode=0o700)
        self.member.mkdir(mode=0o700)
        self.lock = self.root / ".k8ator-state-init.lock"
        self.lock.touch(mode=0o600)
        self.lease = self.member / "lease"
        self.lease.touch(mode=0o600)

    def check(self):
        return group._prepared_lease(self.root, "ledger")

    def test_lease_held_or_removed_even_on_retry(self):
        checked = self.check()
        with group.StageLease(self.member, existing=checked):
            with self.assertRaisesRegex(ValueError, "held"):
                with group.StageLease(self.member, existing=checked):
                    self.fail("double lock")
        self.lease.unlink()
        for retry in (True, False):
            with self.assertRaises(FileNotFoundError):
                with group.StageLease(self.member, recovery=retry, existing=checked):
                    self.fail("lease recreated")
            self.assertFalse(self.lease.exists())

    def test_missing_and_symlinked_components_cannot_be_created_or_followed(self):
        for path in (self.lock, self.lease, self.member, self.owner, self.root):
            with self.subTest(component=path.name):
                moved = path.with_name(path.name + ".original")
                path.rename(moved)
                try:
                    with self.assertRaises(FileNotFoundError):
                        self.check()
                    self.assertFalse(path.exists())
                    path.symlink_to(moved)
                    with self.assertRaises((OSError, ValueError)):
                        self.check()
                finally:
                    if path.is_symlink():
                        path.unlink()
                    moved.rename(path)

    def test_wrong_owner_permissions_hardlinks_and_invalid_names(self):
        with patch.object(group.os, "geteuid", return_value=os.geteuid()+1):
            with self.assertRaises(ValueError):
                self.check()
        for path in (self.owner, self.member, self.lease):
            prior = path.stat().st_mode
            path.chmod(0o777)
            with self.assertRaises(ValueError):
                self.check()
            path.chmod(prior)
        link = self.root / "alias"
        for p in (self.lock, self.lease):
            link.hardlink_to(p)
            with self.assertRaises(ValueError):
                self.check()
            link.unlink()
        for name in (".", "..", "", "a/b"):
            with self.assertRaises(ValueError):
                group._prepared_lease(self.root, name)

    def test_identity_rechecked_after_lock_before_any_destination_change(self):
        for path in (self.owner, self.member, self.lease, self.lock):
            with self.subTest(component=path.name), TemporaryDirectory(dir=self.root) as scratch:
                proof = self.check()
                old = Path(scratch) / "old"
                path.rename(old)
                if old.is_dir():
                    path.mkdir(mode=0o700)
                    for child in old.iterdir():
                        child.rename(path / child.name)
                else:
                    path.touch(mode=0o600)
                try:
                    args = Mock(recover_files=False, prepared_lease=proof)
                    with patch.object(group, "_final_owned_locked") as write:
                        with self.assertRaisesRegex(ValueError, "changed"):
                            group.final_owned_result(self.root/"src", self.root/"dst", "posix", {}, args, self.member)
                        write.assert_not_called()
                finally:
                    if path.is_dir():
                        for child in path.iterdir():
                            child.rename(old / child.name)
                        path.rmdir()
                    else:
                        path.unlink()
                    old.rename(path)


class StateAdmission(unittest.TestCase):
    def test_explicit_final_worker_only_and_separate_scratch(self):
        cfg = plan(1, image="test", stateClaim="state", warm=True)
        m = dict(cfg["members"][0], preparedStateUid="private", copyPass="final-quiesced")
        def render(member=m, startup=True, **values):
            return group.helper_pod("shop", "r1", member, dict(cfg, **values), "token", startup_recovery=startup)
        pod = render()
        spec = pod["spec"]
        self.assertNotIn("initContainers", spec)
        self.assertIn("--require-prepared-state", spec["containers"][0]["command"])
        self.assertFalse(group.helper_trust_reasons(pod, pod))
        self.assertIn(dict(name="TMPDIR", value="/tmp"), spec["containers"][0]["env"])
        for ordinary in (render(warm=False), render(fileOwners=True), render(startup=False),
                         render(dict(m, preparedStateUid=None)), render(dict(m, copyPass="initial")),
                         render(dict(m, copyPass="warm"))):
            self.assertEqual(ordinary["spec"]["initContainers"][0]["name"], "state-access")
            self.assertNotIn("--require-prepared-state", ordinary["spec"]["containers"][0]["command"])

    def test_eligibility_is_minted_once_from_the_verified_seed(self):
        for permit, previous in [("pod", "initial"), ("pod", "warm"), ("other", "initial"),
                                  ("pod", "final-quiesced")]:
            worker = group.GroupEngine(Mock(), plan(1, stateClaim="state"), "writer")
            worker.plan["warm"] = True
            row = dict(step="copied", helperUid="pod", writePermit=permit, sourceClaim="source-0",
                       volumeMode="Filesystem", digest="verified", copyPass=previous)
            worker.journal = dict(members={"source-0": row}, stateClaimIdentity=dict(
                name="state", token="sealed", uid="seed"), filesystemStartupRecovery=True)
            worker.generation = 1
            worker.pod = Mock(return_value=None)
            worker.save_journal = lambda journal: journal
            worker.start_stage_pass("final-quiesced", 0)
            expected = "seed" if permit == "pod" and previous in ("initial", "warm") else None
            self.assertEqual(row.get("preparedStateUid"), expected)
            self.assertNotIn("writePermit", row)
            worker.start_stage_pass("final-quiesced", 0)
            self.assertEqual(row.get("preparedStateUid"), expected)

    def test_pinned_state_checked_again_on_replay(self):
        runner = group.GroupEngine(Mock(), plan(1, stateClaim="state"), "writer")
        identity = dict(uid="s1", name="state", token="sealed")
        runner.journal = {"stateClaimIdentity": identity}
        row = dict(preparedStateUid="s1")
        meta = dict(name="state", namespace="shop", uid="s1", annotations={"k8ator.example/state-token":"sealed"})
        claim = dict(metadata=meta, status=dict(phase="Bound"), spec=dict(volumeName="p"))
        runner.api.get.return_value = claim
        runner._confirm_prepared_state(row)
        for change in (dict(uid="new"), dict(deletionTimestamp="now"), dict(annotations={}),
                       dict(namespace="other"), dict(name="other")):
            runner.api.get.return_value = dict(claim, metadata=dict(meta, **change))
            with self.assertRaises(group.CutoverError):
                runner.live_binding(row)
        runner.api.get.return_value = claim
        with self.assertRaises(group.CutoverError):
            runner.live_binding(dict(row, preparedStateUid="old"))
        runner.api.create.assert_not_called()
        runner.api.patch.assert_not_called()
