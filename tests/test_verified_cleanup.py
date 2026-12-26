"""Race a final Pod status update with cleanup of a durably verified helper."""
import unittest
from unittest.mock import Mock

from k8ator import block_cutover as bc, journal_codec
from test_swap_replay import world


def completed(version, uid="pod", phase="Succeeded"):
    return dict(metadata=dict(uid=uid, resourceVersion=version), status=dict(phase=phase))


def rejected(code=409):
    return bc.ApiStatusError("DELETE", "/pods/helper", code, "conflict")


class HelperCleanup(unittest.TestCase):
    def setUp(self):
        _, self.engine, _ = world("copied")
        self.member = self.engine.journal["members"]["data"]
        self.member.update(helperUid="pod", digest="verified")
        self.engine.generation = self.engine.journal["generation"]
        self.engine.api = Mock()
        self.current = dict(data={"journal":journal_codec.encode(self.engine.journal)})
        self.engine.read_config = Mock(return_value=self.current)
        self.delete = self.engine.api.delete
        self.delete.side_effect = [rejected(), None]

    def cleanup(self, *pods):
        self.engine.api.get.side_effect = list(pods)
        self.engine.remove_verified_helper(self.member)

    def test_same_verified_uid_and_new_status_version(self):
        self.cleanup(completed("7"),completed("9"))
        self.assertEqual([call.args[1]["preconditions"] for call in self.delete.call_args_list],
                         [dict(uid="pod",resourceVersion=v) for v in ("7","9")])
        self.engine.read_config.assert_called_once()

    def test_replacement_running_missing_version_or_stale_version(self):
        for next_pod in (completed("8","other"),completed("8",phase="Running"),completed(None),completed("7")):
            self.delete.reset_mock()
            self.delete.side_effect = [rejected(), None]
            with self.assertRaises(bc.CutoverError):
                self.cleanup(completed("7"),next_pod)
            self.delete.assert_called_once()

    def test_recheck_journal_on_takeover_before_repeating_delete(self):
        self.engine.writer_uid = "replacement"
        self.engine.read_config.return_value = dict(data={"journal":journal_codec.encode(
            dict(self.engine.journal, writerPodUid="another-writer"))})
        with self.assertRaisesRegex(bc.CutoverError,"journal changed"):
            self.cleanup(completed("1"),completed("2"))
        self.delete.assert_called_once()

    def test_disappearance_after_conflict_finishes_without_another_delete(self):
        self.cleanup(completed("1"),bc.ApiStatusError("GET","/pods/helper",404,"gone"))
        self.delete.assert_called_once()

    def test_read_denial_and_unknown_mutation_outcomes_propagate(self):
        with self.assertRaises(bc.ApiStatusError):
            self.cleanup(completed("1"),bc.ApiStatusError("GET","/pods/helper",403,"not found"))
        for error in (rejected(403),rejected(503),TimeoutError()):
            self.delete.reset_mock()
            self.delete.side_effect = error
            with self.assertRaises(type(error)):
                self.cleanup(completed("1"))
            self.delete.assert_called_once()

    def test_repeated_conflicts_are_bounded(self):
        self.delete.side_effect = rejected()
        with self.assertRaises(bc.ApiStatusError):
            self.cleanup(completed("4"),completed("5"),completed("6"))
        self.assertEqual(self.delete.call_count,3)
