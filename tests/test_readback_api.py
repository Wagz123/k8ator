import json
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from k8ator import __main__ as web
from k8ator.schedule import ScheduleError
from test_fresh_read import journal
from k8ator.fresh_read import issue_fresh_verifier


class ReadbackAPITests(unittest.TestCase):
    def setUp(self):
        self.journal = issue_fresh_verifier(journal(), job_uid='reader-job', pod_uid='reader-pod')
        self.failure = ''
        self.phase = 'Succeeded'
        self.containers = []
        self.writes = []
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.dict(web.os.environ, {'K8ATOR_CUTOVER_IMAGE': 'test', 'K8ATOR_RECONCILE': '0'}))
        self.stack.enter_context(patch.object(web, 'Cluster'))
        self.stack.enter_context(patch.object(web, 'namespaces', return_value=['lab']))
        self.stack.enter_context(patch.object(web, 'identify', return_value='caller'))
        self.stack.enter_context(patch.object(web, '_caller_kube', side_effect=self.kube))
        handler = self.stack.enter_context(patch.object(web, 'make_handler'))
        self.stack.enter_context(patch.object(web, 'ThreadingHTTPServer'))
        web.serve(SimpleNamespace(local=False, port=0, state=Path('/unused')))
        self.schedule = handler.call_args.args[6]

    def kube(self, method, path, body, token):
        if method == 'PUT':
            self.writes.append(body)
            return body
        if path.endswith('/selfsubjectaccessreviews'):
            return {'status': {'allowed': True}}
        if self.failure and self.failure in path:
            return {'code': 403, 'message': 'forbidden'}
        if '/configmaps/' in path:
            return {'metadata': {'resourceVersion': '1'}, 'data': {'journal': json.dumps(self.journal)}}
        if '/jobs/' in path:
            return {'metadata': {'uid': 'reader-job'}}
        if '/pods?' in path:
            return {'items': [{'metadata': {'uid': 'reader-pod', 'name': 'reader', 'ownerReferences': [{'kind': 'Job', 'uid': 'reader-job', 'controller': True}]}, 'status': {'phase': self.phase, 'containerStatuses': self.containers}}]}
        if path.endswith('/log'):
            return {'mounts': {name: {'complete': True, 'metadata': 'complete', 'sha256': 'v2-' + name} for name in ('alpha', 'beta')}, 'profile': 'posix'}
        if '/persistentvolumeclaims/' in path:
            letter = 'a' if path.endswith('/alpha') else 'b'
            return {'metadata': {'uid': 'claim-' + letter}, 'spec': {'volumeName': 'pv-' + letter + '-name'}}
        if '/persistentvolumes/' in path:
            letter = 'a' if path.endswith('/pv-a-name') else 'b'
            return {'metadata': {'uid': 'pv-' + letter}, 'spec': {'claimRef': {'uid': 'claim-' + letter}}}
        raise AssertionError((method, path))

    def collect(self):
        return self.schedule('/api/group-readback', {'namespace': 'lab', 'runId': 'group-1', 'collect': True, 'jobName': 'reader'}, 'Bearer ' + 'x' * 25, None)

    def test_denied_reads_are_errors_not_pending(self):
        for denied in ('/jobs/', '/pods?', '/log', '/persistentvolumeclaims/', '/persistentvolumes/'):
            with self.subTest(denied=denied):
                self.failure = denied
                with self.assertRaises(ScheduleError) as error:
                    self.collect()
                self.assertEqual(error.exception.status, 403)
                self.assertIn(denied, str(error.exception))
                self.assertEqual(self.writes, [])

    def test_running_is_pending_without_journal_write(self):
        self.phase = 'Running'
        status, body = self.collect()
        self.assertEqual(status, 200)
        self.assertTrue(body['pending'])
        self.assertEqual(self.writes, [])

    def test_completed_pod_message_needs_no_log_access(self):
        report = self.kube('GET', '/log', None, 'dummy')
        self.containers = [{'name': 'read', 'state': {'terminated': {'message': json.dumps(report)}}}]
        self.failure = '/log'
        self.assertTrue(self.collect()[1]['matched'])

    def test_failed_is_not_pending(self):
        self.phase = 'Failed'
        with self.assertRaises(ScheduleError) as error:
            self.collect()
        self.assertEqual(error.exception.status, 409)
        self.assertEqual(self.writes, [])

    def test_success_persists_matched_receipt(self):
        status, body = self.collect()
        self.assertEqual(status, 200)
        self.assertTrue(body['collected'])
        self.assertTrue(body['matched'])
        self.assertEqual(len(self.writes), 1)

    def test_legacy_digest_is_not_promoted_to_verified(self):
        for member in self.journal['members'].values():
            member.pop('digestFormat')
        status, body = self.collect()
        self.assertEqual(status, 200)
        self.assertTrue(body['collected'])
        self.assertFalse(body['matched'])

    def test_concurrent_issue_never_adopts_a_reader_by_name(self):
        self.journal = journal()
        def conflict(method, path, body, token):
            if method == "POST" and path.endswith("/jobs"):
                return {"code": 409, "message": "already exists"}
            return self.kube(method, path, body, token)
        with patch.object(web, "_caller_kube", side_effect=conflict), self.assertRaisesRegex(ScheduleError, "Refresh Run history") as error:
            self.schedule("/api/group-readback", {"namespace": "lab", "runId": "group-1"}, "Bearer " + "x" * 25, None)
        self.assertEqual(error.exception.status, 409)
        self.assertEqual(self.writes, [])

    def test_incomplete_group_is_refused_before_creating_a_job(self):
        self.journal['phase'] = 'warm'
        with self.assertRaisesRegex(ScheduleError, 'handoff'):
            self.schedule('/api/group-readback', {'namespace': 'lab', 'runId': 'group-1'}, 'Bearer ' + 'x' * 25, None)

    def test_conflicting_recollection_cannot_return_an_earlier_match(self):
        self.collect()
        self.journal = json.loads(self.writes[-1]['data']['journal'])
        receipt = self.journal['freshClient']
        self.assertEqual(receipt['digest'], receipt['expectedDigest'])
        report = self.kube('GET', '/log', None, 'dummy')
        report['mounts']['alpha']['sha256'] = 'changed'
        self.containers = [{'name': 'read', 'state': {'terminated': {'message': json.dumps(report)}}}]
        with self.assertRaises(ScheduleError) as error:
            self.collect()
        self.assertEqual(error.exception.status, 409)

    def test_group_status_uses_the_caller_for_a_named_journal(self):
        status, group, _ = web.get_route('/api/group-status', local=False, state=None, current=None,
                                          api=object(), query='namespace=lab&runId=group-1', authorization='Bearer caller')
        self.assertEqual((status, group['runId']), (200, 'group-1'))
        status, _, _ = web.get_route('/api/group-status', local=False, state=None, current=None,
                                     api=object(), scope=['inventory'], query='namespace=lab&runId=group-1')
        self.assertEqual(status, 403)

    def test_private_status_needs_caller_and_sanitizes_the_named_executor_journal(self):
        route=lambda auth: web.get_route('/api/group-status',local=False,state=None,current=None,api=object(),
            scope=['ops','lab'],query='namespace=lab&runId=group-1&executorNamespace=ops',authorization=auth)
        self.assertEqual(route('')[0],403)
        self.journal.update(fidelity='block',namespace='lab',runId='group-1',phase='complete',reopenAuthorized=True,
                            destinationWritten=True,frozenReadback={'protected':'secret'},postBindReadback={'source':{}},
                            members={'app':{'sourceClaim':'app'}},restartAudit={'ok':True,'pv':'target'})
        with patch.object(web,'_caller_kube',return_value={'data':{'journal':json.dumps(self.journal)}}) as call:
            status, result, _=route('Bearer caller')
        self.assertEqual(status,200)
        args=call.call_args.args
        self.assertTrue(args[1].startswith('/api/v1/namespaces/ops/configmaps/k8ator-gjr-'))
        self.assertEqual((args[0],args[3]),('GET','caller'))
        self.assertEqual((result['kind'],result['targetPv'],result['released']),('PrivateHandoffStatus','target',True))
        self.assertNotIn('secret',json.dumps(result))
