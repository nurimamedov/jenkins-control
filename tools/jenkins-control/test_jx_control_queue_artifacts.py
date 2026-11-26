"""Read-only queue/artifact contracts through the real CLI and a fake executable."""
from unittest.mock import patch
import unittest
import copy

import test_jx_control_observation as fixture
from jx_control import protocol


def queued(number=123, job_url=fixture.URL, executable=None):
    return {'id': number, 'why': 'Waiting for an executor', 'cancelled': False,
            'task': {'name': 'lib_test', 'url': job_url}, 'executable': executable}


class QueueArtifactsTest(unittest.TestCase):
    setUp = fixture.ObservationTest.setUp
    invoke = fixture.ObservationTest.invoke
    recorded = fixture.ObservationTest.recorded

    def test_queue_filters_by_exact_job_identity(self):
        self.data['responses']['queue:'] = {'value': [queued(),
            queued(124, fixture.ORIGIN + '/job/ALPHA/job/other/job/lib_test/'),
            queued(125, 'https://foreign.invalid/job/ALPHA/job/ci-ops/job/lib_test/')]}
        code, value, text = self.invoke(['queue', fixture.JOB])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['summary']['queueCount'], 1)
        self.assertEqual(value['data']['items'][0]['queueId'], 123)
        self.assertEqual(value['data']['items'][0]['state'], 'waiting')
        self.assertNotIn('foreign.invalid', text)
        calls = self.recorded()
        self.assertEqual([row[0] for row in calls], ['--version', 'queue'])
        self.assertNotIn('--job', calls[-1], 'backend substring filters cannot establish exact job identity')
        self.assertNotIn('cancel', calls[-1])

    def test_queue_id_binds_job_receipt_and_started_build(self):
        self.data['version'] = 'jkit version 0.6.0-ext.4'
        self.data['responses']['queue:'] = {'value': queued(executable={'number': 42, 'url': fixture.URL + '42/'})}
        code, value, text = self.invoke(['queue', fixture.JOB, '--id', '123'])
        self.assertEqual(code, 0, text)
        row = value['data']['items'][0]
        self.assertEqual(row['state'], 'started')
        self.assertEqual(row['buildNumber'], 42)
        self.assertEqual(row['buildUrl'], fixture.URL + '42/')
        self.assertEqual(value['data']['summary']['selectedQueueId'], 123)
        self.assertEqual(self.recorded()[-1][1:3], ['--id', '123'])

    def test_wrong_receipt_or_started_build_fails_closed(self):
        self.data['version'] = 'jkit version 0.6.0-ext.4'
        for row in (queued(124), queued(job_url=fixture.ORIGIN + '/job/BETA/job/other/'),
                    queued(executable={'number': 42, 'url': fixture.URL + '43/'})):
            self.data['responses']['queue:'] = {'value': row}
            code, value, text = self.invoke(['queue', fixture.JOB, '--id', '123'])
            self.assertEqual(code, 6, text)
            self.assertEqual(value['error']['code'], 'backend_invalid_response')

    def test_queue_empty_cancelled_and_duplicate_states(self):
        self.data['responses']['queue:'] = {'value': []}
        code, value, text = self.invoke(['queue', fixture.JOB])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['items'], [])
        self.data['responses']['queue:'] = {'value': [dict(queued(), cancelled=True)]}
        code, value, text = self.invoke(['queue', fixture.JOB])
        self.assertEqual(value['data']['items'][0]['state'], 'cancelled')
        self.data['responses']['queue:'] = {'value': [queued(), queued()]}
        code, value, text = self.invoke(['queue', fixture.JOB])
        self.assertEqual(value['error']['code'], 'backend_invalid_response', text)

    def test_invalid_queue_selection_never_reaches_backend(self):
        for args in (['queue', fixture.JOB, '42'], ['queue', fixture.URL + '42/'],
                     ['queue', fixture.JOB, '--id', '0'], ['queue', fixture.JOB, '--id', '01']):
            code, value, text = self.invoke(args)
            self.assertEqual(code, 2, text)
        self.assertEqual(self.recorded(), [])

    def test_queue_reason_is_redacted_and_output_is_bounded(self):
        self.data['responses']['queue:'] = {'value': [
            dict(queued(123), why='password=queue-secret'), queued(124)]}
        code, value, text = self.invoke(['queue', fixture.JOB, '--limit', '1'])
        self.assertEqual(code, 0, text)
        self.assertNotIn('queue-secret', text)
        self.assertEqual(value['limits']['omittedItems'], 1)
        self.assertEqual(value['data']['summary']['queueCount'], 2)

    def test_artifacts_resolve_latest_and_return_escaped_links_without_download(self):
        self.data['responses']['artifacts:42'] = {'value': [
            {'fileName': 'report #1.xml', 'relativePath': 'test reports/report #1.xml'}]}
        code, value, text = self.invoke(['artifacts', fixture.JOB])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['target']['builds'], [42])
        self.assertEqual(value['data']['items'][0]['url'], fixture.URL + '42/artifact/test%20reports/report%20%231.xml')
        self.assertEqual(value['data']['summary']['artifactCount'], 1)
        calls = self.recorded()
        self.assertEqual([row[0] for row in calls], ['--version', 'status', 'status', 'artifacts'])
        self.assertFalse(any('--download' in row or '--stdout' in row for row in calls))

    def test_download_requires_one_exact_listed_path_and_an_explicit_build(self):
        for options in (['--download', 'x'], ['--out', 'd'], ['--download', 'x', '--out', 'd']):
            code, value, text = self.invoke(['artifacts', fixture.JOB] + options)
            self.assertEqual(code, 2, text)
        self.assertEqual(self.recorded(), [])
        self.data['responses']['artifacts:42'] = {'value': [
            {'fileName': 'same', 'relativePath': 'dir/same'}, {'fileName': 'same', 'relativePath': 'other/same'}]}
        with patch('jx_control.observation.Jkit.download_artifact', return_value=123) as download:
            code, value, text = self.invoke(['artifacts', fixture.JOB, '42', '--download', 'same', '--out', 'd'])
            self.assertEqual(value['error']['code'], 'backend_not_found', text)
            download.assert_not_called()
            code, value, text = self.invoke(['artifacts', fixture.JOB, '42', '--download', 'dir/same', '--out', 'd'])
            self.assertEqual(code, 0, text)
            self.assertEqual(value['data']['summary'], {'artifactCount': 1, 'downloadedBytes': 123})
            self.assertEqual(download.call_args[0], (value['target'], 'dir/same', 'd'))

    def test_artifact_paths_reject_traversal_and_keep_percent_literal(self):
        for path in ('../outside', '/absolute', 'dir/../outside', 'dir\\outside', 'a//b', 'a\nb'):
            self.data['responses']['artifacts:42'] = {'value': [{'fileName': 'x', 'relativePath': path}]}
            code, value, text = self.invoke(['artifacts', fixture.JOB, '42'])
            self.assertEqual(value['error']['code'], 'backend_invalid_response', text)
        self.data['responses']['artifacts:42'] = {'value': [{'fileName': '%2e%2e', 'relativePath': '%2e%2e'}]}
        code, value, text = self.invoke(['artifacts', fixture.JOB, '42'])
        self.assertEqual(code, 0, text)
        self.assertTrue(value['data']['items'][0]['url'].endswith('/artifact/%252e%252e'))

    def test_artifact_null_is_unavailable_and_wrong_build_is_rejected(self):
        self.data['responses']['artifacts:42'] = {'value': None}
        code, value, text = self.invoke(['artifacts', fixture.JOB, '42'])
        self.assertEqual(value['error']['code'], 'backend_no_data', text)
        self.data['responses']['status:42'] = {'value': fixture.build(43)}
        code, value, text = self.invoke(['artifacts', fixture.JOB, '42'])
        self.assertEqual(value['error']['code'], 'backend_invalid_response', text)

    def test_artifact_duplicate_paths_are_ambiguous(self):
        self.data['responses']['artifacts:42'] = {'value': [
            {'fileName': 'same', 'relativePath': 'same'}, {'fileName': 'same', 'relativePath': 'same'}]}
        code, value, text = self.invoke(['artifacts', fixture.JOB, '42'])
        self.assertEqual(value['error']['code'], 'backend_invalid_response', text)

    def test_artifact_identity_containing_known_build_secret_is_not_published(self):
        self.data['responses']['artifacts:42'] = {'value': [
            {'fileName': 'hidden-action-secret.zip', 'relativePath': 'reports/hidden-action-secret.zip'}]}
        code, value, text = self.invoke(['artifacts', fixture.JOB, '42'])
        self.assertEqual(code, 6, text)
        self.assertNotIn('hidden-action-secret', text)
        self.assertEqual(value['error']['code'], 'backend_invalid_response')

    def test_literal_percent_job_keeps_verified_build_url(self):
        self.data['responses']['status:42']['value']['url'] = fixture.ORIGIN + '/job/ALPHA/job/%252e%252e/42/'
        self.data['responses']['artifacts:42'] = {'value': [{'fileName': 'x', 'relativePath': 'x'}]}
        code, value, text = self.invoke(['artifacts', 'ALPHA/%252e%252e', '42'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['items'][0]['url'], fixture.ORIGIN + '/job/ALPHA/job/%252e%252e/42/artifact/x')

    def test_encoded_branch_slash_keeps_its_job_identity_in_artifact_links(self):
        self.data['responses']['status:42']['value']['url'] = fixture.ORIGIN + '/job/ALPHA/job/branch%2Fname/42/'
        self.data['responses']['artifacts:42'] = {'value': [{'fileName': 'x', 'relativePath': 'x'}]}
        code, value, text = self.invoke(['artifacts', 'ALPHA/branch%2Fname', '42'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['items'][0]['url'], fixture.ORIGIN + '/job/ALPHA/job/branch%2Fname/42/artifact/x')

    def test_receipt_reads_on_old_backend_fail_before_remote_call(self):
        code, value, text = self.invoke(['queue', fixture.JOB, '--id', '123'])
        self.assertEqual(code, 5, text)
        self.assertEqual(value['error']['code'], 'queue_backend_required')
        self.assertEqual(self.recorded(), [['--version']])

    def test_public_metadata_contract_rejects_foreign_links(self):
        self.data['responses']['artifacts:42'] = {'value': [{'fileName': 'x', 'relativePath': 'x'}]}
        code, value, text = self.invoke(['artifacts', fixture.JOB, '42'])
        self.assertEqual(code, 0, text)
        broken = copy.deepcopy(value)
        broken['data']['items'][0]['url'] = 'https://foreign.invalid/job/ALPHA/job/ci-ops/job/lib_test/42/artifact/x'
        with self.assertRaises(ValueError):
            protocol.validate_envelope(broken)
        self.data['responses']['queue:'] = {'value': [queued()]}
        code, value, text = self.invoke(['queue', fixture.JOB])
        self.assertEqual(code, 0, text)
        broken = copy.deepcopy(value)
        broken['data']['items'][0].update(state='started', buildNumber=42,
                                         buildUrl='https://foreign.invalid/job/ALPHA/job/ci-ops/job/lib_test/42/')
        with self.assertRaises(ValueError):
            protocol.validate_envelope(broken)
