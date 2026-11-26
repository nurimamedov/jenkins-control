"""Extended read contracts through a bounded local executable, never live Jenkins."""
import argparse
import copy
import json
import unittest
from unittest import mock

from jx_control import extended, observation, protocol
from jx_control.errors import ControlError
import test_jx_control_observation as fixture
from test_jx_control_observation import JOB, ORIGIN, URL, build
from test_jx_control_protocol import PROFILE


def sources():
    return {'job': JOB, 'build': 42, 'pipelineRevisions': [
                {'actionClass': 'jenkins.scm.api.SCMRevisionAction', 'revisionClass': 'GitRevision', 'hash': 'a' * 40}],
            'libraries': [{'name': 'ci', 'version': 'develop', 'trusted': False, 'sha1': 'b' * 40,
                           'remoteUrl': 'https://git.example/ci.git', 'resolution': 'matched-in-build-log'}],
            'checkouts': [{'actionClass': 'hudson.plugins.git.util.BuildData', 'sha1': 'b' * 40,
                           'library': 'ci', 'remoteUrls': ['https://git.example/ci.git'], 'branches': ['develop']}],
            'librariesActionPresent': True}


def definition():
    return {'jobPath': JOB, 'class': 'org.jenkinsci.plugins.workflow.job.WorkflowJob',
            'kind': 'pipeline', 'container': False, 'disabled': False,
            'description': 'never expose description-secret',
            'script': {'origin': 'scm', 'class': 'CpsScmFlowDefinition', 'scriptPath': 'Jenkinsfile',
                       'remote': 'https://user:remote-secret@git.example/repo.git', 'branch': 'main',
                       'credentialsId': 'credential-id-secret'},
            'sources': [{'kind': 'checkout', 'source': {'class': 'GitSCMSource', 'provider': 'git',
                          'remote': 'https://git.example/repo.git', 'credentialsId': 'source-id-secret'}}]}


class ExtendedTest(unittest.TestCase):
    recorded = fixture.ObservationTest.recorded

    def setUp(self):
        fixture.ObservationTest.setUp(self)
        self.data['version'] = 'jkit version 0.10.1-ext.1'
        self.data['responses'].update({
            'running:': {'value': [{'job': JOB, 'number': 42, 'url': URL + '42/', 'timestamp': 1234}]},
            'inspect:': {'value': definition()}, 'sources:42': {'value': sources()}})
        self.profile = copy.deepcopy(PROFILE)
        self.options = {'async': False, 'wait': False}

    def invoke(self, command, target=JOB, builds=(), limit=100, timeout=10):
        namespace = argparse.Namespace(command=command, target=target, builds=list(builds), limit=limit, timeout=timeout)
        self.fixture.write_text(json.dumps(self.data))
        target = extended.prepare(namespace, self.environ)
        value = extended.observe(namespace, target, self.profile, self.options, self.environ)
        extended.validate(value)
        protocol.validate_envelope(value)
        rendered = protocol.render_json(value, self.profile['redactionKeys'])
        self.assertLessEqual(len(rendered.encode('utf-8')), observation.MAX_ENVELOPE_BYTES)
        return value, rendered

    def error(self, command, expected, **kwargs):
        with self.assertRaises(ControlError) as raised:
            self.invoke(command, **kwargs)
        self.assertEqual(raised.exception.code, expected)

    def test_running_is_profile_scoped_and_validates_every_identity(self):
        value, text = self.invoke('running', 'ALPHA')
        self.assertEqual(value['target']['job'], 'ALPHA')
        self.assertEqual(value['data']['summary'], {'itemCount': 1})
        self.assertTrue(value['data']['complete'])
        self.assertEqual(value['risk']['level'], 'R0')
        call = self.recorded()[-1]
        self.assertEqual(call[:3], ['running', '--folder', 'ALPHA'])
        self.assertEqual(call[call.index('--host') + 1], ORIGIN)
        for invalid in ('ALPHA-other/job', 'BETA/job'):
            row = self.data['responses']['running:']['value'][0]
            row['job'] = invalid
            self.error('running', 'backend_invalid_response', target='ALPHA')
        self.data['responses']['running:']['value'][0]['job'] = JOB
        self.data['responses']['running:']['value'][0]['url'] = 'https://other.example/job/ALPHA/job/test/42/'
        self.error('running', 'backend_invalid_response', target='ALPHA')

    def test_running_null_or_empty_is_a_valid_empty_snapshot(self):
        for payload in (None, []):
            self.data['responses']['running:'] = {'value': payload}
            value, text = self.invoke('running')
            self.assertEqual(value['data']['items'], [])
            self.assertTrue(value['data']['complete'])

    def test_inspect_projects_definition_without_xml_script_or_credentials(self):
        payload = self.data['responses']['inspect:']['value']
        payload.update({'xml': '<secret>raw-xml-secret</secret>', 'rawEnvironment': {'PASSWORD': 'bad-secret'}})
        payload['script']['script'] = 'inline-source-secret'
        value, text = self.invoke('inspect')
        self.assertEqual([row['kind'] for row in value['data']['items']], ['definition', 'script', 'source'])
        self.assertEqual(value['data']['items'][0]['jobKind'], 'pipeline')
        self.assertIsNone(value['data']['items'][1]['sandbox'])
        for secret in ('raw-xml-secret', 'inline-source-secret', 'description-secret', 'credential-id-secret',
                       'source-id-secret', 'remote-secret', 'bad-secret'):
            self.assertNotIn(secret, text)
        self.assertIn('[REDACTED]', text)
        self.assertFalse(value['data']['complete'])
        call = self.recorded()[-1]
        for flag in ('--xml', '--history', '--diff', '--recursive', '--output', '--show-secrets'):
            self.assertNotIn(flag, call)

    def test_inspect_checks_job_and_typed_fields(self):
        for field, invalid in (('jobPath', 'BETA/other'), ('container', 'false'), ('disabled', 0), ('class', [])):
            self.data['responses']['inspect:']['value'] = dict(definition(), **{field: invalid})
            self.error('inspect', 'backend_invalid_response')
        self.data['responses']['inspect:']['value'] = definition()
        self.data['responses']['inspect:']['value']['script']['scriptLines'] = True
        self.error('inspect', 'backend_invalid_response')

    def test_sources_resolves_latest_once_and_verifies_numeric_detail(self):
        value, text = self.invoke('sources')
        self.assertEqual(value['target']['builds'], [42])
        calls = self.recorded()
        self.assertEqual([call[0] for call in calls], ['--version', 'status', 'status', 'sources'])
        self.assertIn('--limit', calls[1])
        self.assertEqual(calls[2][:3], ['status', JOB, '42'])
        self.assertEqual(calls[3][:3], ['sources', JOB, '42'])
        self.assertNotIn('--show-secrets', calls[3])
        self.assertEqual(value['data']['summary'], {'itemCount': 3, 'librariesActionPresent': True, 'unresolvedLibraryCount': 0})
        self.assertEqual(value['data']['items'][1]['resolution'], 'matched-in-build-log')

    def test_sources_does_not_infer_unresolved_or_absent_libraries(self):
        payload = self.data['responses']['sources:42']['value']
        payload['libraries'] = [{'name': 'ci', 'version': 'develop', 'trusted': False,
                                 'resolution': 'unresolved', 'reason': 'no matching checkout'}]
        value, text = self.invoke('sources', builds=['42'])
        self.assertEqual(value['data']['summary']['unresolvedLibraryCount'], 1)
        self.assertEqual(value['data']['items'][1]['sha1'], '')
        self.assertFalse(value['data']['complete'])
        payload['libraries'] = []
        payload['librariesActionPresent'] = False
        value, text = self.invoke('sources', builds=['42'])
        self.assertFalse(value['data']['complete'])

    def test_source_strings_and_lists_share_secret_redaction(self):
        self.environ['JENKINS_API_TOKEN'] = 'environment-secret'
        payload = self.data['responses']['sources:42']['value']
        payload['libraries'][0]['reason'] = 'hidden-action-secret environment-secret token=assignment-secret'
        payload['checkouts'][0]['remoteUrls'] = ['https://user:embedded-secret@git.example/repo?token=query-secret']
        payload['checkouts'][0]['branches'] = ['environment-secret', 'hidden-action-secret']
        value, text = self.invoke('sources', builds=['42'])
        for secret in ('environment-secret', 'hidden-action-secret', 'assignment-secret', 'embedded-secret', 'query-secret'):
            self.assertNotIn(secret, text)
        self.assertEqual(value['data']['items'][-1]['branches'], ['[REDACTED]', '[REDACTED]'])

    def test_sources_rejects_malformed_fields_and_wrong_build_identity(self):
        for field, invalid in (('job', 'BETA/other'), ('build', 43), ('librariesActionPresent', 1),
                               ('checkouts', {}), ('warnings', ['ok', {}])):
            self.data['responses']['sources:42']['value'] = dict(sources(), **{field: invalid})
            self.error('sources', 'backend_invalid_response', builds=['42'])
        for field, invalid in (('branches', 'main'), ('remoteUrls', [42]), ('sha1', True)):
            self.data['responses']['sources:42']['value'] = sources()
            self.data['responses']['sources:42']['value']['checkouts'][0][field] = invalid
            self.error('sources', 'backend_invalid_response', builds=['42'])
        self.data['responses']['sources:42']['value'] = sources()
        del self.data['responses']['sources:42']['value']['pipelineRevisions']
        self.error('sources', 'backend_invalid_response', builds=['42'])

    def test_wait_completed_failure_is_data_not_a_backend_process_failure(self):
        value, text = self.invoke('wait', builds=['42'])
        self.assertEqual(value['data']['summary'], {'itemCount': 1, 'finished': True, 'state': 'completed', 'result': 'FAILURE'})
        self.assertTrue(value['data']['complete'])
        self.assertEqual([call[0] for call in self.recorded()], ['--version', 'status'])

    def test_wait_running_or_unknown_remains_pending_at_deadline(self):
        for building, result, state in ((True, '', 'running'), (False, '', 'unknown'), (False, 'UNKNOWN', 'unknown')):
            payload = dict(build(), building=building, result=result)
            self.data['responses']['status:42'] = {'value': payload}
            value, text = self.invoke('wait', builds=['42'], timeout=1)
            self.assertFalse(value['data']['complete'])
            self.assertFalse(value['data']['summary']['finished'])
            self.assertEqual(value['data']['summary']['state'], state)

    def test_wait_polls_the_explicit_build_until_finished(self):
        sequence = dict(build(), result='', building=True)
        capture = observation.Jkit._capture
        count = [0]

        def changing(backend, args):
            if args[0] == 'status':
                count[0] += 1
                return json.dumps(sequence if count[0] == 1 else build()).encode('utf-8'), False
            return capture(backend, args)

        # Replacing the shared time.sleep also intercepts subprocess.wait's reaping loop.
        clock = mock.Mock(monotonic=extended.time.monotonic)
        sleep = clock.sleep
        with mock.patch.object(observation.Jkit, '_capture', changing), mock.patch.object(extended, 'time', clock):
            value, text = self.invoke('wait', builds=['42'])
        self.assertEqual(count[0], 2)
        sleep.assert_called_once_with(extended.POLL_INTERVAL)
        self.assertTrue(value['data']['summary']['finished'])

    def test_prepare_rejects_implicit_wait_cross_origin_build_conflicts_and_flags(self):
        cases = [('wait', JOB, []), ('wait', JOB, ['latest']), ('wait', JOB, ['1', '2']),
                 ('wait', URL + '42/', ['43']), ('inspect', JOB, ['42']), ('running', JOB, ['42']),
                 ('sources', JOB, ['1', '2']), ('inspect', '--xml', []), ('sources', 'ALPHA/job/../other', []),
                 ('sources', 'https://other.example/job/ALPHA/job/test/42/', []),
                 ('running', 'OTHER', [])]
        for command, target, builds in cases:
            self.error(command, 'invalid_read_target', target=target, builds=builds)
        self.assertEqual(self.recorded(), [])
        for command in extended.COMMANDS:
            self.error(command, 'invalid_read_limits', builds=['42'] if command == 'wait' else [], limit=True)

    def test_old_backend_is_rejected_before_extended_read(self):
        self.data['version'] = 'jkit version 0.6.0-ext.4'
        self.error('inspect', 'backend_incompatible')
        self.assertEqual(self.recorded(), [['--version']])

    def test_backend_warning_is_safe_and_incomplete(self):
        self.data['responses']['running:']['stderr'] = 'token=stderr-secret'
        value, text = self.invoke('running')
        self.assertFalse(value['data']['complete'])
        self.assertNotIn('stderr-secret', text)

    def test_duplicate_json_keys_or_malformed_json_fail_closed(self):
        for raw in ('{"jobPath":"x","jobPath":"y"}', '{broken', 'null', '{"container":NaN}'):
            self.data['responses']['inspect:'] = {'raw': raw}
            self.error('inspect', 'backend_invalid_response')

    def test_limits_and_oversize_rows_have_explicit_omission_counts(self):
        rows = [dict(job='ALPHA/job%d' % number, number=number, url=ORIGIN + '/job/ALPHA/job/job%d/%d/' % (number, number), timestamp=0)
                for number in range(1, 140)]
        self.data['responses']['running:']['value'] = rows
        value, text = self.invoke('running', 'ALPHA', limit=2)
        self.assertEqual(len(value['data']['items']), 2)
        self.assertEqual(value['limits']['omittedItems'], 137)
        self.assertGreater(value['limits']['omittedBytes'], 0)
        self.assertFalse(value['data']['complete'])
        payload = sources()
        payload['checkouts'][0]['branches'] = ['branch-' + 'x' * 4000] * 50
        self.data['responses']['sources:42'] = {'value': payload}
        value, text = self.invoke('sources', builds=['42'])
        self.assertLess(len(text.encode('utf-8')), observation.MAX_ENVELOPE_BYTES)
        self.assertGreater(value['limits']['omittedItems'], 0)

    def test_public_validation_rejects_extra_fields_and_false_completion(self):
        value, text = self.invoke('sources', builds=['42'])
        invalid = copy.deepcopy(value)
        invalid['data']['items'][0]['xml'] = 'raw'
        with self.assertRaises(ValueError):
            extended.validate(invalid)
        invalid = copy.deepcopy(value)
        invalid['target']['builds'] = [43]
        # Source identity is pinned in the target before projection; public schema has no raw source object.
        invalid['data']['kind'] = 'inspect'
        with self.assertRaises(ValueError):
            extended.validate(invalid)
        self.data['responses']['status:42'] = {'value': dict(build(), result='', building=True)}
        pending, text = self.invoke('wait', builds=['42'], timeout=1)
        pending['data']['complete'] = True
        with self.assertRaises(ValueError):
            extended.validate(pending)


if __name__ == '__main__':
    unittest.main()
