"""Evidence leads must not become unsupported root-cause/success claims."""
import copy
import unittest
from unittest import mock

from jx_control import observation
import test_jx_control_observation as fixture


class DiagnosisTest(unittest.TestCase):
    invoke = fixture.ObservationTest.invoke
    recorded = fixture.ObservationTest.recorded

    def setUp(self):
        fixture.ObservationTest.setUp(self)
        self.data['version'] = 'jkit version 0.10.1-ext.2'
        self.data['responses']['log:42'] = {'raw': 'Error: 1 chart(s) linted, 1 chart(s) failed\n'}

    def test_success_with_helm_failure_is_a_lead_not_a_proven_cause(self):
        self.data['responses']['status:42']['value']['result'] = 'SUCCESS'
        self.data['responses']['stages:42']['value'][0]['status'] = 'SUCCESS'
        code, value, text = self.invoke(['diagnose', fixture.JOB, '42'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['schema'], 'jx://schemas/v1/diagnosis-result')
        self.assertTrue(value['data']['summary']['suspectedMaskedFailure'])
        self.assertFalse(value['data']['complete'])
        evidence = [r for r in value['data']['items'] if r['kind'] == 'finding']
        self.assertEqual(evidence[0]['signature'], 'helm_failure')
        self.assertEqual(evidence[0]['scope'], 'console_tail')
        self.assertIn('not proof', ' '.join(value['warnings']))

    def test_passing_negative_test_name_is_not_an_operational_failure(self):
        self.data['responses']['status:42']['value']['result'] = 'SUCCESS'
        self.data['responses']['stages:42']['value'] = []
        self.data['responses']['log:42'] = {'raw': '[2026-11-01T12:00:00Z] CloudFailureSpec > reports Authentication failed PASSED\n'}
        code, value, text = self.invoke(['diagnose', fixture.JOB, '42'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['summary']['findingCount'], 0)
        self.assertFalse(value['data']['summary']['suspectedMaskedFailure'])
        self.assertFalse(value['data']['complete'])

    def test_failed_stage_samples_use_exact_ids(self):
        code, value, text = self.invoke(['diagnose', fixture.JOB, '42'])
        self.assertEqual(code, 0, text)
        calls = [r for r in self.recorded() if r[0] == 'log']
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[1][calls[1].index('--stage-id') + 1], '17')
        self.assertTrue(any(r['kind'] == 'finding' and r['stageId'] == '17' for r in value['data']['items']))

    def test_wrong_build_identity_stops_before_log_requests(self):
        self.data['responses']['status:42']['value'] = fixture.build(43)
        code, value, text = self.invoke(['diagnose', fixture.JOB, '42'])
        self.assertEqual(value['error']['code'], 'backend_invalid_response', text)
        self.assertFalse(any(r[0] == 'log' for r in self.recorded()))

    def test_missing_optional_stages_preserves_console_evidence(self):
        self.data['responses']['stages:42'] = {'exit': 1, 'stderr': 'getting build: resource "stage-private" not found on https://jenkins.example.com — run \'jkit list\''}
        code, value, text = self.invoke(['diagnose', fixture.JOB, '42'])
        self.assertEqual(code, 0, text)
        self.assertTrue(any(r['kind'] == 'gap' and r['code'] == 'backend_not_found' for r in value['data']['items']))
        self.assertGreater(value['data']['summary']['findingCount'], 0)
        self.assertNotIn('stage-private', text)

    def test_redaction_precedes_findings_and_persisted_cursor(self):
        self.data['responses']['log:42'] = {'raw': 'Error: login failed --password audit-secret-123\n'}
        code, value, text = self.invoke(['diagnose', fixture.JOB, '42', '--limit', '1'])
        self.assertEqual(code, 0, text)
        before = self.recorded()
        while value['limits']['nextCursor']:
            code, value, text = self.invoke(['diagnose', fixture.JOB, '42', '--limit', '1', '--cursor', value['limits']['nextCursor']])
            self.assertEqual(code, 0, text)
            self.assertNotIn('audit-secret-123', text)
        self.assertEqual(self.recorded(), before)
        for path in self.directory.name,:
            from pathlib import Path
            for snapshot in Path(path).glob('state/page-snapshots/*.json'):
                self.assertNotIn('audit-secret-123', snapshot.read_text())

    def test_stage_limit_and_finding_limit_are_bounded(self):
        stage = self.data['responses']['stages:42']['value'][0]
        self.data['responses']['stages:42']['value'] = [dict(stage, id=str(n), path='Branch/S'+str(n)) for n in range(1, 8)]
        self.data['responses']['log:42'] = {'raw': '\n'.join('Error: login failed %d' % n for n in range(100))}
        code, value, text = self.invoke(['diagnose', fixture.JOB, '42', '--stage-limit', '2'])
        self.assertEqual(code, 0, text)
        self.assertLessEqual(value['data']['summary']['findingCount'], 40)
        self.assertEqual(value['data']['summary']['sampledStageCount'], 2)
        self.assertEqual(sum(r[0] == 'log' for r in self.recorded()), 3)
        self.assertTrue(any(r['kind'] == 'gap' and r['code'] == 'stage_limit' for r in value['data']['items']))

    def test_bad_limits_fail_without_backend(self):
        for flags in (['--stage-limit','5'],['--tail','1001'],['--stage-limit','0']):
            code, value, text = self.invoke(['diagnose', fixture.JOB, '42'] + flags)
            self.assertEqual(code, 2, text)
        self.assertEqual(self.recorded(), [])

    def test_optional_timeout_keeps_validated_build_and_console(self):
        self.data['responses']['stages:42'] = {'mode': 'sleep'}
        code, value, text = self.invoke(['diagnose', fixture.JOB, '42', '--timeout', '1'])
        self.assertEqual(code, 0, text)
        self.assertTrue(any(r['kind'] == 'build' for r in value['data']['items']))
        self.assertTrue(any(r['kind'] == 'finding' for r in value['data']['items']))
        self.assertTrue(any(r['kind'] == 'gap' and r['code'] == 'backend_timeout' for r in value['data']['items']))

    def test_redacted_stage_identity_is_not_sent_to_backend(self):
        self.data['responses']['stages:42']['value'][0]['id'] = 'hidden-action-secret'
        code, value, text = self.invoke(['diagnose', fixture.JOB, '42'])
        self.assertEqual(code, 0, text)
        self.assertNotIn('hidden-action-secret', text)
        self.assertEqual(sum(r[0] == 'log' for r in self.recorded()), 1)

    def test_oversized_sample_is_a_gap_not_unbounded_signature_scan(self):
        self.data['responses']['log:42'] = {'raw': '\n'.join('Error: login failed %d' % n for n in range(50))}
        code, value, text = self.invoke(['diagnose', fixture.JOB, '42', '--tail', '10'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['summary']['sampledConsoleLines'], 10)
        self.assertLessEqual(value['data']['summary']['findingCount'], 20)
        self.assertTrue(any(r['kind'] == 'gap' and r['code'] == 'sample_limit' for r in value['data']['items']))

    def test_empty_stage_response_is_an_explicit_evidence_gap(self):
        self.data['responses']['stages:42']={'value':[]}
        code,value,text=self.invoke(['diagnose',fixture.JOB,'42'])
        self.assertEqual(code,0,text)
        self.assertTrue(any(r['kind']=='gap' and r['section']=='stages' and r['code']=='backend_no_data' for r in value['data']['items']))

    def test_success_quality_critical_is_visible_as_an_unconfirmed_lead(self):
        self.data['responses']['status:42']['value']['result']='SUCCESS'
        self.data['responses']['stages:42']['value']=[]
        self.data['responses']['log:42']={'raw':'CRITICAL: Container has the same readiness and liveness probe\n'}
        code,value,text=self.invoke(['diagnose',fixture.JOB,'42'])
        self.assertEqual(code,0,text)
        self.assertTrue(any(r['kind']=='finding' and r['signature']=='quality_critical' for r in value['data']['items']))

    def test_first_page_prioritizes_stage_findings_over_successful_stage_rows(self):
        stage=self.data['responses']['stages:42']['value'][0]
        self.data['responses']['stages:42']['value']=[dict(stage,id=str(n),path='P/S'+str(n),status='SUCCESS') for n in range(200)]
        self.data['responses']['stages:42']['value'][-1]['status']='FAILED'
        def log(backend,target,build,tail,stage=None,head=None,stage_id=None):
            return ('Error: login failed root' if stage_id else '',False)
        with mock.patch.object(observation.Jkit,'log_snapshot',log):
            code,value,text=self.invoke(['diagnose',fixture.JOB,'42','--limit','2'])
        self.assertEqual(code,0,text)
        self.assertEqual([r['kind'] for r in value['data']['items']],['build','finding'])

    def test_long_lines_are_bounded_before_signature_matching(self):
        self.data['responses']['log:42']={'raw':'x'*5000+' Error: login failed\n'}
        code,value,text=self.invoke(['diagnose',fixture.JOB,'42'])
        self.assertEqual(code,0,text)
        self.assertEqual(value['data']['summary']['findingCount'],0)
        self.assertTrue(any('4096' in w for w in value['warnings']))

    def test_classpath_error_prone_artifact_is_not_a_fixture_failure(self):
        self.data['responses']['log:42']={'raw':'INFO java.class.path=/lib/offerings-loader.jar:/lib/error_prone_annotations.jar\n'}
        code,value,text=self.invoke(['diagnose',fixture.JOB,'42'])
        self.assertEqual(code,0,text)
        self.assertEqual(value['data']['summary']['findingCount'],0)

    def test_result_validator_rejects_a_consistently_forged_origin(self):
        from jx_control import protocol
        code,value,text=self.invoke(['diagnose',fixture.JOB,'42'])
        self.assertEqual(code,0,text)
        value['target']['jenkinsOrigin']='https://untrusted.example'
        for row in value['data']['items']:
            for key in ('url','evidence'):
                if key in row:row[key]=row[key].replace(fixture.ORIGIN,'https://untrusted.example')
        with self.assertRaises(ValueError):protocol.validate_envelope(value)
