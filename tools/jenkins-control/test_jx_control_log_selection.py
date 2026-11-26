"""Bounded log selection and immutable continuation contracts."""
import unittest

import test_jx_control_observation as fixture


class LogSelectionTest(unittest.TestCase):
    setUp = fixture.ObservationTest.setUp
    invoke = fixture.ObservationTest.invoke
    recorded = fixture.ObservationTest.recorded

    def test_head_pages_start_at_beginning_and_never_refetch(self):
        self.data['responses']['log:42'] = {'raw': 'one\ntwo\nthree\nfour\nfive\n'}
        args = ['log', fixture.JOB, '42', '--head', '5', '--limit', '2']
        code, value, text = self.invoke(args)
        self.assertEqual(code, 0, text)
        self.assertEqual([r['text'] for r in value['data']['items']], ['one', 'two'])
        self.assertEqual(value['data']['summary']['headLines'], 5)
        self.assertNotIn('tailLines', value['data']['summary'])
        self.assertTrue(all(r['scope'] == 'head_sample' for r in value['data']['items']))
        calls = self.recorded()
        self.assertIn('--head', calls[-1]); self.assertNotIn('--tail', calls[-1])
        cursor = value['limits']['nextCursor']
        code, value, text = self.invoke(args + ['--cursor', cursor])
        self.assertEqual(code, 0, text)
        self.assertEqual([r['text'] for r in value['data']['items']], ['three', 'four'])
        self.assertEqual(self.recorded(), calls)
        code, value, text = self.invoke(['log', fixture.JOB, '42', '--tail', '5', '--limit', '2', '--cursor', cursor])
        self.assertEqual(value['error']['code'], 'invalid_cursor', text)

    def test_exact_stage_id_and_literal_or_search(self):
        self.data['version'] = 'jkit version 0.10.1-ext.2'
        self.data['responses']['log:42'] = {'raw': 'error first\nexception second\nOK\nERROR [x]\n'}
        code, value, text = self.invoke(['log', fixture.JOB, '42', '--stage-id', '17',
                                      '--any-of', 'ERROR', '--any-of', 'exception', '--ignore-case'])
        self.assertEqual(code, 0, text)
        self.assertEqual([r['sampleLine'] for r in value['data']['items']], [1, 2, 4])
        args = self.recorded()[-1]
        self.assertEqual(args[args.index('--stage-id') + 1], '17')
        self.assertNotIn('--stage', args)
        self.assertNotIn('--grep', args)

    def test_or_search_cannot_find_a_redacted_password_argument(self):
        self.data['responses']['log:42'] = {'raw': 'docker login --password audit-secret-123\nERROR actual failure\n'}
        code, value, text = self.invoke(['log', fixture.JOB, '42', '--any-of', 'audit-secret-123'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['items'], [])
        self.assertNotIn('audit-secret-123', text)

    def test_new_filter_options_bind_cursor(self):
        self.data['responses']['log:42'] = {'raw': 'ERROR one\nERROR two\nERROR three\n'}
        args = ['log', fixture.JOB, '42', '--any-of', 'ERROR', '--limit', '1']
        code, value, text = self.invoke(args)
        self.assertEqual(code, 0, text)
        cursor = value['limits']['nextCursor']
        code, value, text = self.invoke(args + ['--ignore-case', '--cursor', cursor])
        self.assertEqual(value['error']['code'], 'invalid_cursor', text)

    def test_conflicts_and_empty_search_fail_before_backend(self):
        for flags in (['--head', '5', '--tail', '5'], ['--stage', 'Build', '--stage-id', '17'],
                      ['--contains', 'ERROR', '--any-of', 'failure'], ['--any-of', ''],
                      ['--ignore-case'], ['--head', '1001'], ['--stage-id', 'bad\nnode']):
            code, value, text = self.invoke(['log', fixture.JOB, '42'] + flags)
            self.assertEqual(code, 2, text)
        self.assertEqual(self.recorded(), [])

    def test_head_long_line_keeps_initial_diagnostic(self):
        self.data['responses']['log:42']={'raw':'INITIAL ERROR '+'x'*6000+' TRAILER\n'}
        code,value,text=self.invoke(['log',fixture.JOB,'42','--head','1'])
        self.assertEqual(code,0,text)
        self.assertTrue(value['data']['items'][0]['text'].startswith('INITIAL ERROR'))
        self.assertNotIn('TRAILER',value['data']['items'][0]['text'])
        self.assertGreater(value['limits']['omittedBytes'],0)
