"""Trust-boundary regressions from the ALPHA/BETA console audit."""
import unittest

from jx_control import observation
import test_jx_control_observation as fixture


class HardeningTest(unittest.TestCase):
    setUp = fixture.ObservationTest.setUp
    invoke = fixture.ObservationTest.invoke
    recorded = fixture.ObservationTest.recorded

    def test_labeled_console_credentials_are_redacted_before_output(self):
        samples = (
            'docker login --password audit-secret-123',
            'helm repo add --password="audit-secret-123 with spaces"',
            "curl --user 'alice:audit-secret-123 with spaces' https://example.test",
            'curl -ualice:audit-secret-123 https://example.test',
            'curl -u alice:audit-secret-123 https://example.test',
            'X-JFrog-Art-Api: audit-secret-123',
            "curl -H 'X-Api-Key: audit-secret-123' https://example.test",
            'Private-Token: audit-secret-123',
            'jdbc:postgresql://alice:audit-secret-123@db/catalog',
        )
        for line in samples:
            with self.subTest(line=line):
                rows, _ = observation._safe_items([{'text': line}], {'redactionKeys': []}, {})
                self.assertNotIn('audit-secret-123', rows[0]['text'])
                self.assertIn('[REDACTED]', rows[0]['text'])

    def test_password_stdin_and_nonsecret_flags_keep_their_meaning(self):
        line = 'docker login --password-stdin; build --username alice --tail 20'
        rows, _ = observation._safe_items([{'text': line}], {'redactionKeys': []}, {})
        self.assertEqual(rows[0]['text'], line)

    def test_backend_errors_are_typed_without_echoing_diagnostics(self):
        forms = (
            ('getting build: resource "private-job" not found on https://jenkins.example.com — run \'jkit list\'', 'backend_not_found', 6),
            ('getting build: not authenticated to https://jenkins.example.com — run \'jkit auth login\'', 'backend_auth', 3),
            ('getting build: access denied for "private-job" on https://jenkins.example.com — check Jenkins permissions', 'backend_permission', 3),
            ('getting build: cannot reach https://jenkins.example.com — check network or VPN: private-network-detail', 'backend_unreachable', 6),
            ('Jenkins error HTTP 500: resource "private-job" not found on https://jenkins.example.com', 'backend_failed', 6),
        )
        for stderr, expected, exit_code in forms:
            with self.subTest(expected=expected):
                self.data['responses']['status:42'] = {'stderr': stderr, 'exit': 1}
                code, value, text = self.invoke(['status', fixture.JOB, '42'])
                self.assertEqual(code, exit_code, text)
                self.assertEqual(value['error']['code'], expected)
                self.assertNotIn('private-', text)

    def test_quoted_and_truncated_secret_arguments_do_not_leak_suffixes(self):
        for sample in ('--password="audit-secret-123\\\" tail-private-part"',
                       "--password 'audit-secret-123 tail-private-part\nnext line",
                       'X-JFrog-Art-Api: "audit-secret-123 tail-private-part"'):
            rows,_=observation._safe_items([{'text':sample}],{'redactionKeys':[]},{})
            self.assertNotIn('audit-secret-123',rows[0]['text'])
            self.assertNotIn('tail-private-part',rows[0]['text'])

    def test_shell_concatenated_secret_segments_are_one_masked_word(self):
        for sample in ("--password 'audit'\\''secret-private-suffix'",
                       '--password "audit"secret-private-suffix',
                       "curl --user 'alice:audit'\\''secret-private-suffix' https://example.test"):
            rows,_=observation._safe_items([{'text':sample}],{'redactionKeys':[]},{})
            self.assertNotIn('secret-private-suffix',rows[0]['text'])
