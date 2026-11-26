"""Optional config lifecycle against a compiled ext.4 and loopback Jenkins.

Set JX_TEST_JKIT_BIN to the candidate. The subprocess seam only rewrites the
fixed production --host to loopback; stdin, binary receipts and readback run.
"""
import io
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import test_job_control as fixtures
from jx_control import cli, config, protocol


ORIGIN = 'https://jenkins.example.com'
JOB = 'ALPHA/ci-ops/lib_test'
CONFIG_PATH = '/job/ALPHA/job/ci-ops/job/lib_test/config.xml'
SHA = 'a' * 40


@unittest.skipUnless(os.environ.get('JX_TEST_JKIT_BIN'), 'JX_TEST_JKIT_BIN is not set')
class ConfigBinaryTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = pathlib.Path(self.directory.name)
        executable = pathlib.Path(os.environ['JX_TEST_JKIT_BIN'])
        self.assertTrue(executable.is_absolute() and executable.is_file())
        (self.root / 'jkit').symlink_to(executable)
        fixture = fixtures.BootstrapPlanTest()
        fixture.setUp()
        text = fixture.current.replace('<description>branch</description>',
                                       '<description>Ветка — café</description>')
        self.before = b'\xef\xbb\xbf' + text.replace('><', '>\r\n<').encode('utf-8')
        self.current = self.before
        self.source = self.root / 'before.xml'
        self.source.write_bytes(self.before)
        self.mode = 'normal'
        self.requests, self.commands, self.posts = [], [], []
        test = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, body, status=200):
                self.send_response(status)
                self.send_header('Content-Type', 'application/xml')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                test.requests.append(('GET', self.path))
                if self.path == '/crumbIssuer/api/json':
                    return self.reply(b'', 404)
                if self.path == CONFIG_PATH:
                    return self.reply(test.current)
                self.reply(b'', 404)

            def do_POST(self):
                test.requests.append(('POST', self.path))
                if self.headers.get('Transfer-Encoding') == 'chunked':
                    chunks = []
                    while True:
                        size = int(self.rfile.readline().split(b';', 1)[0], 16)
                        if size == 0:
                            self.rfile.readline()
                            break
                        chunks.append(self.rfile.read(size))
                        self.rfile.read(2)
                    body = b''.join(chunks)
                else:
                    body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
                test.posts.append((self.path, body))
                if self.path != CONFIG_PATH:
                    return self.reply(b'', 404)
                test.current = body
                if test.mode == 'disconnect':
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                if test.mode == 'rotate_secret':
                    test.current = body.replace(b'{encrypted-old}', b'{encrypted-new}')
                if test.mode == 'server_error':
                    return self.reply(b'<password>fixture-server-secret</password>', 500)
                self.reply(b'')

        server = HTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever)
        worker.daemon = True
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(lambda: worker.join(timeout=2))
        self.addCleanup(server.shutdown)
        self.origin = 'http://127.0.0.1:%d' % server.server_port
        credentials = self.root / 'config.yml'
        credentials.write_text('hosts:\n  "%s":\n    user: fixture\n    token: fixture\n    default: true\n' % self.origin)
        self.root.chmod(0o700)
        credentials.chmod(0o600)
        self.environ = {'PATH': str(self.root), 'JKIT_CONFIG_DIR': str(self.root),
                        'NO_COLOR': '1', 'JX_STATE_DIR': str(self.root / 'state')}
        popen = subprocess.Popen

        def loopback_popen(arguments, *args, **kwargs):
            command = list(arguments)
            if pathlib.Path(command[0]).name == 'git':
                # The profile also proves local Git provenance through Popen.
                self.assertIn('rev-parse' if 'rev-parse' in command else 'status', command)
                return popen(command, *args, **kwargs)
            self.assertEqual(pathlib.Path(command[0]).resolve(), executable.resolve())
            self.commands.append(command[1:])
            if command[1:] != ['--version']:
                self.assertEqual(command[1], 'job-config')
                self.assertIn('--host', command)
                index = command.index('--host') + 1
                self.assertEqual(command[index], ORIGIN)
                command[index] = self.origin
            self.assertNotIn('encrypted-old', ' '.join(command))
            return popen(command, *args, **kwargs)

        patch = mock.patch.object(subprocess, 'Popen', side_effect=loopback_popen)
        patch.start()
        self.addCleanup(patch.stop)

    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(['--json', 'config'] + list(args), environ=self.environ,
                        stdout=out, stderr=err)
        self.assertEqual(err.getvalue(), '')
        self.assert_safe(out.getvalue())
        value = json.loads(out.getvalue())
        protocol.validate_envelope(value)
        return code, value

    def assert_safe(self, value):
        for sensitive in ('encrypted-old', 'encrypted-new', 'fixture-server-secret',
                          '<flow-definition', '<secretToken', 'binary-config-key'):
            self.assertNotIn(sensitive, value)

    def plan(self, local=False):
        args = ['plan', 'bootstrap-sha-parameter', JOB, '--parameter', 'ALPHA_CI_GIT_COMMIT',
                '--source-sha', SHA, '--idempotency-key', 'binary-config-key']
        if local:
            args += ['--from-xml', str(self.source)]
        code, planned = self.invoke(*args)
        self.assertEqual(code, 0, planned)
        self.assertEqual(planned['data']['state'], 'planned')
        return planned

    def candidate(self, planned):
        wanted = config.policy.intent('bootstrap-sha-parameter', JOB, 'ALPHA_CI_GIT_COMMIT', SHA, None)
        return config.policy.plan(wanted, self.before, config.policy.identity(planned['profile']))[1]

    def apply(self, planned):
        return self.invoke('apply', planned['operationId'], '--approve', planned['data']['requestHash'])

    def test_compiled_full_lifecycle_receipt_and_exact_restore(self):
        planned = self.plan()
        self.assertEqual(self.requests, [('GET', CONFIG_PATH)])
        commands, requests = list(self.commands), list(self.requests)
        self.assertEqual(self.plan()['operationId'], planned['operationId'])
        self.assertEqual(self.commands, commands)
        self.assertEqual(self.requests, requests)
        for approval in ([], ['--approve', '0' * 64]):
            code, denied = self.invoke('apply', planned['operationId'], *approval)
            self.assertEqual(code, 4, denied)
        self.assertEqual(self.commands, commands)
        self.assertEqual(self.requests, requests)
        code, applied = self.apply(planned)
        self.assertEqual(code, 0, applied)
        self.assertEqual(applied['data']['state'], 'applied')
        expected = self.candidate(planned)
        self.assertEqual(self.posts, [(CONFIG_PATH, expected)])
        self.assertEqual(self.current, expected)
        self.assertEqual(applied['data']['applyResult']['observedSha256'], config.policy.digest(expected))
        code, verified = self.invoke('verify', planned['operationId'])
        self.assertEqual(code, 0, verified)
        self.assertEqual(verified['data']['state'], 'applied')
        code, rollback = self.invoke('rollback-plan', planned['operationId'])
        self.assertEqual(code, 0, rollback)
        rollback_hash = rollback['data']['rollbackHash']
        self.assertNotEqual(rollback_hash, planned['data']['requestHash'])
        commands, requests = list(self.commands), list(self.requests)
        code, denied = self.invoke('rollback', planned['operationId'], '--approve', planned['data']['requestHash'])
        self.assertEqual(code, 4, denied)
        self.assertEqual(self.commands, commands)
        self.assertEqual(self.requests, requests)
        code, restored = self.invoke('rollback', planned['operationId'], '--approve', rollback_hash)
        self.assertEqual(code, 0, restored)
        self.assertEqual(restored['data']['state'], 'rolled_back')
        self.assertEqual(self.posts, [(CONFIG_PATH, expected), (CONFIG_PATH, self.before)])
        self.assertEqual(self.current, self.before)
        self.assertEqual(restored['data']['applyResult'], applied['data']['applyResult'])
        self.invoke('rollback', planned['operationId'], '--approve', rollback_hash)
        self.apply(planned)
        self.assertEqual(len(self.posts), 2)
        commands, requests = list(self.commands), list(self.requests)
        self.invoke('status', planned['operationId'])
        self.assertEqual(self.commands, commands)
        self.assertEqual(self.requests, requests)
        destination = self.root / 'evidence.json'
        code, exported = self.invoke('export', planned['operationId'], '--out', str(destination))
        self.assertEqual(code, 0, exported)
        evidence = destination.read_text()
        self.assert_safe(evidence)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(self.invoke('export', planned['operationId'], '--out', str(destination))[0], 0)
        self.assertEqual(destination.read_text(), evidence)

    def test_compiled_lost_acknowledgement_never_resubmits_and_verify_reconciles(self):
        planned = self.plan()
        self.mode = 'disconnect'
        code, uncertain = self.apply(planned)
        self.assertEqual(code, 7, uncertain)
        self.assertEqual(uncertain['data']['state'], 'needs_reconciliation')
        self.assertEqual(self.posts, [(CONFIG_PATH, self.candidate(planned))])
        # A baseline read cannot prove that the already accepted POST had no effect.
        accepted = self.current
        self.current = self.before
        commands, requests = list(self.commands), list(self.requests)
        code, status = self.invoke('status', planned['operationId'])
        self.assertEqual(status['data']['state'], 'needs_reconciliation')
        self.assertEqual(self.commands, commands)
        self.assertEqual(self.requests, requests)
        for unused in range(2):
            code, repeated = self.apply(planned)
            self.assertEqual(code, 5, repeated)
            self.assertEqual(repeated['data']['state'], 'needs_reconciliation')
        self.assertEqual(len(self.posts), 1)
        self.current = accepted
        self.mode = 'normal'
        code, verified = self.invoke('verify', planned['operationId'])
        self.assertEqual(code, 0, verified)
        self.assertEqual(verified['data']['state'], 'applied')
        self.assertEqual(len(self.posts), 1)

    def test_compiled_preimage_drift_stops_before_post(self):
        planned = self.plan()
        self.current += b'\r\n'
        code, denied = self.apply(planned)
        self.assertEqual(code, 5, denied)
        self.assertEqual(self.posts, [])

    def test_compiled_secret_rotation_readback_cannot_succeed_or_unlock_rollback(self):
        planned = self.plan()
        self.mode = 'rotate_secret'
        code, failed = self.apply(planned)
        self.assertNotEqual(code, 0, failed)
        self.assertEqual(failed['data']['state'], 'needs_reconciliation')
        self.assertEqual(len(self.posts), 1)
        code, denied = self.invoke('rollback-plan', planned['operationId'])
        self.assertEqual(code, 5, denied)
        self.assertEqual(len(self.posts), 1)

    def test_compiled_server_error_body_is_private_and_never_retried(self):
        planned = self.plan()
        self.mode = 'server_error'
        code, failed = self.apply(planned)
        self.assertEqual(code, 7, failed)
        self.assertEqual(failed['data']['state'], 'needs_reconciliation')
        self.assertEqual(len(self.posts), 1)
        self.apply(planned)
        self.assertEqual(len(self.posts), 1)

    def test_compiled_external_candidate_without_claim_cannot_unlock_rollback(self):
        planned = self.plan(local=True)
        self.assertEqual(self.commands, [])
        self.assertEqual(self.requests, [])
        self.current = self.candidate(planned)
        code, observed = self.invoke('verify', planned['operationId'])
        self.assertEqual(observed['data']['state'], 'planned', observed)
        code, denied = self.invoke('rollback-plan', planned['operationId'])
        self.assertEqual(code, 5, denied)
        self.assertEqual(self.posts, [])


if __name__ == '__main__':
    unittest.main()
