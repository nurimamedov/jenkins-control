"""Operation recovery uses the real private journal and no remote backend."""
import io
import hashlib
import json
import pathlib
import tempfile
import time
import unittest
import subprocess
import sys
from unittest import mock

from jx_control import cli, protocol, doctor
from jx_control.journal import Journal
from jx_control.errors import ControlError


def create_operation(store, index, command='gate', profile='alpha-beta'):
    operation = {'operationId': 'op_' + ('%064x' % index), 'requestId': 'req_fixture',
                 'command': command, 'profile': profile, 'requestSha256': 'b' * 64,
                 'status': 'planned', 'createdAt': '2026-11-11T00:00:%02dZ' % index}
    request = {'job': 'ALPHA/ci-ops/lib_test', 'branch': 'feature/private-name'}
    snapshot = {'state': 'planned', 'requestHash': 'b' * 64, 'request': request}
    if command == 'config':
        request.update(beforeBlob=store.put_blob(b'<project><secret>private-xml</secret></project>'),
                       candidateBlob=store.put_blob(b'<project/>'))
        digest = hashlib.sha256(json.dumps(request, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        operation['requestSha256'] = snapshot['requestHash'] = digest
        snapshot.update(direction='apply', rollbackBaseline=None, rollbackHash=None, applyResult=None)
        store.create_config(operation, snapshot)
    else:
        store.create_gate(operation, snapshot)
    return operation['operationId']


def invoke(state, *args):
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(['--json', '--profile', 'alpha-beta', 'operations'] + list(args),
                    environ={'JX_STATE_DIR': str(state)}, stdout=out, stderr=err,
                    context={'jenkinsOrigin': 'https://jenkins.example.com', 'job': 'ALPHA/example'})
    value = json.loads(out.getvalue())
    protocol.validate_envelope(value)
    return code, value, out.getvalue()


class OperationsTest(unittest.TestCase):
    def test_discovery_is_local_metadata_only_and_ordered(self):
        with tempfile.TemporaryDirectory() as root:
            with Journal.open((), state_dir=root) as store:
                first = create_operation(store, 1)
                second = create_operation(store, 2, 'config')
                create_operation(store, 3, profile='other-profile')
            with mock.patch('jx_control.observation.Jkit', side_effect=AssertionError('remote access')):
                code, value, text = invoke(root)
            self.assertEqual(code, 0, text)
            self.assertEqual([row['operationId'] for row in value['data']['items']], [second, first])
            self.assertEqual(value['data']['summary']['matchedCount'], 2)
            self.assertNotIn('private-xml', text)
            self.assertNotIn('private-name', text)
            self.assertNotIn('beforeBlob', text)
            self.assertTrue(value['data']['complete'])

    def test_filters_and_limits_report_omissions(self):
        with tempfile.TemporaryDirectory() as root:
            with Journal.open((), state_dir=root) as store:
                create_operation(store, 1)
                second = create_operation(store, 2, 'config')
            code, value, text = invoke(root, '--kind', 'config', '--state', 'planned')
            self.assertEqual(code, 0, text)
            self.assertEqual([row['operationId'] for row in value['data']['items']], [second])
            code, value, text = invoke(root, '--limit', '1')
            self.assertEqual(value['limits']['omittedItems'], 1)
            self.assertFalse(value['data']['complete'])
            self.assertEqual(value['data']['summary']['matchedCount'], 2)

    def test_empty_discovery_and_invalid_input(self):
        with tempfile.TemporaryDirectory() as root:
            code, value, text = invoke(root)
            self.assertEqual(code, 0, text)
            self.assertEqual(value['data']['items'], [])
            for args in (('--limit', '0'), ('--limit', '1001'), ('--state', "planned' OR 1=1"),
                         ('--kind', 'build'), ('--timeout', '121')):
                code, value, text = invoke(root, *args)
                self.assertEqual(code, 2, text)

    def test_journal_listing_checks_identity_and_bounds(self):
        with tempfile.TemporaryDirectory() as root:
            with Journal.open_gate((), state_dir=root, deadline=time.monotonic() + 5) as store:
                create_operation(store, 1)
                with self.assertRaises(ControlError):
                    store.list_operations('alpha-beta', 0)
                pathlib.Path(root, 'journal.sqlite3').chmod(0o644)
                with self.assertRaises(ControlError):
                    store.list_operations('alpha-beta', 10)
                pathlib.Path(root, 'journal.sqlite3').chmod(0o600)

    def test_many_operations_obey_envelope_limit(self):
        with tempfile.TemporaryDirectory() as root:
            with Journal.open((), state_dir=root) as store:
                for index in range(1, 60):
                    create_operation(store, index)
            with mock.patch('jx_control.observation.MAX_ENVELOPE_BYTES', 4096):
                code, value, text = invoke(root, '--limit', '1000')
            self.assertEqual(code, 0, text)
            self.assertLessEqual(len(text.encode()), 4096)
            self.assertGreater(value['limits']['omittedItems'], 0)
            self.assertEqual(value['data']['summary']['matchedCount'], 59)

    def test_operations_deadline_bounds_git_context_discovery(self):
        process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = io.StringIO(), io.StringIO()
        began = time.monotonic()
        with mock.patch.object(cli.subprocess, 'Popen', return_value=process):
            code = cli.main(['--json', '--profile', 'alpha-beta', 'operations', '--timeout', '1'],
                            environ={}, stdout=out, stderr=err)
        self.assertNotEqual(code, 0, out.getvalue())
        self.assertLess(time.monotonic() - began, 2.5)
        self.assertIsNotNone(process.poll())

    def test_doctor_rejects_missing_operations_schema(self):
        original = pathlib.Path.read_text
        def read(path, *args, **kwargs):
            if path.name == 'operations.json':
                raise OSError('missing fixture schema')
            return original(path, *args, **kwargs)
        with mock.patch.object(pathlib.Path, 'read_text', read):
            result = doctor._schema_check()
        self.assertEqual(result['status'], 'fail')
        self.assertEqual(result['details']['code'], 'schema_unavailable')
