import copy
import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from jx_control import worker
from jx_control.errors import ControlError


OPERATION = 'op_' + 'a' * 64
PROFILE = {'name': 'alpha-beta', 'version': '1', 'sourceSha': 'b' * 40,
           'implementationSha256': 'c' * 64, 'dirty': False,
           'redactionKeys': [], 'selection': 'automatic', 'reasons': []}
ARGUMENTS = ['--json', 'op', 'resume', OPERATION, '--timeout', '120']
FAKE_CLI = '''import json,os,time
def main(argv,environ=None,cwd=None,stdout=None,stderr=None):
    marker=os.path.join(environ['JX_STATE_DIR'],'calls')
    try:
        with open(marker) as f: count=int(f.read())
    except FileNotFoundError: count=0
    count+=1
    fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,'w') as f: f.write(str(count))
    if environ.get('JX_TEST_RAISE'): raise ValueError('poll failed: token=' + environ['TEST_SECRET_TOKEN'])
    if environ.get('JX_TEST_SLEEP'): time.sleep(float(environ['JX_TEST_SLEEP']))
    value=json.loads(environ['JX_TEST_RESULT'])
    value['data']['state']='succeeded' if count>=int(environ.get('JX_TEST_STEPS','2')) else 'running'
    value['data']['step']=count
    value['data']['cwd']=str(cwd)
    value['data']['workerMarker']=environ.get('JX_WORKER')
    value['data']['backendPath']=environ.get('JX_JKIT_BIN')
    value['data']['text']=environ.get('TEST_SECRET_TOKEN','safe')
    stdout.write(json.dumps(value)+'\\n')
    return 0
'''


def envelope():
    return {'operationId': OPERATION, 'profile': copy.deepcopy(PROFILE), 'command': 'op resume',
            'status': 'succeeded', 'error': None, 'data': {'state': 'planned',
                'execution': {'requested': 'immediate', 'actual': 'immediate'}},
            'warnings': [], 'limits': {'omittedItems': 0, 'omittedBytes': 0, 'nextCursor': None}}


class WorkerTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)
        self.source = self.root / 'source'
        self.tool = self.source / 'tools/jenkins-control'
        self.tool.mkdir(parents=True)
        actual = pathlib.Path(worker.__file__).parent.parent
        shutil.copytree(str(actual / 'jx_control'), str(self.tool / 'jx_control'),
                        ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for filename in ('job_control.py', 'jx_wrapper_launcher.py'):
            shutil.copyfile(str(actual / filename), str(self.tool / filename))
        (self.tool / 'jx_control/cli.py').write_text(FAKE_CLI)
        self.state = self.root / 'state'
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        self.environ = dict(os.environ, JX_STATE_DIR=str(self.state),
                            JX_TEST_RESULT=json.dumps(envelope()), PATH=str(self.bin))
        self.environ.pop('JX_JKIT_BIN', None)
        self.patch = mock.patch.object(worker, '_source_root', return_value=self.source)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.pids = set()
        self.addCleanup(self.stop_children)

    def stop_children(self):
        for pid in self.pids:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass

    def launch(self, lifetime=5, profile=None, arguments=None):
        value = worker.launch(envelope(), ARGUMENTS if arguments is None else arguments,
                              PROFILE if profile is None else profile,
                              self.environ, self.root, lifetime=lifetime)
        pid = value['data']['execution']['worker']['pid']
        if pid is not None:
            self.pids.add(pid)
        return value

    def backend(self, directory=None, name='jkit', revision='original'):
        path = (self.bin if directory is None else directory) / name
        path.write_text('#!/bin/sh\nprintf "jkit version 0.10.1-ext.2\\n"\n# ' + revision + '\n')
        os.chmod(str(path), 0o700)
        return path

    def wait_for(self, condition, timeout=6):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = condition()
            if value:
                return value
            time.sleep(0.02)
        self.fail('worker did not reach expected state')

    def metadata(self):
        return worker.status(OPERATION, PROFILE, self.environ)

    def finished(self):
        value = self.metadata()
        return value if value and value['state'] != 'running' else None

    def assert_code(self, code, callback, *args, **kwargs):
        with self.assertRaises(ControlError) as caught:
            callback(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(caught.exception.details, {})
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_real_worker_returns_promptly_holds_lock_and_persists_each_step(self):
        started = time.monotonic()
        initial = self.launch()
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(initial['data']['execution']['actual'], 'async')
        self.wait_for(lambda: (self.state / 'calls').exists())
        running = worker.result(OPERATION, PROFILE, self.environ)
        self.assertIn(running['data']['state'], ('planned', 'running'))
        metadata = self.wait_for(self.finished)
        self.assertEqual(metadata['state'], 'completed')
        final = worker.result(OPERATION, PROFILE, self.environ)
        self.assertEqual(final['data']['state'], 'succeeded')
        self.assertEqual(final['data']['step'], 2)
        self.assertTrue(os.path.samefile(final['data']['cwd'], str(self.root)))
        self.assertEqual(final['data']['workerMarker'], '1')
        self.assertEqual(final['data']['execution']['worker'], metadata)

    def test_detached_child_finishes_after_launching_client_exits(self):
        script = '''import json,pathlib,sys
sys.path.insert(0,sys.argv[1])
from jx_control import worker
worker._source_root=lambda:pathlib.Path(sys.argv[2])
profile=json.loads(sys.argv[3]); initial=json.loads(sys.argv[4]); args=json.loads(sys.argv[5])
value=worker.launch(initial,args,profile,__import__('os').environ,sys.argv[6],lifetime=5)
print(json.dumps(value))
'''
        process = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', script,
                                  str(pathlib.Path(worker.__file__).parent.parent), str(self.source),
                                  json.dumps(PROFILE), json.dumps(envelope()), json.dumps(ARGUMENTS),
                                  str(self.root)], env=self.environ, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, timeout=3)
        self.assertEqual(process.returncode, 0, process.stderr)
        value = json.loads(process.stdout.decode())
        self.pids.add(value['data']['execution']['worker']['pid'])
        self.assertEqual(self.wait_for(self.finished)['state'], 'completed')
        self.assertEqual(worker.result(OPERATION, PROFILE, self.environ)['data']['step'], 2)

    def test_second_launch_uses_held_lock_instead_of_starting_duplicate_worker(self):
        self.environ['JX_TEST_STEPS'] = '100'
        initial = self.launch()
        duplicate = self.launch()
        first_pid = initial['data']['execution']['worker']['pid']
        self.wait_for(lambda: self.metadata()['pid'] is not None)
        self.assertEqual(self.metadata()['pid'], first_pid)
        self.assertIn(duplicate['data']['execution']['worker']['pid'], (None, first_pid))
        self.wait_for(lambda: (self.state / 'calls').exists())
        time.sleep(0.1)
        self.assertEqual((self.state / 'calls').read_text(), '1')

    def test_deadline_interrupts_an_inflight_step_and_retains_initial_result(self):
        self.environ['JX_TEST_SLEEP'] = '10'
        self.launch(lifetime=0.2)
        metadata = self.wait_for(self.finished)
        self.assertEqual(metadata['state'], 'deadline')
        self.assertEqual(metadata['code'], 'worker_deadline')
        self.assertEqual(worker.result(OPERATION, PROFILE, self.environ)['data']['state'], 'planned')

    def test_dead_child_is_interrupted_and_last_completed_step_remains(self):
        self.environ['JX_TEST_STEPS'] = '100'
        initial = self.launch()
        self.wait_for(lambda: worker.result(OPERATION, PROFILE, self.environ)['data'].get('step') == 1)
        os.kill(initial['data']['execution']['worker']['pid'], signal.SIGKILL)
        metadata = self.wait_for(self.finished)
        self.assertEqual(metadata['state'], 'interrupted')
        self.assertEqual(metadata['code'], 'worker_interrupted')
        self.assertEqual(worker.result(OPERATION, PROFILE, self.environ)['data']['step'], 1)

    def test_schema_or_source_drift_stops_later_steps(self):
        self.environ['JX_TEST_STEPS'] = '100'
        self.launch()
        self.wait_for(lambda: worker.result(OPERATION, PROFILE, self.environ)['data'].get('step') == 1)
        schema = self.tool / 'jx_control/schemas/v1/envelope.json'
        schema.write_text(schema.read_text() + '\n')
        metadata = self.wait_for(self.finished)
        self.assertEqual(metadata['state'], 'failed')
        self.assertEqual(metadata['code'], 'worker_source_changed')
        self.assertEqual((self.state / 'calls').read_text(), '1')

    def test_replaced_backend_with_same_version_stops_before_another_step(self):
        backend = self.backend()
        self.environ.update(JX_JKIT_BIN=str(backend), JX_TEST_STEPS='100')
        original_version = subprocess.check_output([str(backend), '--version'])
        self.launch()
        self.wait_for(lambda: worker.result(OPERATION, PROFILE, self.environ)['data'].get('step') == 1)
        replacement = self.backend(name='replacement', revision='changed implementation')
        self.assertEqual(subprocess.check_output([str(replacement), '--version']), original_version)
        os.replace(str(replacement), str(backend))
        metadata = self.wait_for(self.finished)
        self.assertEqual(metadata['state'], 'failed')
        self.assertEqual(metadata['code'], 'worker_source_changed')
        self.assertEqual((self.state / 'calls').read_text(), '1')
        self.assertEqual(worker.result(OPERATION, PROFILE, self.environ)['data']['step'], 1)

    def test_worker_exception_is_saved_with_redacted_message(self):
        self.environ.update(JX_TEST_RAISE='1', TEST_SECRET_TOKEN='worker-secret-canary')
        self.launch()
        self.wait_for(self.finished)
        metadata = self.metadata()
        self.assertEqual(metadata['state'], 'failed')
        self.assertEqual(metadata['exception']['type'], 'ValueError')
        self.assertIn('poll failed', metadata['exception']['message'])
        self.assertNotIn('worker-secret-canary', json.dumps(metadata))

    def test_path_resolution_is_frozen_when_an_earlier_candidate_appears(self):
        earlier = self.root / 'earlier'
        earlier.mkdir()
        backend = self.backend()
        self.environ['PATH'] = str(earlier) + os.pathsep + str(self.bin)
        self.launch()
        self.wait_for(lambda: worker.result(OPERATION, PROFILE, self.environ)['data'].get('step') == 1)
        self.backend(directory=earlier, revision='new PATH candidate')
        self.assertEqual(self.wait_for(self.finished)['state'], 'completed')
        final = worker.result(OPERATION, PROFILE, self.environ)
        self.assertTrue(os.path.samefile(final['data']['backendPath'], str(backend)))
        manifest = json.loads((self.state / worker.DIRECTORY / OPERATION / 'manifest.json').read_text())
        self.assertEqual(manifest['backend']['path'], final['data']['backendPath'])

    def test_missing_backend_cannot_be_discovered_later_on_path(self):
        self.launch()
        self.wait_for(lambda: worker.result(OPERATION, PROFILE, self.environ)['data'].get('step') == 1)
        self.backend()
        self.assertEqual(self.wait_for(self.finished)['state'], 'completed')
        final = worker.result(OPERATION, PROFILE, self.environ)
        self.assertEqual(final['data']['backendPath'], worker.UNAVAILABLE_BACKEND)
        manifest = json.loads((self.state / worker.DIRECTORY / OPERATION / 'manifest.json').read_text())
        self.assertIsNone(manifest['backend'])

    def test_unsafe_backend_symlink_permissions_and_size_are_rejected(self):
        backend = self.backend(name='actual')
        alias = self.bin / 'jkit'
        alias.symlink_to(backend)
        for values in ({'JX_JKIT_BIN': str(alias)}, {}):
            self.environ.pop('JX_JKIT_BIN', None)
            self.environ.update(values)
            self.assert_code('worker_source_changed', self.launch)
        self.environ['JX_JKIT_BIN'] = str(backend)
        for mode in (0o722, 0o770, 0o600):
            os.chmod(str(backend), mode)
            self.assert_code('worker_source_changed', self.launch)
        os.chmod(str(backend), 0o700)
        with mock.patch.object(worker, 'MAX_BACKEND', 8):
            self.assert_code('worker_source_changed', self.launch)

    def test_retryable_journal_busy_is_polled_until_progress(self):
        source = FAKE_CLI.replace("    stdout.write(json.dumps(value)+'\\n')", '''    if count==1:
        value.update(profile=None,data={},status='failed',error={'code':'journal_busy','retryable':True})
    stdout.write(json.dumps(value)+'\\n')''')
        (self.tool / 'jx_control/cli.py').write_text(source)
        self.launch()
        self.wait_for(lambda: (worker.result(OPERATION, PROFILE, self.environ).get('error') or {}).get('code') == 'journal_busy')
        self.assertEqual(self.metadata()['state'], 'running')
        self.assertEqual(self.wait_for(self.finished)['state'], 'completed')
        self.assertEqual(worker.result(OPERATION, PROFILE, self.environ)['data']['step'], 2)
        self.assertEqual(worker._finished({'data': {}, 'error': {'code': 'journal_busy', 'retryable': False}}), 'failed')
        self.assertEqual(worker._finished({'data': {'state': 'running'},
            'error': {'code': 'backend_failed', 'retryable': True}}), 'failed')
        self.assertIsNone(worker._finished({'data': {'state': 'verifying'},
            'error': {'code': 'gate_verifying', 'retryable': True}}))

    def test_bootstrap_rejects_changed_source_before_importing_it(self):
        real_popen = subprocess.Popen
        marker = self.root / 'untrusted-executed'
        def changed(*args, **kwargs):
            (self.tool / 'jx_control/cli.py').write_text(
                'open(%r,"w").write("executed")\n' % str(marker))
            return real_popen(*args, **kwargs)
        with mock.patch.object(worker.subprocess, 'Popen', side_effect=changed):
            self.launch()
        metadata = self.wait_for(self.finished)
        self.assertEqual(metadata['code'], 'worker_source_changed')
        self.assertFalse(marker.exists())

    def test_bootstrap_rejects_changed_worker_bytes(self):
        real_popen = subprocess.Popen
        marker = self.root / 'untrusted-worker-executed'
        def changed(*args, **kwargs):
            (self.tool / 'jx_control/worker.py').write_text(
                'open(%r,"w").write("executed")\n' % str(marker))
            return real_popen(*args, **kwargs)
        with mock.patch.object(worker.subprocess, 'Popen', side_effect=changed):
            self.launch()
        self.assertEqual(self.wait_for(self.finished)['state'], 'interrupted')
        self.assertFalse(marker.exists())

    def test_unmeasured_files_cannot_shadow_standard_library_imports(self):
        marker = self.root / 'shadow-executed'
        (self.tool / 'fractions.py').write_text('open(%r,"w").write("bad")\n' % str(marker))
        (self.tool / 'jx_control/cli.py').write_text('import fractions\n' + FAKE_CLI)
        self.environ['JX_TEST_STEPS'] = '1'
        self.launch()
        self.assertEqual(self.wait_for(self.finished)['state'], 'completed')
        self.assertFalse(marker.exists())

    def test_secret_values_are_not_persisted_and_files_are_private(self):
        self.environ.update(TEST_SECRET_TOKEN='do-not-persist-this-token', JX_TEST_STEPS='1')
        self.launch()
        self.assertEqual(self.wait_for(self.finished)['state'], 'completed')
        directory = self.state / worker.DIRECTORY / OPERATION
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        for path in directory.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn('do-not-persist-this-token', path.read_text())
        final = worker.result(OPERATION, PROFILE, self.environ)
        self.assertEqual(final['data']['text'], '[REDACTED]')

    def test_missing_workers_and_malicious_operation_ids(self):
        self.assertIsNone(worker.status(OPERATION, PROFILE, self.environ))
        self.assertIsNone(worker.result(OPERATION, PROFILE, self.environ))
        for operation_id in ('../bad', 'op_' + 'a' * 63, OPERATION + '/bad', None):
            self.assert_code('worker_invalid_request', worker.status,
                             operation_id, PROFILE, self.environ)

    def test_profile_mismatch_cannot_read_or_replace_worker(self):
        self.environ['JX_TEST_STEPS'] = '1'
        self.launch()
        self.wait_for(self.finished)
        profile = dict(PROFILE, sourceSha='d' * 40)
        for function in (worker.status, worker.result):
            self.assert_code('worker_profile_mismatch', function, OPERATION, profile, self.environ)
        self.assert_code('worker_profile_mismatch', self.launch, profile=profile)
        changed = envelope()
        changed['profile'] = profile
        self.assert_code('worker_profile_mismatch', worker.launch, changed, ARGUMENTS,
                         profile, self.environ, self.root)

    def test_symlink_hardlink_and_public_result_paths_are_refused(self):
        self.environ['JX_TEST_STEPS'] = '1'
        self.launch()
        self.wait_for(self.finished)
        result_path = self.state / worker.DIRECTORY / OPERATION / 'result.json'
        os.chmod(str(result_path), 0o644)
        self.assert_code('unsafe_permissions', worker.status, OPERATION, PROFILE, self.environ)
        os.chmod(str(result_path), 0o600)
        alias = self.state / 'alias'
        os.link(str(result_path), str(alias))
        self.assert_code('unsafe_path', worker.status, OPERATION, PROFILE, self.environ)
        alias.unlink()
        result_path.rename(alias)
        result_path.symlink_to(alias)
        self.assert_code('unsafe_path', worker.status, OPERATION, PROFILE, self.environ)

    def test_request_lifetime_argument_and_secret_validation(self):
        for lifetime in (0, -1, 86401, True, float('nan')):
            self.assert_code('worker_invalid_request', self.launch, lifetime=lifetime)
        for arguments in (['op', 'resume', OPERATION], ARGUMENTS + ['--timeout', '121'],
                          ARGUMENTS + ['--password', 'credential'],
                          ['--json', 'op', 'resume', 'op_' + 'd' * 64],
                          ARGUMENTS + ['--idempotency-key', 'not-for-worker']):
            self.assert_code('worker_invalid_request', self.launch, arguments=arguments)

    def test_replaced_worker_lock_cannot_start_a_duplicate(self):
        self.environ['JX_TEST_STEPS'] = '100'
        self.launch()
        self.wait_for(lambda: (self.state / 'calls').exists())
        lock_path = self.state / worker.DIRECTORY / OPERATION / 'worker.lock'
        lock_path.unlink()
        descriptor = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
        os.close(descriptor)
        self.assert_code('worker_unavailable', worker.status, OPERATION, PROFILE, self.environ)
        with mock.patch.object(worker.subprocess, 'Popen', side_effect=AssertionError('duplicate')):
            self.assert_code('worker_unavailable', self.launch)

    def test_terminal_states_and_error_without_data_stop(self):
        for state in ('succeeded', 'applied', 'rolled_back'):
            self.assertEqual(worker._finished({'data': {'state': state}}), 'completed')
        for state in ('failed', 'needs_reconciliation'):
            self.assertEqual(worker._finished({'data': {'state': state}}), 'failed')
        self.assertEqual(worker._finished({'data': {'summary': {'finished': True}}}), 'completed')
        self.assertEqual(worker._finished({'data': {}, 'error': {'code': 'failed'}}), 'failed')
        self.assertIsNone(worker._finished({'data': {'state': 'running'}}))
        (self.tool / 'jx_control/cli.py').write_text('''import os
def main(argv,environ=None,cwd=None,stdout=None,stderr=None):
    stdout.write(environ['JX_TEST_RESULT'])
    return 5
''')
        failure = envelope()
        failure.update(profile=None, data={}, status='failed', error={'code': 'backend_failed'})
        self.environ['JX_TEST_RESULT'] = json.dumps(failure)
        self.launch()
        self.assertEqual(self.wait_for(self.finished)['state'], 'failed')
        self.assertEqual(worker.result(OPERATION, PROFILE, self.environ)['error']['code'], 'backend_failed')

    def test_saved_result_provenance_and_safe_pid_are_validated(self):
        self.environ['JX_TEST_STEPS'] = '1'
        self.launch()
        self.wait_for(self.finished)
        path = self.state / worker.DIRECTORY / OPERATION / 'result.json'
        record = json.loads(path.read_text())
        record['result']['profile']['sourceSha'] = 'd' * 40
        path.write_text(json.dumps(record))
        self.assert_code('worker_profile_mismatch', worker.result, OPERATION, PROFILE, self.environ)
        record['result']['profile']['sourceSha'] = PROFILE['sourceSha']
        record['metadata']['pid'] = -1
        path.write_text(json.dumps(record))
        self.assert_code('worker_unavailable', worker.status, OPERATION, PROFILE, self.environ)

    def test_result_reader_retries_a_concurrent_atomic_replacement(self):
        self.environ['JX_TEST_STEPS'] = '1'
        self.launch()
        self.wait_for(self.finished)
        directory = self.state / worker.DIRECTORY / OPERATION
        path = directory / 'result.json'
        replacement = directory / 'replacement'
        replacement.write_bytes(path.read_bytes())
        os.chmod(str(replacement), 0o600)
        actual_open = os.open
        replaced = []
        def racing_open(name, flags, *args, **kwargs):
            if name == 'result.json' and not replaced:
                replaced.append(True)
                os.replace(str(replacement), str(path))
            return actual_open(name, flags, *args, **kwargs)
        with mock.patch.object(worker.os, 'open', side_effect=racing_open):
            self.assertEqual(worker.result(OPERATION, PROFILE, self.environ)['data']['state'], 'succeeded')
        self.assertEqual(replaced, [True])

    def test_popen_failure_is_safe_and_recorded(self):
        with mock.patch.object(worker.subprocess, 'Popen', side_effect=OSError('sensitive path')):
            self.assert_code('worker_unavailable', self.launch)
        self.assertEqual(self.metadata()['state'], 'failed')
        self.assertEqual(self.metadata()['code'], 'worker_unavailable')


if __name__ == '__main__':
    unittest.main()
