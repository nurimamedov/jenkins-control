"""Offline wrapper boundary tests; production never accepts fixture pins."""
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from jx_control import cli, protocol
from capture_legacy_jx_contract import closed_environment, run, VALIDATION
import test_jx_control_observation as fixtures

JOB = fixtures.JOB


ROOT = pathlib.Path(__file__).resolve().parent


class ExplicitBackendTest(unittest.TestCase):
    setUp = fixtures.ObservationTest.setUp
    invoke = fixtures.ObservationTest.invoke
    recorded = fixtures.ObservationTest.recorded
    # Reuse the fake executable fixture without inheriting its test suite.
    def test_explicit_backend_wins_and_invalid_never_falls_back(self):
        executable = pathlib.Path(self.environ['PATH']) / 'jkit'
        self.environ['JX_JKIT_BIN'] = str(executable)
        self.environ['PATH'] = '/nonexistent'
        code, value, text = self.invoke(['status', JOB, '42'])
        self.assertEqual(code, 0, text)
        self.environ['PATH'] = str(executable.parent)
        for value in ('', 'jkit', str(executable.parent), str(executable) + '-missing'):
            self.calls.unlink()
            self.environ['JX_JKIT_BIN'] = value
            code, envelope, text = self.invoke(['status', JOB, '42'])
            self.assertNotEqual(code, 0, text)
            self.assertEqual(envelope['error']['code'], 'backend_unavailable')
            self.assertEqual(self.recorded(), [])
            self.calls.touch()


@unittest.skipUnless(os.environ.get('JX_LEGACY_WRAPPER'), 'JX_LEGACY_WRAPPER not set')
class WrapperTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='jx-wrapper-')
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name).resolve()
        self.repo = self.root / 'tooling with spaces $literal'
        self.tools = self.repo / 'tools' / 'jenkins-control'
        self.tools.mkdir(parents=True)
        shutil.copytree(str(ROOT / 'jx_control'), str(self.tools / 'jx_control'),
                        ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for name in ('prepare_jx_wrapper.py', 'jx_wrapper_launcher.py', 'capture_legacy_jx_contract.py', 'job_control.py'):
            shutil.copyfile(str(ROOT / name), str(self.tools / name))
        (self.repo / '.gitignore').write_text('__pycache__/\n*.py[cod]\n*.so\n')
        self.git('init', '-q')
        self.git('add', '.')
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-qm', 'Wrapper fixture')
        self.git('remote', 'add', 'origin', 'https://gitlab.example.com/products/alpha/alpha_ci.git')
        self.env = closed_environment(self.root)
        self.env['JX_STATE_DIR'] = str(self.root / 'state')
        self.legacy = pathlib.Path(os.environ['JX_LEGACY_WRAPPER'])
        self.backend = self.root / 'backend with spaces'
        self.backend.write_text('#!/bin/sh\nprintf "jkit version 0.10.1-ext.2\\n"\n')
        self.backend.chmod(0o700)
        spec = importlib.util.spec_from_file_location('wrapper_fixture_prepare', str(self.tools / 'prepare_jx_wrapper.py'))
        self.prepare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.prepare)
        self.out = self.root / 'ci' / 'tools' / 'jx'
        self.out.parent.mkdir(parents=True)

    def git(self, *args):
        return subprocess.check_output(['/usr/bin/git'] + list(args), cwd=str(self.repo),
                                       env={'PATH': '/usr/bin:/bin', 'GIT_CONFIG_NOSYSTEM': '1',
                                            'GIT_CONFIG_GLOBAL': '/dev/null'}, stderr=subprocess.PIPE)

    def generate(self):
        # The production CLI has a fixed release allowlist. Only this module's
        # in-process test copy accepts the private fake backend.
        digest = hashlib.sha256(self.backend.read_bytes()).hexdigest()
        with mock.patch.object(self.prepare, 'APPROVED_JKIT_SHA256', digest):
            self.prepare.prepare(self.legacy, self.backend, self.out)

    def invoke(self, argv, cwd=None):
        return subprocess.run([str(self.out)] + argv, cwd=str(cwd or self.repo),
                              env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=10)

    def assert_envelope(self, result, code=0):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stderr, '')
        value = json.loads(result.stdout)
        protocol.validate_envelope(value)
        return value

    def test_candidate_preserves_legacy_bytes_help_validation_and_backend_argv(self):
        original = self.legacy.read_bytes()
        self.generate()
        self.assertTrue(self.out.read_bytes().endswith(original))
        self.assertEqual(self.legacy.read_bytes(), original)
        legacy_copy = self.out.parent / 'legacy'
        legacy_copy.write_bytes(original)
        legacy_copy.chmod(0o700)
        probes = [[], ['help'], ['auth-check'],
                  ['build', 'config', 'VALUE=status'], ['abort', 'status', '42', '--wait'],
                  ['--tool-root', 'config', '--tool-sha', 'status', 'build'],
                  ['--unknown', 'config']]
        probes += [argv for argv, unused in VALIDATION]
        for argv in probes:
            with self.subTest(argv=argv):
                if argv and argv[0] in ('build','abort','copy-job','diagnose'):
                    self.assertNotEqual(run(self.out,argv,self.env)['exitCode'],0)
                else:self.assertEqual(run(self.out, argv, self.env), run(legacy_copy, argv, self.env))

    def test_diagnostic_help_routes_before_legacy_authentication(self):
        self.generate()
        result=self.invoke(['diagnose','--help'])
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('--stage-limit',result.stdout)

    def test_current_legacy_snapshot_preserves_copy_job_guards(self):
        self.legacy = ROOT / 'fixtures' / 'legacy_jx_v2.sh'
        self.generate()
        self.assertTrue(self.out.read_bytes().endswith(self.legacy.read_bytes()))
        self.assertIn('copy-job',self.invoke(['--help']).stdout)
        self.assertIn('--confirm',self.invoke(['copy-job','--help']).stdout)
        original = self.out.parent / 'legacy-v2'
        original.write_bytes(self.legacy.read_bytes())
        original.chmod(0o700)
        for args in ([], ['ALPHA/a/src', 'ALPHA/a/dst'],
                     ['ALPHA/a/src', 'ALPHA/a/dst', '--confirm', 'yes'],
                     ['OTHER/a/src', 'OTHER/a/dst', '--confirm', 'CREATE'],
                     ['ALPHA/a/src', 'ALPHA/a/d st', '--confirm', 'CREATE'],
                     ['ALPHA/a/src', 'ALPHA/a/../x', '--confirm', 'CREATE'],
                     ['ALPHA/a/src', 'ALPHA/a/src', '--confirm', 'CREATE'],
                     ['ALPHA/a/src', 'ALPHA/b/dst', '--confirm', 'CREATE']):
            command = ['copy-job'] + args
            result = run(self.out, command, self.env)
            self.assertNotEqual(result['exitCode'], 0)
            self.assertNotEqual(run(original,command,self.env)['exitCode'],0)

    def test_new_namespace_never_sources_workspace_secrets_and_preserves_argv(self):
        self.generate()
        secret = self.root / 'ci' / '.secrets' / 'ci-connections.env'
        secret.parent.mkdir()
        marker = self.root / 'sourced'
        secret.write_text("printf sourced > '%s'\nexit 91\n" % marker)
        result = self.assert_envelope(self.invoke(['--json', 'capabilities']))
        self.assertEqual(result['data']['stage'], 5)
        self.assertFalse(result['data']['disabled']['shellRouting'])
        for command in ('status', 'stages', 'tests', 'diff', 'context', 'triage', 'gate', 'op', 'config', 'queue', 'artifacts'):
            self.assert_envelope(self.invoke(['--json', command]), 2)
            self.assertEqual(self.invoke([command, '--help']).returncode, 0)
        self.assert_envelope(self.invoke(['operations']))
        text = self.invoke(['--text', 'capabilities'])
        self.assertEqual(text.returncode, 0, text.stderr)
        self.assertIn('operations', text.stdout)
        self.assertFalse(text.stdout.lstrip().startswith('{'))
        help_result = self.invoke(['config', 'plan', '--help'])
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn('--from-xml', help_result.stdout)
        self.assertFalse(marker.exists())
        human = self.invoke(['status'])
        self.assertEqual(human.returncode, 2)
        self.assertEqual(human.stdout, '')
        self.assertIn('Request arguments are invalid', human.stderr)
        for prefix in (['--profile=alpha-beta', '--protocol=1', '--jsonl'], ['-y'],
                       ['--async', '--json'], ['--wait', '--json']):
            self.assert_envelope(self.invoke(prefix + ['capabilities']))
        self.assert_envelope(self.invoke(['--json', 'doctor']))
        for argv in (['--profile', 'status', '--json', 'capabilities'],
                     ['--json', '--nonsense', 'config'], ['--json', 'build', 'config'],
                     ['--json', '--profile'], ['--protocol=99', '--json', 'capabilities']):
            self.assert_envelope(self.invoke(argv), 2)
        self.assertFalse(marker.exists())
        self.assertEqual(self.invoke(['help']).returncode, 91)
        self.assertTrue(marker.exists())

    def test_runtime_backend_and_launcher_drift_fail_before_execution(self):
        self.generate()
        self.repo.chmod(0o777)
        self.assert_envelope(self.invoke(['--json', 'capabilities']), 5)
        self.repo.chmod(0o755)
        for path in (self.backend, self.tools / 'jx_wrapper_launcher.py',
                     self.tools / 'jx_control' / 'cli.py'):
            before = path.read_bytes()
            path.write_bytes(before + b'\nraise RuntimeError("private-sentinel")\n')
            result = self.assert_envelope(self.invoke(['--json', 'capabilities']), 5)
            self.assertEqual(result['error']['code'], 'wrapper_unavailable')
            self.assertNotIn('private-sentinel', json.dumps(result))
            path.write_bytes(before)
        extra = self.tools / 'jx_control' / 'extra.py'
        extra.write_text('raise RuntimeError("injected")')
        self.assert_envelope(self.invoke(['--json', 'capabilities']), 5)
        extra.unlink()
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '--allow-empty', '-qm', 'Different HEAD')
        self.assert_envelope(self.invoke(['--json', 'capabilities']), 5)

    def test_caller_imports_and_ignored_bytecode_cannot_execute(self):
        self.generate()
        injection = self.root / 'injection'
        injection.mkdir()
        (injection / 'json.py').write_text('raise RuntimeError("import-sentinel")')
        (injection / 'sitecustomize.py').write_text('raise RuntimeError("import-sentinel")')
        (injection / 'jx_control.py').write_text('raise RuntimeError("import-sentinel")')
        self.env['PYTHONPATH'] = str(injection)
        self.env['PYTHONHOME'] = str(injection)
        # Invalid ignored bytecode/native artifacts must never be read.
        (self.tools / 'jx_control' / 'cli.pyc').write_bytes(b'injected')
        (self.tools / 'jx_control' / 'cli.so').write_bytes(b'injected')
        self.assert_envelope(self.invoke(['--json', 'capabilities']))
        value = self.assert_envelope(self.invoke(['--json', 'capabilities'], cwd=injection), 2)
        self.assertEqual(value['error']['code'], 'profile_not_found', 'caller cwd must be retained')

    def test_preparer_rejects_unknown_identity_overwrite_and_dirty_sources(self):
        with self.assertRaises(ValueError):
            self.prepare.prepare(self.legacy, self.backend, self.out)
        self.assertFalse(self.out.exists())

        self.generate()
        before = self.out.read_bytes()
        with self.assertRaises((ValueError, OSError)):
            self.generate()
        self.assertEqual(self.out.read_bytes(), before)
        self.out.unlink()
        changed = self.tools / 'jx_control' / 'cli.py'
        changed.write_bytes(changed.read_bytes() + b'\n# drift\n')
        with self.assertRaises(ValueError):
            self.generate()
        self.assertFalse(self.out.exists())

    def test_new_backend_arguments_and_pin_override(self):
        data = self.root / 'data.json'
        calls = self.root / 'calls.jsonl'
        data.write_text(json.dumps({'version': 'jkit version 0.6.0-ext.4',
                                   'responses': {'status:42': {'value': fixtures.build()}}}))
        self.backend.write_text('#!' + sys.executable + '\n' + fixtures.FAKE)
        self.env.update(JX_TEST_DATA=str(data), JX_TEST_CALLS=str(calls),
                        JX_JKIT_BIN='/invalid/ambient/backend', JX_ENGINE='cli')
        self.generate()
        value = self.assert_envelope(self.invoke(['--json', 'status', JOB, '42']))
        self.assertEqual(value['data']['backend']['version'], '0.6.0-ext.4')
        recorded = [json.loads(line) for line in calls.read_text().splitlines()]
        self.assertEqual(recorded[0], ['--version'])
        self.assertEqual(recorded[1][:3], ['status', JOB, '42'])
        self.assertEqual(recorded[1][recorded[1].index('--host') + 1], fixtures.ORIGIN)

    def test_preparation_refuses_legacy_input_and_unsafe_destinations(self):
        original = self.legacy
        self.legacy = self.root / 'untrusted-wrapper'
        marker = self.root / 'executed'
        self.legacy.write_text("#!/bin/sh\nprintf x > '%s'\n" % marker)
        self.legacy.chmod(0o700)
        with self.assertRaises(ValueError):
            self.generate()
        self.assertFalse(marker.exists())
        self.legacy.unlink()
        os.mkfifo(str(self.legacy))
        with self.assertRaises(ValueError):
            self.generate()
        self.legacy = original
        self.out.symlink_to(marker)
        with self.assertRaises(OSError):
            self.generate()
        self.assertFalse(marker.exists())
        self.out.unlink()
        self.out.parent.chmod(0o777)
        with self.assertRaises(ValueError):
            self.generate()
        self.out.parent.chmod(0o700)
        self.out = original
        original_bytes = original.read_bytes()
        with self.assertRaises(OSError):
            self.generate()
        self.assertEqual(original.read_bytes(), original_bytes)

    def test_local_gate_config_cwd_and_approval_semantics(self):
        import test_job_control as legacy_fixtures
        fixture = legacy_fixtures.BootstrapPlanTest()
        fixture.setUp()
        (self.repo / 'before.xml').write_text(fixture.current)
        self.generate()
        planned = self.assert_envelope(self.invoke(['--yes', 'gate', 'alpha', '--branch', 'feature/example',
                  '--sha', 'a' * 40, '--idempotency-key', 'wrapper-gate']))
        denied = self.assert_envelope(self.invoke(['--yes', 'op', 'resume', planned['operationId']]), 4)
        self.assertEqual(denied['error']['code'], 'gate_approval_required')
        self.assert_envelope(self.invoke(['--json', 'op', 'status', planned['operationId']]))
        planned = self.assert_envelope(self.invoke(['--json', 'config', 'plan', 'bootstrap-sha-parameter', JOB,
                  '--parameter', 'ALPHA_CI_GIT_COMMIT', '--source-sha', 'a' * 40,
                  '--idempotency-key', 'wrapper-config', '--from-xml', 'before.xml']))
        self.assert_envelope(self.invoke(['--yes', 'config', 'apply', planned['operationId']]), 4)
        self.assert_envelope(self.invoke(['--json', 'config', 'status', planned['operationId']]))
        self.assert_envelope(self.invoke(['--json', 'config', 'export', planned['operationId'], '--out', 'export.json']))
        self.assertTrue((self.repo / 'export.json').is_file())

    def test_missing_interpreter_backend_symlinks_and_staged_drift(self):
        self.generate()
        source = self.out.read_text()
        # Simulate removal of the pinned interpreter in this private candidate.
        self.out.write_text(source.replace(str(pathlib.Path(sys.executable).resolve()), '/missing/python'))
        self.assert_envelope(self.invoke(['--json', 'capabilities']), 5)
        self.out.write_text(source)
        before = self.backend.read_bytes()
        self.backend.unlink()
        self.assert_envelope(self.invoke(['--json', 'capabilities']), 5)
        self.backend.symlink_to(self.root / 'missing')
        self.assert_envelope(self.invoke(['--json', 'capabilities']), 5)
        self.backend.unlink()
        self.backend.write_bytes(before)
        self.backend.chmod(0o700)
        path = self.tools / 'jx_control' / 'cli.py'
        source = path.read_bytes()
        path.write_bytes(source + b'\n# staged drift\n')
        self.git('add', str(path))
        path.write_bytes(source)
        self.assert_envelope(self.invoke(['--json', 'capabilities']), 5)
        self.git('reset', '-q', 'HEAD', '--', str(path))
        self.git('update-index', '--assume-unchanged', str(path))
        path.write_bytes(source + b'\n# hidden drift\n')
        self.assert_envelope(self.invoke(['--json', 'capabilities']), 5)

    @unittest.skipUnless(os.environ.get('JX_TEST_JKIT_BIN'), 'JX_TEST_JKIT_BIN not set')
    def test_approved_compiled_binary_through_generated_wrapper(self):
        from test_jx_control_jkit_binary import RealJkitTest
        fixture = RealJkitTest('test_observation_commands_with_real_binary')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        # Commit a test-only transport seam into the private fixture checkout.
        # No source or env override exists in the production wrapper/launcher.
        path = self.tools / 'jx_control' / 'observation.py'
        source = path.read_text().replace('    def _capture(self, arguments):\n',
            '    def _capture(self, arguments):\n'
            '        arguments = list(arguments)\n'
            '        if "--host" in arguments:\n'
            '            arguments[arguments.index("--host") + 1] = %r\n' % fixture.origin)
        path.write_text(source)
        self.git('add', str(path))
        self.git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                 'commit', '-qm', 'Loopback transport fixture')
        self.prepare.prepare(self.legacy, pathlib.Path(os.environ['JX_TEST_JKIT_BIN']), self.out)
        self.env['JKIT_CONFIG_DIR'] = fixture.environ['JKIT_CONFIG_DIR']
        for command, builds in (('status', ['42']), ('stages', ['42']),
                                ('tests', ['42', '--failed']), ('diff', ['41', '42']),
                                ('log', ['42', '--tail', '5'])):
            value = self.assert_envelope(self.invoke(['--json', command, JOB] + builds))
            self.assertEqual(value['data']['backend']['version'], '0.10.1-ext.4')
        fixture.mode = 'context'
        for command in ('context', 'triage'):
            self.assert_envelope(self.invoke(['--json', command, JOB]))
        self.assert_envelope(self.invoke(['--json', 'triage', JOB, '42', '--last-green', '--baseline-limit', '2']))
        self.assertTrue(fixture.requests)


class StartupDeadlineTest(unittest.TestCase):
    def test_inherited_start_reaches_gate_and_config_deadlines(self):
        import io
        from jx_control.errors import ControlError
        began = time.monotonic() - 10
        for args in (['gate', 'alpha', '--branch', 'feature/example', '--sha', 'a' * 40,
                      '--idempotency-key', 'deadline', '--timeout', '1'],
                     ['config', 'status', 'op_' + 'a' * 64, '--timeout', '1']):
            with mock.patch.object(cli, 'resolve_profile', side_effect=ControlError('profile_not_found', '', 2)) as resolve:
                cli.main(['--json'] + args, environ={}, started=began, stdout=io.StringIO())
            self.assertEqual(resolve.call_args[1]['deadline'], began + 1)



if __name__ == '__main__':
    unittest.main()
