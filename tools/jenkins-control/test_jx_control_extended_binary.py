"""Optional actual-binary reads over loopback: set JX_TEST_JKIT_BIN to the pinned binary."""
import argparse
import copy
import json
import os
import pathlib
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from jx_control import extended, observation
from test_jx_control_observation import JOB, ORIGIN, URL, build
from test_jx_control_protocol import PROFILE


@unittest.skipUnless(os.environ.get('JX_TEST_JKIT_BIN'), 'JX_TEST_JKIT_BIN is not set')
class ExtendedBinaryTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = pathlib.Path(self.directory.name)
        executable = pathlib.Path(os.environ['JX_TEST_JKIT_BIN'])
        self.assertTrue(executable.is_absolute() and executable.is_file())
        self.requests, self.writes = [], []
        self.building = False
        test = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                test.writes.append(self.path)
                self.send_error(500)

            def do_GET(self):
                path = self.path.split('?')[0]
                test.requests.append(path)
                if path == '/computer/api/json':
                    value = {'computer': [{'executors': [{'currentExecutable': {'url': URL + '42/', 'timestamp': 123}}],
                                           'oneOffExecutors': []}]}
                elif path.endswith('/config.xml'):
                    body = ('<flow-definition><disabled>false</disabled><description>omitted-description-secret</description>'
                            '<definition class="org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition">'
                            '<scriptPath>Jenkinsfile</scriptPath><scm class="hudson.plugins.git.GitSCM">'
                            '<userRemoteConfigs><hudson.plugins.git.UserRemoteConfig>'
                            '<url>https://user:embedded-secret@git.example/repo.git</url>'
                            '<credentialsId>omitted-credential-secret</credentialsId>'
                            '</hudson.plugins.git.UserRemoteConfig></userRemoteConfigs>'
                            '<branches><hudson.plugins.git.BranchSpec><name>main</name>'
                            '</hudson.plugins.git.BranchSpec></branches></scm></definition></flow-definition>').encode('utf-8')
                    self.respond(body, 'application/xml')
                    return
                elif path == '/job/ALPHA/job/ci-ops/job/lib_test/api/json':
                    value = {'builds': [build()], 'lastBuild': {'number': 42},
                             '_class': 'org.jenkinsci.plugins.workflow.job.WorkflowJob', 'fullName': JOB, 'url': URL}
                elif path == '/job/ALPHA/job/ci-ops/job/lib_test/42/api/json':
                    value = dict(build(), result='' if test.building else 'SUCCESS', building=test.building)
                    value['actions'] = [
                        {'_class': 'hudson.model.ParametersAction', 'parameters': [
                            {'name': 'PASSWORD', 'value': 'cross-field-secret'}]},
                        {'_class': 'jenkins.scm.api.SCMRevisionAction', 'revision': {'_class': 'GitRevision', 'hash': 'a' * 40}},
                        {'_class': 'org.jenkinsci.plugins.workflow.libs.LibrariesAction', 'libraries': [
                            {'name': 'ci', 'version': 'b' * 40, 'trusted': False}]},
                        {'_class': 'hudson.plugins.git.util.BuildData', 'remoteUrls': [
                            'https://user:embedded-secret@git.example/repo.git'],
                         'lastBuiltRevision': {'SHA1': 'b' * 40, 'branch': [{'name': 'cross-field-secret'}]}}]
                else:
                    self.send_error(404)
                    return
                self.respond(json.dumps(value).encode('utf-8'), 'application/json')

            def respond(self, body, content_type):
                self.send_response(200)
                self.send_header('Content-Type', content_type)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever)
        worker.daemon = True
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(lambda: worker.join(timeout=2))
        self.addCleanup(server.shutdown)
        local_origin = 'http://127.0.0.1:%d' % server.server_port
        root.chmod(0o700)
        config = root / 'config.yml'
        config.write_text('hosts:\n  "%s":\n    user: fixture\n    token: fixture\n    default: true\n' % local_origin)
        config.chmod(0o600)
        self.environ = {'JX_JKIT_BIN': str(executable), 'JKIT_CONFIG_DIR': str(root), 'NO_COLOR': '1',
                        'JENKINS_API_TOKEN': 'cross-field-secret'}
        capture = observation.Jkit._capture

        def local_capture(backend, args):
            args = list(args)
            if args != ['--version']:
                self.assertIn('--host', args)
                index = args.index('--host') + 1
                self.assertEqual(args[index], ORIGIN)
                args[index] = local_origin
            return capture(backend, args)

        patch = mock.patch.object(observation.Jkit, '_capture', local_capture)
        patch.start()
        self.addCleanup(patch.stop)

    def invoke(self, command, builds=(), timeout=10):
        namespace = argparse.Namespace(command=command, target=JOB, builds=list(builds), limit=100, timeout=timeout)
        target = extended.prepare(namespace, self.environ)
        profile = copy.deepcopy(PROFILE)
        value = extended.observe(namespace, target, profile, {'async': False, 'wait': False}, self.environ)
        extended.validate(value)
        text = json.dumps(value)
        for secret in ('embedded-secret', 'cross-field-secret', 'omitted-description-secret', 'omitted-credential-secret'):
            self.assertNotIn(secret, text)
        self.assertEqual(self.writes, [])
        return value

    def test_running_inspect_sources_and_terminal_wait(self):
        running = self.invoke('running')
        self.assertEqual(running['data']['items'][0]['number'], 42)
        inspected = self.invoke('inspect')
        self.assertEqual(inspected['data']['items'][0]['class'], 'org.jenkinsci.plugins.workflow.job.WorkflowJob')
        self.assertEqual(inspected['data']['items'][1]['scriptPath'], 'Jenkinsfile')
        sourced = self.invoke('sources')
        self.assertEqual(sourced['target']['builds'], [42])
        self.assertEqual([row['kind'] for row in sourced['data']['items']], ['pipeline_revision', 'library', 'checkout'])
        self.assertEqual(sourced['data']['items'][1]['resolution'], 'pinned')
        waited = self.invoke('wait', ['42'])
        self.assertTrue(waited['data']['summary']['finished'])
        self.assertEqual(waited['data']['summary']['state'], 'completed')
        self.assertIn('/computer/api/json', self.requests)
        self.assertIn('/job/ALPHA/job/ci-ops/job/lib_test/config.xml', self.requests)

    def test_live_build_stays_pending_with_bounded_wait(self):
        self.building = True
        value = self.invoke('wait', ['42'], timeout=1)
        self.assertFalse(value['data']['complete'])
        self.assertEqual(value['data']['summary']['state'], 'running')
        self.assertFalse(value['data']['summary']['finished'])


if __name__ == '__main__':
    unittest.main()
