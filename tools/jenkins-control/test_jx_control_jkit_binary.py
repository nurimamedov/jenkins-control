"""Optional real-binary checks: JX_TEST_JKIT_BIN=/absolute/path/to/jkit.

Only the test capture seam rewrites the configured host to a loopback fixture.
Production origin validation and installed binaries are never changed.
"""
import io
import json
import os
import pathlib
import re
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock
from urllib.parse import unquote

from jx_control import cli, observation, protocol
from test_jx_control_observation import JOB, ORIGIN, URL, build, report


@unittest.skipUnless(os.environ.get("JX_TEST_JKIT_BIN"), "JX_TEST_JKIT_BIN is not set")
class RealJkitTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = pathlib.Path(self.directory.name)
        executable = pathlib.Path(os.environ["JX_TEST_JKIT_BIN"])
        self.assertTrue(executable.is_absolute() and executable.is_file())
        (root / "jkit").symlink_to(executable)
        self.mode = "normal"
        self.requests = []
        test = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                path = self.path.split("?")[0]
                test.requests.append(path)
                number_match = re.search(r"/(41|42)/", path)
                number = int(number_match.group(1)) if number_match else 42
                code, value = 200, None
                if path == '/queue/api/json':
                    value = {'items': [{'id': 123, 'why': 'Waiting for an executor', 'cancelled': False,
                                       'task': {'name': 'lib_test', 'url': URL}, 'executable': None}]}
                elif path == '/queue/item/123/api/json':
                    value = {'id': 123, 'why': '', 'cancelled': False,
                             'task': {'name': 'lib_test', 'url': URL},
                             'executable': {'number': 42, 'url': URL + '42/'}}
                elif path.endswith("/logText/progressiveText"):
                    body = ("ERROR token=fixture-log-secret\n" + ORIGIN + "/job/BETA/job/Build_Full/99/\n").encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("X-Text-Size", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                elif path.endswith("/testReport/api/json"):
                    if test.mode == "missing":
                        code = 404
                    elif test.mode == "denied" or (test.mode == "baseline_denied" and number == 41):
                        code = 403
                    else:
                        value = report([("old", "FAILED"), ("new", "REGRESSION" if number == 42 else "PASSED"),
                                        ("passed", "PASSED"), ("fixed", "FIXED"), ("skip", "SKIPPED")])
                elif path.endswith("/stages/tree"):
                    value = {"status": "ok", "data": {"complete": True, "stages": [
                        {"id": "1", "name": "Compile", "type": "STAGE", "state": "success" if number == 41 else "failure", "totalDurationMillis": 12,
                         "startTimeMillis": 1750000000123}]}}
                elif path.endswith("/api/json"):
                    value = build(number)
                    value['artifacts'] = [{'fileName': 'report.xml', 'relativePath': 'test reports/report.xml'}]
                    # Keep the validated public URL; only HTTP transport is loopback.
                    value["url"] = URL + str(number) + "/"
                    if test.mode == "context":
                        value["result"] = "SUCCESS" if number == 41 else "FAILURE"
                        value["actions"] = [{"_class": "hudson.model.ParametersAction", "parameters": [
                            {"name": "BUILD_PASSWORD", "value": "fixture-param-secret"},
                            {"name": "SOURCE_SHA", "value": "a" * 40}]}]
                        if number_match is None:
                            # The real GetBuilds tree excludes URL/actions/SCM.
                            value = {"builds": [{key: value[key] for key in
                                                 ("number", "result", "building", "duration", "timestamp")}]}
                            if '{0,1}' not in unquote(self.path):
                                control = build(41)
                                control['result'] = 'SUCCESS'
                                value['builds'].append({key: control[key] for key in
                                                       ('number', 'result', 'building', 'duration', 'timestamp')})
                else:
                    code = 404
                body = json.dumps(value).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever)
        worker.daemon = True
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(lambda: worker.join(timeout=2))
        self.addCleanup(server.shutdown)
        self.origin = "http://127.0.0.1:%d" % server.server_port
        (root / "config.yml").write_text('hosts:\n  "%s":\n    user: fixture\n    token: fixture\n    default: true\n' % self.origin)
        root.chmod(0o700)
        (root / "config.yml").chmod(0o600)
        self.environ = {"PATH": str(root), "JKIT_CONFIG_DIR": str(root), "NO_COLOR": "1"}
        capture = observation.Jkit._capture

        def local_capture(backend, args):
            args = list(args)
            if args != ["--version"]:
                self.assertIn("--host", args)
                index = args.index("--host") + 1
                self.assertEqual(args[index], ORIGIN)
                args[index] = self.origin
            return capture(backend, args)

        patch = mock.patch.object(observation.Jkit, "_capture", local_capture)
        patch.start()
        self.addCleanup(patch.stop)

    def invoke(self, command, *args):
        out = io.StringIO()
        code = cli.main(["--json", "--profile", "alpha-beta", command, JOB] + list(args),
                        environ=self.environ, stdout=out, stderr=io.StringIO())
        value = json.loads(out.getvalue())
        protocol.validate_envelope(value)
        return code, value

    def test_observation_commands_with_real_binary(self):
        for command, builds in (("status", ("42",)), ("stages", ("42",)),
                                ("tests", ("42", "--failed")), ("diff", ("41", "42"))):
            code, value = self.invoke(command, *builds)
            self.assertEqual(code, 0, value)
            self.assertIn(value["data"]["backend"]["version"], observation.BACKEND_VERSIONS)
            if command == "stages" and value["data"]["backend"]["version"] in ("0.10.1-ext.3", "0.10.1-ext.4", "0.10.1-ext.5"):
                self.assertEqual(value["data"]["items"][0]["startTimeMillis"], 1750000000123)
            if command == "tests":
                self.assertEqual([row["name"] for row in value["data"]["items"]], ["old", "new"])
            if command == "diff":
                self.assertFalse(value["data"]["complete"])
                self.assertTrue(all('path' in row for row in value['data']['items'] if row['kind'] == 'stage'))
                self.assertTrue(all('className' in row for row in value['data']['items'] if row['kind'] == 'test'))
        code, value = self.invoke("tests", "42", "--new-failures")
        self.assertEqual(code, 0, value)
        self.assertEqual([row["name"] for row in value["data"]["items"]], ["new"])
        self.assertTrue(self.requests)

    def test_real_binary_errors_reach_adapter(self):
        for mode, command, args, error in (
                ("denied", "diff", ("41", "42"), "backend_failed"),
                ("baseline_denied", "tests", ("42", "--new-failures"), "baseline_unavailable"),
                ("missing", "tests", ("42",), "backend_no_data")):
            self.mode = mode
            code, value = self.invoke(command, *args)
            self.assertNotEqual(code, 0, value)
            self.assertEqual(value["error"]["code"], error)

    def test_binary_filter_flag_and_url_target(self):
        result = subprocess.run([os.environ["JX_TEST_JKIT_BIN"], "test",
                                 self.origin + "/job/ALPHA/job/ci-ops/job/lib_test/", "42", "--failed", "--json"],
                                env=self.environ, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        value = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual([row["status"] for suite in value["suites"] for row in suite["cases"]],
                         ["FAILED", "REGRESSION"])

    def test_context_and_triage_with_real_binary(self):
        self.mode = "context"
        for command in ("context", "triage"):
            code, value = self.invoke(command)
            self.assertEqual(code, 0, value)
            self.assertEqual(value["target"]["builds"], [42])
            self.assertEqual(value["data"]["summary"]["failedStageCount"], 1)
            self.assertTrue(any(row["kind"] == "source" for row in value["data"]["items"]))
            self.assertTrue(any(row["kind"] == "downstream" for row in value["data"]["items"]))
            self.assertNotIn("fixture-param-secret", json.dumps(value))
            self.assertNotIn("fixture-log-secret", json.dumps(value))
            if command == "triage":
                self.assertEqual(value["data"]["summary"]["newFailedTestCount"], 1)
                self.assertEqual(value["data"]["summary"]["baselineResult"], "SUCCESS")

    def test_structured_log_and_last_green_with_real_binary(self):
        self.mode = 'context'
        code, value = self.invoke('log', '42', '--tail', '5', '--contains', 'ERROR')
        self.assertEqual(code, 0, value)
        self.assertEqual(len(value['data']['items']), 1)
        self.assertIn('ERROR', value['data']['items'][0]['text'])
        self.assertNotIn('fixture-log-secret', json.dumps(value))
        code, value = self.invoke('triage', '42', '--last-green', '--baseline-limit', '2')
        self.assertEqual(code, 0, value)
        self.assertEqual(value['data']['summary']['baselineBuild'], 41)
        self.assertEqual(value['data']['summary']['baselineSelection'], 'last_successful')
        code, value = self.invoke('tests', '42', '--new-failures', '--baseline', '41')
        self.assertEqual(code, 0, value)
        self.assertEqual([row['name'] for row in value['data']['items']], ['new'])

    def test_queue_and_artifact_metadata_with_real_binary(self):
        code, value = self.invoke('queue')
        self.assertEqual(code, 0, value)
        self.assertEqual(value['data']['items'][0]['queueId'], 123)
        code, value = self.invoke('queue', '--id', '123')
        self.assertEqual(code, 0, value)
        self.assertEqual(value['data']['items'][0]['buildNumber'], 42)
        code, value = self.invoke('artifacts', '42')
        self.assertEqual(code, 0, value)
        self.assertEqual(value['data']['items'][0]['url'], URL + '42/artifact/test%20reports/report.xml')
        self.assertFalse(any('/artifact/' in path for path in self.requests))
