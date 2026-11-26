"""Optional full gate workflow against a compiled ext.3 and loopback Jenkins.

Set JX_TEST_JKIT_BIN to the candidate. Only test capture rewrites HTTP transport
and the returned receipt origin; production origin and identity checks remain.
GitLab's HTTP seam is mocked; its branch and commit-status parsers still run.
"""
import copy
import io
import json
import os
import pathlib
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from unittest import mock

from jx_control import cli, gate_evidence, observation, protocol
from test_jx_control_observation import JOB, ORIGIN, URL, build, report

SHA = "a" * 40
BRANCH = "feature/example"
JOB_PATH = "/job/ALPHA/job/ci-ops/job/lib_test/"


@unittest.skipUnless(os.environ.get("JX_TEST_JKIT_BIN"), "JX_TEST_JKIT_BIN is not set")
class GateBinaryTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = pathlib.Path(self.directory.name)
        self.root = root
        executable = pathlib.Path(os.environ["JX_TEST_JKIT_BIN"])
        self.assertTrue(executable.is_absolute() and executable.is_file())
        (root / "jkit").symlink_to(executable)
        self.mode = "normal"
        self.queue_expired = False
        self.requests, self.commands, self.posts, self.gitlab_paths = [], [], [], []
        self.row = dict(build(), result="SUCCESS", queueId=123,
                        actions=[{"_class": "hudson.model.ParametersAction", "parameters": [
                            {"name": "ALPHA_CI_GIT_BRANCH", "value": BRANCH},
                            {"name": "ALPHA_CI_GIT_COMMIT", "value": SHA}]}])
        self.evidence = {"expectedSha": SHA, "checkoutSha": SHA, "testedSha": SHA,
                         "checkoutReportedSha": "b" * 40, "testCount": "1", "buildUrl": URL + "42/"}
        self.junit = report([("case", "PASSED")])
        test = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, value, code=200):
                body = value if isinstance(value, bytes) else json.dumps(value).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                parsed = urlsplit(self.path)
                path = parsed.path
                test.requests.append(("GET", path))
                if path == "/crumbIssuer/api/json":
                    return self.reply({}, 404)
                if path == "/queue/item/123/api/json":
                    if test.queue_expired:
                        return self.reply({}, 404)
                    return self.reply({"id": 123, "cancelled": False, "task": {"name": "lib_test", "url": URL},
                                       "executable": {"number": 42, "url": URL + "42/"}})
                if path == JOB_PATH + "api/json":
                    return self.reply({"builds": [{"number": 42}]})
                if path == JOB_PATH + "42/api/json":
                    if "artifacts" in parse_qs(parsed.query).get("tree", [""])[0]:
                        return self.reply({"artifacts": [{"fileName": "ci-gate-evidence.json", "relativePath": "ci-gate-evidence.json"}]})
                    return self.reply(test.row)
                if path == JOB_PATH + "42/artifact/ci-gate-evidence.json":
                    if test.mode == "artifact_missing":
                        return self.reply({}, 404)
                    return self.reply(test.evidence)
                if path == JOB_PATH + "42/testReport/api/json":
                    return self.reply(test.junit)
                self.reply({}, 404)

            def do_POST(self):
                test.requests.append(("POST", self.path))
                if self.headers.get("Transfer-Encoding") == "chunked":
                    chunks = []
                    while True:
                        size = int(self.rfile.readline().split(b";", 1)[0], 16)
                        if size == 0:
                            self.rfile.readline()
                            break
                        chunks.append(self.rfile.read(size))
                        self.rfile.read(2)
                    body = b"".join(chunks)
                else:
                    body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                test.posts.append((self.path, parse_qs(body.decode("utf-8"))))
                if test.mode == "disconnect":
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.connection.close()
                    return
                self.send_response(201)
                if test.mode != "missing_receipt":
                    self.send_header("Location", test.origin + "/queue/item/123/")
                self.send_header("Content-Length", "0")
                self.end_headers()

        server = HTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever)
        worker.daemon = True
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(lambda: worker.join(timeout=2))
        self.addCleanup(server.shutdown)
        self.origin = "http://127.0.0.1:%d" % server.server_port
        config = root / "config.yml"
        config.write_text('hosts:\n  "%s":\n    user: fixture\n    token: fixture\n    default: true\n' % self.origin)
        root.chmod(0o700)
        config.chmod(0o600)
        self.environ = {"PATH": str(root), "JKIT_CONFIG_DIR": str(root), "NO_COLOR": "1",
                        "JX_STATE_DIR": str(root / "state"), "GITLAB_TOKEN": "fixture-gitlab-secret"}
        capture = observation.Jkit._capture

        def local_capture(backend, arguments):
            args = list(arguments)
            self.commands.append(list(args))
            self.assertNotIn("GITLAB_TOKEN", backend.environ)
            if args != ["--version"]:
                self.assertIn("--host", args)
                index = args.index("--host") + 1
                self.assertEqual(args[index], ORIGIN)
                args[index] = self.origin
            payload, warned = capture(backend, args)
            if args[0] == "run":
                if self.mode == "interrupted_after_post":
                    raise KeyboardInterrupt()
                receipt = json.loads(payload.decode("utf-8"))
                self.assertEqual(receipt["queueUrl"], self.origin + "/queue/item/123/")
                receipt["queueUrl"] = ORIGIN + "/queue/item/123/"
                payload = json.dumps(receipt).encode("utf-8")
            return payload, warned

        patch = mock.patch.object(observation.Jkit, "_capture", local_capture)
        patch.start()
        self.addCleanup(patch.stop)

        def gitlab_get(reader, path):
            reader._remaining()
            self.gitlab_paths.append(path)
            if path == "/api/v4/projects/6215/repository/branches/feature%2Fexample":
                return {"name": BRANCH, "commit": {"id": SHA}}, None
            expected = "/api/v4/projects/6215/repository/commits/%s/statuses?name=lib-tests&all=true&per_page=100&page=1" % SHA
            self.assertEqual(path, expected)
            return [{"id": 1, "name": "lib-tests", "sha": SHA, "target_url": URL + "42/", "status": "success"}], None

        patch = mock.patch.object(gate_evidence.GitLab, "_get", gitlab_get)
        patch.start()
        self.addCleanup(patch.stop)

    def invoke(self, *args):
        out = io.StringIO()
        code = cli.main(["--json", "--profile", "alpha-beta"] + list(args),
                        environ=self.environ, stdout=out, stderr=io.StringIO())
        value = json.loads(out.getvalue())
        protocol.validate_envelope(value)
        self.assertNotIn("fixture-gitlab-secret", out.getvalue())
        return code, value

    def plan(self, key="binary-gate"):
        code, value = self.invoke("gate", "alpha", "--branch", BRANCH, "--sha", SHA, "--idempotency-key", key)
        self.assertEqual(code, 0, value)
        self.assertEqual(value["data"]["state"], "planned")
        return value

    def resume(self, value, approve=False):
        args = ["op", "resume", value["operationId"]]
        if approve:
            args += ["--approve", value["data"]["requestHash"]]
        return self.invoke(*args)

    def test_compiled_gate_plan_approval_receipt_and_exact_success(self):
        planned = self.plan()
        self.assertEqual(planned["operationId"], self.plan()["operationId"])
        code, denied = self.resume(planned)
        self.assertNotEqual(code, 0, denied)
        self.assertEqual(self.commands, [])
        self.assertEqual(self.requests, [])
        self.assertEqual(self.gitlab_paths, [])
        code, queued = self.resume(planned, approve=True)
        self.assertEqual(code, 0, queued)
        self.assertEqual(queued["data"]["state"], "queued")
        self.assertEqual(queued["data"]["receipt"], {"job": JOB, "queueId": 123, "queueUrl": ORIGIN + "/queue/item/123/"})
        self.assertNotIn(("GET", "/queue/item/123/api/json"), self.requests)
        self.assertEqual(self.posts, [(JOB_PATH + "buildWithParameters", {"ALPHA_CI_GIT_BRANCH": [BRANCH], "ALPHA_CI_GIT_COMMIT": [SHA]})])
        code, done = self.resume(queued)
        self.assertEqual(code, 0, done)
        self.assertEqual(done["data"]["state"], "succeeded")
        self.assertEqual(done["data"]["buildNumber"], 42)
        self.assertIn(("GET", JOB_PATH + "42/artifact/ci-gate-evidence.json"), self.requests)
        self.assertIn(("GET", JOB_PATH + "42/testReport/api/json"), self.requests)
        self.assertEqual(len(self.gitlab_paths), 2)
        commands = copy.deepcopy(self.commands)
        self.resume(done)
        self.invoke("op", "status", done["operationId"])
        self.assertEqual(self.commands, commands)
        self.assertEqual(len(self.posts), 1)
        for path in (self.root / "state").rglob("*"):
            if path.is_file():
                self.assertNotIn(b"fixture-gitlab-secret", path.read_bytes())

    def test_missing_or_interrupted_receipt_never_posts_again(self):
        for mode in ("missing_receipt", "interrupted_after_post", "disconnect"):
            with self.subTest(mode=mode):
                self.mode = mode
                planned = self.plan(mode)
                before = len(self.posts)
                code, unknown = self.resume(planned, approve=True)
                self.assertEqual(code, 7, unknown)
                self.assertEqual(unknown["data"]["state"], "needs_reconciliation")
                self.assertIsNone(unknown["data"]["receipt"])
                self.assertEqual(len(self.posts), before + 1)
                commands = copy.deepcopy(self.commands)
                for unused in range(2):
                    code, repeated = self.resume(planned, approve=True)
                    self.assertEqual(repeated["data"]["state"], "needs_reconciliation")
                self.assertEqual(self.commands, commands)
                self.assertEqual(len(self.posts), before + 1)

    def test_expired_queue_recovers_only_exact_queue_id_and_parameters(self):
        planned = self.plan()
        code, queued = self.resume(planned, approve=True)
        self.assertEqual(code, 0, queued)
        self.queue_expired = True
        self.row["queueId"] = 999
        code, unknown = self.resume(queued)
        self.assertEqual(code, 7, unknown)
        self.assertEqual(unknown["data"]["state"], "needs_reconciliation")
        self.assertNotIn(("GET", JOB_PATH + "42/artifact/ci-gate-evidence.json"), self.requests)
        self.row["queueId"] = 123
        self.row["actions"][0]["parameters"][0]["value"] = "feature/other"
        code, unknown = self.resume(queued)
        self.assertEqual(code, 7, unknown)
        self.assertEqual(unknown["data"]["state"], "needs_reconciliation")
        self.row["actions"][0]["parameters"][0]["value"] = BRANCH
        code, done = self.resume(queued)
        self.assertEqual(code, 0, done)
        self.assertEqual(done["data"]["state"], "succeeded")
        self.assertIn(("GET", JOB_PATH + "api/json"), self.requests)
        self.assertEqual(len(self.posts), 1)

    def test_compiled_evidence_and_junit_must_match(self):
        for key, value, expected in (("checkoutSha", "b" * 40, "evidence_sha_mismatch"),
                                     ("testCount", "2", "evidence_test_count_mismatch")):
            with self.subTest(field=key):
                self.evidence[key] = value
                planned = self.plan(key)
                code, queued = self.resume(planned, approve=True)
                self.assertEqual(code, 0, queued)
                code, failed = self.resume(queued)
                self.assertNotEqual(code, 0, failed)
                self.assertEqual(failed["data"]["state"], "failed")
                self.assertEqual(failed["data"]["checks"][0]["code"], expected)
                self.evidence[key] = SHA if key == "checkoutSha" else "1"

    def test_missing_compiled_artifact_stays_verifying(self):
        planned = self.plan()
        code, queued = self.resume(planned, approve=True)
        self.assertEqual(code, 0, queued)
        self.mode = "artifact_missing"
        code, pending = self.resume(queued)
        self.assertNotEqual(code, 0, pending)
        self.assertEqual(pending["data"]["state"], "verifying")
        self.assertEqual(len(self.posts), 1)
        self.assertEqual(len(self.gitlab_paths), 1)


if __name__ == "__main__":
    unittest.main()
