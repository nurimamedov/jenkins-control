"""Offline exact-source evidence and bounded GitLab transport regressions."""
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

from jx_control import gate_evidence as evidence
from jx_control.errors import ControlError


REQUEST = {"projectId": 6215, "branch": "bugfix/example", "sha": "a" * 40,
           "repo": "https://gitlab.example.com/products/alpha/alpha_ci.git",
           "jenkinsOrigin": "https://jenkins.example.com", "job": "ALPHA/ci-ops/lib_test"}
URL = "https://jenkins.example.com/job/ALPHA/job/ci-ops/job/lib_test/42/"


def artifact(**changes):
    value = {"expectedSha": REQUEST["sha"], "checkoutSha": REQUEST["sha"],
             "testedSha": REQUEST["sha"], "buildUrl": URL, "testCount": "2"}
    value.update(changes)
    return json.dumps(value).encode("utf-8")


def report():
    return {"passCount": 1, "failCount": 0, "skipCount": 1, "suites": [{"name": "suite", "cases": [
        {"className": "Case", "name": "pass", "status": "PASSED", "duration": 1, "errorDetails": ""},
        {"className": "Case", "name": "skip", "status": "SKIPPED", "duration": 0, "errorDetails": ""}]}]}


class EvidenceTest(unittest.TestCase):
    def test_requires_exact_source_build_and_independent_positive_test_evidence(self):
        self.assertEqual(evidence.verify_evidence(REQUEST, URL, artifact(), report()),
                         {"code": "evidence_verified", "ok": True, "definitive": False,
                          "artifactSha256": hashlib.sha256(artifact()).hexdigest(),
                          "testCount": 2, "passCount": 1, "skipCount": 1})
        for changes in ({"expectedSha": "b" * 40}, {"checkoutSha": "b" * 40},
                        {"testedSha": "b" * 40}, {"buildUrl": URL.replace("42/", "43/")},
                        {"testCount": "3"}, {"testCount": "0"}):
            result = evidence.verify_evidence(REQUEST, URL, artifact(**changes), report())
            self.assertFalse(result["ok"])
            self.assertTrue(result["definitive"], result)

    def test_missing_malformed_and_oversize_evidence_never_pass(self):
        for raw in (None, b"", b"{}", b"null", b'{"expectedSha":1,"expectedSha":2}', b"x" * 65537):
            result = evidence.verify_evidence(REQUEST, URL, raw, report())
            self.assertFalse(result["ok"])
            self.assertFalse(result["definitive"], result)
        for count in ("0", "01", "+2", "2.0", "2\n", 2, True):
            self.assertFalse(evidence.verify_evidence(REQUEST, URL, artifact(testCount=count), report())["ok"])

    def test_zero_all_skipped_failed_and_inconsistent_reports_cannot_pass(self):
        for failed in (False, True):
            payload = report()
            payload["passCount"] = 0
            payload["failCount"] = 1 if failed else 0
            payload["skipCount"] = 1 if failed else 2
            payload["suites"][0]["cases"][0]["status"] = "FAILED" if failed else "SKIPPED"
            result = evidence.verify_evidence(REQUEST, URL, artifact(), payload)
            self.assertFalse(result["ok"])
            self.assertTrue(result["definitive"])
        payload = report()
        payload["passCount"] = 10
        self.assertFalse(evidence.verify_evidence(REQUEST, URL, artifact(), payload)["definitive"])
        self.assertFalse(evidence.verify_evidence(REQUEST, URL, artifact(), None)["definitive"])

    def test_duplicate_case_identity_cannot_inflate_positive_evidence(self):
        payload = report()
        payload["suites"][0]["cases"][1] = dict(payload["suites"][0]["cases"][0])
        payload.update(passCount=2, skipCount=0)
        result = evidence.verify_evidence(REQUEST, URL, artifact(), payload)
        self.assertEqual(result["code"], "junit_invalid_response")
        self.assertFalse(result["ok"])


class GitLabTest(unittest.TestCase):
    def client(self):
        return evidence.GitLab({"GITLAB_TOKEN": "dummy-secret"}, time.monotonic() + 10)

    def row(self, identity=1, status="success", **changes):
        value = {"id": identity, "name": "lib-tests", "target_url": URL,
                 "sha": REQUEST["sha"], "status": status}
        value.update(changes)
        return value

    def test_branch_uses_encoded_ref_and_checks_sha(self):
        client = self.client()
        with mock.patch.object(client, "_get", return_value=({"name": REQUEST["branch"], "commit": {"id": REQUEST["sha"]}}, None)) as get:
            self.assertEqual(client.branch(REQUEST), REQUEST["sha"])
        self.assertIn("branches/bugfix%2Fexample", get.call_args[0][0])
        with mock.patch.object(client, "_get", return_value=({"commit": {"id": "bad"}}, None)):
            with self.assertRaises(ControlError):
                client.branch(REQUEST)

    def test_branch_rejects_wrong_or_missing_name(self):
        client = self.client()
        for name in ("another-branch", None):
            with mock.patch.object(client, "_get", return_value=({"name": name, "commit": {"id": REQUEST["sha"]}}, None)):
                with self.assertRaises(ControlError):
                    client.branch(REQUEST)

    def test_status_does_not_filter_out_null_ref(self):
        client = self.client()
        with mock.patch.object(client, "_get", return_value=([self.row(ref=None)], None)) as get:
            self.assertTrue(client.status(REQUEST, URL)["ok"])
        self.assertNotIn("ref=", get.call_args[0][0])

    def test_latest_matching_id_across_pages_wins_not_response_order(self):
        client = self.client()
        pages = [([self.row(1), self.row(3, "failed", target_url=URL.replace("42/", "43/"))], "2"),
                 ([self.row(9, "pending"), self.row(4)], None)]
        with mock.patch.object(client, "_get", side_effect=pages):
            self.assertEqual(client.status(REQUEST, URL)["code"], "gitlab_pending")
        with mock.patch.object(client, "_get", return_value=([self.row(9), self.row(4, "failed")], None)):
            self.assertTrue(client.status(REQUEST, URL)["ok"])

    def test_duplicate_ids_wrong_sha_bad_pagination_and_missing_match_never_pass(self):
        client = self.client()
        for rows in ([self.row(), self.row()], [self.row(sha="b" * 40)], [self.row(), self.row(9, sha="b" * 40)],
                     [self.row(identity=True)], [self.row(status="alien")], []):
            with mock.patch.object(client, "_get", return_value=(rows, None)):
                self.assertFalse(client.status(REQUEST, URL)["ok"])
        with mock.patch.object(client, "_get", return_value=([self.row()], "1")):
            self.assertFalse(client.status(REQUEST, URL)["ok"])
        with mock.patch.object(client, "_get", side_effect=[([self.row(i)], str(i + 1)) for i in range(1, 6)]) as get:
            self.assertFalse(client.status(REQUEST, URL)["ok"])
            self.assertEqual(get.call_count, 5)

    def test_explicit_last_page_can_contain_one_hundred_rows(self):
        client = self.client()
        with mock.patch.object(client, "_get", return_value=([self.row(i) for i in range(1, 101)], "")):
            self.assertTrue(client.status(REQUEST, URL)["ok"])

    def test_worker_pins_host_token_header_and_rejects_redirect(self):
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.read.return_value = b'{"commit":{"id":"' + REQUEST["sha"].encode("ascii") + b'"}}'
        response.headers.get.return_value = ""
        opener = mock.MagicMock()
        opener.open.return_value = response
        output = io.StringIO()
        scope = {}
        with mock.patch("urllib.request.build_opener", return_value=opener) as build, \
                mock.patch.object(sys, "argv", ["worker", "/api/v4/projects/6215/repository/branches/main", "1"]), \
                mock.patch.dict(os.environ, {"GITLAB_TOKEN": "dummy-secret"}, clear=True), contextlib.redirect_stdout(output):
            exec(evidence._WORKER, scope)
        request = opener.open.call_args[0][0]
        self.assertEqual(request.full_url, "https://gitlab.example.com/api/v4/projects/6215/repository/branches/main")
        self.assertEqual(request.get_header("Private-token"), "dummy-secret")
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(response.read.call_args[0][0], evidence.MAX_RESPONSE_BYTES + 1)
        self.assertIsNone(build.call_args[0][1].redirect_request(None, None, 302, "secret", {}, "https://evil.invalid/"))
        self.assertNotIn("dummy-secret", output.getvalue())

    def test_worker_errors_and_strict_json_do_not_expose_raw_data(self):
        client = self.client()
        for payload in (b'{"error":"backend_failed"}', b'{"body":"not base64!"}',
                        b'{"body":"e30=","body":"e30="}', b'{"error":"dummy-secret"}'):
            with mock.patch.object(evidence.subprocess, "Popen"), \
                    mock.patch.object(evidence, "bounded_output", return_value=(0, payload, b"")):
                with self.assertRaises(ControlError) as failure:
                    client.branch(REQUEST)
            self.assertNotIn("dummy-secret", str(failure.exception))

    def test_invalid_request_and_missing_token_make_no_worker_call(self):
        client = self.client()
        invalid = dict(REQUEST, projectId=1)
        with mock.patch.object(evidence.subprocess, "Popen") as process:
            with self.assertRaises(ControlError):
                client.branch(invalid)
            with self.assertRaises(ControlError):
                evidence.GitLab({}, time.monotonic() + 10).branch(REQUEST)
            process.assert_not_called()

    def test_trickling_worker_cannot_extend_total_deadline(self):
        original = subprocess.Popen
        seen = []
        def trickle(arguments, **kwargs):
            seen.append((arguments, kwargs))
            return original([sys.executable, "-I", "-c",
                             "import sys,time\nwhile True:\n sys.stdout.write('x');sys.stdout.flush();time.sleep(.01)"], **kwargs)
        client = evidence.GitLab({"GITLAB_TOKEN": "dummy-secret", "PYTHONPATH": "unsafe", "OTHER_TOKEN": "private"}, time.monotonic() + .15)
        started = time.monotonic()
        with mock.patch.object(evidence.subprocess, "Popen", side_effect=trickle):
            with self.assertRaises(ControlError) as failure:
                client.branch(REQUEST)
        self.assertEqual(failure.exception.code, "backend_timeout")
        self.assertLess(time.monotonic() - started, 2)
        self.assertNotIn("dummy-secret", repr(seen[0][0]))
        self.assertEqual(seen[0][1]["env"], {"GITLAB_TOKEN": "dummy-secret"})

    def test_expiry_during_process_launch_still_terminates_child(self):
        original = subprocess.Popen
        children = []
        def delayed(arguments, **kwargs):
            child = original([sys.executable, "-I", "-c", "import time;time.sleep(10)"], **kwargs)
            children.append(child)
            time.sleep(.03)
            return child
        client = evidence.GitLab({"GITLAB_TOKEN": "dummy-secret"}, time.monotonic() + .01)
        with mock.patch.object(evidence.subprocess, "Popen", side_effect=delayed):
            with self.assertRaises(ControlError) as failure:
                client.branch(REQUEST)
        self.assertEqual(failure.exception.code, "backend_timeout")
        self.assertIsNotNone(children[0].poll())


if __name__ == "__main__":
    unittest.main()
