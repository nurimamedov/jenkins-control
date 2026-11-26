"""Durable orchestration fixtures; never submits a real Jenkins build."""
import copy
import io
import json
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from jx_control import cli, protocol
from jx_control.errors import read_error
from jx_control.journal import Journal
from jx_control.profiles import base as profiles
from test_jx_control_observation import JOB, ORIGIN, URL, build, report

SHA = "a" * 40


class GateTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.env = {"JX_STATE_DIR": self.temp.name}
        self.backend_patch = mock.patch("jx_control.gate.GateBackend")
        self.backend_class = self.backend_patch.start()
        self.addCleanup(self.backend_patch.stop)
        self.backend = self.backend_class.return_value
        self.backend.submit.return_value = {"job": JOB, "queueId": 123, "queueUrl": ORIGIN + "/queue/item/123/"}
        self.backend.queue.return_value = {"id": 123, "task": {"name": "lib_test", "url": URL},
                                           "executable": {"number": 42, "url": URL + "42/"}, "cancelled": False}
        self.row = dict(build(), result="SUCCESS", queueId=123,
                        actions=[{"_class": "hudson.model.ParametersAction", "parameters": [
                            {"name": "ALPHA_CI_GIT_BRANCH", "value": "feature/example"},
                            {"name": "ALPHA_CI_GIT_COMMIT", "value": SHA}]}])
        self.backend.build.return_value = self.row
        self.backend.recent.return_value = [{"number": 42}]
        self.backend.artifact.return_value = json.dumps({"expectedSha": SHA, "checkoutSha": SHA,
            "testedSha": SHA, "checkoutReportedSha": "b" * 40, "testCount": "1", "buildUrl": URL + "42/"}).encode()
        self.backend.tests.return_value = report([("case", "PASSED")])
        self.gl_patch = mock.patch("jx_control.gate.GitLab")
        self.gitlab_class = self.gl_patch.start()
        self.addCleanup(self.gl_patch.stop)
        self.gitlab = self.gitlab_class.return_value
        self.gitlab.branch.return_value = SHA
        self.gitlab.status.return_value = {"code": "gitlab_success", "ok": True, "statusId": 1}

    def invoke(self, args):
        out = io.StringIO()
        code = cli.main(["--json"] + args, environ=self.env, stdout=out, stderr=io.StringIO())
        value = json.loads(out.getvalue())
        protocol.validate_envelope(value)
        return code, value

    def plan(self, key="fixture-key", sha=SHA):
        code, value = self.invoke(["gate", "alpha", "--branch", "feature/example", "--sha", sha, "--idempotency-key", key])
        self.assertEqual(code, 0, value)
        return value

    def resume(self, value, approve=False, wait=False):
        args = ["op", "resume", value["operationId"]]
        if approve:
            args += ["--approve", value["data"]["requestHash"]]
        return self.invoke((["--wait"] if wait else []) + args)

    def test_plan_replay_conflict_no_network_and_explicit_approval(self):
        first = self.plan()
        self.assertEqual(first["operationId"], self.plan()["operationId"])
        code, conflict = self.invoke(["gate", "alpha", "--branch", "feature/example", "--sha", "b" * 40, "--idempotency-key", "fixture-key"])
        self.assertEqual(code, 5, conflict)
        self.assertEqual(conflict["error"]["code"], "idempotency_conflict")
        self.assertEqual(conflict["operationId"], first["operationId"])
        code, denied = self.invoke(["--yes", "op", "resume", first["operationId"]])
        self.assertEqual(code, 4, denied)
        self.assertEqual(denied["operationId"], first["operationId"])
        self.backend_class.assert_not_called()
        self.gitlab_class.assert_not_called()

    def test_receipt_saved_before_poll_then_resume_success(self):
        first = self.plan()
        code, queued = self.resume(first, approve=True)
        self.assertEqual(code, 0, queued)
        self.assertEqual(queued["data"]["state"], "queued")
        self.backend.queue.assert_not_called()
        code, done = self.resume(queued)
        self.assertEqual(code, 0, done)
        self.assertEqual(done["data"]["state"], "succeeded")
        self.backend.submit.assert_called_once()
        self.resume(done)
        self.backend.submit.assert_called_once()

    def test_uncertain_submission_never_retries_and_hides_exception(self):
        for failure in (read_error("backend_timeout"), RuntimeError("secret-fixture"), KeyboardInterrupt()):
            self.backend.submit.side_effect = failure
            first = self.plan(type(failure).__name__)
            code, unknown = self.resume(first, approve=True)
            self.assertEqual(code, 7, unknown)
            self.assertEqual(unknown["data"]["state"], "needs_reconciliation")
            self.assertEqual(unknown["operationId"], first["operationId"])
            before = self.backend.submit.call_count
            self.resume(first, approve=True)
            self.assertEqual(self.backend.submit.call_count, before)
            self.assertNotIn("secret-fixture", json.dumps(unknown))

    def test_crash_after_claim_requires_reconciliation_without_calls(self):
        first = self.plan()
        with Journal.open((), environ=self.env) as journal:
            row = journal.read_gate(first["operationId"])
            journal.advance_gate(first["operationId"], row["revision"], dict(row, state="submitting"))
        code, value = self.resume(first, approve=True)
        self.assertEqual(code, 7, value)
        self.assertEqual(value["data"]["state"], "needs_reconciliation")
        self.backend_class.assert_not_called()

    def test_stale_remote_branch_prevents_post(self):
        self.gitlab.branch.return_value = "b" * 40
        code, value = self.resume(self.plan(), approve=True)
        self.assertEqual(code, 5, value)
        self.backend.submit.assert_not_called()
        self.assertEqual(value["data"]["state"], "planned")

    def test_queue_expiry_recovery_requires_queue_and_parameters_unique(self):
        first = self.plan()
        self.resume(first, approve=True)
        self.backend.queue.side_effect = read_error("backend_failed")
        self.row["queueId"] = 999
        code, unknown = self.resume(first)
        self.assertEqual(code, 7, unknown)
        self.row["queueId"] = 123
        code, done = self.resume(first)
        self.assertEqual(code, 0, done)
        self.assertEqual(done["data"]["state"], "succeeded")
        self.backend.submit.assert_called_once()

    def test_wrong_build_identity_fails(self):
        first = self.plan()
        self.resume(first, approve=True)
        self.row["url"] = ORIGIN + "/job/BETA/job/other/42/"
        code, value = self.resume(first)
        self.assertEqual(value["data"]["state"], "failed")
        self.assertNotEqual(code, 0)

    def test_missing_gitlab_status_stays_verifying(self):
        first = self.plan()
        self.resume(first, approve=True)
        self.gitlab.status.return_value = {"code": "gitlab_unavailable", "ok": False}
        code, value = self.resume(first)
        self.assertEqual(value["data"]["state"], "verifying")
        self.assertNotEqual(code, 0)
        self.backend.submit.assert_called_once()

    def test_status_local_and_invalid_inputs_never_create_backend(self):
        first = self.plan()
        code, value = self.invoke(["op", "status", first["operationId"]])
        self.assertEqual(code, 0, value)
        for branch in ("-bad", "x..y", "foo.lock", "x\ny", "a//b"):
            code, value = self.invoke(["gate", "alpha", "--branch=" + branch, "--sha", SHA, "--idempotency-key", "bad"])
            self.assertEqual(code, 2, value)
        self.backend_class.assert_not_called()

    def test_expired_budget_before_submit_leaves_planned(self):
        first = self.plan()
        self.gitlab.branch.side_effect = lambda request: (time.sleep(1.05) or SHA)
        code, value = self.invoke(["op", "resume", first["operationId"], "--approve", first["data"]["requestHash"], "--timeout", "1"])
        self.assertNotEqual(code, 0, value)
        self.backend.submit.assert_not_called()
        with Journal.open((), environ=self.env) as journal:
            self.assertEqual(journal.read_gate(first["operationId"])["state"], "planned")

    def test_deadline_after_build_selection_returns_latest_confirmed_progress(self):
        first = self.plan()
        self.resume(first, approve=True)
        artifact = self.backend.artifact.return_value
        self.backend.artifact.side_effect = lambda *args: (time.sleep(1.05) or artifact)
        code, value = self.invoke(["op", "resume", first["operationId"], "--timeout", "1"])
        self.assertNotEqual(code, 0, value)
        self.assertEqual(value["data"]["state"], "verifying")
        self.assertEqual(value["data"]["buildNumber"], 42)
        self.assertIn("gate_deadline", [row["code"] for row in value["data"]["checks"]])
        self.assertTrue(value["warnings"])

    def test_profile_probe_shares_deadline_and_retains_operation_link(self):
        first = self.plan()
        children = []
        original = subprocess.Popen
        def slow_git(unused_args, **kwargs):
            child = original([sys.executable, "-I", "-c", "import time;time.sleep(10)"], **kwargs)
            children.append(child)
            return child
        started = time.monotonic()
        with mock.patch.object(profiles.subprocess, "Popen", slow_git):
            code, value = self.invoke(["op", "resume", first["operationId"], "--timeout", "1"])
        self.assertLess(time.monotonic() - started, 2)
        self.assertNotEqual(code, 0, value)
        self.assertEqual(value["operationId"], first["operationId"])
        self.assertTrue(children)
        self.assertTrue(all(child.poll() is not None for child in children))
        self.backend_class.assert_not_called()

    def test_success_envelope_requires_retained_verification_evidence(self):
        first = self.plan()
        self.resume(first, approve=True)
        code, done = self.resume(first)
        self.assertEqual(code, 0, done)
        for mutate in (lambda value: value["data"].update(checks=[]),
                       lambda value: value["data"].update(checks=[{"code": "unrelated", "ok": True}]),
                       lambda value: value["data"]["checks"][0].pop("artifactSha256"),
                       lambda value: value["data"]["checks"][1].pop("statusId"),
                       lambda value: value["data"]["checks"][0].update(testCount=2)):
            bad = copy.deepcopy(done)
            mutate(bad)
            with self.assertRaises(ValueError):
                protocol.validate_envelope(bad)


if __name__ == "__main__":
    unittest.main()
