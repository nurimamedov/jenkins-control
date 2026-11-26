"""Real-journal fault and contention proofs with entirely mocked remote calls."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

from jx_control import cli, gate
from jx_control.errors import ControlError, read_error
from jx_control.journal import Journal
import test_jx_control_gate as fixture
from test_jx_control_observation import JOB, ORIGIN, URL


# A fresh interpreter exercises OS lock release and SQLite durability after
# os._exit. Every network-capable object is replaced before CLI invocation.
CRASH_WORKER = r'''
import io,json,os,sys
from unittest import mock
sys.path.insert(0, sys.argv[1])
from jx_control import cli
from jx_control.journal import Journal
state_dir, operation, approval, point, marker = sys.argv[2:]
receipt = {'job':'ALPHA/ci-ops/lib_test','queueId':123,
           'queueUrl':'https://jenkins.example.com/queue/item/123/'}
real_advance = Journal.advance_gate
def submit(request):
    if point == 'claimed':
        os._exit(72)
    descriptor = os.open(marker, os.O_WRONLY|os.O_CREAT|os.O_APPEND, 0o600)
    os.write(descriptor,b'POST')
    os.fsync(descriptor)
    os.close(descriptor)
    return receipt
def advance(store, operation_id, revision, snapshot):
    if snapshot['state'] == 'queued' and point == 'before_receipt':
        os._exit(73)
    row = real_advance(store, operation_id, revision, snapshot)
    if snapshot['state'] == 'queued' and point == 'after_receipt':
        os._exit(74)
    return row
with mock.patch('jx_control.gate.GateBackend') as backend, mock.patch('jx_control.gate.GitLab') as gitlab, mock.patch.object(Journal,'advance_gate',advance):
    backend.return_value.submit.side_effect = submit
    gitlab.return_value.branch.return_value = 'a'*40
    result = cli.main(['--json','op','resume',operation,'--approve',approval],
                      environ={'JX_STATE_DIR':state_dir},stdout=io.StringIO(),stderr=io.StringIO())
os._exit(100+result)
'''


class GateFaultTest(unittest.TestCase):
    setUp = fixture.GateTest.setUp
    invoke = fixture.GateTest.invoke
    plan = fixture.GateTest.plan
    resume = fixture.GateTest.resume

    def test_competing_resume_sees_committed_claim_and_cannot_submit_twice(self):
        first = self.plan()
        entered, release = threading.Event(), threading.Event()
        outcome, failure = [], []
        receipt = copy.deepcopy(self.backend.submit.return_value)
        def submit(request):
            entered.set()
            if not release.wait(5):
                raise RuntimeError("fixture release timed out")
            return receipt
        def first_resume():
            try:
                outcome.append(self.resume(first, approve=True))
            except BaseException as error:
                failure.append(error)
        self.backend.submit.side_effect = submit
        worker = threading.Thread(target=first_resume)
        worker.start()
        try:
            self.assertTrue(entered.wait(5), failure)
            with Journal.open_gate((), environ=self.env, deadline=time.monotonic() + 5) as independent:
                persisted = independent.read_gate(first["operationId"])
                self.assertEqual(persisted["state"], "submitting")
                self.assertIsNone(persisted["receipt"])
                with self.assertRaises(ControlError) as locked:
                    with independent.gate_lock():
                        self.fail("progression lock was not held during submit")
                self.assertEqual(locked.exception.code, "journal_busy")
            # A second SQLite writer succeeds while the first remote call is
            # blocked, proving no SQLite write transaction spans submission.
            self.plan("unrelated-during-submit")
            code, competing = self.resume(first, approve=True)
            self.assertNotEqual(code, 0, competing)
            self.assertEqual(competing["operationId"], first["operationId"])
            self.assertEqual(self.backend.submit.call_count, 1)
        finally:
            release.set()
            worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(failure, [])
        self.assertEqual(outcome[0][0], 0, outcome)
        self.assertEqual(outcome[0][1]["data"]["state"], "queued")
        self.assertEqual(self.resume(first)[1]["data"]["state"], "succeeded")
        self.assertEqual(self.backend.submit.call_count, 1)

    def test_process_death_before_and_after_receipt_save_never_replays_post(self):
        tool_root = str(Path(__file__).resolve().parent)
        for point, exit_code in (("claimed", 72), ("before_receipt", 73), ("after_receipt", 74)):
            with self.subTest(point=point):
                first = self.plan("crash-" + point)
                marker = str(Path(self.temp.name) / (point + ".attempts"))
                child = subprocess.run([sys.executable, "-I", "-c", CRASH_WORKER, tool_root,
                    self.temp.name, first["operationId"], first["data"]["requestHash"], point, marker],
                    env={}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
                self.assertEqual(child.returncode, exit_code, child.stderr.decode("utf-8", errors="replace"))
                with Journal.open((), environ=self.env) as journal:
                    persisted = journal.read_gate(first["operationId"])
                self.assertEqual(persisted["state"], "queued" if point == "after_receipt" else "submitting")
                attempts = Path(marker).read_bytes() if Path(marker).exists() else b""
                self.assertEqual(attempts, b"" if point == "claimed" else b"POST")
                before = self.backend.submit.call_count
                code, resumed = self.resume(first, approve=True)
                self.assertEqual(self.backend.submit.call_count, before)
                self.assertEqual(resumed["operationId"], first["operationId"])
                self.assertEqual(resumed["data"]["state"], "succeeded" if point == "after_receipt" else "needs_reconciliation")
                self.assertEqual(code, 0 if point == "after_receipt" else 7)

    def test_deadline_expiring_during_submit_retains_linked_uncertain_claim(self):
        first = self.plan()
        receipt = copy.deepcopy(self.backend.submit.return_value)
        self.backend.submit.side_effect = lambda request: (time.sleep(1.05) or receipt)
        code, result = self.invoke(["op", "resume", first["operationId"], "--approve",
                                   first["data"]["requestHash"], "--timeout", "1"])
        self.assertEqual(code, 7, result)
        self.assertEqual(result["operationId"], first["operationId"])
        self.assertIn(result["data"]["state"], ("submitting", "needs_reconciliation"))
        self.assertTrue(any(item["code"] == "submission_uncertain" for item in result["data"]["checks"]))
        with Journal.open((), environ=self.env) as journal:
            persisted = journal.read_gate(first["operationId"])
        self.assertIn(persisted["state"], ("submitting", "needs_reconciliation"))
        before = self.backend.submit.call_count
        self.assertEqual(self.resume(first, approve=True)[1]["data"]["state"], "needs_reconciliation")
        self.assertEqual(self.backend.submit.call_count, before)

    def test_same_key_policy_and_profile_drift_conflict_before_remote_calls(self):
        first = self.plan()
        arguments = ["gate", "alpha", "--branch", "feature/example", "--sha", fixture.SHA, "--idempotency-key", "fixture-key"]
        with mock.patch.object(gate, "POLICY", "alpha-beta-exact-gate-v2"):
            code, value = self.invoke(arguments)
            self.assertEqual(value["error"]["code"], "idempotency_conflict")
            self.assertNotEqual(code, 0)
            code, value = self.resume(first, approve=True)
            self.assertEqual(value["error"]["code"], "gate_request_drift")
        original = cli.resolve_profile
        def altered(*args, **kwargs):
            return dict(original(*args, **kwargs), implementationSha256="b" * 64)
        with mock.patch.object(cli, "resolve_profile", side_effect=altered):
            code, value = self.invoke(arguments)
            self.assertEqual(value["error"]["code"], "idempotency_conflict")
            code, value = self.resume(first, approve=True)
            self.assertEqual(value["error"]["code"], "gate_request_drift")
        self.backend_class.assert_not_called()
        self.gitlab_class.assert_not_called()

    def test_expired_queue_ambiguous_or_wrong_parameters_remain_unresolved(self):
        for scenario in ("ambiguous", "wrong_parameters"):
            with self.subTest(scenario=scenario):
                first = self.plan("recovery-" + scenario)
                self.assertEqual(self.resume(first, approve=True)[0], 0)
                self.backend.queue.side_effect = read_error("backend_failed")
                self.backend.recent.return_value = [{"number": 41}, {"number": 42}]
                def detail(request, number):
                    value = copy.deepcopy(self.row)
                    value.update(number=number, url=URL + "%s/" % number)
                    if scenario == "wrong_parameters":
                        value["actions"][0]["parameters"][0]["value"] = "feature/other"
                    return value
                self.backend.build.side_effect = detail
                code, unresolved = self.resume(first)
                self.assertEqual(code, 7, unresolved)
                self.assertEqual(unresolved["data"]["state"], "needs_reconciliation")
                self.assertIsNone(unresolved["data"]["buildNumber"])
                self.backend.artifact.assert_not_called()
                self.gitlab.status.assert_not_called()
                before = self.backend.submit.call_count
                self.resume(first, approve=True)
                self.assertEqual(self.backend.submit.call_count, before)


    def test_post_receipt_unexpected_failure_and_interrupt_stay_linked_and_private(self):
        for failure, expected in ((RuntimeError("dummy-private-failure"), "gate_execution_failed"),
                                  (KeyboardInterrupt("dummy-private-interrupt"), "gate_interrupted")):
            with self.subTest(exception=type(failure).__name__):
                first = self.plan(type(failure).__name__)
                self.assertEqual(self.resume(first, approve=True)[0], 0)
                before = self.backend.submit.call_count
                self.backend.build.side_effect = failure
                code, value = self.resume(first)
                self.assertNotEqual(code, 0, value)
                self.assertEqual(value["operationId"], first["operationId"])
                self.assertEqual(value["error"]["code"], expected)
                self.assertNotIn("dummy-private", json.dumps(value))
                self.assertEqual(self.backend.submit.call_count, before)
                self.backend.build.side_effect = None
                code, resumed = self.resume(first)
                self.assertEqual(resumed["data"]["state"], "succeeded")
                self.assertEqual(self.backend.submit.call_count, before)


if __name__ == "__main__":
    unittest.main()
