import concurrent.futures
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from jx_control.journal import Journal
from jx_control.errors import ControlError, gate_error


class GateStoreTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = self.temp.name
        self.op = {"operationId": "op_" + "a" * 64, "requestId": "req_test", "command": "gate",
                   "profile": "alpha-beta", "requestSha256": "b" * 64, "status": "planned", "createdAt": "2026-09-07T00:00:00Z"}
        self.snapshot = {"state": "planned", "requestHash": "b" * 64, "request": {"branch": "feature/example"}, "queueId": None}

    def test_atomic_create_replay_conflict_and_reopen(self):
        with Journal.open((), state_dir=self.root) as store:
            first = store.create_gate(self.op, self.snapshot)
            self.assertEqual(store.create_gate(self.op, self.snapshot), first)
            changed = dict(self.op, requestSha256="c" * 64)
            with self.assertRaises(ControlError) as raised:
                store.create_gate(changed, self.snapshot)
            self.assertEqual(raised.exception.code, "idempotency_conflict")
            self.assertEqual(store._connection.execute("SELECT COUNT(*) FROM operation_events").fetchone()[0], 1)
        with Journal.open((), state_dir=self.root) as store:
            self.assertEqual(store.read_gate(self.op["operationId"]), first)

    def test_progression_compare_and_swap_prevents_stale_writer(self):
        with Journal.open((), state_dir=self.root) as store:
            first = store.create_gate(self.op, self.snapshot)
            next_snapshot = dict(self.snapshot, state="submitting")
            updated = store.advance_gate(self.op["operationId"], first["revision"], next_snapshot)
            self.assertEqual(updated["state"], "submitting")
            with self.assertRaises(ControlError):
                store.advance_gate(self.op["operationId"], first["revision"], next_snapshot)
            self.assertEqual(store.read_gate(self.op["operationId"])["state"], "submitting")

    def test_progression_lock_is_nonblocking_and_releases_on_exit(self):
        with Journal.open((), state_dir=self.root) as first, Journal.open((), state_dir=self.root) as second:
            with first.gate_lock():
                with self.assertRaises(ControlError) as raised:
                    with second.gate_lock():
                        self.fail("second process claim should not acquire lock")
                self.assertEqual(raised.exception.code, "journal_busy")
            with second.gate_lock():
                pass

    def test_concurrent_create_has_single_initial_event(self):
        with Journal.open((), state_dir=self.root):
            pass
        def create(unused):
            with Journal.open((), state_dir=self.root) as store:
                return store.create_gate(self.op, self.snapshot)
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            rows = list(pool.map(create, range(3)))
        self.assertEqual(rows, [rows[0]] * 3)
        with Journal.open((), state_dir=self.root) as store:
            self.assertEqual(store._connection.execute("SELECT COUNT(*) FROM operation_events").fetchone()[0], 1)

    def test_initial_event_failure_rolls_back_operation(self):
        with Journal.open((), state_dir=self.root) as store:
            store._connection.execute("CREATE TRIGGER reject_event BEFORE INSERT ON operation_events "
                                      "BEGIN SELECT RAISE(ABORT, 'fixture'); END")
            with self.assertRaises(ControlError):
                store.create_gate(self.op, self.snapshot)
            self.assertEqual(store._connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 0)

    def test_terminal_and_request_identity_are_immutable(self):
        with Journal.open((), state_dir=self.root) as store:
            current = store.create_gate(self.op, self.snapshot)
            with self.assertRaises(ControlError) as raised:
                store.advance_gate(self.op["operationId"], current["revision"],
                                   dict(current, state="submitting", request={"branch": "changed"}))
            self.assertEqual(raised.exception.code, "gate_request_drift")
            for state in ("submitting", "queued", "verifying", "succeeded"):
                current = store.advance_gate(self.op["operationId"], current["revision"], dict(current, state=state))
            for state in ("succeeded", "failed", "planned", "submitting"):
                with self.subTest(state=state), self.assertRaises(ControlError) as raised:
                    store.advance_gate(self.op["operationId"], current["revision"], dict(current, state=state))
                self.assertEqual(raised.exception.code, "invalid_transition")
            self.assertEqual(store.read_gate(self.op["operationId"]), current)

    def test_uncertain_submission_cannot_be_rearmed(self):
        with Journal.open((), state_dir=self.root) as store:
            current = store.create_gate(self.op, self.snapshot)
            for state in ("submitting", "needs_reconciliation"):
                current = store.advance_gate(self.op["operationId"], current["revision"], dict(current, state=state))
            for state in ("planned", "submitting"):
                with self.assertRaises(ControlError):
                    store.advance_gate(self.op["operationId"], current["revision"], dict(current, state=state))

    def test_known_receipt_and_build_identity_cannot_change_or_disappear(self):
        receipt = {"job": "ALPHA/ci-ops/lib_test", "queueId": 42,
                   "queueUrl": "https://jenkins.example.com/queue/item/42/"}
        with Journal.open((), state_dir=self.root) as store:
            current = store.create_gate(self.op, self.snapshot)
            current = store.advance_gate(self.op["operationId"], current["revision"], dict(current, state="submitting"))
            current = store.advance_gate(self.op["operationId"], current["revision"], dict(current, state="queued", receipt=receipt))
            current = store.advance_gate(self.op["operationId"], current["revision"], dict(current, state="running", buildNumber=100))
            for changes in ({"receipt": None}, {"receipt": dict(receipt, queueId=43)},
                            {"buildNumber": None}, {"buildNumber": 101}):
                with self.subTest(changes=changes), self.assertRaises(ControlError) as raised:
                    store.advance_gate(self.op["operationId"], current["revision"], dict(current, **changes))
                self.assertEqual(raised.exception.code, "gate_request_drift")

    def test_legacy_write_methods_cannot_bypass_gate_transaction_rules(self):
        with Journal.open((), state_dir=self.root) as store:
            with self.assertRaises(ControlError):
                store.record_operation(self.op)
            current = store.create_gate(self.op, self.snapshot)
            with self.assertRaises(ControlError):
                store.append_event(self.op["operationId"], "succeeded", self.snapshot, self.op["createdAt"])
            self.assertEqual(store.read_gate(self.op["operationId"]), current)

    def test_snapshot_size_and_raw_authority_are_rejected_before_create(self):
        with Journal.open((), state_dir=self.root) as store:
            for extra in ({"padding": "x" * 65536}, {"logs": "private log"}, {"authority": "private grant"}):
                with self.subTest(extra=list(extra)), self.assertRaises(ControlError):
                    store.create_gate(self.op, dict(self.snapshot, **extra))
            self.assertEqual(store._connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 0)

    def test_gate_deadline_and_sqlite_contention_are_bounded(self):
        with self.assertRaises(ControlError) as raised:
            Journal.open_gate((), state_dir=self.root, deadline=time.monotonic() - 1)
        self.assertEqual(raised.exception.code, "gate_deadline")
        with Journal.open((), state_dir=self.root) as blocker:
            with Journal.open_gate((), state_dir=self.root, deadline=time.monotonic() + 1) as store:
                blocker._connection.execute("BEGIN IMMEDIATE")
                start = time.monotonic()
                with self.assertRaises(ControlError) as raised:
                    store.create_gate(self.op, self.snapshot)
                self.assertEqual(raised.exception.code, "journal_busy")
                self.assertLess(time.monotonic() - start, 0.5)
                blocker._connection.execute("ROLLBACK")
                with mock.patch("jx_control.journal.time.monotonic", return_value=store._deadline + 1):
                    with self.assertRaises(ControlError) as raised:
                        store.create_gate(self.op, self.snapshot)
                self.assertEqual(raised.exception.code, "gate_deadline")
                self.assertEqual(store._connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 0)
            blocker._connection.execute("BEGIN IMMEDIATE")
            start = time.monotonic()
            with self.assertRaises(ControlError) as raised:
                Journal.open_gate((), state_dir=self.root, deadline=time.monotonic() + 1)
            self.assertEqual(raised.exception.code, "journal_busy")
            self.assertLess(time.monotonic() - start, 0.5)
            blocker._connection.execute("ROLLBACK")

    def test_process_death_releases_progression_lock(self):
        script = ("from jx_control.journal import Journal\nimport sys, time\n"
                  "with Journal.open((), state_dir=sys.argv[1]) as store:\n"
                  "    with store.gate_lock():\n"
                  "        print('locked', flush=True)\n"
                  "        time.sleep(30)\n")
        process = subprocess.Popen([sys.executable, "-c", script, self.root],
                                   cwd=str(pathlib.Path(__file__).parent),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            self.assertEqual(process.stdout.readline(), b"locked\n")
            with Journal.open((), state_dir=self.root) as store:
                with self.assertRaises(ControlError):
                    with store.gate_lock():
                        self.fail("child holds progression lock")
                process.kill()
                process.wait(timeout=5)
                with store.gate_lock():
                    pass
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            process.stdout.close()
            process.stderr.close()

    def test_gate_errors_never_accept_raw_diagnostics(self):
        error = gate_error("stale_operation", {"operationId": self.op["operationId"]})
        self.assertEqual(error.details, {"operationId": self.op["operationId"]})
        with self.assertRaises(ValueError):
            gate_error("stale_operation", {"stderr": "secret"})

if __name__ == "__main__": unittest.main()
