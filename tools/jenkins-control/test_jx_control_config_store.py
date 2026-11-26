"""Config snapshots preserve claims and private exact-byte rollback material."""
import copy
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time
import unittest
from unittest import mock

from jx_control import evidence
from jx_control.errors import ControlError
from jx_control.journal import Journal


class ConfigStoreTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Journal.open((), state_dir=self.root)
        self.addCleanup(self.store.close)
        self.before = b'<project><secret>dummy-original</secret></project>\r\n'
        self.candidate = b'<project><secret>dummy-original</secret><timer/></project>\n'

    def operation(self):
        before = self.store.put_blob(self.before)
        candidate = self.store.put_blob(self.candidate)
        request = {"beforeBlob": before, "candidateBlob": candidate, "job": "ALPHA/example"}
        request_hash = hashlib.sha256(__import__("json").dumps(request, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        operation = {"operationId": "op_" + "1" * 64, "requestId": "req_config",
                     "command": "config", "profile": "alpha-beta", "requestSha256": request_hash,
                     "status": "planned", "createdAt": "2026-09-07T00:00:00Z"}
        snapshot = {"state": "planned", "request": request, "requestHash": request_hash,
                    "direction": "apply", "rollbackBaseline": None, "rollbackHash": None,
                    "applyResult": None}
        return operation, snapshot

    def create(self):
        operation, snapshot = self.operation()
        return self.store.create_config(operation, snapshot)

    def advance(self, row, state, **changes):
        if state == "applying":
            changes.setdefault("applyClaim", True)
        if state == "rolling_back":
            changes.setdefault("rollbackClaim", True)
        return self.store.advance_config(row["operationId"], row["revision"], dict(row, state=state, **changes))

    def test_blob_bytes_hash_permissions_and_idempotent_publication(self):
        digest = self.store.put_blob(self.before)
        self.assertEqual(digest, hashlib.sha256(self.before).hexdigest())
        self.assertEqual(self.store.read_blob(digest), self.before)
        self.assertEqual(self.store.put_blob(self.before), digest)
        path = self.root / "config-blobs" / (digest + ".xml")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(path.stat().st_uid, os.geteuid())
        self.assertEqual(list((self.root / "config-blobs").iterdir()), [path])
        self.assertIn(b"dummy-original", path.read_bytes())
        exact = b"\xef\xbb\xbf" + "<project>пароль</project>\r\n".encode("utf-8")
        self.assertEqual(self.store.read_blob(self.store.put_blob(exact)), exact)

    def test_blob_rejects_oversize_symlinks_permissions_and_tampering(self):
        with self.assertRaises(ControlError):
            self.store.put_blob(b"x" * (1024 * 1024 + 1))
        digest = self.store.put_blob(self.before)
        path = self.root / "config-blobs" / (digest + ".xml")
        path.chmod(0o644)
        with self.assertRaises(ControlError):
            self.store.read_blob(digest)
        path.chmod(0o600)
        path.write_bytes(b"not-the-approved-source")
        with self.assertRaises(ControlError):
            self.store.read_blob(digest)
        path.unlink()
        target = self.root / "foreign.xml"
        target.write_bytes(self.before)
        target.chmod(0o600)
        path.symlink_to(target)
        with self.assertRaises(ControlError):
            self.store.read_blob(digest)
        with self.assertRaises(ControlError):
            self.store.put_blob(self.before)
        for invalid in ("../escape", "a" * 63, "A" * 64):
            with self.assertRaises(ControlError):
                self.store.read_blob(invalid)

    def test_blob_directory_substitution_is_rejected(self):
        digest = self.store.put_blob(self.before)
        directory = self.root / "config-blobs"
        moved = self.root / "other"
        directory.rename(moved)
        directory.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(ControlError):
            self.store.read_blob(digest)

    def test_blob_inode_substitution_during_read_is_rejected(self):
        digest = self.store.put_blob(self.before)
        original = self.root / "config-blobs" / (digest + ".xml")
        replacement = self.root / "replacement.xml"
        replacement.write_bytes(self.before)
        replacement.chmod(0o600)
        read = os.read
        replaced = []
        def swapping(descriptor, maximum):
            result = read(descriptor, maximum)
            if not replaced:
                os.replace(str(replacement), str(original))
                replaced.append(True)
            return result
        with mock.patch("jx_control.config_storage.os.read", side_effect=swapping):
            with self.assertRaises(ControlError):
                self.store.read_blob(digest)

    def test_blob_publication_requires_fsync_before_metadata(self):
        with mock.patch.object(evidence, "_fsync_directory", side_effect=ControlError("durability_unavailable", "safe", 5)):
            with self.assertRaises(ControlError):
                self.store.put_blob(self.before)
        self.assertEqual(self.store._connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 0)

    def test_config_atomic_create_replay_conflict_and_schema_one(self):
        operation, snapshot = self.operation()
        first = self.store.create_config(operation, snapshot)
        self.assertEqual(first, self.store.create_config(operation, snapshot))
        changed = copy.deepcopy(snapshot)
        changed["request"]["job"] = "ALPHA/other"
        with self.assertRaises(ControlError):
            self.store.create_config(operation, changed)
        self.assertEqual(self.store.schema_version(), 1)
        self.assertEqual(self.store._connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 1)
        self.assertEqual(self.store._connection.execute("SELECT COUNT(*) FROM operation_events").fetchone()[0], 1)
        self.assertEqual(self.store.read_config(first["operationId"]), first)

    def test_initial_event_failure_rolls_back_operation_atomically(self):
        operation, snapshot = self.operation()
        real = self.store._connection
        class FailingConnection(object):
            def execute(self, statement, parameters=()):
                if statement.startswith("INSERT INTO operation_events"):
                    raise sqlite3.OperationalError("dummy-private-error")
                return real.execute(statement, parameters)
        self.store._connection = FailingConnection()
        try:
            with self.assertRaises(ControlError) as failure:
                self.store.create_config(operation, snapshot)
            self.assertNotIn("dummy-private-error", str(failure.exception))
        finally:
            self.store._connection = real
        self.assertEqual(real.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 0)
        self.assertEqual(real.execute("SELECT COUNT(*) FROM operation_events").fetchone()[0], 0)

    def test_request_missing_blob_and_raw_xml_never_enter_journal(self):
        operation, snapshot = self.operation()
        bad = copy.deepcopy(snapshot)
        bad["request"]["beforeBlob"] = "f" * 64
        for value in (bad, dict(snapshot, rawXml=self.before.decode())):
            with self.assertRaises(ControlError):
                self.store.create_config(operation, value)
        self.assertEqual(self.store._connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0], 0)

    def test_apply_and_rollback_claims_never_repeat_and_keep_apply_result(self):
        row = self.advance(self.create(), "applying")
        row = self.advance(row, "needs_reconciliation")
        with self.assertRaises(ControlError):
            self.advance(row, "applying")
        applied = {"observedSha256": row["request"]["candidateBlob"], "verified": True}
        row = self.advance(row, "applied", applyResult=applied)
        row = self.advance(row, "rollback_planned", direction="rollback",
                           rollbackBaseline=row["request"]["candidateBlob"], rollbackHash="c" * 64)
        with self.assertRaises(ControlError):
            self.advance(row, "rollback_planned", rollbackBaseline="d" * 64)
        with self.assertRaises(ControlError):
            self.advance(row, "rollback_planned", rollbackHash="d" * 64)
        with self.assertRaises(ControlError):
            self.advance(row, "rollback_planned", applyResult={})
        row = self.advance(row, "rolling_back")
        row = self.advance(row, "needs_reconciliation")
        with self.assertRaises(ControlError):
            self.advance(row, "rolling_back")
        with self.assertRaises(ControlError):
            self.advance(row, "applied", direction="apply")
        row = self.advance(row, "rolled_back")
        self.assertEqual(row["applyResult"], applied)
        with self.assertRaises(ControlError):
            self.advance(row, "rolled_back")

    def test_observed_apply_blob_is_required_before_commit_and_on_read(self):
        row = self.advance(self.create(), "applying")
        observed = self.candidate + b"\n"
        observed_hash = hashlib.sha256(observed).hexdigest()
        result = {"observedSha256": observed_hash, "verified": True}
        with self.assertRaises(ControlError):
            self.advance(row, "applied", applyResult=result)
        self.assertEqual(self.store.read_config(row["operationId"]), row)
        self.assertEqual(self.store._connection.execute(
            "SELECT COUNT(*) FROM operation_events").fetchone()[0], row["revision"])
        self.assertEqual(self.store.put_blob(observed), observed_hash)
        applied = self.advance(row, "applied", applyResult=result)
        path = self.root / "config-blobs" / (observed_hash + ".xml")
        path.write_bytes(observed + b"tampered")
        with self.assertRaises(ControlError):
            self.store.read_config(applied["operationId"])

    def test_all_config_snapshot_blob_references_remain_required(self):
        row = self.create()
        for name in ("beforeBlob", "candidateBlob"):
            path = self.root / "config-blobs" / (row["request"][name] + ".xml")
            original = path.read_bytes()
            path.unlink()
            with self.assertRaises(ControlError):
                self.store.read_config(row["operationId"])
            with self.assertRaises(ControlError):
                self.advance(row, "applying")
            self.store.put_blob(original)
        self.assertEqual(self.store.read_config(row["operationId"]), row)

    def test_config_cas_and_legacy_apis_cannot_bypass_invariants(self):
        row = self.create()
        current = self.advance(row, "applying")
        with self.assertRaises(ControlError):
            self.advance(row, "applying")
        with self.assertRaises(ControlError):
            self.advance(current, "needs_reconciliation", request=dict(row["request"], job="ALPHA/other"))
        with self.assertRaises(ControlError):
            self.store.read_gate(row["operationId"])
        with self.assertRaises(ControlError):
            self.store.append_event(row["operationId"], "planned", {}, "2026-09-07T00:00:01Z")
        operation, unused_snapshot = self.operation()
        operation["operationId"] = "op_" + "2" * 64
        with self.assertRaises(ControlError):
            self.store.record_operation(operation)
        self.assertEqual(self.store.read_config(row["operationId"]), current)

    def test_verify_without_claim_cannot_unlock_rollback(self):
        row = self.create()
        result = {"observedSha256": row["request"]["candidateBlob"], "verified": True}
        for state, changes in (("applied", {"applyResult": result}),
                               ("applied", {"applyResult": result, "applyClaim": True}),
                               ("planned", {"applyClaim": True})):
            with self.assertRaises(ControlError):
                self.advance(row, state, **changes)
        claimed = self.advance(row, "applying")
        with self.assertRaises(ControlError):
            self.advance(claimed, "needs_reconciliation", applyClaim=None)

    def test_expired_blob_budget_fails_before_write(self):
        self.store._deadline = time.monotonic() - 1
        with self.assertRaises(ControlError):
            self.store.put_blob(self.before)
        self.assertFalse((self.root / "config-blobs").exists())


if __name__ == "__main__":
    unittest.main()
