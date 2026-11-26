import concurrent.futures
import inspect
import json
import os
import pathlib
import sqlite3
import stat
import tempfile
import threading
import unittest
from unittest import mock

from jx_control import journal as journal_module
from jx_control.errors import ControlError
from jx_control.journal import Journal, default_state_dir


CREATED_AT = "2026-08-25T00:00:00Z"


def operation(operation_id="op_test", **extra):
    value = {
        "operationId": operation_id,
        "requestId": "req_test",
        "command": "doctor",
        "profile": "alpha-beta",
        "requestSha256": "a" * 64,
        "status": "validated",
        "createdAt": CREATED_AT,
    }
    value.update(extra)
    return value


class JournalTest(unittest.TestCase):
    def assert_error(self, caught, code, details=None):
        error = caught.exception
        self.assertIs(type(error), ControlError)
        self.assertEqual(error.code, code)
        self.assertEqual(error.details, {} if details is None else details)
        self.assertNotIn("sqlite", str(error).lower())
        self.assertNotIn("journal.sqlite3", str(error))

    def test_public_open_requires_exact_selected_profile_keys_parameter(self):
        parameters = inspect.signature(Journal.open).parameters
        self.assertEqual(
            list(parameters),
            ["redaction_keys", "state_dir", "environ", "home"],
        )
        self.assertIs(
            parameters["redaction_keys"].default, inspect.Parameter.empty
        )
        self.assertIsNone(parameters["state_dir"].default)
        self.assertIsNone(parameters["environ"].default)
        self.assertIsNone(parameters["home"].default)
        with self.assertRaises(TypeError):
            Journal.open()

    def test_state_path_prefers_jx_then_xdg_then_local_state(self):
        self.assertEqual(
            default_state_dir(
                {"JX_STATE_DIR": "/private/jx", "XDG_STATE_HOME": "/xdg"},
                "/home/user",
            ),
            pathlib.Path("/private/jx"),
        )
        self.assertEqual(
            default_state_dir({"XDG_STATE_HOME": "/xdg"}, "/home/user"),
            pathlib.Path("/xdg/alpha-beta-jx"),
        )
        self.assertEqual(
            default_state_dir({}, "/home/user"),
            pathlib.Path("/home/user/.local/state/alpha-beta-jx"),
        )

    def test_native_connection_is_private(self):
        with tempfile.TemporaryDirectory() as directory:
            with Journal.open(
                    (), state_dir=pathlib.Path(directory)) as journal:
                self.assertFalse(hasattr(journal, "connection"))
                self.assertTrue(hasattr(journal, "_connection"))

    def test_database_descriptor_is_retained_verified_and_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = Journal.open((), state_dir=pathlib.Path(directory))
            descriptor = journal._database_fd
            expected = os.fstat(descriptor)
            self.assertEqual(
                (expected.st_dev, expected.st_ino), journal._database_identity
            )
            journal.close()
            with self.assertRaises(OSError):
                os.fstat(descriptor)

        with tempfile.TemporaryDirectory() as directory:
            journal = Journal.open((), state_dir=pathlib.Path(directory))
            descriptor = journal._database_fd
            os.close(descriptor)
            with self.assertRaises(ControlError) as caught:
                journal.schema_version()
            self.assert_error(caught, "journal_identity_changed")
            journal.close()

    def test_explicit_close_failure_is_stable_and_closes_descriptors(self):
        class FailingConnection(object):
            def close(self):
                raise sqlite3.OperationalError("sensitive close path")

        with tempfile.TemporaryDirectory() as directory:
            journal = Journal.open((), state_dir=pathlib.Path(directory))
            journal._connection.close()
            journal._connection = FailingConnection()
            root_fd = journal._root_fd
            database_fd = journal._database_fd
            with self.assertRaises(ControlError) as caught:
                journal.close()
            self.assert_error(
                caught, "migration_failed", {"schemaVersion": 1}
            )
            for descriptor in (root_fd, database_fd):
                with self.assertRaises(OSError):
                    os.fstat(descriptor)

    def test_body_exception_wins_over_close_failure(self):
        class PrimaryError(Exception):
            pass

        class FailingConnection(object):
            def close(self):
                raise sqlite3.OperationalError("sensitive close path")

        with tempfile.TemporaryDirectory() as directory:
            journal = Journal.open((), state_dir=pathlib.Path(directory))
            journal._connection.close()
            journal._connection = FailingConnection()
            root_fd = journal._root_fd
            database_fd = journal._database_fd
            with self.assertRaisesRegex(PrimaryError, "primary body failure"):
                with journal:
                    raise PrimaryError("primary body failure")
            for descriptor in (root_fd, database_fd):
                with self.assertRaises(OSError):
                    os.fstat(descriptor)

    def test_database_security_pragmas_migration_and_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory) / "state"
            with Journal.open((), state_dir=root) as journal:
                self.assertEqual(journal.schema_version(), 1)
                self.assertEqual(
                    journal._connection.execute(
                        "PRAGMA foreign_keys"
                    ).fetchone()[0],
                    1,
                )
                self.assertEqual(
                    journal._connection.execute(
                        "PRAGMA journal_mode"
                    ).fetchone()[0],
                    "wal",
                )
                self.assertEqual(
                    journal._connection.execute(
                        "PRAGMA busy_timeout"
                    ).fetchone()[0],
                    5000,
                )
                self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(journal.path.stat().st_mode), 0o600)
                self.assertEqual(journal.path.stat().st_uid, os.geteuid())
                tables = {
                    row[0] for row in journal._connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    )
                }
                self.assertEqual(
                    tables,
                    {"schema_migrations", "operations", "operation_events"},
                )
                for suffix in ("-wal", "-shm"):
                    sidecar = root / ("journal.sqlite3" + suffix)
                    self.assertTrue(sidecar.is_file())
                    self.assertEqual(
                        stat.S_IMODE(sidecar.stat().st_mode), 0o600
                    )
                    self.assertEqual(sidecar.stat().st_uid, os.geteuid())
            with Journal.open((), state_dir=root) as reopened:
                self.assertEqual(reopened.schema_version(), 1)
                self.assertEqual(
                    reopened._connection.execute(
                        "SELECT version FROM schema_migrations"
                    ).fetchall(),
                    [(1,)],
                )
            for suffix in ("", "-wal", "-shm", "-journal"):
                path = root / ("journal.sqlite3" + suffix)
                if path.exists():
                    self.assertTrue(path.is_file())
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                    self.assertEqual(path.stat().st_uid, os.geteuid())

    def test_operation_and_event_use_selected_keys_and_persist_canonical_json(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            with Journal.open(
                    ("command", "jenkinsApiToken"), state_dir=root) as journal:
                journal.record_operation(operation(
                    command="operation-secret",
                    **{"JENKINS-API_TOKEN": "ignored-extra-secret"}
                ))
                seq = journal.append_event(
                    "op_test",
                    "validated",
                    {
                        "PASSWORD": "core-secret",
                        "jenkins_api-token": "profile-secret",
                        "url": "https://user:pass@jenkins.example/job/ALPHA/",
                        "approvalTokenized": "near-prefix-visible",
                        "safe": "visible",
                    },
                    "2026-08-25T00:00:01Z",
                )
                self.assertEqual(seq, 1)
                stored_operation = journal._connection.execute(
                    "SELECT command, status, updated_at FROM operations"
                ).fetchone()
                self.assertEqual(
                    stored_operation,
                    ("[REDACTED]", "validated", "2026-08-25T00:00:01Z"),
                )
                payload = journal._connection.execute(
                    "SELECT payload_json FROM operation_events"
                ).fetchone()[0]
                self.assertEqual(
                    payload,
                    "{\"PASSWORD\":\"[REDACTED]\","
                    "\"approvalTokenized\":\"near-prefix-visible\","
                    "\"jenkins_api-token\":\"[REDACTED]\","
                    "\"safe\":\"visible\","
                    "\"url\":\"https://[REDACTED]@jenkins.example/job/ALPHA/\"}",
                )
                self.assertEqual(json.loads(payload)["safe"], "visible")
                journal._connection.execute("PRAGMA wal_checkpoint(FULL)")

            persisted = b"".join(
                path.read_bytes() for path in root.iterdir() if path.is_file()
            )
            for forbidden in (
                    b"operation-secret", b"ignored-extra-secret",
                    b"core-secret", b"profile-secret", b"user:pass"):
                self.assertNotIn(forbidden, persisted)
            self.assertIn(b"near-prefix-visible", persisted)

    def test_both_write_paths_reject_forbidden_and_non_json_payloads(self):
        with tempfile.TemporaryDirectory() as directory:
            with Journal.open((), state_dir=pathlib.Path(directory)) as journal:
                rejected_operations = (
                    operation(raw_CREDENTIAL_xml={"value": "secret"}),
                    operation(extra=b"not-json"),
                )
                for value in rejected_operations:
                    with self.subTest(path="operation", value=type(value).__name__):
                        with self.assertRaises(ControlError) as caught:
                            journal.record_operation(value)
                        self.assert_error(caught, "forbidden_payload")
                self.assertEqual(
                    journal._connection.execute(
                        "SELECT COUNT(*) FROM operations"
                    ).fetchone()[0],
                    0,
                )

                journal.record_operation(operation())
                rejected_events = (
                    {"password": {"delegation lease file": "secret"}},
                    {"value": ("not", "json")},
                    {1: "non-string-key"},
                )
                for value in rejected_events:
                    with self.subTest(path="event", value=type(value).__name__):
                        with self.assertRaises(ControlError) as caught:
                            journal.append_event(
                                "op_test", "failed", value,
                                "2026-08-25T00:00:01Z",
                            )
                        self.assert_error(caught, "forbidden_payload")
                self.assertEqual(
                    journal._connection.execute(
                        "SELECT COUNT(*) FROM operation_events"
                    ).fetchone()[0],
                    0,
                )

    def test_symlink_parent_database_and_sidecar_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            outside = base / "outside"
            outside.mkdir(mode=0o700)
            linked = base / "linked"
            linked.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ControlError) as parent:
                Journal.open((), state_dir=linked / "state")
            self.assert_error(parent, "unsafe_path")

        for name in (
                "journal.sqlite3", "journal.sqlite3-wal",
                "journal.sqlite3-shm", "journal.sqlite3-journal"):
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as directory:
                    root = pathlib.Path(directory)
                    target = root / "outside"
                    target.write_text("keep", encoding="utf-8")
                    (root / name).symlink_to(target)
                    with self.assertRaises(ControlError) as final:
                        Journal.open((), state_dir=root)
                    self.assert_error(final, "unsafe_path")
                    self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_existing_broad_root_and_database_modes_are_not_repaired(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory) / "state"
            root.mkdir(mode=0o700)
            root.chmod(0o750)
            with self.assertRaises(ControlError) as broad_root:
                Journal.open((), state_dir=root)
            self.assert_error(broad_root, "unsafe_permissions")
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o750)

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            path = root / "journal.sqlite3"
            path.write_bytes(b"")
            path.chmod(0o640)
            with self.assertRaises(ControlError) as broad_database:
                Journal.open((), state_dir=root)
            self.assert_error(broad_database, "unsafe_permissions")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)

    def test_connect_boundary_detects_database_inode_substitution(self):
        """A same-user swap+restore inside connect remains a documented race."""
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            path = root / "journal.sqlite3"
            moved = root / "moved.sqlite3"
            real_connect = sqlite3.connect

            def substitute(database, *args, **kwargs):
                path.rename(moved)
                descriptor = os.open(
                    str(path), os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600
                )
                os.close(descriptor)
                return real_connect(database, *args, **kwargs)

            with mock.patch.object(
                    journal_module.sqlite3, "connect", side_effect=substitute):
                with self.assertRaises(ControlError) as caught:
                    Journal.open((), state_dir=root)
            self.assert_error(caught, "journal_identity_changed")

    def test_connect_boundary_detects_parent_inode_substitution(self):
        """The retained root fd detects a single rename/replacement boundary swap."""
        with tempfile.TemporaryDirectory() as directory:
            base = pathlib.Path(directory)
            root = base / "state"
            root.mkdir(mode=0o700)
            moved = base / "moved-state"
            real_connect = sqlite3.connect

            def substitute(database, *args, **kwargs):
                root.rename(moved)
                root.mkdir(mode=0o700)
                return real_connect(database, *args, **kwargs)

            with mock.patch.object(
                    journal_module.sqlite3, "connect", side_effect=substitute):
                with self.assertRaises(ControlError) as caught:
                    Journal.open((), state_dir=root)
            self.assert_error(caught, "journal_identity_changed")

    def test_each_migration_statement_rolls_back_before_clean_retry(self):
        original = journal_module._execute_migration_statement
        for fail_at in range(len(journal_module.MIGRATION_1)):
            with self.subTest(fail_at=fail_at):
                with tempfile.TemporaryDirectory() as directory:
                    root = pathlib.Path(directory)
                    calls = [0]

                    def inject(connection, statement, parameters=()):
                        index = calls[0]
                        calls[0] += 1
                        if index == fail_at:
                            raise sqlite3.OperationalError(
                                "sensitive migration path"
                            )
                        return original(connection, statement, parameters)

                    with mock.patch.object(
                            journal_module, "_execute_migration_statement",
                            side_effect=inject):
                        with self.assertRaises(ControlError) as caught:
                            Journal.open((), state_dir=root)
                    self.assert_error(
                        caught, "migration_failed", {"schemaVersion": 1}
                    )

                    connection = sqlite3.connect(str(root / "journal.sqlite3"))
                    try:
                        tables = connection.execute(
                            "SELECT name FROM sqlite_master "
                            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
                        ).fetchall()
                        self.assertEqual(tables, [])
                    finally:
                        connection.close()

                    with Journal.open((), state_dir=root) as clean:
                        self.assertEqual(clean.schema_version(), 1)
                        self.assertEqual(
                            clean._connection.execute(
                                "SELECT version FROM schema_migrations"
                            ).fetchall(),
                            [(1,)],
                        )

    def test_unsupported_schema_maps_to_stable_migration_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            with Journal.open((), state_dir=root) as journal:
                journal._connection.execute(
                    "INSERT INTO schema_migrations(version, applied_at) "
                    "VALUES (2, ?)",
                    (CREATED_AT,),
                )
            with self.assertRaises(ControlError) as caught:
                Journal.open((), state_dir=root)
            self.assert_error(
                caught, "migration_failed", {"schemaVersion": 2}
            )

    def test_two_connections_allocate_unique_monotonic_event_sequences(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            with Journal.open((), state_dir=root) as seed:
                seed.record_operation(operation())
            barrier = threading.Barrier(2)

            def append(index):
                try:
                    with Journal.open((), state_dir=root) as journal:
                        barrier.wait(timeout=10)
                        return journal.append_event(
                            "op_test", "state-%d" % index,
                            {"index": index},
                            "2026-08-25T00:00:0%dZ" % (index + 1),
                        )
                except ControlError as error:
                    return error

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(append, (0, 1)))

            failures = [item for item in results if isinstance(item, ControlError)]
            sequences = [item for item in results if isinstance(item, int)]
            self.assertLessEqual(len(failures), 1)
            for error in failures:
                self.assertEqual(error.code, "journal_busy")
                self.assertTrue(error.retryable)
            self.assertEqual(
                sorted(sequences), list(range(1, len(sequences) + 1))
            )
            with Journal.open((), state_dir=root) as check:
                stored = [
                    row[0] for row in check._connection.execute(
                        "SELECT seq FROM operation_events ORDER BY seq"
                    )
                ]
            self.assertEqual(stored, list(range(1, len(sequences) + 1)))

    def test_locked_writer_returns_retryable_busy_without_losing_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            with Journal.open((), state_dir=root) as first:
                first.record_operation(operation())
                with Journal.open((), state_dir=root) as second:
                    first._connection.execute("BEGIN IMMEDIATE")
                    second._connection.execute("PRAGMA busy_timeout = 1")
                    try:
                        with self.assertRaises(ControlError) as caught:
                            second.append_event(
                                "op_test", "validated", {"safe": "visible"},
                                "2026-08-25T00:00:01Z",
                            )
                        self.assert_error(
                            caught, "journal_busy", {"retryAfterMs": 5000}
                        )
                        self.assertTrue(caught.exception.retryable)
                    finally:
                        first._connection.execute("ROLLBACK")
                    self.assertEqual(
                        second.append_event(
                            "op_test", "validated", {"safe": "visible"},
                            "2026-08-25T00:00:01Z",
                        ),
                        1,
                    )

    def test_integrity_failures_never_expose_raw_sqlite_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            with Journal.open(
                    (), state_dir=pathlib.Path(directory)) as journal:
                journal.record_operation(operation())
                with self.assertRaises(ControlError) as duplicate:
                    journal.record_operation(operation())
                self.assert_error(duplicate, "forbidden_payload")
                with self.assertRaises(ControlError) as missing_parent:
                    journal.append_event(
                        "op_missing", "failed", {"safe": "visible"},
                        "2026-08-25T00:00:01Z",
                    )
                self.assert_error(missing_parent, "forbidden_payload")
                self.assertEqual(
                    journal._connection.execute(
                        "SELECT COUNT(*) FROM operation_events"
                    ).fetchone()[0],
                    0,
                )


if __name__ == "__main__":
    unittest.main()
