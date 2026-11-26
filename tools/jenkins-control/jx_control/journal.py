"""Private local operation journal; Jenkins remains the source of truth.

Descriptor and inode checks bound pathname substitution around SQLite open.
A hostile same-user process can still swap and restore a path entirely between
two checks; the private-root ownership boundary does not claim to remove that
residual race.
"""

import datetime
import errno
import fcntl
import hashlib
import json
import math
import os
import pathlib
import re
import sqlite3
import stat
import time
from contextlib import contextmanager

from . import evidence
from . import redaction
from .errors import ControlError, gate_error, local_error


SCHEMA_VERSION = 1
DATABASE_NAME = "journal.sqlite3"
GATE_LOCK_NAME = "gate.lock"
BUSY_TIMEOUT_MS = 5000
SHA256 = re.compile(r"^[0-9a-f]{64}$")
SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
GATE_SNAPSHOT_BYTES = 64 * 1024
GATE_OPERATION_ID = re.compile(r"op_[0-9a-f]{64}\Z")
GATE_METADATA = frozenset(("operationId", "revision", "requestId", "createdAt", "updatedAt"))
GATE_TRANSITIONS = {
    "planned": frozenset(("planned", "submitting")),
    "submitting": frozenset(("submitting", "queued", "needs_reconciliation")),
    "queued": frozenset(("queued", "running", "verifying", "failed", "needs_reconciliation")),
    "running": frozenset(("running", "verifying", "failed", "needs_reconciliation")),
    "verifying": frozenset(("verifying", "succeeded", "failed")),
    "needs_reconciliation": frozenset(("needs_reconciliation", "queued", "running", "verifying", "failed")),
    "succeeded": frozenset(),
    "failed": frozenset(),
}
CONFIG_TRANSITIONS = {
    "planned": frozenset(("planned", "applying")),
    "applying": frozenset(("applying", "applied", "needs_reconciliation")),
    "applied": frozenset(("applied", "rollback_planned", "needs_reconciliation")),
    "rollback_planned": frozenset(("rollback_planned", "rolling_back")),
    "rolling_back": frozenset(("rolling_back", "rolled_back", "needs_reconciliation")),
    "needs_reconciliation": frozenset(("needs_reconciliation", "applied", "rolled_back")),
    "rolled_back": frozenset(),
}
CONTROL_TRANSITIONS = {
 'planned': frozenset(('planned','submitting','running','failed')),
 'submitting': frozenset(('submitting','queued','running','succeeded','failed','needs_reconciliation')),
 'queued': frozenset(('queued','running','failed','needs_reconciliation')),
 'running': frozenset(('running','succeeded','failed','needs_reconciliation')),
 'needs_reconciliation': frozenset(('needs_reconciliation','queued','running','succeeded','failed','not_submitted')),
 'not_submitted': frozenset(),
 'succeeded': frozenset(), 'failed':frozenset(),
}

def workflow_transitions(command):
 return CONFIG_TRANSITIONS if command == 'config' else CONTROL_TRANSITIONS if command == 'control' else GATE_TRANSITIONS

CONFIG_FORBIDDEN_KEYS = frozenset((
    "xml", "rawxml", "beforexml", "candidatexml", "rollbackxml", "configxml",
    "rawkey", "rawbytes",
))
GATE_FORBIDDEN_KEYS = frozenset((
    "log", "logs", "rawlog", "rawlogs", "stdout", "stderr", "environment", "env",
    "authority", "approval", "idempotencykey",
))
MIGRATION_1 = (
    "CREATE TABLE schema_migrations ("
    "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)",
    "CREATE TABLE operations ("
    "operation_id TEXT PRIMARY KEY, request_id TEXT NOT NULL, "
    "command TEXT NOT NULL, profile_name TEXT NOT NULL, "
    "request_sha256 TEXT NOT NULL, status TEXT NOT NULL, "
    "created_at TEXT NOT NULL, updated_at TEXT NOT NULL)",
    "CREATE TABLE operation_events ("
    "operation_id TEXT NOT NULL, seq INTEGER NOT NULL, "
    "state TEXT NOT NULL, payload_json TEXT NOT NULL, "
    "created_at TEXT NOT NULL, PRIMARY KEY (operation_id, seq), "
    "FOREIGN KEY (operation_id) REFERENCES operations(operation_id))",
    "INSERT INTO schema_migrations(version, applied_at) VALUES (1, ?)",
)
_BUSY_CODES = frozenset(
    code for code in (
        getattr(sqlite3, "SQLITE_BUSY", None),
        getattr(sqlite3, "SQLITE_LOCKED", None),
    ) if code is not None
)


def default_state_dir(environ=None, home=None):
    values = os.environ if environ is None else environ
    if values.get("JX_STATE_DIR"):
        return pathlib.Path(values["JX_STATE_DIR"])
    if values.get("XDG_STATE_HOME"):
        return pathlib.Path(values["XDG_STATE_HOME"]) / "alpha-beta-jx"
    base = pathlib.Path(os.path.expanduser("~") if home is None else home)
    return base / ".local" / "state" / "alpha-beta-jx"


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )


def _execute_migration_statement(connection, statement, parameters=()):
    return connection.execute(statement, parameters)


def _is_busy(error):
    code = getattr(error, "sqlite_errorcode", None)
    if code in _BUSY_CODES:
        return True
    message = str(error).lower()
    return "locked" in message or "busy" in message


def _sqlite_error(error, migration=False):
    if _is_busy(error):
        return local_error("journal_busy", {"retryAfterMs": BUSY_TIMEOUT_MS})
    if migration:
        return local_error(
            "migration_failed", {"schemaVersion": SCHEMA_VERSION}
        )
    if isinstance(error, sqlite3.IntegrityError):
        return local_error("forbidden_payload")
    return local_error(
        "migration_failed", {"schemaVersion": SCHEMA_VERSION}
    )


def _private_file(info):
    if not stat.S_ISREG(info.st_mode):
        raise local_error("unsafe_path")
    if (info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o600):
        raise local_error("unsafe_permissions")


def _database_flags(create):
    flags = os.O_RDWR | os.O_NOFOLLOW
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    return flags


def _open_database(root_fd, name=DATABASE_NAME):
    before = evidence._stat_at(root_fd, name)
    create = before is None
    if before is not None:
        _private_file(before)
    try:
        descriptor = os.open(
            name, _database_flags(create), 0o600, dir_fd=root_fd
        )
    except FileExistsError:
        raise local_error("journal_identity_changed")
    except (NotImplementedError, TypeError):
        raise local_error("durability_unavailable")
    except PermissionError:
        raise local_error("unsafe_permissions")
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENOENT):
            raise local_error("journal_identity_changed")
        raise local_error("unsafe_path")
    try:
        if create:
            os.fchmod(descriptor, 0o600)
        after = os.fstat(descriptor)
        _private_file(after)
        if (before is not None and
                evidence._identity(before) != evidence._identity(after)):
            raise local_error("journal_identity_changed")
        path_info = evidence._stat_at(root_fd, name)
        if (path_info is None or
                evidence._identity(path_info) != evidence._identity(after)):
            raise local_error("journal_identity_changed")
        _private_file(path_info)
        if create:
            evidence._fsync_directory(root_fd)
        return descriptor, evidence._identity(after)
    except ControlError:
        evidence._close(descriptor)
        raise
    except (NotImplementedError, TypeError):
        evidence._close(descriptor)
        raise local_error("durability_unavailable")
    except OSError:
        evidence._close(descriptor)
        raise local_error("journal_identity_changed")


def _validate_sidecars(root_fd):
    for suffix in SIDECAR_SUFFIXES:
        info = evidence._stat_at(root_fd, DATABASE_NAME + suffix)
        if info is not None:
            _private_file(info)


def _verify_storage(root_path, root_fd, root_identity, database_fd,
                    database_identity):
    if evidence._descriptor_identity(root_fd) != root_identity:
        raise local_error("journal_identity_changed")
    if evidence._descriptor_identity(database_fd) != database_identity:
        raise local_error("journal_identity_changed")
    evidence._revalidate(root_path, root_identity)
    info = evidence._stat_at(root_fd, DATABASE_NAME)
    if info is None or evidence._identity(info) != database_identity:
        raise local_error("journal_identity_changed")
    _private_file(info)
    _validate_sidecars(root_fd)


def _rollback(connection):
    try:
        connection.execute("ROLLBACK")
    except sqlite3.Error:
        pass


def _migrate(connection):
    current = SCHEMA_VERSION
    try:
        connection.execute("BEGIN IMMEDIATE")
        exists = connection.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type = 'table' AND name = 'schema_migrations'"
        ).fetchone()
        if exists is None:
            for index, statement in enumerate(MIGRATION_1):
                parameters = (_utc_now(),) if index == len(MIGRATION_1) - 1 else ()
                _execute_migration_statement(
                    connection, statement, parameters
                )
            current = SCHEMA_VERSION
        else:
            current = connection.execute(
                "SELECT MAX(version) FROM schema_migrations"
            ).fetchone()[0]
            if type(current) is not int or current < 0:
                current = 0
        if current != SCHEMA_VERSION:
            raise local_error(
                "migration_failed", {"schemaVersion": current}
            )
        connection.execute("COMMIT")
    except ControlError:
        _rollback(connection)
        raise
    except sqlite3.Error as error:
        _rollback(connection)
        raise _sqlite_error(error, migration=True)
    except BaseException:
        _rollback(connection)
        raise


def _configure(connection, busy_timeout_ms=BUSY_TIMEOUT_MS):
    try:
        connection.execute("PRAGMA busy_timeout = %d" % busy_timeout_ms)
        connection.execute("PRAGMA foreign_keys = ON")
        mode = connection.execute("PRAGMA journal_mode = WAL").fetchone()[0]
        if str(mode).lower() != "wal":
            raise local_error(
                "migration_failed", {"schemaVersion": SCHEMA_VERSION}
            )
    except ControlError:
        raise
    except sqlite3.Error as error:
        raise _sqlite_error(error, migration=True)


def _operation_values(operation):
    required = (
        "operationId", "requestId", "command", "profile", "requestSha256",
        "status", "createdAt",
    )
    if type(operation) is not dict or any(
            type(operation.get(key)) is not str or not operation[key]
            for key in required):
        raise local_error("forbidden_payload")
    if SHA256.match(operation["requestSha256"]) is None:
        raise local_error("forbidden_payload")
    return (
        operation["operationId"], operation["requestId"],
        operation["command"], operation["profile"],
        operation["requestSha256"], operation["status"],
        operation["createdAt"], operation["createdAt"],
    )


def _workflow_error(command, code, details=None):
    if command == "config" and code in ("gate_invalid_request", "gate_request_drift"):
        from .errors import config_error
        return config_error(code.replace("gate_", "config_"), details)
    return gate_error(code, details)


class Journal(object):
    def __init__(self, path, connection, redaction_keys, root_path, root_fd,
                 root_identity, database_fd, database_identity):
        self.path = path
        self._connection = connection
        self._redaction_keys = redaction_keys
        self._root_path = root_path
        self._root_fd = root_fd
        self._root_identity = root_identity
        self._database_fd = database_fd
        self._database_identity = database_identity
        self._deadline = None
        self._gate_locked = False

    @classmethod
    def open(cls, redaction_keys, state_dir=None, environ=None, home=None):
        return cls._open(redaction_keys, state_dir, environ, home)

    @classmethod
    def open_gate(cls, redaction_keys, state_dir=None, environ=None, home=None,
                  deadline=None):
        if (type(deadline) not in (int, float) or not math.isfinite(deadline)):
            raise gate_error("gate_invalid_request")
        if deadline <= time.monotonic():
            raise gate_error("gate_deadline")
        return cls._open(redaction_keys, state_dir, environ, home, deadline)

    @classmethod
    def _open(cls, redaction_keys, state_dir, environ, home, deadline=None):
        redaction.sanitize(None, redaction_keys)
        selected_keys = tuple(redaction_keys)
        root = default_state_dir(environ, home) if state_dir is None else state_dir
        root_path = evidence._canonical_path(root)
        root_fd = evidence._open_directory_path(
            root_path, create=True, final_private=True
        )
        database_fd = None
        connection = None
        try:
            root_identity = evidence._descriptor_identity(root_fd)
            _validate_sidecars(root_fd)
            database_fd, database_identity = _open_database(root_fd)
            _verify_storage(
                root_path, root_fd, root_identity, database_fd,
                database_identity,
            )
            path = pathlib.Path(root_path) / DATABASE_NAME
            try:
                connection = sqlite3.connect(
                    str(path), timeout=5.0 if deadline is None else 0.0,
                    isolation_level=None
                )
            except sqlite3.Error as error:
                _verify_storage(
                    root_path, root_fd, root_identity, database_fd,
                    database_identity,
                )
                raise _sqlite_error(error, migration=True)
            _verify_storage(
                root_path, root_fd, root_identity, database_fd,
                database_identity,
            )
            if deadline is None:
                _configure(connection)
            else:
                # Gate steps fail promptly on contention instead of spending
                # their entire external-work budget in SQLite's busy handler.
                _configure(connection, busy_timeout_ms=0)
                if deadline <= time.monotonic():
                    raise gate_error("gate_deadline")
            _migrate(connection)
            _verify_storage(
                root_path, root_fd, root_identity, database_fd,
                database_identity,
            )
            journal = cls(
                path, connection, selected_keys, root_path, root_fd,
                root_identity, database_fd, database_identity,
            )
            journal._deadline = deadline
            journal.check_deadline()
            database_fd = None
            return journal
        except BaseException:
            evidence._close(database_fd)
            if connection is not None:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass
            evidence._close(root_fd)
            raise

    def _verify(self):
        _verify_storage(
            self._root_path, self._root_fd, self._root_identity,
            self._database_fd, self._database_identity,
        )

    def check_deadline(self):
        if self._deadline is not None and time.monotonic() >= self._deadline:
            raise gate_error("gate_deadline")

    @contextmanager
    def gate_lock(self):
        self.check_deadline()
        self._verify()
        if self._gate_locked:
            raise local_error("journal_busy", {"retryAfterMs": 0})
        # macOS flock conflicts with SQLite locks on the database inode.
        # A separate private file also keeps the progression lock independent
        # of short SQLite write transactions during remote observations.
        descriptor, identity = _open_database(self._root_fd, GATE_LOCK_NAME)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            evidence._close(descriptor)
            if error.errno in (errno.EAGAIN, errno.EACCES):
                raise local_error("journal_busy", {"retryAfterMs": 0})
            raise local_error("durability_unavailable")
        self._gate_locked = True
        try:
            self.check_deadline()
            self._verify()
            info = evidence._stat_at(self._root_fd, GATE_LOCK_NAME)
            if info is None or evidence._identity(info) != identity:
                raise local_error("journal_identity_changed")
            _private_file(info)
            yield
        finally:
            self._gate_locked = False
            evidence._close(descriptor)

    def put_blob(self, data):
        from .config_storage import put_blob
        return put_blob(self, data)

    def read_blob(self, digest):
        from .config_storage import read_blob
        return read_blob(self, digest)

    def _config_blobs(self, snapshot):
        references = set(snapshot["request"][key] for key in ("beforeBlob", "candidateBlob"))
        if snapshot.get("applyResult") is not None:
            references.add(snapshot["applyResult"]["observedSha256"])
        if snapshot.get("rollbackBaseline") is not None:
            references.add(snapshot["rollbackBaseline"])
        for digest in sorted(references):
            self.read_blob(digest)

    def _config_snapshot(self, snapshot):
        from .config_storage import DIGEST
        def digest(value):
            return type(value) is str and DIGEST.fullmatch(value) is not None
        request = snapshot["request"]
        if any(not digest(request.get(key)) for key in ("beforeBlob", "candidateBlob")):
            raise local_error("forbidden_payload")
        encoded = json.dumps(request, sort_keys=True, ensure_ascii=True, allow_nan=False,
                             separators=(",", ":")).encode("ascii")
        if hashlib.sha256(encoded).hexdigest() != snapshot["requestHash"]:
            raise local_error("forbidden_payload")
        state, direction = snapshot["state"], snapshot.get("direction")
        if direction not in ("apply", "rollback"):
            raise local_error("forbidden_payload")
        for key in ("applyClaim", "rollbackClaim"):
            if snapshot.get(key) is not None and snapshot[key] is not True:
                raise local_error("forbidden_payload")
        result = snapshot.get("applyResult")
        if result is not None and (type(result) is not dict or not digest(result.get("observedSha256"))):
            raise local_error("forbidden_payload")
        if state == "planned":
            if snapshot.get("applyClaim") is not None or result is not None:
                raise local_error("forbidden_payload")
        elif snapshot.get("applyClaim") is not True:
            raise local_error("forbidden_payload")
        if state in ("planned", "applying", "applied") and direction != "apply":
            raise local_error("forbidden_payload")
        if state in ("rollback_planned", "rolling_back", "rolled_back") and direction != "rollback":
            raise local_error("forbidden_payload")
        if state == "applied" and result is None:
            raise local_error("forbidden_payload")
        if direction == "apply":
            if any(snapshot.get(key) is not None for key in ("rollbackClaim", "rollbackBaseline", "rollbackHash")):
                raise local_error("forbidden_payload")
        else:
            if (result is None or not digest(snapshot.get("rollbackBaseline")) or
                    not digest(snapshot.get("rollbackHash")) or
                    snapshot["rollbackBaseline"] != result["observedSha256"]):
                raise local_error("forbidden_payload")
            if state == "rollback_planned":
                if snapshot.get("rollbackClaim") is not None:
                    raise local_error("forbidden_payload")
            elif snapshot.get("rollbackClaim") is not True:
                raise local_error("forbidden_payload")

    def _config_change(self, current, updated):
        step = (current["state"], updated["state"])
        for field, allowed in (("applyClaim", ("planned", "applying")),
                               ("rollbackClaim", ("rollback_planned", "rolling_back"))):
            if current.get(field) is None and updated.get(field) is True and step != allowed:
                raise gate_error("invalid_transition")
        if current.get("applyResult") is None and updated.get("applyResult") is not None:
            if current["direction"] != "apply" or updated["state"] != "applied":
                raise gate_error("invalid_transition")
        for field in ("rollbackBaseline", "rollbackHash"):
            if current.get(field) is None and updated.get(field) is not None and step != ("applied", "rollback_planned"):
                raise gate_error("invalid_transition")
        if current["direction"] != updated["direction"] and step != ("applied", "rollback_planned"):
            raise gate_error("invalid_transition")

    def _gate_id(self, operation_id, command="gate"):
        if (type(operation_id) is not str or
                GATE_OPERATION_ID.match(operation_id) is None):
            raise _workflow_error(command, "gate_invalid_request")

    def _gate_snapshot(self, snapshot, command="gate"):
        if type(snapshot) is not dict:
            raise local_error("forbidden_payload")
        payload = {key: value for key, value in snapshot.items() if key not in GATE_METADATA}
        pending = [(payload, 0)]
        while pending:
            value, depth = pending.pop()
            if depth > 32:
                raise local_error("forbidden_payload")
            if type(value) is dict:
                for key, item in value.items():
                    if (type(key) is not str or
                            redaction._normalized_key(key) in GATE_FORBIDDEN_KEYS or
                            command == "config" and redaction._normalized_key(key) in CONFIG_FORBIDDEN_KEYS):
                        raise local_error("forbidden_payload")
                    pending.append((item, depth + 1))
            elif type(value) is list:
                pending.extend((item, depth + 1) for item in value)
            elif command == "config" and type(value) is str and value.lstrip().startswith("<"):
                raise local_error("forbidden_payload")
        safe = redaction.sanitize(payload, self._redaction_keys)
        transitions = workflow_transitions(command)
        if (type(safe.get("state")) is not str or safe["state"] not in transitions or
                type(safe.get("requestHash")) is not str or
                re.fullmatch(r"[0-9a-f]{64}", safe["requestHash"]) is None or
                type(safe.get("request")) is not dict):
            raise local_error("forbidden_payload")
        if command == 'control':
            from .controls import validate_request
            try:
                validate_request(safe['request'])
                encoded_request=json.dumps(safe['request'],sort_keys=True,ensure_ascii=True,separators=(',',':')).encode('ascii')
                if hashlib.sha256(encoded_request).hexdigest()!=safe['requestHash']:raise ValueError()
            except (ValueError,KeyError,TypeError,ControlError):
                raise local_error('forbidden_payload')
        if command == "config":
            self._config_snapshot(safe)
        encoded = redaction.canonical_bytes(safe, self._redaction_keys)
        if len(encoded) > GATE_SNAPSHOT_BYTES:
            raise local_error("forbidden_payload")
        return safe, encoded.decode("utf-8").rstrip("\n")

    def _read_gate(self, operation_id, command="gate"):
        row = self._connection.execute(
            "SELECT o.command, o.profile_name, o.request_sha256, o.status, "
            "o.request_id, o.created_at, o.updated_at, e.seq, e.state, e.payload_json "
            "FROM operations o LEFT JOIN operation_events e ON e.operation_id=o.operation_id "
            "WHERE o.operation_id=? ORDER BY e.seq DESC LIMIT 1", (operation_id,),
        ).fetchone()
        if row is None:
            raise gate_error("operation_not_found", {"operationId": operation_id})
        if row[0] != command or row[7] is None:
            raise local_error("forbidden_payload")
        try:
            if len(row[9].encode("utf-8")) > GATE_SNAPSHOT_BYTES:
                raise local_error("forbidden_payload")
            snapshot, unused_json = self._gate_snapshot(json.loads(row[9]), command)
        except (ValueError, TypeError, RecursionError):
            raise local_error("forbidden_payload")
        if (snapshot["requestHash"] != row[2] or
                snapshot["state"] != row[3] or row[8] != row[3]):
            raise local_error("forbidden_payload")
        snapshot.update({"operationId": operation_id, "revision": row[7],
                         "requestId": row[4], "createdAt": row[5], "updatedAt": row[6]})
        return snapshot, row[1]

    def read_gate(self, operation_id):
        return self._read_workflow(operation_id, "gate")

    def read_config(self, operation_id):
        return self._read_workflow(operation_id, "config")

    def list_operations(self, profile, limit, kind=None, state=None):
        states = set(GATE_TRANSITIONS) | set(CONFIG_TRANSITIONS) | set(CONTROL_TRANSITIONS)
        if (type(profile) is not str or not profile or type(limit) is not int or
                not 1 <= limit <= 10000 or kind not in (None, 'gate', 'config', 'control') or
                state is not None and state not in states):
            raise gate_error('gate_invalid_request')
        self.check_deadline()
        self._verify()
        where = "profile_name=? AND command IN ('gate','config','control')"
        parameters = [profile]
        for column, value in (('command', kind), ('status', state)):
            if value is not None:
                where += ' AND ' + column + '=?'
                parameters.append(value)
        try:
            # Count and page describe one local snapshot even while another process advances an operation.
            self._connection.execute('BEGIN')
            count = self._connection.execute('SELECT COUNT(*) FROM operations WHERE ' + where, parameters).fetchone()[0]
            rows = self._connection.execute(
                'SELECT operation_id, command, status, request_sha256, created_at, updated_at '
                'FROM operations WHERE ' + where +
                ' ORDER BY updated_at DESC, operation_id DESC LIMIT ?', parameters + [limit]).fetchall()
            self._connection.execute('COMMIT')
        except sqlite3.Error as error:
            _rollback(self._connection)
            raise _sqlite_error(error)
        self._verify()
        self.check_deadline()
        keys = ('operationId', 'command', 'state', 'requestHash', 'createdAt', 'updatedAt')
        result = [dict(zip(keys, row)) for row in rows]
        for row in result:
            transitions = workflow_transitions(row['command'])
            if (GATE_OPERATION_ID.fullmatch(row['operationId']) is None or
                    SHA256.fullmatch(row['requestHash']) is None or row['state'] not in transitions or
                    any(type(row[key]) is not str or not 1 <= len(row[key]) <= 128
                        for key in ('createdAt', 'updatedAt'))):
                raise local_error('forbidden_payload')
        return result, count

    def _read_workflow(self, operation_id, command):
        self._gate_id(operation_id, command)
        self.check_deadline()
        self._verify()
        try:
            snapshot, unused_profile = self._read_gate(operation_id, command)
            if command == "config":
                self._config_blobs(snapshot)
        except sqlite3.Error as error:
            raise _sqlite_error(error)
        self._verify()
        self.check_deadline()
        return snapshot

    @staticmethod
    def control_states():
        return CONTROL_TRANSITIONS

    def workflow_kind(self, operation_id):
        self._gate_id(operation_id)
        self._verify()
        row = self._connection.execute('SELECT command FROM operations WHERE operation_id=?',(operation_id,)).fetchone()
        self.check_deadline()
        return None if row is None else row[0]

    def create_control(self, operation, snapshot):
        return self._create_workflow(operation, snapshot, 'control')

    def read_control(self, operation_id):
        return self._read_workflow(operation_id, 'control')

    def advance_control(self, operation_id, expected_revision, snapshot):
        return self._advance_workflow(operation_id, expected_revision, snapshot, 'control')

    def submission_time(self, operation_id):
        self.check_deadline()
        event = self._connection.execute(
            "SELECT created_at FROM operation_events WHERE operation_id=? AND state='submitting' "
            "ORDER BY seq LIMIT 1", (operation_id,)).fetchone()
        if not event:
            raise local_error("forbidden_payload")
        return event[0]

    def matching_uncertain_builds(self, operation_id, request, overlapping=False):
        rows = self._connection.execute(
            "SELECT operation_id FROM operations WHERE command='control' AND operation_id<>? "
            "AND status IN ('submitting','needs_reconciliation') ORDER BY created_at,operation_id",
            (operation_id,))
        for (other_id,) in rows:
            self.check_deadline()
            other, unused = self._read_gate(other_id, 'control')
            candidate = other['request']
            if any(request[key] != candidate[key] for key in ('action', 'job', 'jenkinsOrigin')):
                continue
            params, other_params = request['parameters'], candidate['parameters']
            if params == other_params or (overlapping and
                    all(params[key] == other_params[key] for key in params.keys() & other_params.keys())):
                yield other_id

    def claimed_queue(self, request, operation_id, queue_id):
        rows = self._connection.execute(
            "SELECT operation_id FROM operations WHERE operation_id<>? AND command='control' "
            "AND status IN ('queued','running','succeeded','failed')", (operation_id,))
        for (other_id,) in rows:
            self.check_deadline()
            other, unused = self._read_gate(other_id, 'control')
            if (other['request']['action'] == 'build' and other['request']['job'] == request['job'] and
                    (other.get('receipt') or {}).get('queueId') == queue_id):
                return True
        return False

    def _check_build_blocker(self, operation_id, request):
        if request['action'] == 'build':
            other = next(self.matching_uncertain_builds(operation_id, request), None)
            if other:
                raise gate_error('control_blocked', {'operationId': other})

    def create_gate(self, operation, snapshot):
        return self._create_workflow(operation, snapshot, "gate")

    def create_config(self, operation, snapshot):
        return self._create_workflow(operation, snapshot, "config")

    def _create_workflow(self, operation, snapshot, command):
        safe_operation = redaction.sanitize(operation, self._redaction_keys)
        values = _operation_values(safe_operation)
        operation_id = safe_operation["operationId"]
        self._gate_id(operation_id, command)
        safe, payload_json = self._gate_snapshot(snapshot, command)
        if safe_operation["command"] != command or safe_operation["status"] != "planned":
            raise _workflow_error(command, "gate_invalid_request")
        if command == "config":
            self._config_blobs(safe)
        self.check_deadline()
        self._verify()
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            existing = self._connection.execute(
                "SELECT request_sha256, profile_name, command FROM operations WHERE operation_id=?",
                (operation_id,),
            ).fetchone()
            if existing is not None:
                if existing != (safe_operation["requestSha256"], safe_operation["profile"], command):
                    raise gate_error("idempotency_conflict", {"operationId": operation_id})
                current, unused_profile = self._read_gate(operation_id, command)
                if safe["request"] != current["request"] or safe["requestHash"] != current["requestHash"]:
                    raise gate_error("idempotency_conflict", {"operationId": operation_id})
                if command == "config":
                    self._config_blobs(current)
            else:
                if safe["state"] != "planned" or safe["requestHash"] != safe_operation["requestSha256"]:
                    raise _workflow_error(command, "gate_invalid_request")
                if command == 'control':
                    self._check_build_blocker(operation_id, safe['request'])
                self._connection.execute(
                    "INSERT INTO operations (operation_id, request_id, command, profile_name, "
                    "request_sha256, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    values,
                )
                self._connection.execute(
                    "INSERT INTO operation_events (operation_id, seq, state, payload_json, created_at) "
                    "VALUES (?, 1, 'planned', ?, ?)",
                    (operation_id, payload_json, safe_operation["createdAt"]),
                )
                current, unused_profile = self._read_gate(operation_id, command)
            self.check_deadline()
            self._connection.execute("COMMIT")
        except sqlite3.Error as error:
            _rollback(self._connection)
            self._verify()
            raise _sqlite_error(error)
        except BaseException:
            _rollback(self._connection)
            raise
        self._verify()
        return current

    def advance_gate(self, operation_id, expected_revision, snapshot):
        return self._advance_workflow(operation_id, expected_revision, snapshot, "gate")

    def advance_config(self, operation_id, expected_revision, snapshot):
        return self._advance_workflow(operation_id, expected_revision, snapshot, "config")

    def _advance_workflow(self, operation_id, expected_revision, snapshot, command):
        self._gate_id(operation_id, command)
        if type(expected_revision) is not int or expected_revision < 1:
            raise _workflow_error(command, "gate_invalid_request")
        safe, payload_json = self._gate_snapshot(snapshot, command)
        if command == "config":
            self._config_blobs(safe)
        self.check_deadline()
        self._verify()
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            current, unused_profile = self._read_gate(operation_id, command)
            if current["revision"] != expected_revision:
                raise gate_error("stale_operation", {"operationId": operation_id})
            if safe["requestHash"] != current["requestHash"] or safe["request"] != current["request"]:
                raise _workflow_error(command, "gate_request_drift", {"operationId": operation_id})
            immutable = (("receipt", "buildNumber") if command in ("gate", "control") else
                         ("applyClaim", "rollbackClaim", "applyResult", "rollbackBaseline", "rollbackHash"))
            for key in immutable:
                if current.get(key) is not None and safe.get(key) != current[key]:
                    raise _workflow_error(command, "gate_request_drift", {"operationId": operation_id})
            transitions = workflow_transitions(command)
            if safe["state"] not in transitions[current["state"]]:
                raise gate_error("invalid_transition", {"operationId": operation_id})
            if command == 'control' and safe['state'] == 'submitting' and current['state'] == 'planned':
                self._check_build_blocker(operation_id, safe['request'])
            if command == "config":
                self._config_change(current, safe)
            now = _utc_now()
            self._connection.execute(
                "INSERT INTO operation_events (operation_id, seq, state, payload_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (operation_id, expected_revision + 1, safe["state"], payload_json, now),
            )
            self._connection.execute(
                "UPDATE operations SET status=?, updated_at=? WHERE operation_id=?",
                (safe["state"], now, operation_id),
            )
            self.check_deadline()
            self._connection.execute("COMMIT")
        except sqlite3.Error as error:
            _rollback(self._connection)
            self._verify()
            raise _sqlite_error(error)
        except BaseException:
            _rollback(self._connection)
            raise
        self._verify()
        safe.update({"operationId": operation_id, "revision": expected_revision + 1,
                     "requestId": current["requestId"], "createdAt": current["createdAt"], "updatedAt": now})
        return safe

    def schema_version(self):
        self._verify()
        try:
            version = self._connection.execute(
                "SELECT MAX(version) FROM schema_migrations"
            ).fetchone()[0]
        except sqlite3.Error as error:
            raise _sqlite_error(error, migration=True)
        self._verify()
        return version

    def record_operation(self, operation):
        safe = redaction.sanitize(operation, self._redaction_keys)
        values = _operation_values(safe)
        if safe["command"] in ("gate", "config", "control"):
            raise gate_error("invalid_transition")
        self._verify()
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            self._connection.execute(
                "INSERT INTO operations (operation_id, request_id, command, "
                "profile_name, request_sha256, status, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                values,
            )
            self._connection.execute("COMMIT")
        except sqlite3.Error as error:
            _rollback(self._connection)
            self._verify()
            raise _sqlite_error(error)
        except BaseException:
            _rollback(self._connection)
            raise
        self._verify()

    def append_event(self, operation_id, state, payload, created_at):
        safe = redaction.sanitize({
            "operationId": operation_id,
            "state": state,
            "payload": payload,
            "createdAt": created_at,
        }, self._redaction_keys)
        if any(type(safe[key]) is not str or not safe[key] for key in (
                "operationId", "state", "createdAt")):
            raise local_error("forbidden_payload")
        payload_json = redaction.canonical_bytes(
            safe["payload"], self._redaction_keys
        ).decode("utf-8").rstrip("\n")
        self._verify()
        try:
            self._connection.execute("BEGIN IMMEDIATE")
            operation = self._connection.execute(
                "SELECT command FROM operations WHERE operation_id = ?",
                (safe["operationId"],),
            ).fetchone()
            if operation is not None and operation[0] in ("gate", "config", "control"):
                raise gate_error("invalid_transition", {"operationId": safe["operationId"]})
            seq = self._connection.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM operation_events "
                "WHERE operation_id = ?", (safe["operationId"],)
            ).fetchone()[0]
            self._connection.execute(
                "INSERT INTO operation_events "
                "(operation_id, seq, state, payload_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    safe["operationId"], seq, safe["state"], payload_json,
                    safe["createdAt"],
                ),
            )
            updated = self._connection.execute(
                "UPDATE operations SET status = ?, updated_at = ? "
                "WHERE operation_id = ?",
                (safe["state"], safe["createdAt"], safe["operationId"]),
            )
            if updated.rowcount != 1:
                raise local_error("forbidden_payload")
            self._connection.execute("COMMIT")
        except ControlError:
            _rollback(self._connection)
            raise
        except sqlite3.Error as error:
            _rollback(self._connection)
            self._verify()
            raise _sqlite_error(error)
        except BaseException:
            _rollback(self._connection)
            raise
        self._verify()
        return seq

    def close(self):
        connection = self._connection
        root_fd = self._root_fd
        database_fd = self._database_fd
        self._connection = None
        self._root_fd = None
        self._database_fd = None
        close_error = None
        try:
            if connection is not None:
                connection.close()
        except sqlite3.Error as error:
            close_error = _sqlite_error(error)
        finally:
            evidence._close(database_fd)
            evidence._close(root_fd)
        if close_error is not None:
            raise close_error

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            self.close()
        except ControlError:
            if exc_type is None:
                raise
        return False
