import json
import pathlib
import sys

from .capabilities import execution_data
from .errors import ControlError
from .journal import Journal, SCHEMA_VERSION
from .profiles import registered_profiles
from .protocol import PROTOCOL_VERSION, SHA256, SOURCE_SHA


SCHEMAS = (
    ("envelope.json", "jx://schemas/v1/envelope"),
    ("error.json", "jx://schemas/v1/error"),
    ("capabilities.json", "jx://schemas/v1/capabilities-result"),
    ("doctor.json", "jx://schemas/v1/doctor-result"),
    ("observation.json", "jx://schemas/v1/observation-result"),
    ("context.json", "jx://schemas/v1/context-result"),
    ("diagnosis.json", "jx://schemas/v1/diagnosis-result"),
    ("history.json", "jx://schemas/v1/history-result"),
    ('extended.json', 'jx://schemas/v1/extended-result'),
    ('control.json', 'jx://schemas/v1/control-result'),
    ('operations.json', 'jx://schemas/v1/operations-result'),
    ("gate.json", "jx://schemas/v1/gate-result"),
    ("config.json", "jx://schemas/v1/config-result"),
    ("evidence.json", "jx://schemas/v1/evidence-manifest"),
)
EXPECTED_JOURNAL_ERRORS = frozenset((
    "unsafe_path", "unsafe_permissions", "durability_unavailable",
    "journal_identity_changed", "journal_busy", "migration_failed",
))


def _result(name, status, code=None, details=None, required=True):
    values = {"required": required}
    if code is not None:
        values["code"] = code
    if details:
        values.update(details)
    return {"name": name, "status": status, "details": values}


def _python_check():
    current = tuple(sys.version_info[:3])
    details = {
        "minimum": "3.6",
        "current": ".".join(str(item) for item in current),
    }
    if current < (3, 6, 0):
        return _result(
            "python", "fail", "python_version_unsupported", details
        )
    return _result("python", "pass", details=details)


def _valid_profile(profile):
    valid = type(profile) is dict
    if valid:
        required = (
            "name", "version", "sourceSha", "implementationSha256",
            "dirty", "selection", "reasons", "redactionKeys",
        )
        valid = all(key in profile for key in required)
    if valid:
        valid = (
            type(profile["name"]) is str and bool(profile["name"]) and
            type(profile["version"]) is str and bool(profile["version"]) and
            type(profile["sourceSha"]) is str and
            SOURCE_SHA.match(profile["sourceSha"]) is not None and
            type(profile["implementationSha256"]) is str and
            SHA256.match(profile["implementationSha256"]) is not None and
            type(profile["dirty"]) is bool and
            profile["selection"] in ("automatic", "explicit") and
            type(profile["reasons"]) is list and all(
                type(item) is str and item for item in profile["reasons"]
            ) and
            type(profile["redactionKeys"]) is list and all(
                type(item) is str and item for item in profile["redactionKeys"]
            )
        )
    versions = {
        item["name"]: item["version"] for item in registered_profiles()
    }
    if valid:
        valid = versions.get(profile["name"]) == profile["version"]
    return valid


def _profile_check(profile):
    if not _valid_profile(profile):
        return _result("profile", "fail", "profile_invalid")
    return _result("profile", "pass", details={
        "name": profile["name"], "version": profile["version"],
    })


def _schema_check():
    root = pathlib.Path(__file__).parent / "schemas" / "v1"
    try:
        for filename, schema_id in SCHEMAS:
            value = json.loads(
                (root / filename).read_text(encoding="utf-8")
            )
            if (type(value) is not dict or value.get("$id") != schema_id or
                    value.get("$schema") !=
                    "http://json-schema.org/draft-07/schema#"):
                raise ValueError("invalid schema identity")
    except OSError:
        return _result("schemas", "fail", "schema_unavailable")
    except (UnicodeError, ValueError):
        return _result("schemas", "fail", "schema_invalid")
    return _result("schemas", "pass", details={
        "protocolVersion": PROTOCOL_VERSION, "count": len(SCHEMAS),
    })


def _journal_check(profile, environ, profile_valid):
    if not profile_valid:
        return _result("journal", "fail", "profile_invalid")
    try:
        with Journal.open(
                profile["redactionKeys"], environ=environ) as journal:
            version = journal.schema_version()
    except ControlError as failure:
        if failure.code not in EXPECTED_JOURNAL_ERRORS:
            raise RuntimeError("Unexpected journal control error") from None
        return _result("journal", "fail", failure.code)
    if type(version) is not int or version != SCHEMA_VERSION:
        return _result("journal", "fail", "journal_schema_version_mismatch")
    return _result("journal", "pass", details={"schemaVersion": version})


def run_checks(profile, options, environ=None):
    profile_check = _profile_check(profile)
    checks = [
        _python_check(),
        profile_check,
        _schema_check(),
        _journal_check(
            profile, environ, profile_check["status"] == "pass"
        ),
        _result(
            "remoteAccess", "not_run",
            code="doctor_is_local_only", required=False,
        ),
    ]
    return {
        "checks": checks,
        "summary": {
            "passed": len([item for item in checks if item["status"] == "pass"]),
            "failed": len([item for item in checks if item["status"] == "fail"]),
            "notRun": len([
                item for item in checks if item["status"] == "not_run"
            ]),
        },
        "remoteAccess": "not_run",
        "machineDefaults": dict(options),
        "execution": execution_data(options),
    }
