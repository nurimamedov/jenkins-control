import json
import re
import uuid

from .errors import ControlError, EXIT_USAGE, safe_local_details
from .redaction import require_keys, sanitize


PROTOCOL_VERSION = "1.0"
SUPPORTED_PROTOCOL_MAJORS = (1,)
ENVELOPE_KEYS = (
    "protocolVersion", "schema", "requestId", "operationId", "command",
    "status", "profile", "target", "risk", "data", "evidence", "warnings",
    "nextActions", "limits", "error",
)
SCHEMA_ID = re.compile(r"^jx://schemas/v1/[A-Za-z0-9][A-Za-z0-9_-]*$")
REQUEST_ID = re.compile(r"^req_[A-Za-z0-9_-]+$")
OPERATION_ID = re.compile(r"^op_[A-Za-z0-9_-]+$")
SOURCE_SHA = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
BUNDLE_ID = re.compile(r"^ev_[A-Za-z0-9_-]+$")
ERROR_CODE = re.compile(r"^[a-z][a-z0-9_]*$")
FEATURE_STATES = frozenset(("supported", "declared", "planned", "disabled"))
EXECUTION_REQUESTED = ("immediate", "async", "wait")
DOCTOR_CHECKS = {
    "python": (True, ("pass", "fail")),
    "profile": (True, ("pass", "fail")),
    "schemas": (True, ("pass", "fail")),
    "journal": (True, ("pass", "fail")),
    "remoteAccess": (False, ("not_run",)),
}
FEATURES = {
    "commands": (
        ("capabilities", "supported"),
        ("doctor", "supported"), ("admin", "supported"), ("console", "supported"),
        ("diagnose", "supported"), ("history", "supported"),
        ("status", "supported"), ("stages", "supported"),
        ("tests", "supported"), ("diff", "supported"),
        ("log", "supported"),
        ('queue', 'supported'), ('artifacts', 'supported'),
        ('operations', 'supported'),
        ("context", "supported"), ("triage", "supported"),
        ("gate", "supported"), ("op", "supported"),
        ("config", "supported"),
        ("build", "supported"), ("abort", "supported"), ("copy-job", "supported"), ("create-scm-job", "supported"),
        ("running", "supported"), ("inspect", "supported"), ("sources", "supported"), ("wait", "supported"),
        ("jenkins-control", "supported"),
        ("legacy-wrapper-routing", "supported"),
    ),
    "transports": (("local", "supported"), ("jenkins", "supported")),
    "riskClasses": (
        ("R0", "supported"), ("R1", "supported"),
        ("R2", "supported"), ("R3", "declared"),
    ),
    "policyTypes": (
        ("hash-confirmation", "supported"),
        ("external-approval-broker", "planned"),
    ),
    "authorityTypes": (
        ("human-confirmation", "supported"),
        ("approval-token", "planned"),
        ("delegation-lease", "planned"),
    ),
    "backendTypes": (("jkit", "supported"), ("jenkins-cli", "planned")),
}


def _fail(path):
    raise ValueError("invalid " + path)


def _object(value, path, required=()):
    if type(value) is not dict:
        _fail(path)
    missing = [key for key in required if key not in value]
    if missing:
        _fail(path + "." + missing[0])
    return value


def _list(value, path):
    if type(value) is not list:
        _fail(path)
    return value


def _string(value, path, pattern=None):
    if type(value) is not str or not value:
        _fail(path)
    if pattern is not None and pattern.match(value) is None:
        _fail(path)


def _integer(value, path, minimum=None):
    if type(value) is not int or (minimum is not None and value < minimum):
        _fail(path)


def _boolean(value, path):
    if type(value) is not bool:
        _fail(path)


def _string_list(value, path):
    for index, item in enumerate(_list(value, path)):
        _string(item, "%s[%d]" % (path, index))


def _validate_machine_defaults(value, path):
    value = _object(value, path, (
        "nonInteractive", "output", "async", "wait",
    ))
    _boolean(value["nonInteractive"], path + ".nonInteractive")
    if value["output"] not in ("human", "json", "jsonl"):
        _fail(path + ".output")
    _boolean(value["async"], path + ".async")
    _boolean(value["wait"], path + ".wait")


def _validate_execution(value, path):
    value = _object(value, path, ("requested", "actual"))
    if value["requested"] not in EXECUTION_REQUESTED:
        _fail(path + ".requested")
    if value["actual"] not in ("immediate", "async"):
        _fail(path + ".actual")
    if value['actual']=='async' and type(value.get('worker')) is not dict:
        _fail(path + '.worker')


def _validate_profile(value, path="profile"):
    value = _object(value, path, (
        "name", "version", "sourceSha", "implementationSha256", "dirty",
        "selection", "reasons", "redactionKeys",
    ))
    _string(value["name"], path + ".name")
    _string(value["version"], path + ".version")
    _string(value["sourceSha"], path + ".sourceSha", SOURCE_SHA)
    _string(
        value["implementationSha256"], path + ".implementationSha256", SHA256
    )
    _boolean(value["dirty"], path + ".dirty")
    if value["selection"] not in ("automatic", "explicit"):
        _fail(path + ".selection")
    _string_list(value["reasons"], path + ".reasons")
    _string_list(value["redactionKeys"], path + ".redactionKeys")


def _validate_risk(value):
    value = _object(value, "risk", ("level", "policy", "decision"))
    if value["level"] not in ("R0", "R1", "R2", "R3"):
        _fail("risk.level")
    _string(value["policy"], "risk.policy")
    if value["decision"] not in ("allow", "deny"):
        _fail("risk.decision")


def _validate_limits(value):
    value = _object(value, "limits", (
        "omittedItems", "omittedBytes", "nextCursor",
    ))
    _integer(value["omittedItems"], "limits.omittedItems", 0)
    _integer(value["omittedBytes"], "limits.omittedBytes", 0)
    if value["nextCursor"] is not None:
        _string(value["nextCursor"], "limits.nextCursor")


def _validate_evidence(value):
    value = _object(value, "evidence", ("bundleId", "sha256"))
    _string(value["bundleId"], "evidence.bundleId", BUNDLE_ID)
    _string(value["sha256"], "evidence.sha256", SHA256)


def _validate_error(value):
    value = _object(value, "error", (
        "code", "message", "retryable", "details",
    ))
    _string(value["code"], "error.code", ERROR_CODE)
    _string(value["message"], "error.message")
    _boolean(value["retryable"], "error.retryable")
    _object(value["details"], "error.details")
    safe_local_details(value["code"], value["details"])


def _validate_actions(value):
    for index, action in enumerate(_list(value, "nextActions")):
        path = "nextActions[%d]" % index
        action = _object(action, path, ("command", "reason"))
        _string(action["command"], path + ".command")
        _string(action["reason"], path + ".reason")


def _validate_feature_list(value, category):
    rows = _list(value, "data.features." + category)
    actual = []
    for index, item in enumerate(rows):
        path = "data.features.%s[%d]" % (category, index)
        item = _object(item, path, ("name", "state"))
        _string(item["name"], path + ".name")
        if item["state"] not in FEATURE_STATES:
            _fail(path + ".state")
        actual.append((item["name"], item["state"]))
    if tuple(actual) != FEATURES[category]:
        _fail("data.features." + category)


def _validate_capabilities(data):
    data = _object(data, "data", (
        "supportedProtocolMajors", "schemas", "profiles", "features", "flags",
        "backends", "stage", "machineDefaults", "execution", "disabled",
    ))
    majors = _list(data["supportedProtocolMajors"], "data.supportedProtocolMajors")
    for index, major in enumerate(majors):
        _integer(major, "data.supportedProtocolMajors[%d]" % index)
    if majors != [1]:
        _fail("data.supportedProtocolMajors")
    schemas = _list(data["schemas"], "data.schemas")
    if not schemas:
        _fail("data.schemas")
    for index, schema in enumerate(schemas):
        _string(schema, "data.schemas[%d]" % index, SCHEMA_ID)
    for index, profile in enumerate(_list(data["profiles"], "data.profiles")):
        path = "data.profiles[%d]" % index
        profile = _object(profile, path, ("name", "version"))
        _string(profile["name"], path + ".name")
        _string(profile["version"], path + ".version")
    features = _object(data["features"], "data.features", tuple(FEATURES))
    for category in FEATURES:
        _validate_feature_list(features[category], category)
    flags = _object(data["flags"], "data.flags", (
        "implemented", "planned", "yes",
    ))
    _string_list(flags["implemented"], "data.flags.implemented")
    _string_list(flags["planned"], "data.flags.planned")
    yes = _object(flags["yes"], "data.flags.yes", (
        "nonInteractive", "impliesJson", "asyncUnlessWait", "bypassesPolicy",
    ))
    for key in ("nonInteractive", "impliesJson", "asyncUnlessWait",
                "bypassesPolicy"):
        _boolean(yes[key], "data.flags.yes." + key)
    if (not yes["nonInteractive"] or not yes["impliesJson"] or
            not yes["asyncUnlessWait"] or yes["bypassesPolicy"]):
        _fail("data.flags.yes")
    if data["backends"] != [{"name": "jkit", "supportedVersions": ["0.6.0-ext.2", "0.6.0-ext.3", "0.6.0-ext.4", "0.10.1-ext.1", "0.10.1-ext.2", "0.10.1-ext.3", "0.10.1-ext.4", "0.10.1-ext.5"]}]:
        _fail("data.backends")
    _integer(data["stage"], "data.stage")
    if data["stage"] != 5:
        _fail("data.stage")
    _validate_machine_defaults(data["machineDefaults"], "data.machineDefaults")
    _validate_execution(data["execution"], "data.execution")
    disabled = _object(data["disabled"], "data.disabled", (
        "jenkinsReads", "jenkinsBuilds", "jenkinsMutations", "shellRouting",
    ))
    for key in ("jenkinsReads", "jenkinsBuilds", "jenkinsMutations",
                "shellRouting"):
        _boolean(disabled[key], "data.disabled." + key)
        if disabled[key] is not False:
            _fail("data.disabled." + key)


def _validate_doctor(data, envelope):
    data = _object(data, "data", (
        "checks", "summary", "remoteAccess", "machineDefaults", "execution",
    ))
    counts = {"pass": 0, "fail": 0, "not_run": 0}
    names = []
    checks = _list(data["checks"], "data.checks")
    for index, check in enumerate(checks):
        path = "data.checks[%d]" % index
        check = _object(check, path, ("name", "status", "details"))
        _string(check["name"], path + ".name")
        if check["name"] not in DOCTOR_CHECKS:
            _fail(path + ".name")
        required, statuses = DOCTOR_CHECKS[check["name"]]
        if check["status"] not in statuses:
            _fail(path + ".status")
        details = _object(
            check["details"], path + ".details", ("required",)
        )
        _boolean(details["required"], path + ".details.required")
        if details["required"] is not required:
            _fail(path + ".details.required")
        names.append(check["name"])
        counts[check["status"]] += 1
    if (len(names) != len(DOCTOR_CHECKS) or
            set(names) != set(DOCTOR_CHECKS) or
            len(set(names)) != len(names)):
        _fail("data.checks")
    summary = _object(data["summary"], "data.summary", (
        "passed", "failed", "notRun",
    ))
    for key in ("passed", "failed", "notRun"):
        _integer(summary[key], "data.summary." + key, 0)
    if (summary["passed"] != counts["pass"] or
            summary["failed"] != counts["fail"] or
            summary["notRun"] != counts["not_run"]):
        _fail("data.summary")
    if data["remoteAccess"] != "not_run":
        _fail("data.remoteAccess")
    _validate_machine_defaults(data["machineDefaults"], "data.machineDefaults")
    _validate_execution(data["execution"], "data.execution")
    if summary["failed"]:
        if (envelope["status"] != "failed" or
                envelope["error"].get("code") != "doctor_failed"):
            _fail("doctor status")
    elif envelope["status"] != "succeeded":
        _fail("doctor status")


def negotiate_protocol(requested_major):
    if requested_major is None:
        return PROTOCOL_VERSION
    if type(requested_major) not in (int, str):
        raise ControlError(
            "invalid_protocol", "Protocol major must be an integer", EXIT_USAGE,
            details={"requested": None},
        )
    try:
        major = int(str(requested_major))
    except (TypeError, ValueError):
        raise ControlError(
            "invalid_protocol", "Protocol major must be an integer", EXIT_USAGE,
            details={"requested": requested_major},
        )
    if type(requested_major) is bool or str(major) != str(requested_major):
        raise ControlError(
            "invalid_protocol", "Protocol major must be an integer", EXIT_USAGE,
            details={"requested": requested_major},
        )
    if major not in SUPPORTED_PROTOCOL_MAJORS:
        raise ControlError(
            "unsupported_protocol", "Requested protocol major is unsupported",
            EXIT_USAGE, details={
                "requested": major,
                "supported": list(SUPPORTED_PROTOCOL_MAJORS),
            },
        )
    return "%d.0" % major


def new_request_id():
    return "req_" + uuid.uuid4().hex


def make_result(command, schema, profile, data, request_id=None,
                operation_id=None, target=None, risk=None, evidence=None,
                warnings=None, next_actions=None, limits=None, validate=True):
    value = {
        "protocolVersion": PROTOCOL_VERSION,
        "schema": schema,
        "requestId": request_id or new_request_id(),
        "operationId": operation_id,
        "command": command,
        "status": "succeeded",
        "profile": profile,
        "target": target,
        "risk": risk if risk is not None else {
            "level": "R0",
            "policy": "foundation-read-only",
            "decision": "allow",
        },
        "data": data,
        "evidence": evidence,
        "warnings": [] if warnings is None else warnings,
        "nextActions": [] if next_actions is None else next_actions,
        "limits": limits if limits is not None else {
            "omittedItems": 0,
            "omittedBytes": 0,
            "nextCursor": None,
        },
        "error": None,
    }
    if validate:
        validate_envelope(value)
    return value


def make_error(command, error, profile=None, request_id=None):
    if not isinstance(error, ControlError):
        raise TypeError("error must be ControlError")
    details = safe_local_details(error.code, error.details)
    value = {
        "protocolVersion": PROTOCOL_VERSION,
        "schema": "jx://schemas/v1/envelope",
        "requestId": request_id or new_request_id(),
        "operationId": None,
        "command": command or "unknown",
        "status": "failed",
        "profile": profile,
        "target": None,
        "risk": {
            "level": "R0",
            "policy": "foundation-read-only",
            "decision": "deny",
        },
        "data": {},
        "evidence": None,
        "warnings": [],
        "nextActions": error.next_actions,
        "limits": {"omittedItems": 0, "omittedBytes": 0, "nextCursor": None},
        "error": {
            "code": error.code,
            "message": error.message,
            "retryable": error.retryable,
            "details": details,
        },
    }
    validate_envelope(value)
    return value


def validate_envelope(value):
    value = _object(value, "envelope", ENVELOPE_KEYS)
    if value["protocolVersion"] != PROTOCOL_VERSION:
        _fail("protocolVersion")
    _string(value["schema"], "schema", SCHEMA_ID)
    _string(value["requestId"], "requestId", REQUEST_ID)
    if value["operationId"] is not None:
        _string(value["operationId"], "operationId", OPERATION_ID)
    _string(value["command"], "command")
    if value["status"] not in ("succeeded", "failed"):
        _fail("status")
    if value["profile"] is not None:
        _validate_profile(value["profile"])
    elif value["status"] == "succeeded":
        _fail("profile")
    if value["target"] is not None:
        _object(value["target"], "target")
    _validate_risk(value["risk"])
    _object(value["data"], "data")
    if value["evidence"] is not None:
        _validate_evidence(value["evidence"])
    _list(value["warnings"], "warnings")
    _validate_actions(value["nextActions"])
    _validate_limits(value["limits"])
    if value["status"] == "succeeded":
        if value["error"] is not None:
            _fail("error")
    else:
        _validate_error(value["error"])
    if value["schema"] == "jx://schemas/v1/capabilities-result":
        if value["command"] != "capabilities":
            _fail("command")
        _validate_capabilities(value["data"])
    elif value["schema"] == "jx://schemas/v1/observation-result":
        from .observation import validate_data, validate_target
        if value["status"] != "succeeded" or value["target"] is None:
            _fail("observation status or target")
        validate_data(value["data"], value["command"])
        validate_target(value)
        _validate_execution(value["data"]["execution"], "data.execution")
        if value["data"]["complete"] and (value["warnings"] or
                value["limits"]["omittedItems"] or value["limits"]["omittedBytes"]):
            _fail("observation completeness")
    elif value['schema'] == 'jx://schemas/v1/history-result':
        from .history import validate
        validate(value)
    elif value['schema'] == 'jx://schemas/v1/diagnosis-result':
        from .diagnosis import validate
        validate(value)
    elif value['schema'] == 'jx://schemas/v1/extended-result':
        from .extended import validate
        validate(value)
        _validate_execution(value['data']['execution'], 'data.execution')
    elif value['schema'] == 'jx://schemas/v1/control-result':
        from .controls import validate
        validate(value)
        _validate_execution(value['data']['execution'], 'data.execution')
    elif value["schema"] == "jx://schemas/v1/context-result":
        from .context import validate
        validate(value)
        _validate_execution(value["data"]["execution"], "data.execution")
    elif value['schema'] == 'jx://schemas/v1/operations-result':
        from .operations import validate
        validate(value)
        _validate_execution(value['data']['execution'], 'data.execution')
    elif value["schema"] == "jx://schemas/v1/gate-result":
        from .gate import validate
        validate(value)
        _validate_execution(value["data"]["execution"], "data.execution")
    elif value['schema'] == 'jx://schemas/v1/config-result':
        from .config import validate
        validate(value)
        _validate_execution(value['data']['execution'], 'data.execution')
    elif value["schema"] == "jx://schemas/v1/doctor-result":
        if value["command"] != "doctor":
            _fail("command")
        _validate_doctor(value["data"], value)


def render_json(value, additional_redaction_keys):
    validate_envelope(value)
    required = [] if value["profile"] is None else value["profile"]["redactionKeys"]
    require_keys(required, additional_redaction_keys)
    safe = sanitize(value, additional_redaction_keys)
    return json.dumps(
        safe, ensure_ascii=True, allow_nan=False, sort_keys=True,
        separators=(",", ":"),
    ) + "\n"
