import copy
import json
import math
import pathlib
import unittest

from jx_control import protocol, redaction
from jx_control.errors import ControlError, LOCAL_ERROR_SPECS, local_error


PROFILE = {
    "name": "alpha-beta",
    "version": "1",
    "sourceSha": "a" * 40,
    "implementationSha256": "b" * 64,
    "dirty": False,
    "selection": "automatic",
    "reasons": ["repoRemote"],
    "redactionKeys": ["jenkinsApiToken"],
}


def capabilities_data():
    return {
        "supportedProtocolMajors": [1],
        "schemas": [
            "jx://schemas/v1/envelope",
            "jx://schemas/v1/error",
            "jx://schemas/v1/capabilities-result",
            "jx://schemas/v1/doctor-result",
        ],
        "profiles": [{"name": "alpha-beta", "version": "1"}],
        "features": {
            "commands": [
                {"name": "capabilities", "state": "supported"},
                {"name": "doctor", "state": "supported"},
                {"name": "admin", "state": "supported"},
                {"name": "console", "state": "supported"},
        {"name": "diagnose", "state": "supported"},
        {"name": "history", "state": "supported"},
        {"name": "status", "state": "supported"},
        {"name": "stages", "state": "supported"},
        {"name": "tests", "state": "supported"},
        {"name": "diff", "state": "supported"},
        {"name": "log", "state": "supported"},
        {"name": "queue", "state": "supported"},
        {"name": "artifacts", "state": "supported"},
        {"name": "operations", "state": "supported"},
        {"name": "context", "state": "supported"},
        {"name": "triage", "state": "supported"},
        {"name": "gate", "state": "supported"},
        {"name": "op", "state": "supported"},
        {"name": "config", "state": "supported"},
                {"name": "build", "state": "supported"},
                {"name": "abort", "state": "supported"},
                {"name": "copy-job", "state": "supported"},
                {"name": "create-scm-job", "state": "supported"},
                {"name": "running", "state": "supported"},
                {"name": "inspect", "state": "supported"},
                {"name": "sources", "state": "supported"},
                {"name": "wait", "state": "supported"},
                {"name": "jenkins-control", "state": "supported"},
                {"name": "legacy-wrapper-routing", "state": "supported"},
            ],
            "transports": [
                {"name": "local", "state": "supported"},
                {"name": "jenkins", "state": "supported"},
            ],
            "riskClasses": [
                {"name": "R0", "state": "supported"},
                {"name": "R1", "state": "supported"},
                {"name": "R2", "state": "supported"},
                {"name": "R3", "state": "declared"},
            ],
            "policyTypes": [
                {"name": "hash-confirmation", "state": "supported"},
                {"name": "external-approval-broker", "state": "planned"},
            ],
            "authorityTypes": [
                {"name": "human-confirmation", "state": "supported"},
                {"name": "approval-token", "state": "planned"},
                {"name": "delegation-lease", "state": "planned"},
            ],
            "backendTypes": [
                {"name": "jkit", "state": "supported"},
                {"name": "jenkins-cli", "state": "planned"},
            ],
        },
        "flags": {
            "implemented": ["--protocol", "--json", "--jsonl", "-y", "--yes"],
            "planned": ["--approval-file", "--lease-file"],
            "yes": {
                "nonInteractive": True,
                "impliesJson": True,
                "asyncUnlessWait": True,
                "bypassesPolicy": False,
            },
        },
        "backends": [{"name": "jkit", "supportedVersions": ["0.6.0-ext.2", "0.6.0-ext.3", "0.6.0-ext.4", "0.10.1-ext.1", "0.10.1-ext.2", "0.10.1-ext.3", "0.10.1-ext.4", "0.10.1-ext.5"]}],
        "stage": 5,
        "machineDefaults": {
            "nonInteractive": True,
            "output": "json",
            "async": True,
            "wait": False,
        },
        "execution": {"requested": "async", "actual": "immediate"},
        "disabled": {
            "jenkinsReads": False,
            "jenkinsBuilds": False,
            "jenkinsMutations": False,
            "shellRouting": False,
        },
    }


def doctor_data():
    return {
        "checks": [
            {
                "name": "python", "status": "pass",
                "details": {"required": True},
            },
            {
                "name": "profile", "status": "pass",
                "details": {"required": True},
            },
            {
                "name": "schemas", "status": "pass",
                "details": {"required": True},
            },
            {
                "name": "journal", "status": "pass",
                "details": {"required": True},
            },
            {
                "name": "remoteAccess", "status": "not_run",
                "details": {"required": False},
            },
        ],
        "summary": {"passed": 4, "failed": 0, "notRun": 1},
        "remoteAccess": "not_run",
        "machineDefaults": {
            "nonInteractive": True,
            "output": "json",
            "async": True,
            "wait": False,
        },
        "execution": {"requested": "async", "actual": "immediate"},
    }


def result(schema="jx://schemas/v1/test-result", data=None, **extra):
    value = protocol.make_result(
        command="doctor" if schema.endswith("/doctor-result") else "capabilities",
        schema=schema,
        profile=copy.deepcopy(PROFILE),
        data={} if data is None else data,
        request_id="req_test",
        **extra
    )
    return value


class ProtocolTest(unittest.TestCase):
    def assert_invalid(self, value):
        with self.assertRaises(ValueError):
            protocol.validate_envelope(value)

    def test_protocol_major_negotiation_is_strict(self):
        self.assertEqual(protocol.negotiate_protocol(None), "1.0")
        self.assertEqual(protocol.negotiate_protocol("1"), "1.0")
        for requested, code in (("2", "unsupported_protocol"),
                                ("1.0", "invalid_protocol"),
                                (True, "invalid_protocol")):
            with self.subTest(requested=requested):
                with self.assertRaises(ControlError) as raised:
                    protocol.negotiate_protocol(requested)
                self.assertEqual(raised.exception.code, code)
                self.assertEqual(raised.exception.exit_code, 2)

    def test_stable_local_error_taxonomy(self):
        expected = {
            "forbidden_payload": (2, False),
            "unsafe_path": (5, False),
            "unsafe_permissions": (5, False),
            "durability_unavailable": (5, False),
            "journal_identity_changed": (5, False),
            "doctor_failed": (5, False),
            "journal_busy": (5, True),
            "migration_failed": (8, False),
        }
        self.assertEqual(
            {key: (item[1], item[2]) for key, item in LOCAL_ERROR_SPECS.items()},
            expected,
        )
        for code, (exit_code, retryable) in expected.items():
            error = local_error(code)
            self.assertEqual(error.code, code)
            self.assertEqual(error.exit_code, exit_code)
            self.assertIs(error.retryable, retryable)
            self.assertNotEqual(error.message, "")
        with self.assertRaises(KeyError):
            local_error("not_registered")
        normalized = ControlError(
            "unsafe_path", "raw /secret/path exception", 8, retryable=True
        )
        self.assertEqual(normalized.message, "State path is unsafe")
        self.assertEqual(normalized.exit_code, 5)
        self.assertFalse(normalized.retryable)

    def test_result_and_error_have_stable_shapes(self):
        value = result()
        self.assertEqual(set(value), set(protocol.ENVELOPE_KEYS))
        self.assertEqual(value["protocolVersion"], "1.0")
        self.assertIsNone(value["operationId"])
        self.assertEqual(value["risk"]["level"], "R0")
        error = ControlError(
            "profile_ambiguous", "Profile selection is ambiguous", 2,
            details={"candidates": ["alpha-beta"]},
            next_actions=[{
                "command": "--profile alpha-beta", "reason": "select profile"
            }],
        )
        failed = protocol.make_error(
            "doctor", error, profile=None, request_id="req_error"
        )
        protocol.validate_envelope(failed)
        self.assertIsNone(failed["profile"])
        self.assertEqual(failed["status"], "failed")
        self.assertEqual(failed["error"]["code"], "profile_ambiguous")

    def test_envelope_rejects_each_missing_required_field(self):
        baseline = result()
        for key in protocol.ENVELOPE_KEYS:
            with self.subTest(key=key):
                mutated = copy.deepcopy(baseline)
                del mutated[key]
                self.assert_invalid(mutated)

    def test_envelope_rejects_known_type_enum_pattern_and_relation_mutations(self):
        baseline = result(evidence={"bundleId": "ev_test", "sha256": "c" * 64})
        mutations = (
            ("protocol type", lambda v: v.__setitem__("protocolVersion", 1)),
            ("protocol value", lambda v: v.__setitem__("protocolVersion", "2.0")),
            ("schema pattern", lambda v: v.__setitem__("schema", "other")),
            ("request pattern", lambda v: v.__setitem__("requestId", "request")),
            ("operation type", lambda v: v.__setitem__("operationId", 3)),
            ("empty command", lambda v: v.__setitem__("command", "")),
            ("status enum", lambda v: v.__setitem__("status", "ok")),
            ("target type", lambda v: v.__setitem__("target", [])),
            ("data type", lambda v: v.__setitem__("data", [])),
            ("warnings type", lambda v: v.__setitem__("warnings", {})),
            ("actions type", lambda v: v.__setitem__("nextActions", {})),
            ("success error relation", lambda v: v.__setitem__("error", {})),
            ("failed error relation", lambda v: (
                v.__setitem__("status", "failed"), v.__setitem__("error", None)
            )),
        )
        for name, mutate in mutations:
            with self.subTest(name=name):
                value = copy.deepcopy(baseline)
                mutate(value)
                self.assert_invalid(value)

    def test_profile_risk_limits_and_evidence_are_strict(self):
        baseline = result(evidence={"bundleId": "ev_test", "sha256": "c" * 64})
        nested = (
            ("profile missing", lambda v: v["profile"].pop("dirty")),
            ("profile name", lambda v: v["profile"].__setitem__("name", "")),
            ("profile sha", lambda v: v["profile"].__setitem__("sourceSha", "A" * 40)),
            ("profile digest", lambda v: v["profile"].__setitem__("implementationSha256", "b" * 63)),
            ("profile dirty", lambda v: v["profile"].__setitem__("dirty", 0)),
            ("profile selection", lambda v: v["profile"].__setitem__("selection", "manual")),
            ("profile reasons", lambda v: v["profile"].__setitem__("reasons", [1])),
            ("profile keys", lambda v: v["profile"].__setitem__("redactionKeys", "token")),
            ("risk missing", lambda v: v["risk"].pop("policy")),
            ("risk level", lambda v: v["risk"].__setitem__("level", "R4")),
            ("risk policy", lambda v: v["risk"].__setitem__("policy", "")),
            ("risk decision", lambda v: v["risk"].__setitem__("decision", "maybe")),
            ("limits missing", lambda v: v["limits"].pop("nextCursor")),
            ("limits bool", lambda v: v["limits"].__setitem__("omittedItems", True)),
            ("limits negative", lambda v: v["limits"].__setitem__("omittedBytes", -1)),
            ("limits cursor", lambda v: v["limits"].__setitem__("nextCursor", 1)),
            ("evidence missing", lambda v: v["evidence"].pop("bundleId")),
            ("evidence id", lambda v: v["evidence"].__setitem__("bundleId", "bad")),
            ("evidence sha", lambda v: v["evidence"].__setitem__("sha256", "c" * 63)),
        )
        for name, mutate in nested:
            with self.subTest(name=name):
                value = copy.deepcopy(baseline)
                mutate(value)
                self.assert_invalid(value)

    def test_each_nested_envelope_required_field_is_enforced(self):
        baseline = result(evidence={"bundleId": "ev_test", "sha256": "c" * 64})
        boundaries = (
            ("profile", lambda v: v["profile"], tuple(PROFILE)),
            ("risk", lambda v: v["risk"], ("level", "policy", "decision")),
            ("limits", lambda v: v["limits"],
             ("omittedItems", "omittedBytes", "nextCursor")),
            ("evidence", lambda v: v["evidence"], ("bundleId", "sha256")),
        )
        for name, select, keys in boundaries:
            for key in keys:
                with self.subTest(boundary=name, key=key):
                    value = copy.deepcopy(baseline)
                    del select(value)[key]
                    self.assert_invalid(value)

    def test_error_object_is_strict(self):
        error = ControlError("invalid_request", "Invalid request", 2)
        baseline = protocol.make_error("doctor", error, request_id="req_error")
        mutations = (
            ("missing", lambda v: v["error"].pop("details")),
            ("code", lambda v: v["error"].__setitem__("code", "")),
            ("message", lambda v: v["error"].__setitem__("message", 1)),
            ("retryable", lambda v: v["error"].__setitem__("retryable", 0)),
            ("details", lambda v: v["error"].__setitem__("details", [])),
        )
        for name, mutate in mutations:
            with self.subTest(name=name):
                value = copy.deepcopy(baseline)
                mutate(value)
                self.assert_invalid(value)

    def test_capabilities_shape_and_closed_features_are_strict(self):
        baseline = result(
            schema="jx://schemas/v1/capabilities-result",
            data=capabilities_data(),
        )
        protocol.validate_envelope(baseline)
        for key in capabilities_data():
            with self.subTest(missing=key):
                value = copy.deepcopy(baseline)
                del value["data"][key]
                self.assert_invalid(value)
        mutations = (
            ("major bool", lambda d: d.__setitem__("supportedProtocolMajors", [True])),
            ("schema pattern", lambda d: d.__setitem__("schemas", ["bad"])),
            ("profile item", lambda d: d.__setitem__("profiles", [{"name": "alpha-beta"}])),
            ("feature key", lambda d: d["features"].pop("commands")),
            ("feature name", lambda d: d["features"]["commands"][0].__setitem__("name", "run")),
            ("feature state", lambda d: d["features"]["commands"][0].__setitem__("state", "ready")),
            ("backend instance", lambda d: d.__setitem__("backends", [{}])),
            ("stage bool", lambda d: d.__setitem__("stage", True)),
            ("previous stage", lambda d: d.__setitem__("stage", 4)),
            ("flag type", lambda d: d["flags"]["yes"].__setitem__("bypassesPolicy", 0)),
            ("default enum", lambda d: d["machineDefaults"].__setitem__("output", "yaml")),
            ("execution requested", lambda d: d["execution"].__setitem__("requested", "later")),
            ("execution actual", lambda d: d["execution"].__setitem__("actual", "unknown")),
            ("disabled value", lambda d: d["disabled"].__setitem__("jenkinsReads", True)),
        )
        for name, mutate in mutations:
            with self.subTest(name=name):
                value = copy.deepcopy(baseline)
                mutate(value["data"])
                self.assert_invalid(value)

    def test_each_nested_capabilities_required_field_is_enforced(self):
        baseline = result(
            schema="jx://schemas/v1/capabilities-result",
            data=capabilities_data(),
        )
        boundaries = (
            ("profile", lambda d: d["profiles"][0], ("name", "version")),
            ("features", lambda d: d["features"], tuple(protocol.FEATURES)),
            ("feature item", lambda d: d["features"]["commands"][0],
             ("name", "state")),
            ("flags", lambda d: d["flags"], ("implemented", "planned", "yes")),
            ("yes", lambda d: d["flags"]["yes"], (
                "nonInteractive", "impliesJson", "asyncUnlessWait",
                "bypassesPolicy",
            )),
            ("defaults", lambda d: d["machineDefaults"], (
                "nonInteractive", "output", "async", "wait",
            )),
            ("execution", lambda d: d["execution"], (
                "requested", "actual",
            )),
            ("disabled", lambda d: d["disabled"], (
                "jenkinsReads", "jenkinsBuilds", "jenkinsMutations",
                "shellRouting",
            )),
        )
        for name, select, keys in boundaries:
            for key in keys:
                with self.subTest(boundary=name, key=key):
                    value = copy.deepcopy(baseline)
                    del select(value["data"])[key]
                    self.assert_invalid(value)

    def test_doctor_shape_counts_and_status_relation_are_strict(self):
        baseline = result(
            schema="jx://schemas/v1/doctor-result", data=doctor_data()
        )
        protocol.validate_envelope(baseline)
        for key in doctor_data():
            with self.subTest(missing=key):
                value = copy.deepcopy(baseline)
                del value["data"][key]
                self.assert_invalid(value)
        mutations = (
            ("checks type", lambda d: d.__setitem__("checks", {})),
            ("empty checks", lambda d: (
                d.__setitem__("checks", []),
                d.__setitem__(
                    "summary", {"passed": 0, "failed": 0, "notRun": 0}
                ),
            )),
            ("missing required check", lambda d: (
                d["checks"].pop(3),
                d.__setitem__(
                    "summary", {"passed": 3, "failed": 0, "notRun": 1}
                ),
            )),
            ("duplicate check", lambda d: d["checks"].__setitem__(
                3, copy.deepcopy(d["checks"][0])
            )),
            ("required not run", lambda d: (
                d["checks"][0].__setitem__("status", "not_run"),
                d.__setitem__(
                    "summary", {"passed": 3, "failed": 0, "notRun": 2}
                ),
            )),
            ("check missing", lambda d: d["checks"][0].pop("details")),
            ("check name", lambda d: d["checks"][0].__setitem__("name", "")),
            ("check status", lambda d: d["checks"][0].__setitem__("status", "skip")),
            ("check details", lambda d: d["checks"][0].__setitem__("details", [])),
            ("required detail missing", lambda d: d["checks"][0]["details"].pop("required")),
            ("required detail false", lambda d: d["checks"][0]["details"].__setitem__("required", False)),
            ("optional detail true", lambda d: d["checks"][4]["details"].__setitem__("required", True)),
            ("optional check ran", lambda d: (
                d["checks"][4].__setitem__("status", "pass"),
                d.__setitem__(
                    "summary", {"passed": 5, "failed": 0, "notRun": 0}
                ),
            )),
            ("summary bool", lambda d: d["summary"].__setitem__("passed", True)),
            ("summary negative", lambda d: d["summary"].__setitem__("failed", -1)),
            ("summary count", lambda d: d["summary"].__setitem__("passed", 2)),
            ("remote", lambda d: d.__setitem__("remoteAccess", "skipped")),
            ("defaults", lambda d: d.__setitem__("machineDefaults", [])),
            ("execution requested", lambda d: d["execution"].__setitem__("requested", "later")),
            ("execution actual", lambda d: d["execution"].__setitem__("actual", "unknown")),
        )
        for name, mutate in mutations:
            with self.subTest(name=name):
                value = copy.deepcopy(baseline)
                mutate(value["data"])
                self.assert_invalid(value)
        failed = copy.deepcopy(baseline)
        failed["data"]["checks"][0]["status"] = "fail"
        failed["data"]["summary"] = {"passed": 3, "failed": 1, "notRun": 1}
        self.assert_invalid(failed)
        failed["status"] = "failed"
        failed["error"] = {
            "code": "doctor_failed", "message": "Doctor checks failed",
            "retryable": False, "details": {},
        }
        protocol.validate_envelope(failed)

    def test_each_nested_doctor_required_field_is_enforced(self):
        baseline = result(
            schema="jx://schemas/v1/doctor-result", data=doctor_data()
        )
        boundaries = (
            ("check", lambda d: d["checks"][0], ("name", "status", "details")),
            ("summary", lambda d: d["summary"], ("passed", "failed", "notRun")),
            ("defaults", lambda d: d["machineDefaults"], (
                "nonInteractive", "output", "async", "wait",
            )),
            ("execution", lambda d: d["execution"], (
                "requested", "actual",
            )),
        )
        for name, select, keys in boundaries:
            for key in keys:
                with self.subTest(boundary=name, key=key):
                    value = copy.deepcopy(baseline)
                    del select(value["data"])[key]
                    self.assert_invalid(value)

    def test_unknown_fields_are_accepted_and_preserved_at_object_boundaries(self):
        data = capabilities_data()
        data["future"] = {"value": 1}
        data["profiles"][0]["future"] = True
        data["features"]["future"] = []
        data["features"]["commands"][0]["future"] = True
        data["flags"]["future"] = True
        data["flags"]["yes"]["future"] = True
        data["machineDefaults"]["future"] = True
        data["disabled"]["future"] = True
        value = result(
            schema="jx://schemas/v1/capabilities-result", data=data,
            evidence={"bundleId": "ev_test", "sha256": "c" * 64,
                      "future": True},
        )
        value["future"] = True
        value["profile"]["future"] = True
        value["risk"]["future"] = True
        value["limits"]["future"] = True
        protocol.validate_envelope(value)
        rendered = json.loads(protocol.render_json(value, ("jenkinsApiToken",)))
        self.assertTrue(rendered["future"])
        self.assertTrue(rendered["data"]["profiles"][0]["future"])
        self.assertTrue(rendered["data"]["features"]["commands"][0]["future"])

        doctor = doctor_data()
        doctor["future"] = True
        doctor["checks"][0]["future"] = True
        doctor["checks"][0]["details"]["future"] = True
        doctor["summary"]["future"] = True
        doctor_value = result(
            schema="jx://schemas/v1/doctor-result", data=doctor
        )
        protocol.validate_envelope(doctor_value)
        self.assertTrue(
            json.loads(protocol.render_json(
                doctor_value, ("jenkinsApiToken",)
            ))["data"]
            ["summary"]["future"]
        )

    def test_render_json_redacts_every_success_and_error_branch(self):
        secret = "do-not-emit"
        value = result(
            target={"profileSecret": secret},
            risk={
                "level": "R0", "policy": "foundation-read-only",
                "decision": "allow", "profileSecret": secret,
            },
            evidence={
                "bundleId": "ev_test", "sha256": "c" * 64,
                "profileSecret": secret,
            },
            warnings=[{"profileSecret": secret}],
            next_actions=[{
                "command": "doctor", "reason": "retry",
                "profileSecret": secret,
            }],
        )
        value["data"]["profileSecret"] = secret
        value["profile"]["profileSecret"] = secret
        value["limits"]["profileSecret"] = secret
        success_text = protocol.render_json(
            value, ("jenkinsApiToken", "profileSecret")
        )
        self.assertNotIn(secret, success_text)
        self.assertGreaterEqual(success_text.count("[REDACTED]"), 8)

        error = ControlError(
            "invalid_request",
            "Bad https://user:pass@example.test/request",
            2,
            details={"profileSecret": secret},
            next_actions=[{
                "command": "retry", "reason": "correct arguments",
                "profileSecret": secret,
            }],
        )
        failed_text = protocol.render_json(
            protocol.make_error("unknown", error, request_id="req_error"),
            ("profileSecret",),
        )
        self.assertNotIn(secret, failed_text)
        self.assertNotIn("user:pass", failed_text)
        self.assertEqual(json.loads(failed_text)["status"], "failed")

    def test_selected_profile_redaction_keys_cannot_be_omitted(self):
        with self.assertRaises(ControlError) as raised:
            protocol.render_json(result(), ())
        self.assertEqual(raised.exception.code, "forbidden_payload")

    def test_render_json_rejects_forbidden_structural_payloads_in_every_branch(self):
        branches = (
            ("data", lambda v: v["data"].__setitem__("approval_token", "x")),
            ("target", lambda v: v.__setitem__("target", {"rawCredentialXML": "x"})),
            ("risk", lambda v: v["risk"].__setitem__("delegation-lease", "x")),
            ("evidence", lambda v: v.__setitem__("evidence", {
                "bundleId": "ev_test", "sha256": "c" * 64,
                "unmasked_environment": {},
            })),
            ("warnings", lambda v: v["warnings"].append({"approvalArtifact": "x"})),
            ("actions", lambda v: v["nextActions"].append({
                "command": "retry", "reason": "test", "leaseToken": "x"
            })),
        )
        for name, mutate in branches:
            with self.subTest(name=name):
                value = result()
                mutate(value)
                with self.assertRaises(ControlError) as raised:
                    protocol.render_json(value, ("jenkinsApiToken",))
                self.assertEqual(raised.exception.code, "forbidden_payload")

    def test_strict_json_rejects_non_json_values_and_render_keys_are_explicit(self):
        invalid = (
            math.nan, math.inf, -math.inf, b"bytes", ("tuple",),
            {"set"}, object(), {1: "non-string"},
        )
        for item in invalid:
            with self.subTest(item=type(item).__name__):
                value = result()
                if isinstance(item, dict):
                    value["data"] = item
                else:
                    value["data"] = {"value": item}
                with self.assertRaises(ControlError) as raised:
                    protocol.render_json(value, ("jenkinsApiToken",))
                self.assertEqual(raised.exception.code, "forbidden_payload")
        with self.assertRaises(TypeError):
            protocol.render_json(result())

    def test_shared_canonical_bytes_are_strict_redacted_and_explicit(self):
        payload = redaction.canonical_bytes(
            {
                "password": "secret",
                "profileSecret": "profile-value",
                "approvalTokenized": "near-prefix-safe",
                "delegationLeaseDuration": 60,
            },
            ("profileSecret",),
        )
        self.assertIs(type(payload), bytes)
        parsed = json.loads(
            payload.decode("utf-8"),
            parse_constant=lambda value: self.fail("non-finite " + value),
        )
        self.assertEqual(parsed["password"], "[REDACTED]")
        self.assertEqual(parsed["profileSecret"], "[REDACTED]")
        self.assertEqual(parsed["approvalTokenized"], "near-prefix-safe")
        self.assertEqual(parsed["delegationLeaseDuration"], 60)
        with self.assertRaises(TypeError):
            redaction.canonical_bytes({})

    def test_sensitive_branches_are_validated_before_redaction(self):
        invalid = (
            {"password": math.nan},
            {"password": math.inf},
            {"password": b"raw"},
            {"password": ("tuple",)},
            {"password": {"approval_token": "artifact"}},
            {"token": {"nested": {"rawCredentialXml": "xml"}}},
        )
        for payload in invalid:
            with self.subTest(payload=repr(payload)):
                value = result()
                value["data"] = payload
                with self.assertRaises(ControlError) as rendered:
                    protocol.render_json(value, ("jenkinsApiToken",))
                self.assertEqual(rendered.exception.code, "forbidden_payload")
                with self.assertRaises(ControlError) as canonical:
                    redaction.canonical_bytes(payload, ())
                self.assertEqual(canonical.exception.code, "forbidden_payload")

    def test_raw_exceptions_are_not_protocol_errors(self):
        with self.assertRaises(TypeError):
            protocol.make_error("unknown", ValueError("raw local path and value"))

    def test_stable_local_error_details_are_code_specific_and_revalidated(self):
        for code in (
                "forbidden_payload", "unsafe_path", "unsafe_permissions",
                "durability_unavailable", "journal_identity_changed"):
            with self.subTest(code=code):
                with self.assertRaises(ValueError):
                    local_error(code, {"cause": "OSError: /secret/path"})

        busy = local_error("journal_busy", {"retryAfterMs": 250})
        busy_value = protocol.make_error("doctor", busy, request_id="req_busy")
        rendered = json.loads(protocol.render_json(busy_value, ()))
        self.assertEqual(rendered["error"]["details"], {"retryAfterMs": 250})
        for details in (
                {"retryAfterMs": True}, {"retryAfterMs": -1},
                {"retryAfterMs": 1, "cause": "/secret/path"}):
            with self.assertRaises(ValueError):
                local_error("journal_busy", details)

        migrated = local_error("migration_failed", {"schemaVersion": 2})
        self.assertEqual(migrated.details, {"schemaVersion": 2})
        doctor = local_error("doctor_failed", {"failedChecks": ["journal"]})
        self.assertEqual(doctor.details, {"failedChecks": ["journal"]})
        with self.assertRaises(ValueError):
            local_error("doctor_failed", {"failedChecks": ["/secret/path"]})

        busy.details["cause"] = "OSError: /secret/path"
        with self.assertRaises(ValueError):
            protocol.make_error("doctor", busy, request_id="req_mutated")

    def test_render_revalidates_mutated_stable_local_error_details(self):
        value = protocol.make_error(
            "doctor", local_error("unsafe_path"), request_id="req_unsafe"
        )
        raw = "OSError: /private/secret/state"
        value["error"]["details"]["cause"] = raw
        with self.assertRaises(ValueError):
            protocol.render_json(value, ())

    def test_published_schemas_match_runtime_compatibility_boundaries(self):
        schema_dir = pathlib.Path(protocol.__file__).parent / "schemas" / "v1"
        expected = {
            "envelope.json": "jx://schemas/v1/envelope",
            "error.json": "jx://schemas/v1/error",
            "capabilities.json": "jx://schemas/v1/capabilities-result",
            "doctor.json": "jx://schemas/v1/doctor-result",
            "observation.json": "jx://schemas/v1/observation-result",
            "context.json": "jx://schemas/v1/context-result",
            "gate.json": "jx://schemas/v1/gate-result",
            'operations.json': 'jx://schemas/v1/operations-result',
        }

        def assert_additive_objects(value, path):
            if isinstance(value, dict):
                if value.get("type") == "object":
                    immutable_request_objects = {
                        "gate.json.properties.request",
                        "gate.json.properties.request.properties.profile",
                        "gate.json.properties.request.properties.parameters",
                    }
                    self.assertIs(
                        value.get("additionalProperties"), path not in immutable_request_objects,
                        "%s has an unexpected object boundary" % path,
                    )
                for key, item in value.items():
                    assert_additive_objects(item, path + "." + key)
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    assert_additive_objects(item, "%s[%d]" % (path, index))

        for name, schema_id in expected.items():
            with self.subTest(name=name):
                schema = json.loads((schema_dir / name).read_text(encoding="utf-8"))
                self.assertEqual(schema["$id"], schema_id)
                self.assertEqual(
                    schema["$schema"], "http://json-schema.org/draft-07/schema#"
                )
                assert_additive_objects(schema, name)

    def test_published_envelope_matches_runtime_command_and_doctor_relations(self):
        schema = json.loads(
            (pathlib.Path(protocol.__file__).parent / "schemas" / "v1"
             / "envelope.json").read_text(encoding="utf-8")
        )
        cursor = schema["properties"]["limits"]["properties"]["nextCursor"]
        self.assertEqual(cursor["minLength"], 1)

        by_schema = {}
        for condition in schema["allOf"]:
            expected = condition.get("if", {}).get("properties", {}).get(
                "schema", {}
            ).get("const")
            if expected:
                by_schema[expected] = condition["then"]

        capabilities = by_schema["jx://schemas/v1/capabilities-result"]
        self.assertEqual(
            capabilities["properties"]["command"]["const"], "capabilities"
        )
        self.assertEqual(
            capabilities["properties"]["data"]["$ref"],
            "jx://schemas/v1/capabilities-result",
        )

        doctor = by_schema["jx://schemas/v1/doctor-result"]
        self.assertEqual(doctor["properties"]["command"]["const"], "doctor")
        self.assertEqual(
            doctor["properties"]["data"]["$ref"],
            "jx://schemas/v1/doctor-result",
        )
        failed_relation = doctor["allOf"][0]
        self.assertEqual(
            failed_relation["if"]["properties"]["data"]["properties"]
            ["summary"]["properties"]["failed"]["minimum"],
            1,
        )
        self.assertEqual(
            failed_relation["then"]["properties"]["status"]["const"],
            "failed",
        )
        self.assertEqual(
            failed_relation["then"]["properties"]["error"]["properties"]
            ["code"]["const"],
            "doctor_failed",
        )
        self.assertEqual(
            failed_relation["else"]["properties"]["status"]["const"],
            "succeeded",
        )

    def test_command_schemas_bind_execution_and_doctor_inventory(self):
        schema_dir = pathlib.Path(protocol.__file__).parent / "schemas" / "v1"
        capabilities = json.loads(
            (schema_dir / "capabilities.json").read_text(encoding="utf-8")
        )
        doctor = json.loads(
            (schema_dir / "doctor.json").read_text(encoding="utf-8")
        )
        for name, schema in (("capabilities", capabilities), ("doctor", doctor)):
            with self.subTest(command=name):
                self.assertIn("execution", schema["required"])
                execution = schema["properties"]["execution"]
                self.assertEqual(execution["required"], ["requested", "actual"])
                self.assertEqual(
                    execution["properties"]["requested"]["enum"],
                    ["immediate", "async", "wait"],
                )
                self.assertEqual(
                    execution["properties"]["actual"]["enum"], ["immediate", "async"]
                )

        checks = doctor["properties"]["checks"]
        self.assertEqual(checks["minItems"], 5)
        self.assertEqual(checks["maxItems"], 5)
        self.assertEqual(
            checks["items"]["properties"]["name"]["enum"],
            ["python", "profile", "schemas", "journal", "remoteAccess"],
        )

        required_names = [
            rule["contains"]["properties"]["name"]["const"]
            for rule in checks["allOf"]
        ]
        self.assertEqual(
            required_names,
            ["python", "profile", "schemas", "journal", "remoteAccess"],
        )
        required_rule, optional_rule = checks["items"]["allOf"]
        self.assertEqual(
            required_rule["then"]["properties"]["status"]["enum"],
            ["pass", "fail"],
        )
        self.assertIs(
            required_rule["then"]["properties"]["details"]["properties"]
            ["required"]["const"],
            True,
        )
        self.assertEqual(
            optional_rule["then"]["properties"]["status"]["const"],
            "not_run",
        )
        self.assertIs(
            optional_rule["then"]["properties"]["details"]["properties"]
            ["required"]["const"],
            False,
        )

    def test_capability_features_match_the_published_manifest_schema(self):
        from jx_control.capabilities import capability_data
        options = {'nonInteractive': True, 'output': 'json', 'async': False, 'wait': False}
        data = capability_data(PROFILE, options)
        schema = json.loads((pathlib.Path(protocol.__file__).parent / 'schemas/v1/capabilities.json').read_text())
        for category, features in data['features'].items():
            contract = schema['properties']['features']['properties'][category]
            declared = [{key: item['properties'][key]['const'] for key in ('name', 'state')}
                        for item in contract['items']]
            self.assertEqual(features, declared, category)
            self.assertEqual(contract['minItems'], len(features))
            self.assertEqual(contract['maxItems'], len(features))


if __name__ == "__main__":
    unittest.main()
