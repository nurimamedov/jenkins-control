import hashlib
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).parent
FIXTURE = ROOT / "fixtures" / "legacy_jx_contract_v1.json"
FEATURES = {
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
}


def _strict_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate JSON key")
        value[key] = item
    return value


class FoundationBoundaryTest(unittest.TestCase):
    def _process(self, argv, environ=None):
        process = subprocess.Popen(
            argv, cwd=str(ROOT), env=environ,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            close_fds=True,
        )
        try:
            stdout, stderr = process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            self.fail("subprocess timed out")
        return process.returncode, stdout, stderr

    def _invoke(self, arguments, state_dir, expected_code=0):
        environ = dict(os.environ)
        for key in (
                "JENKINS_URL", "JX_JOB", "JX_REPO_REMOTE", "JX_SOURCE_SHA"):
            environ.pop(key, None)
        environ["JX_STATE_DIR"] = str(state_dir)
        environ["PYTHONDONTWRITEBYTECODE"] = "1"
        code, stdout_bytes, stderr = self._process(
            [sys.executable, "-m", "jx_control"] + list(arguments), environ,
        )
        stdout = stdout_bytes.decode("utf-8")
        self.assertEqual(code, expected_code)
        self.assertEqual(stderr, b"")
        self.assertEqual(len(stdout.splitlines()), 1)
        self.assertTrue(stdout.endswith("\n"))
        value = json.loads(
            stdout,
            parse_constant=lambda unused: self.fail("non-finite JSON value"),
            object_pairs_hook=_strict_object,
        )
        self.assertEqual(
            stdout,
            json.dumps(
                value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                separators=(",", ":"),
            ) + "\n",
        )
        self.assertNotIn("\x1b", stdout)
        if code == 0:
            self.assertEqual(value["profile"]["name"], "alpha-beta")
            self.assertEqual(len(value["profile"]["sourceSha"]), 40)
        return value

    def _run_unittest(self, name, environ):
        code, stdout, stderr = self._process(
            [sys.executable, "-m", "unittest", name], environ,
        )
        self.assertEqual(code, 0, (stdout + stderr).decode("utf-8"))

    def test_supported_and_unsupported_protocol_are_strict(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = pathlib.Path(directory)
            supported = self._invoke(
                ["--protocol", "1", "--yes", "--profile", "alpha-beta",
                 "capabilities"],
                state_dir,
            )
            unsupported = self._invoke(
                ["--protocol", "2", "--yes", "--profile", "alpha-beta",
                 "capabilities"],
                state_dir, expected_code=2,
            )
        self.assertEqual(supported["protocolVersion"], "1.0")
        self.assertEqual(supported["data"]["supportedProtocolMajors"], [1])
        self.assertEqual(unsupported["error"]["code"], "unsupported_protocol")
        self.assertIsNone(unsupported["profile"])

    def test_yes_and_wait_report_requested_and_actual_execution(self):
        cases = (
            ("-y", [], "async", True, False),
            ("--yes", [], "async", True, False),
            ("--yes", ["--wait"], "wait", False, True),
        )
        with tempfile.TemporaryDirectory() as directory:
            for flag, extra, requested, async_value, wait_value in cases:
                with self.subTest(flag=flag, extra=extra):
                    value = self._invoke(
                        [flag] + extra + ["--profile", "alpha-beta",
                                          "capabilities"],
                        pathlib.Path(directory),
                    )
                    self.assertEqual(value["data"]["execution"], {
                        "requested": requested, "actual": "immediate",
                    })
                    self.assertEqual(
                        value["data"]["machineDefaults"], {
                            "nonInteractive": True,
                            "output": "json",
                            "async": async_value,
                            "wait": wait_value,
                        },
                    )
                    self.assertFalse(
                        value["data"]["flags"]["yes"]["bypassesPolicy"]
                    )

    def test_capabilities_publish_exact_observation_slice_surface(self):
        with tempfile.TemporaryDirectory() as directory:
            value = self._invoke(
                ["--yes", "--profile", "alpha-beta", "capabilities"],
                pathlib.Path(directory),
            )
        self.assertEqual(value["data"]["stage"], 5)
        self.assertEqual(value["data"]["features"], FEATURES)
        self.assertEqual(value["data"]["backends"], [{"name": "jkit", "supportedVersions": ["0.6.0-ext.2", "0.6.0-ext.3", "0.6.0-ext.4", "0.10.1-ext.1", "0.10.1-ext.2", "0.10.1-ext.3", "0.10.1-ext.4", "0.10.1-ext.5"]}])
        self.assertEqual(value["data"]["disabled"], {
            "jenkinsReads": False,
            "jenkinsBuilds": False,
            "jenkinsMutations": False,
            "shellRouting": False,
        })

    def test_doctor_success_uses_private_state_and_no_remote_adapter(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = pathlib.Path(directory)
            value = self._invoke(
                ["--yes", "--profile", "alpha-beta", "doctor"], state_dir,
            )
            self.assertEqual(stat.S_IMODE(state_dir.stat().st_mode), 0o700)
            database = state_dir / "journal.sqlite3"
            self.assertEqual(
                [path.name for path in state_dir.iterdir()], [database.name]
            )
            self.assertTrue(database.is_file())
            self.assertFalse(database.is_symlink())
            self.assertEqual(stat.S_IMODE(database.stat().st_mode), 0o600)
        checks = {item["name"]: item for item in value["data"]["checks"]}
        self.assertEqual(value["status"], "succeeded")
        self.assertEqual(value["data"]["summary"], {
            "passed": 4, "failed": 0, "notRun": 1,
        })
        self.assertEqual(value["data"]["remoteAccess"], "not_run")
        self.assertEqual(checks["remoteAccess"], {
            "name": "remoteAccess", "status": "not_run",
            "details": {
                "required": False,
                "code": "doctor_is_local_only",
            },
        })

    def test_doctor_expected_state_failure_remains_structured(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = pathlib.Path(directory)
            state_dir.chmod(0o755)
            value = self._invoke(
                ["--yes", "--profile", "alpha-beta", "doctor"], state_dir,
                expected_code=5,
            )
        checks = {item["name"]: item for item in value["data"]["checks"]}
        self.assertEqual(value["status"], "failed")
        self.assertEqual(value["error"]["code"], "doctor_failed")
        self.assertEqual(value["error"]["details"], {
            "failedChecks": ["journal"],
        })
        self.assertEqual(checks["journal"]["status"], "fail")
        self.assertEqual(
            checks["journal"]["details"]["code"], "unsafe_permissions"
        )
        self.assertEqual(checks["remoteAccess"]["status"], "not_run")

    def test_task_six_behavioral_tripwires_prove_no_external_or_ui_io(self):
        environ = dict(os.environ)
        environ["PYTHONDONTWRITEBYTECODE"] = "1"
        self._run_unittest(
            "test_jx_control_cli.CliTest."
            "test_both_commands_trigger_no_prompt_network_jenkins_or_ui",
            environ,
        )

    def test_committed_legacy_fixture_self_check_runs_offline(self):
        environ = dict(os.environ)
        environ.pop("JX_LEGACY_WRAPPER", None)
        environ["PYTHONDONTWRITEBYTECODE"] = "1"
        self._run_unittest(
            "test_jx_legacy_contract.LegacyJxContractTest."
            "test_snapshot_pins_complete_command_surface_and_safe_validation",
            environ,
        )

    def test_external_wrapper_match_only_when_supplied_and_preverified(self):
        supplied = os.environ.get("JX_LEGACY_WRAPPER")
        if not supplied:
            self.skipTest("external wrapper not supplied or measured")
        expected = json.loads(FIXTURE.read_text(encoding="utf-8"))["wrapper"]
        source = pathlib.Path(supplied).read_bytes()
        self.assertEqual(hashlib.sha256(source).hexdigest(), expected["sha256"])
        self.assertEqual(len(source), expected["byteSize"])
        self.assertEqual(len(source.splitlines()), expected["lineCount"])
        environ = dict(os.environ)
        environ["JX_LEGACY_WRAPPER"] = supplied
        environ["PYTHONDONTWRITEBYTECODE"] = "1"
        self._run_unittest(
            "test_jx_legacy_contract.LegacyJxContractTest."
            "test_live_workspace_wrapper_matches_when_explicitly_supplied",
            environ,
        )


if __name__ == "__main__":
    unittest.main()
