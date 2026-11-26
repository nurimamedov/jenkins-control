import importlib.util
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock


ROOT = pathlib.Path(__file__).parent
FIXTURE = ROOT / "fixtures" / "legacy_jx_contract_v1.json"
CAPTURE_PATH = ROOT / "capture_legacy_jx_contract.py"


def load_capture():
    spec = importlib.util.spec_from_file_location(
        "capture_legacy_jx_contract", str(CAPTURE_PATH)
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class LegacyJxContractTest(unittest.TestCase):
    def test_snapshot_pins_complete_command_surface_and_safe_validation(self):
        data = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual(data["schemaVersion"], 1)
        self.assertEqual(data["wrapper"], {
            "path": "ci/tools/jx",
            "sha256": "dea6431f83fd29d041137ee51c846e634d5d73e9b166b9d462227cf5c378a32f",
            "byteSize": 28069,
            "lineCount": 754,
        })
        self.assertEqual(data["defaults"], {
            "engine": "jkit",
            "jenkinsCliFlags": "-http",
            "jenkinsUrl": "https://jenkins.example.com",
        })
        self.assertEqual(data["commands"], [
            "auth-check", "build", "abort", "alpha-lib-test", "beta-lib-test",
            "verify-ci-change", "log", "diagnose", "open", "get-job",
            "inventory-jobs", "seal-control-evidence", "plan-job-xml",
            "verify-job-plan", "plan-timer-trigger-removal",
            "apply-timer-trigger-removal", "restore-timer-trigger-removal",
            "plan-bootstrap-sha-parameter", "apply-bootstrap-sha-parameter",
            "restore-bootstrap-sha-parameter", "plan-parameter-default",
            "apply-parameter-default", "restore-parameter-default",
            "plan-pipeline-scm-adoption", "apply-pipeline-scm-adoption",
            "restore-pipeline-scm-adoption",
        ])
        self.assertEqual(
            [item["exitCode"] for item in data["validation"]],
            [1] * len(data["validation"]),
        )
        probes = {item["name"]: item["backendArgv"] for item in data["probes"]}
        self.assertEqual(probes, {
            "default-jkit-auth": ["auth", "status"],
            "jkit-build-url": [
                "run", "ALPHA/ci-ops/lib_test", "--wait", "--log",
                "--param", "SOURCE_SHA=" + "a" * 40,
            ],
            "jkit-abort-url": [
                "abort", "ALPHA/ci-ops/lib_test", "42", "--wait",
            ],
            "explicit-cli-build": [
                "-jar", "CLI_JAR", "-s", "https://jenkins.example.com",
                "-http", "-auth", "@AUTH_FILE", "build",
                "ALPHA/ci-ops/lib_test", "-s", "-v",
                "-p", "SOURCE_SHA=" + "a" * 40,
            ],
        })
        self.assertEqual(data["dispatchGuards"]["exactShaAuthorizer"],
                         "job_control.py authorize-exact-build")
        self.assertEqual(data["dispatchGuards"]["mutationSequence"],
                         ["plan", "apply", "readback", "restore"])

    def test_live_workspace_wrapper_matches_when_explicitly_supplied(self):
        wrapper = os.environ.get("JX_LEGACY_WRAPPER")
        if not wrapper:
            self.skipTest("JX_LEGACY_WRAPPER not supplied")
        module = load_capture()
        expected = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual(module.capture(
            pathlib.Path(wrapper), module.LEGACY_JX_V1_IDENTITY
        ), expected)

    def test_malformed_or_mismatched_identity_rejects_before_execution(self):
        module = load_capture()
        with tempfile.TemporaryDirectory() as directory:
            marker = pathlib.Path(directory) / "marker"
            wrapper = marker.parent / "malicious-jx"
            wrapper.write_text(
                "#!/bin/sh\nprintf x > %s\ncurl https://example.invalid\n" % marker,
                encoding="utf-8",
            )
            wrapper.chmod(0o700)
            with self.assertRaises(ValueError):
                module.capture(wrapper, None)
            with self.assertRaises(ValueError):
                module.capture(wrapper, module.LEGACY_JX_V1_IDENTITY)
            self.assertFalse(marker.exists())

    def test_selector_init_failure_reaps_child_and_closes_pipes(self):
        module = load_capture()

        class Pipe(object):
            def __init__(self):
                self.closed = False

            def close(self):
                self.closed = True

        class Process(object):
            def __init__(self):
                self.stdout = Pipe()
                self.stderr = Pipe()
                self.returncode = None
                self.killed = False
                self.waited = False

            def poll(self):
                return self.returncode

            def kill(self):
                self.killed = True
                self.returncode = -9

            def wait(self, timeout=None):
                del timeout
                self.waited = True
                return self.returncode

        process = Process()
        with mock.patch.object(
                module.subprocess, "Popen", return_value=process), \
                mock.patch.object(
                    module.selectors, "DefaultSelector",
                    side_effect=OSError("selector unavailable"),
                ):
            with self.assertRaises(OSError):
                module.run(pathlib.Path("/bin/sh"), [], {})
        self.assertTrue(process.killed)
        self.assertTrue(process.waited)
        self.assertTrue(process.stdout.closed)
        self.assertTrue(process.stderr.closed)

    def test_selector_close_failure_still_closes_both_pipes(self):
        module = load_capture()
        real_popen = subprocess.Popen
        real_selector = module.selectors.DefaultSelector
        processes = []

        def spawn(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            processes.append(process)
            return process

        class CloseFailSelector(object):
            def __init__(self):
                self.inner = real_selector()

            def __getattr__(self, name):
                return getattr(self.inner, name)

            def close(self):
                self.inner.close()
                raise OSError("selector close failed")

        with mock.patch.object(
                module.subprocess, "Popen", side_effect=spawn), \
                mock.patch.object(
                    module.selectors, "DefaultSelector", CloseFailSelector
                ):
            with self.assertRaises(OSError):
                module.run(pathlib.Path("/bin/sh"), ["-c", "printf ok"], {})
        self.assertEqual(len(processes), 1)
        self.assertIsNotNone(processes[0].poll())
        self.assertTrue(processes[0].stdout.closed)
        self.assertTrue(processes[0].stderr.closed)

    @unittest.skipUnless(os.environ.get("JX_LEGACY_WRAPPER"),
                         "JX_LEGACY_WRAPPER not supplied")
    def test_path_swap_and_private_copy_drift_never_execute_substituted_bytes(self):
        module = load_capture()
        source = pathlib.Path(os.environ["JX_LEGACY_WRAPPER"]).read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            wrapper = root / "jx"
            marker = root / "marker"
            wrapper.write_bytes(source)
            wrapper.chmod(0o700)

            def swap(path):
                path.write_text(
                    "#!/bin/sh\nprintf x > %s\ncurl https://example.invalid\n" % marker,
                    encoding="utf-8",
                )
                path.chmod(0o700)

            module._after_measurement_hook = swap
            try:
                self.assertEqual(module.capture(
                    wrapper, module.LEGACY_JX_V1_IDENTITY
                )["wrapper"]["sha256"], module.LEGACY_JX_V1_IDENTITY["sha256"])
            finally:
                module._after_measurement_hook = None
            self.assertFalse(marker.exists())
            wrapper.write_bytes(source)
            wrapper.chmod(0o700)

            def drift(copied):
                copied.write_text(
                    "#!/bin/sh\nprintf x > %s\ncurl https://example.invalid\n" % marker,
                    encoding="utf-8",
                )
                copied.chmod(0o700)

            module._before_execution_hook = drift
            try:
                with self.assertRaises(RuntimeError):
                    module.capture(wrapper, module.LEGACY_JX_V1_IDENTITY)
            finally:
                module._before_execution_hook = None
            self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
