import copy
import hashlib
import os
import pathlib
import struct
import subprocess
import sys
import unittest
from unittest import mock

from jx_control.errors import ControlError, EXIT_USAGE
from jx_control.profiles import alpha_beta
from jx_control.profiles import registered_profiles
from jx_control.profiles import base
from jx_control.profiles.base import resolve_profile


ROOT = pathlib.Path(__file__).resolve().parents[2]
PROFILE_FILES = (
    "tools/jenkins-control/jx_control/profiles/__init__.py",
    "tools/jenkins-control/jx_control/profiles/base.py",
    "tools/jenkins-control/jx_control/profiles/alpha_beta.py",
)
REDACTION_KEYS = (
    "jenkinsApiToken", "gitlabToken", "credentialsIdValue",
)
ALPHA_CONTEXT = {
    "repoRemote": "https://gitlab.example.com/products/alpha/alpha_ci.git",
    "workspacePath": "/work/alpha_beta_core/ci/_real/alpha_ci",
    "jenkinsOrigin": "https://jenkins.example.com",
    "job": "ALPHA/ci-ops/lib_test",
    "sourceSha": "a" * 40,
}


class TrackedProcess(object):
    def __init__(self, process):
        self.process = process
        self.stdout = process.stdout
        self.stderr = process.stderr
        self.killed = False
        self.waited = False

    def __getattr__(self, name):
        return getattr(self.process, name)

    def kill(self):
        self.killed = True
        return self.process.kill()

    def wait(self, *args, **kwargs):
        self.waited = True
        return self.process.wait(*args, **kwargs)


def implementation_digest():
    digest = hashlib.sha256()
    for relative in PROFILE_FILES:
        path = relative.encode("utf-8")
        content = (ROOT / relative).read_bytes()
        digest.update(struct.pack(">I", len(path)))
        digest.update(path)
        digest.update(struct.pack(">Q", len(content)))
        digest.update(content)
    return digest.hexdigest()


def git_head():
    value = subprocess.check_output(
        ["/usr/bin/git", "rev-parse", "--verify", "HEAD^{commit}"],
        cwd=str(ROOT),
        env={
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "LANG": "C",
            "LC_ALL": "C",
        },
    )
    return value.decode("ascii").strip()


class ProfileResolutionTest(unittest.TestCase):
    def assert_control_error(self, code, context, explicit_name=None):
        with self.assertRaises(ControlError) as raised:
            resolve_profile(context, explicit_name=explicit_name)
        self.assertEqual(raised.exception.code, code)
        self.assertEqual(raised.exception.exit_code, EXIT_USAGE)
        return raised.exception

    def test_exact_repo_auto_selects_validated_identity_and_reports_evidence(self):
        selected = resolve_profile(ALPHA_CONTEXT)
        self.assertEqual(set(selected), {
            "name", "version", "sourceSha", "implementationSha256",
            "dirty", "selection", "reasons", "redactionKeys",
        })
        self.assertEqual(selected["name"], "alpha-beta")
        self.assertEqual(selected["version"], "1")
        self.assertEqual(selected["sourceSha"], git_head())
        self.assertNotEqual(selected["sourceSha"], ALPHA_CONTEXT["sourceSha"])
        self.assertEqual(
            selected["implementationSha256"], implementation_digest()
        )
        self.assertIs(type(selected["dirty"]), bool)
        self.assertEqual(selected["selection"], "automatic")
        self.assertIn("repoRemote", selected["reasons"])
        self.assertEqual(tuple(selected["redactionKeys"]), REDACTION_KEYS)

    def test_exact_repo_is_sufficient_and_explicit_selection_stays_compatible(self):
        context = {
            "repoRemote": ALPHA_CONTEXT["repoRemote"],
            "workspacePath": None,
            "jenkinsOrigin": None,
            "job": None,
            "sourceSha": None,
        }
        automatic = resolve_profile(context)
        explicit = resolve_profile(context, explicit_name="alpha-beta")
        self.assertEqual(automatic["selection"], "automatic")
        self.assertEqual(explicit["selection"], "explicit")
        self.assertEqual(explicit["reasons"], ["repoRemote"])

    def test_two_independent_jenkins_signals_select_profile(self):
        selected = resolve_profile({
            "repoRemote": None,
            "workspacePath": "/tmp/project",
            "jenkinsOrigin": "https://jenkins.example.com/",
            "job": "BETA/staging/ci-ops/lib_test",
            "sourceSha": "b" * 40,
        })
        self.assertEqual(selected["name"], "alpha-beta")
        self.assertIn("jenkinsOrigin", selected["reasons"])
        self.assertIn("job", selected["reasons"])

    def test_empty_and_each_single_signal_fail_closed(self):
        contexts = (
            {},
            {"workspacePath": "/work/alpha_beta_core/ci/_real/alpha_ci"},
            {"jenkinsOrigin": "https://jenkins.example.com"},
            {"job": "ALPHA/ci-ops/lib_test"},
        )
        for context in contexts:
            with self.subTest(context=context):
                self.assert_control_error("profile_not_found", context)
                self.assert_control_error(
                    "profile_incompatible", context, "alpha-beta"
                )

    def test_near_prefix_and_shared_path_substrings_are_not_identity(self):
        contexts = (
            {"repoRemote": ALPHA_CONTEXT["repoRemote"] + "-backup"},
            {"workspacePath": "/tmp/alpha_beta_core/alpha_ci_backup"},
            {"workspacePath": "/tmp/alpha_beta_core/project"},
            {"job": "ALPHAX/ci-ops/lib_test"},
        )
        for context in contexts:
            with self.subTest(context=context):
                self.assert_control_error("profile_not_found", context)

    def test_explicit_override_rejects_contradictory_target(self):
        error = self.assert_control_error(
            "profile_incompatible",
            dict(ALPHA_CONTEXT, job="OTHER/root-seed"),
            "alpha-beta",
        )
        self.assertIn("job", error.details["signals"])

    def test_mixed_alpha_beta_evidence_fails_closed(self):
        mixed = dict(ALPHA_CONTEXT, job="BETA/staging/ci-ops/lib_test")
        self.assert_control_error("profile_not_found", mixed)
        error = self.assert_control_error(
            "profile_incompatible", mixed, "alpha-beta"
        )
        self.assertIn("mixedProduct", error.details["signals"])

    def test_invalid_target_source_identity_is_rejected(self):
        for value in ("not-a-commit", "a" * 40 + "\n"):
            with self.subTest(value=repr(value)):
                self.assert_control_error(
                    "invalid_source_identity",
                    dict(ALPHA_CONTEXT, sourceSha=value),
                )

    def test_unknown_explicit_profile_is_rejected(self):
        error = self.assert_control_error(
            "profile_not_found", ALPHA_CONTEXT, "caller-profile"
        )
        self.assertEqual(error.details["requested"], "caller-profile")

    def test_equal_strong_private_registry_matches_are_ambiguous(self):
        first = registered_profiles()[0]
        second = copy.deepcopy(first)
        second["name"] = "alpha-beta-shadow"
        with mock.patch.object(
                base, "_registered_profiles", return_value=(first, second)):
            error = self.assert_control_error(
                "profile_ambiguous", ALPHA_CONTEXT
            )
        self.assertEqual(
            [item["name"] for item in error.details["candidates"]],
            ["alpha-beta", "alpha-beta-shadow"],
        )
        for candidate in error.details["candidates"]:
            self.assertIn("repoRemote", candidate["reasons"])

    def test_registry_results_cannot_mutate_resolution_rules_or_keys(self):
        exposed = registered_profiles()
        exposed[0]["repoRemotes"] = ()
        exposed[0]["redactionKeys"] = ("callerSecret",)
        selected = resolve_profile(ALPHA_CONTEXT)
        self.assertEqual(selected["name"], "alpha-beta")
        self.assertEqual(tuple(selected["redactionKeys"]), REDACTION_KEYS)

    def test_versioned_profile_definition_is_read_only(self):
        with self.assertRaises(TypeError):
            alpha_beta.PROFILE["redactionKeys"] = ("callerSecret",)

    def test_public_resolver_has_no_definition_or_provenance_injection(self):
        prohibited = (
            {"profiles": registered_profiles()},
            {"profile_sha_resolver": lambda: "f" * 40},
            {"command_runner": lambda *args: (0, b"", b"")},
            {"redaction_keys": ("callerSecret",)},
        )
        for extra in prohibited:
            with self.subTest(extra=tuple(extra)):
                with self.assertRaises(TypeError):
                    resolve_profile(ALPHA_CONTEXT, **extra)

    def test_context_profile_fields_cannot_choose_returned_identity(self):
        context = dict(ALPHA_CONTEXT)
        context.update({
            "name": "caller-profile",
            "version": "999",
            "implementationSha256": "f" * 64,
            "dirty": False,
            "reasons": ["caller"],
            "redactionKeys": ["callerSecret"],
        })
        selected = resolve_profile(context)
        self.assertEqual(selected["name"], "alpha-beta")
        self.assertEqual(selected["version"], "1")
        self.assertNotEqual(selected["implementationSha256"], "f" * 64)
        self.assertNotEqual(selected["reasons"], ["caller"])
        self.assertEqual(tuple(selected["redactionKeys"]), REDACTION_KEYS)

    def test_ambient_path_git_controls_and_source_sha_cannot_spoof_provenance(self):
        expected = git_head()
        hostile = {
            "PATH": "/tmp/caller-bin",
            "GIT_DIR": "/tmp/caller.git",
            "GIT_WORK_TREE": "/tmp/caller-tree",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.fsmonitor",
            "GIT_CONFIG_VALUE_0": "/tmp/caller-helper",
            "JX_SOURCE_SHA": "f" * 40,
        }
        with mock.patch.dict(os.environ, hostile, clear=False):
            selected = resolve_profile(ALPHA_CONTEXT)
        self.assertEqual(selected["sourceSha"], expected)
        self.assertNotEqual(selected["sourceSha"], hostile["JX_SOURCE_SHA"])

    def test_private_runner_receives_fixed_git_contract_only(self):
        calls = []
        source_sha = "d" * 40

        def runner(argv, cwd, env):
            calls.append((argv, cwd, env))
            if argv[-1] == "--show-toplevel":
                return 0, (str(ROOT) + "\n").encode("utf-8"), b""
            if argv[-1] == "HEAD^{commit}":
                return 0, (source_sha + "\n").encode("ascii"), b""
            return 0, b" M tools/jenkins-control/jx_control/profiles/base.py\n", b""

        provenance = base._resolve_provenance(runner)
        self.assertEqual(provenance, {
            "sourceSha": source_sha,
            "implementationSha256": implementation_digest(),
            "dirty": True,
        })
        self.assertEqual(len(calls), 3)
        for argv, cwd, env in calls:
            self.assertIs(type(argv), tuple)
            self.assertEqual(argv[0], "/usr/bin/git")
            self.assertEqual(cwd, str(ROOT))
            self.assertNotIn("PATH", env)
            self.assertFalse(any(
                key.startswith("GIT_CONFIG_") and key not in (
                    "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM",
                    "GIT_CONFIG_SYSTEM",
                )
                for key in env
            ))
            self.assertNotIn("GIT_DIR", env)
            self.assertNotIn("GIT_WORK_TREE", env)
            self.assertNotIn("JX_SOURCE_SHA", env)
        status_argv = calls[2][0]
        self.assertEqual(status_argv[-len(PROFILE_FILES):], PROFILE_FILES)

    def test_private_runner_results_are_validated_fail_closed(self):
        cases = (
            ("wrong root", (
                (0, b"/tmp/not-the-package\n", b""),
            )),
            ("nonzero", ((3, b"", b"failure"),)),
            ("wrong types", ((0, "output", b""),)),
        )
        for name, results in cases:
            iterator = iter(results)

            def runner(argv, cwd, env):
                return next(iterator)

            with self.subTest(name=name):
                with self.assertRaises(ControlError) as raised:
                    base._resolve_provenance(runner)
                self.assertEqual(
                    raised.exception.code, "profile_provenance_unavailable"
                )
                self.assertEqual(raised.exception.exit_code, EXIT_USAGE)

    def test_production_runner_reaps_and_closes_pipes_on_read_failure(self):
        real_popen = subprocess.Popen
        real_read = os.read
        processes = []

        def spawn(*args, **kwargs):
            tracked = TrackedProcess(real_popen(*args, **kwargs))
            processes.append(tracked)
            return tracked

        def fail_stream_read(descriptor, size):
            if processes and descriptor in (
                    processes[0].stdout.fileno(),
                    processes[0].stderr.fileno()):
                raise OSError("read failed")
            return real_read(descriptor, size)

        try:
            with mock.patch.object(
                    base.subprocess, "Popen", side_effect=spawn), \
                    mock.patch.object(
                        base.os, "read", side_effect=fail_stream_read
                    ):
                with self.assertRaises(OSError):
                    base._run_command(
                        [
                            sys.executable, "-c",
                            "import os,time;os.write(1,b'x');time.sleep(30)",
                        ],
                        str(ROOT), {},
                    )
            self.assertEqual(len(processes), 1)
            self.assertTrue(processes[0].killed)
            self.assertTrue(processes[0].waited)
            self.assertTrue(processes[0].stdout.closed)
            self.assertTrue(processes[0].stderr.closed)
        finally:
            for tracked in processes:
                if tracked.process.poll() is None:
                    tracked.process.kill()
                    tracked.process.wait()
                tracked.stdout.close()
                tracked.stderr.close()

    def test_production_runner_bounds_output_while_reading(self):
        real_popen = subprocess.Popen
        processes = []

        def spawn(*args, **kwargs):
            tracked = TrackedProcess(real_popen(*args, **kwargs))
            tracked.communicate = mock.Mock(
                return_value=(b"x" * 4096, b"")
            )
            processes.append(tracked)
            return tracked

        try:
            with mock.patch.object(
                    base.subprocess, "Popen", side_effect=spawn), \
                    mock.patch.object(base, "_MAX_GIT_OUTPUT", 64):
                with self.assertRaises(RuntimeError):
                    base._run_command(
                        [
                            sys.executable, "-c",
                            "import os,time;os.write(1,b'x'*4096);time.sleep(30)",
                        ],
                        str(ROOT), {},
                    )
            self.assertEqual(len(processes), 1)
            self.assertFalse(processes[0].communicate.called)
            self.assertTrue(processes[0].killed)
            self.assertTrue(processes[0].waited)
            self.assertTrue(processes[0].stdout.closed)
            self.assertTrue(processes[0].stderr.closed)
        finally:
            for tracked in processes:
                if tracked.process.poll() is None:
                    tracked.process.kill()
                    tracked.process.wait()
                tracked.stdout.close()
                tracked.stderr.close()

    def test_implementation_digest_uses_exact_ordered_length_framing(self):
        selected = resolve_profile(ALPHA_CONTEXT)
        self.assertEqual(
            selected["implementationSha256"], implementation_digest()
        )


if __name__ == "__main__":
    unittest.main()
