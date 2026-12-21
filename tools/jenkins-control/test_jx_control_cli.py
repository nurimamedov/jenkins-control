import builtins
import contextlib
import curses
import getpass
import http.client
import importlib
import io
import json
import os
import pathlib
import pydoc
import socket
import subprocess
import sys
import tempfile
import time
import termios
import time
import tty
import unittest
import urllib.request
import webbrowser
from unittest import mock

from jx_control import capabilities, cli, doctor, process as process_capture
from jx_control.errors import ControlError, local_error


ROOT = pathlib.Path(__file__).resolve().parents[2]
CONTEXT = {
    "repoRemote": "https://gitlab.example.com/products/alpha/alpha_ci.git",
    "workspacePath": "/work/alpha_beta_core/ci/_real/alpha_ci",
    "jenkinsOrigin": None,
    "job": None,
    "sourceSha": "a" * 40,
}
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
GIT_ENV = {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
    "LANG": "C",
    "LC_ALL": "C",
}
POISONED_ENV = {
    "JX_REPO_REMOTE":
        "https://gitlab.example.com/products/alpha/alpha_ci.git",
    "JENKINS_URL": "https://jenkins.example.com",
    "JX_JOB": "ALPHA/secret-job",
    "JX_SOURCE_SHA": "f" * 40,
    "GIT_DIR": "/tmp/ambient-secret.git",
    "GIT_WORK_TREE": "/tmp/ambient-secret-tree",
    "GIT_CONFIG_COUNT": "1",
    "GIT_CONFIG_KEY_0": "credential.helper",
    "GIT_CONFIG_VALUE_0": "ambient-secret-helper",
    "GIT_ASKPASS": "/tmp/ambient-secret-askpass",
    "SSH_ASKPASS": "/tmp/ambient-secret-ssh-askpass",
}


class NoCommunicateProcess(object):
    def __init__(self, process):
        self._process = process
        self.stdout = process.stdout
        self.stderr = process.stderr
        self.kill_calls = 0
        self.wait_calls = 0

    @property
    def returncode(self):
        return self._process.returncode

    def communicate(self, *unused_args, **unused_kwargs):
        raise AssertionError("unbounded communicate")

    def poll(self):
        return self._process.poll()

    def wait(self, *args, **kwargs):
        self.wait_calls += 1
        return self._process.wait(*args, **kwargs)

    def kill(self):
        self.kill_calls += 1
        return self._process.kill()


@contextlib.contextmanager
def local_only_tripwires():
    violations = []
    real_import = builtins.__import__
    real_import_module = importlib.import_module
    real_popen = subprocess.Popen
    real_sleep = time.sleep
    wait_code = real_popen._wait.__code__
    git_prefix = (
        "/usr/bin/git", "-c", "core.fsmonitor=false", "-c",
        "core.untrackedCache=false", "-c", "core.hooksPath=/dev/null",
    )
    allowed_git = {
        git_prefix + ("rev-parse", "--show-toplevel"),
        git_prefix + ("rev-parse", "--verify", "HEAD^{commit}"),
        git_prefix + (
            "status", "--porcelain=v1", "--untracked-files=all", "--",
            "tools/jenkins-control/jx_control/profiles/__init__.py",
            "tools/jenkins-control/jx_control/profiles/base.py",
            "tools/jenkins-control/jx_control/profiles/alpha_beta.py",
        ),
    }
    remote_git = git_prefix + ("config", "--get", "remote.origin.url")

    def blocked(name):
        def fail(*unused_args, **unused_kwargs):
            violations.append(name)
            raise AssertionError(name)
        return fail

    def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
        forbidden = (
            name in (
                "http.client", "urllib.request", "requests", "urllib3",
                "webbrowser", "curses", "tty", "termios", "readline",
            ) or
            (name == "http" and "client" in fromlist) or
            (name == "urllib" and "request" in fromlist)
        )
        if forbidden:
            return blocked("import:" + name)()
        return real_import(name, globals, locals, fromlist, level)

    def guarded_import_module(name, package=None):
        if name in (
                "http.client", "urllib.request", "requests", "urllib3",
                "webbrowser", "curses", "tty", "termios", "readline"):
            return blocked("import_module:" + name)()
        return real_import_module(name, package)

    def guarded_popen(argv, *args, **kwargs):
        command = tuple(argv) if type(argv) in (list, tuple) else ()
        cwd = str(ROOT) if command in allowed_git else (
            str(ROOT / "tools" / "jenkins-control")
            if command == remote_git else None
        )
        allowed = not args and cwd is not None and kwargs == {
            "cwd": cwd,
            "env": dict(GIT_ENV),
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "close_fds": True,
        }
        if not allowed:
            return blocked("subprocess:" + repr(argv))()
        return real_popen(argv, *args, **kwargs)

    def guarded_sleep(delay):
        # POSIX Popen.wait(timeout) polls briefly after its pipes reach EOF.
        if sys._getframe(1).f_code is wait_code:
            return real_sleep(delay)
        return blocked('follow')()

    patches = (
        mock.patch("builtins.input", side_effect=blocked("input")),
        mock.patch("getpass.getpass", side_effect=blocked("getpass")),
        mock.patch("socket.socket", side_effect=blocked("socket.socket")),
        mock.patch("socket.socketpair", side_effect=blocked("socket.socketpair")),
        mock.patch("socket.create_connection", side_effect=blocked("socket.connect")),
        mock.patch("urllib.request.urlopen", side_effect=blocked("urlopen")),
        mock.patch(
            "urllib.request.OpenerDirector.open",
            side_effect=blocked("opener.open"),
        ),
        mock.patch(
            "http.client.HTTPConnection.connect",
            side_effect=blocked("http.connect"),
        ),
        mock.patch(
            "http.client.HTTPConnection.request",
            side_effect=blocked("http.request"),
        ),
        mock.patch("webbrowser.open", side_effect=blocked("browser")),
        mock.patch("webbrowser.open_new", side_effect=blocked("browser.new")),
        mock.patch(
            "webbrowser.open_new_tab", side_effect=blocked("browser.tab")
        ),
        mock.patch("pydoc.pager", side_effect=blocked("pager")),
        mock.patch("curses.initscr", side_effect=blocked("curses")),
        mock.patch("tty.setraw", side_effect=blocked("tty.raw")),
        mock.patch("tty.setcbreak", side_effect=blocked("tty.cbreak")),
        mock.patch("termios.tcgetattr", side_effect=blocked("termios.get")),
        mock.patch("termios.tcsetattr", side_effect=blocked("termios.set")),
        mock.patch("os.isatty", side_effect=blocked("isatty")),
        mock.patch("os.system", side_effect=blocked("os.system")),
        mock.patch("time.sleep", guarded_sleep),
        mock.patch("subprocess.Popen", side_effect=guarded_popen),
        mock.patch("importlib.import_module", side_effect=guarded_import_module),
        mock.patch("builtins.__import__", side_effect=guarded_import),
    )
    with contextlib.ExitStack() as stack:
        for patch in patches:
            stack.enter_context(patch)
        yield violations


class CliTest(unittest.TestCase):
    def test_local_only_guard_allows_bounded_process_wait_but_rejects_follow(self):
        with subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(0.2)'],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            with local_only_tripwires() as violations:
                self.assertEqual(process.wait(timeout=2), 0)
                with self.assertRaises(AssertionError):
                    time.sleep(0.001)
        self.assertEqual(violations, ['follow'])

    def invoke(self, argv, state_dir=None, context=CONTEXT,
               cwd=pathlib.Path("/work"), environ=None):
        stdout = io.StringIO()
        stderr = io.StringIO()
        values = {} if environ is None else dict(environ)
        if state_dir is not None:
            values["JX_STATE_DIR"] = str(state_dir)
        code = cli.main(
            argv=argv, environ=values, cwd=cwd,
            stdout=stdout, stderr=stderr, context=context,
        )
        return code, stdout.getvalue(), stderr.getvalue()

    def test_capabilities_exactly_describe_observation_slice(self):
        code, stdout, stderr = self.invoke(
            ["--protocol", "1", "--json", "capabilities"]
        )
        value = json.loads(stdout)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertEqual(value["protocolVersion"], "1.0")
        self.assertEqual(value["profile"]["name"], "alpha-beta")
        self.assertEqual(value["data"]["stage"], 5)
        self.assertEqual(value["data"]["backends"], [{"name": "jkit", "supportedVersions": ["0.6.0-ext.2", "0.6.0-ext.3", "0.6.0-ext.4", "0.10.1-ext.1", "0.10.1-ext.2", "0.10.1-ext.3", "0.10.1-ext.4", "0.10.1-ext.5"]}])
        self.assertEqual(value["data"]["features"], FEATURES)
        self.assertEqual(set(value["data"]["features"]), set(FEATURES))
        for items in value["data"]["features"].values():
            for item in items:
                self.assertEqual(set(item), {"name", "state"})
        self.assertNotIn("commands", value["data"])
        self.assertEqual(value["data"]["disabled"], {"jenkinsReads": False, "jenkinsBuilds": False, "jenkinsMutations": False, "shellRouting": False})

    def test_yes_requests_async_but_commands_execute_immediately(self):
        code, stdout, stderr = self.invoke(["--yes", "capabilities"])
        value = json.loads(stdout)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertEqual(value["data"]["machineDefaults"], {
            "nonInteractive": True,
            "output": "json",
            "async": True,
            "wait": False,
        })
        self.assertEqual(value["data"]["execution"], {
            "requested": "async", "actual": "immediate",
        })
        self.assertFalse(value["data"]["flags"]["yes"]["bypassesPolicy"])
        self.assertNotIn("\u001b[", stdout)

    def test_wait_overrides_yes_requested_async_policy(self):
        code, stdout, stderr = self.invoke(
            ["--yes", "--wait", "capabilities"]
        )
        value = json.loads(stdout)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertFalse(value["data"]["machineDefaults"]["async"])
        self.assertTrue(value["data"]["machineDefaults"]["wait"])
        self.assertEqual(value["data"]["execution"], {
            "requested": "wait", "actual": "immediate",
        })

    def test_machine_parser_failures_emit_one_sanitized_envelope(self):
        cases = []
        for flag in ("--json", "--jsonl", "-y", "--yes"):
            cases.extend((
                ([flag], "invalid_request"),
                ([flag, "unknown-secret-command"], "invalid_request"),
                ([flag, "--help"], "invalid_request"),
            ))
        cases.extend((
            (["--yes", "--protocol", "not-secret-value", "doctor"],
             "invalid_protocol"),
            (["--yes", "--profile", "secret-profile", "doctor"],
             "profile_not_found"),
        ))
        for argv, error_code in cases:
            with self.subTest(argv=argv):
                code, stdout, stderr = self.invoke(argv)
                value = json.loads(stdout)
                self.assertEqual(code, 2)
                self.assertEqual(stderr, "")
                self.assertEqual(len(stdout.splitlines()), 1)
                self.assertEqual(value["error"]["code"], error_code)
                self.assertIsNone(value["profile"])
                self.assertNotIn("secret", stdout)
                self.assertNotIn("usage:", stdout.lower())

    def test_machine_parser_system_exit_is_contained(self):
        for flag in ("--json", "--jsonl", "-y", "--yes"):
            parser = mock.Mock()
            parser.parse_args.side_effect = SystemExit(2)
            with self.subTest(flag=flag), mock.patch.object(
                    cli, "build_parser", return_value=parser):
                code, stdout, stderr = self.invoke([flag, "doctor"])
            value = json.loads(stdout)
            self.assertEqual(code, 2)
            self.assertEqual(stderr, "")
            self.assertEqual(len(stdout.splitlines()), 1)
            self.assertEqual(value["error"]["code"], "invalid_request")
            self.assertIsNone(value["profile"])
            self.assertNotIn("usage:", stdout.lower())

    def test_human_help_remains_prose_and_side_effect_free(self):
        code, stdout, stderr = self.invoke(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("usage:", stdout.lower())
        self.assertEqual(stderr, "")

    def test_nested_help_describes_selected_command_without_side_effects(self):
        for args, expected in ((["tests", "--help"], "--new-failures"),
                               (["config", "plan", "--help"], "--from-xml"),
                               (["op", "--help"], "--approve")):
            with mock.patch.object(cli, "resolve_profile", side_effect=AssertionError("profile lookup")):
                code, stdout, stderr = self.invoke(args)
            self.assertEqual(code, 0, stderr)
            self.assertIn(expected, stdout)
            self.assertNotIn("--protocol", stdout)

    def test_help_does_not_echo_argument_values(self):
        code, stdout, stderr = self.invoke(["config", "plan", "parameter-default", "private-job", "--help"])
        self.assertEqual(code, 0, stderr)
        self.assertNotIn("private-job", stdout)
        code, stdout, stderr = self.invoke(["unknown-private-command", "--help"])
        self.assertEqual(code, 2)
        self.assertNotIn("unknown-private-command", stdout + stderr)

    def test_explicit_text_capabilities_and_noninteractive_conflict(self):
        code, stdout, stderr = self.invoke(["--text", "capabilities"])
        self.assertEqual(code, 0, stderr)
        self.assertIn("status", stdout)
        self.assertFalse(stdout.lstrip().startswith("{"))
        for flags in (["--text", "--json"], ["--text", "--jsonl"], ["--text", "--yes"]):
            code, stdout, stderr = self.invoke(flags + ["capabilities"])
            self.assertEqual(code, 2)

    def test_default_context_uses_only_fixed_local_git_remote(self):
        cwd = ROOT / "tools" / "jenkins-control"
        with local_only_tripwires() as violations:
            code, stdout, stderr = self.invoke(
                ["--yes", "--profile", "alpha-beta", "capabilities"],
                context=None, cwd=cwd,
            )
        value = json.loads(stdout)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertEqual(value["profile"]["name"], "alpha-beta")
        self.assertEqual(value["profile"]["reasons"], ["repoRemote"])
        self.assertEqual(violations, [])

    def test_ambient_target_signals_cannot_select_from_unrelated_cwd(self):
        with tempfile.TemporaryDirectory() as directory:
            code, stdout, stderr = self.invoke(
                ["--yes", "--profile", "alpha-beta", "capabilities"],
                context=None, cwd=pathlib.Path(directory),
                environ=POISONED_ENV,
            )
        value = json.loads(stdout)
        self.assertEqual(code, 2)
        self.assertEqual(stderr, "")
        self.assertEqual(value["error"]["code"], "profile_incompatible")
        self.assertIsNone(value["profile"])
        self.assertNotIn("ambient-secret", stdout)

    def test_fixed_git_context_ignores_all_ambient_git_controls(self):
        environ = dict(POISONED_ENV)
        environ["JX_REPO_REMOTE"] = "https://ambient-secret.invalid/repo.git"
        cwd = ROOT / "tools" / "jenkins-control"
        with local_only_tripwires() as violations:
            code, stdout, stderr = self.invoke(
                ["--yes", "--profile", "alpha-beta", "capabilities"],
                context=None, cwd=cwd, environ=environ,
            )
        value = json.loads(stdout)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertEqual(value["profile"]["reasons"], ["repoRemote"])
        self.assertNotEqual(value["profile"]["sourceSha"], "f" * 40)
        self.assertNotIn("ambient-secret", stdout)
        self.assertEqual(violations, [])

    def test_git_remote_capture_is_bounded_and_reaps_overflow(self):
        real_popen = subprocess.Popen
        processes = []

        def overflowing_process(*unused_args, **unused_kwargs):
            process = real_popen(
                [sys.executable, "-c", (
                    "import os,time;"
                    "os.write(1,b'A'*40000);os.write(2,b'B'*40000);"
                    "time.sleep(30)"
                )],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, close_fds=True,
            )
            wrapped = NoCommunicateProcess(process)
            processes.append(wrapped)
            return wrapped

        try:
            started = time.monotonic()
            with tempfile.TemporaryDirectory() as directory, mock.patch.object(
                    cli.subprocess, "Popen", side_effect=overflowing_process):
                code, stdout, stderr = self.invoke(
                    ["--yes", "--profile", "alpha-beta", "capabilities"],
                    context=None, cwd=pathlib.Path(directory),
                )
            elapsed = time.monotonic() - started
            reaped = bool(processes) and all(
                process.poll() is not None for process in processes
            )
            pipes_closed = bool(processes) and all(
                process.stdout.closed and process.stderr.closed
                for process in processes
            )
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdout.close()
                process.stderr.close()
        value = json.loads(stdout)
        self.assertEqual(code, 2)
        self.assertEqual(stderr, "")
        self.assertEqual(value["error"]["code"], "profile_incompatible")
        self.assertIsNone(value["profile"])
        self.assertTrue(reaped)
        self.assertTrue(pipes_closed)
        self.assertLess(elapsed, 2)
        self.assertNotIn("unbounded communicate", stdout)

    def test_git_remote_reaps_child_when_selector_init_fails(self):
        real_popen = subprocess.Popen
        processes = []

        def sleeping_process(*unused_args, **unused_kwargs):
            process = real_popen(
                [sys.executable, "-c", "import time;time.sleep(30)"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, close_fds=True,
            )
            wrapped = NoCommunicateProcess(process)
            processes.append(wrapped)
            return wrapped

        try:
            with tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(
                        cli.subprocess, "Popen", side_effect=sleeping_process
                    ), mock.patch.object(
                        process_capture.selectors, "DefaultSelector",
                        side_effect=OSError("raw selector secret"),
                    ):
                code, stdout, stderr = self.invoke(
                    ["--yes", "--profile", "alpha-beta", "capabilities"],
                    context=None, cwd=pathlib.Path(directory),
                )
            reaped = bool(processes) and all(
                process.poll() is not None for process in processes
            )
            pipes_closed = bool(processes) and all(
                process.stdout.closed and process.stderr.closed
                for process in processes
            )
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdout.close()
                process.stderr.close()
        value = json.loads(stdout)
        self.assertEqual(code, 2)
        self.assertEqual(stderr, "")
        self.assertEqual(value["error"]["code"], "profile_incompatible")
        self.assertIsNone(value["profile"])
        self.assertTrue(reaped)
        self.assertTrue(pipes_closed)
        self.assertNotIn("raw selector secret", stdout)
        self.assertNotIn("unbounded communicate", stdout)

    def test_git_remote_closes_pipes_when_selector_close_fails(self):
        real_popen = subprocess.Popen
        real_selector = process_capture.selectors.DefaultSelector
        processes = []

        class CloseFailSelector(object):
            def __init__(self):
                self._selector = real_selector()

            def __getattr__(self, name):
                return getattr(self._selector, name)

            def close(self):
                self._selector.close()
                raise OSError("raw selector close secret")

        def remote_process(*unused_args, **unused_kwargs):
            process = real_popen(
                [sys.executable, "-c", (
                    "import os;os.write(1,b'https://gitlab.example.com/"
                    "products/alpha/alpha_ci.git\\n')"
                )],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, close_fds=True,
            )
            wrapped = NoCommunicateProcess(process)
            processes.append(wrapped)
            return wrapped

        try:
            with tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(
                        cli.subprocess, "Popen", side_effect=remote_process
                    ), mock.patch.object(
                        process_capture.selectors, "DefaultSelector", CloseFailSelector
                    ):
                code, stdout, stderr = self.invoke(
                    ["--yes", "--profile", "alpha-beta", "capabilities"],
                    context=None, cwd=pathlib.Path(directory),
                )
            reaped = bool(processes) and all(
                process.poll() is not None for process in processes
            )
            pipes_closed = bool(processes) and all(
                process.stdout.closed and process.stderr.closed
                for process in processes
            )
        finally:
            for process in processes:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdout.close()
                process.stderr.close()
        value = json.loads(stdout)
        self.assertEqual(code, 2)
        self.assertEqual(stderr, "")
        self.assertEqual(len(stdout.splitlines()), 1)
        self.assertEqual(value["error"]["code"], "profile_incompatible")
        self.assertIsNone(value["profile"])
        self.assertTrue(reaped)
        self.assertTrue(pipes_closed)
        self.assertNotIn("raw selector close secret", stdout)
        self.assertNotIn("unbounded communicate", stdout)

    def test_git_remote_timeout_is_bounded_and_reaps_child(self):
        real_popen = subprocess.Popen
        processes = []

        def sleeping_process(*unused_args, **unused_kwargs):
            process = real_popen(
                [sys.executable, "-c", (
                    "import os,time;"
                    "os.write(2,b'raw timeout secret');time.sleep(30)"
                )],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, close_fds=True,
            )
            wrapped = NoCommunicateProcess(process)
            processes.append(wrapped)
            return wrapped

        try:
            started = time.monotonic()
            with tempfile.TemporaryDirectory() as directory, \
                    mock.patch.object(
                        cli.subprocess, "Popen", side_effect=sleeping_process
                    ), mock.patch.object(
                        cli, "_GIT_TIMEOUT_SECONDS", 0.02
                    ):
                code, stdout, stderr = self.invoke(
                    ["--yes", "--profile", "alpha-beta", "capabilities"],
                    context=None, cwd=pathlib.Path(directory),
                )
            elapsed = time.monotonic() - started
            self.assertEqual(len(processes), 1)
            process = processes[0]
            self.assertEqual(process.kill_calls, 1)
            self.assertEqual(process.wait_calls, 1)
            reaped = process.returncode is not None
            pipes_closed = bool(processes) and all(
                process.stdout.closed and process.stderr.closed
                for process in processes
            )
        finally:
            for process in processes:
                if process.returncode is None:
                    try:
                        process.kill()
                    except OSError:
                        pass
                    process.wait()
                process.stdout.close()
                process.stderr.close()
        value = json.loads(stdout)
        self.assertEqual(code, 2)
        self.assertEqual(stderr, "")
        self.assertEqual(len(stdout.splitlines()), 1)
        self.assertEqual(value["error"]["code"], "profile_incompatible")
        self.assertIsNone(value["profile"])
        self.assertTrue(reaped)
        self.assertTrue(pipes_closed)
        self.assertLess(elapsed, 1)
        self.assertNotIn("raw timeout secret", stdout)
        self.assertNotIn("unbounded communicate", stdout)

    def test_selected_profile_sanitizer_covers_success_output(self):
        secret = "selected-profile-secret"
        original = capabilities.capability_data

        def sensitive_data(profile, options):
            data = original(profile, options)
            data["jenkinsApiToken"] = secret
            return data

        with mock.patch.object(cli, "capability_data", sensitive_data):
            code, stdout, stderr = self.invoke(["--yes", "capabilities"])
        value = json.loads(stdout)
        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        self.assertNotIn(secret, stdout)
        self.assertEqual(value["data"]["jenkinsApiToken"], "[REDACTED]")

    def test_doctor_success_creates_only_secure_local_state(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = pathlib.Path(directory)
            code, stdout, stderr = self.invoke(
                ["--yes", "--profile", "alpha-beta", "doctor"], state_dir,
            )
            value = json.loads(stdout)
            self.assertEqual(code, 0)
            self.assertEqual(stderr, "")
            self.assertEqual(value["status"], "succeeded")
            self.assertEqual(value["data"]["summary"]["failed"], 0)
            self.assertEqual(value["data"]["remoteAccess"], "not_run")
            checks = {item["name"]: item for item in value["data"]["checks"]}
            self.assertEqual(checks["remoteAccess"]["status"], "not_run")
            for name in ("python", "profile", "schemas", "journal"):
                self.assertEqual(checks[name]["status"], "pass")
            database = state_dir / "journal.sqlite3"
            self.assertTrue(database.is_file())
            self.assertEqual(database.stat().st_mode & 0o777, 0o600)

    def test_doctor_expected_check_failure_keeps_check_data(self):
        with tempfile.TemporaryDirectory() as directory:
            state_dir = pathlib.Path(directory)
            state_dir.chmod(0o755)
            code, stdout, stderr = self.invoke(
                ["--yes", "--profile", "alpha-beta", "doctor"], state_dir,
            )
            value = json.loads(stdout)
            self.assertEqual(code, 5)
            self.assertEqual(stderr, "")
            self.assertEqual(value["status"], "failed")
            self.assertEqual(value["error"]["code"], "doctor_failed")
            self.assertFalse(value["error"]["retryable"])
            self.assertEqual(value["error"]["details"], {
                "failedChecks": ["journal"],
            })
            self.assertEqual(value["data"]["summary"]["failed"], 1)
            checks = {item["name"]: item for item in value["data"]["checks"]}
            self.assertEqual(checks["journal"], {
                "name": "journal", "status": "fail",
                "details": {"required": True, "code": "unsafe_permissions"},
            })
            self.assertEqual(checks["remoteAccess"]["status"], "not_run")
            self.assertIsNotNone(value["profile"])
            self.assertNotIn(directory, stdout)

    def test_doctor_schema_failure_is_stable_redacted_and_non_terminal(self):
        raw = "raw schema /secret/path and https://user:pass@example.test/x"
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                    doctor.pathlib.Path, "read_text", side_effect=OSError(raw)):
                code, stdout, stderr = self.invoke(
                    ["--yes", "doctor"], pathlib.Path(directory),
                )
        value = json.loads(stdout)
        self.assertEqual(code, 5)
        self.assertEqual(stderr, "")
        self.assertEqual(value["error"]["code"], "doctor_failed")
        checks = {item["name"]: item for item in value["data"]["checks"]}
        self.assertEqual(checks["schemas"]["status"], "fail")
        self.assertEqual(checks["schemas"]["details"]["code"],
                         "schema_unavailable")
        self.assertEqual(checks["journal"]["status"], "pass")
        self.assertNotIn("secret", stdout)
        self.assertNotIn("user:pass", stdout)

    def test_doctor_unexpected_programmer_failure_is_internal_error(self):
        raw = "raw programmer secret"
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                    doctor.json, "loads", side_effect=RuntimeError(raw)):
                code, stdout, stderr = self.invoke(
                    ["--yes", "doctor"], pathlib.Path(directory),
                )
        value = json.loads(stdout)
        self.assertEqual(code, 8)
        self.assertEqual(stderr, "")
        self.assertEqual(value["error"]["code"], "internal_error")
        self.assertIsNotNone(value["profile"])
        self.assertNotIn(raw, stdout)

    def test_doctor_type_error_is_not_misreported_as_environment_failure(self):
        raw = "programmer signature secret"
        with mock.patch.object(
                doctor.Journal, "open", side_effect=TypeError(raw)):
            code, stdout, stderr = self.invoke(["--yes", "doctor"])
        value = json.loads(stdout)
        self.assertEqual(code, 8)
        self.assertEqual(stderr, "")
        self.assertEqual(value["error"]["code"], "internal_error")
        self.assertIsNotNone(value["profile"])
        self.assertNotIn(raw, stdout)

    def test_doctor_rejects_invalid_profile_before_journal_open(self):
        options = {
            "nonInteractive": True, "output": "json",
            "async": True, "wait": False,
        }
        with mock.patch.object(
                doctor.Journal, "open",
                side_effect=AssertionError("journal opened")):
            data = doctor.run_checks({}, options, {})
        checks = {item["name"]: item for item in data["checks"]}
        self.assertEqual(checks["profile"]["status"], "fail")
        self.assertEqual(checks["journal"], {
            "name": "journal", "status": "fail",
            "details": {"required": True, "code": "profile_invalid"},
        })

    def test_doctor_does_not_mask_programmer_journal_failures(self):
        cases = (
            ValueError("raw value secret"),
            KeyError("raw key secret"),
            ControlError(
                "unexpected_journal_error", "raw control secret", 5
            ),
            local_error("forbidden_payload"),
        )
        for failure in cases:
            with self.subTest(failure=type(failure).__name__), \
                    mock.patch.object(
                        doctor.Journal, "open", side_effect=failure
                    ):
                code, stdout, stderr = self.invoke(["--yes", "doctor"])
            value = json.loads(stdout)
            self.assertEqual(code, 8)
            self.assertEqual(stderr, "")
            self.assertEqual(value["error"]["code"], "internal_error")
            self.assertIsNotNone(value["profile"])
            self.assertNotIn("secret", stdout)

    def test_both_commands_trigger_no_prompt_network_jenkins_or_ui(self):
        with tempfile.TemporaryDirectory() as directory:
            with local_only_tripwires() as violations:
                capability_result = self.invoke(["--yes", "capabilities"])
                doctor_result = self.invoke(
                    ["--yes", "doctor"], pathlib.Path(directory),
                )
        self.assertEqual(capability_result[0], 0)
        self.assertEqual(doctor_result[0], 0)
        self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
