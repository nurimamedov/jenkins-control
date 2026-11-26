#!/usr/bin/env python3
"""Offline characterization of the pinned legacy ``ci/tools/jx`` wrapper."""
import hashlib
import json
import os
import pathlib
import re
import selectors
import subprocess
import sys
import tempfile
import time


LEGACY_JX_V1_IDENTITY = {
    "sha256": "dea6431f83fd29d041137ee51c846e634d5d73e9b166b9d462227cf5c378a32f",
    "byteSize": 28069,
}
MAX_CAPTURE_BYTES = 65536
SUBPROCESS_TIMEOUT_SECONDS = 5
_after_measurement_hook = None
_before_execution_hook = None

VALIDATION = [
    (["build"], "jx: build requires <job-or-url> [PARAM=VALUE...]"),
    (["abort"], "jx: abort requires <job-or-url> [build] [--wait]"),
    (["alpha-lib-test"], "jx: alpha-lib-test requires <branch>"),
    (["beta-lib-test"], "jx: beta-lib-test requires <branch>"),
    (["log"], "jx: log requires <job-or-url> [build]"),
    (["diagnose"], "jx: diagnose requires <job-or-url> [build]"),
    (["open"], "jx: open requires <job-or-url> [build]"),
    (["get-job"], "jx: get-job requires <job>"),
    (["plan-timer-trigger-removal"],
     "jx: plan-timer-trigger-removal requires JOB EXPECTED_SPEC SAVED_XML PLAN"),
    (["apply-timer-trigger-removal"],
     "jx: apply-timer-trigger-removal requires JOB PLAN PLAN_SHA256"),
    (["restore-timer-trigger-removal"],
     "jx: restore-timer-trigger-removal requires JOB PLAN PLAN_SHA256 SAVED_XML"),
    (["plan-bootstrap-sha-parameter"],
     "jx: plan-bootstrap-sha-parameter requires JOB PARAMETER SOURCE_SHA PLAN"),
    (["apply-bootstrap-sha-parameter"],
     "jx: apply-bootstrap-sha-parameter requires JOB PLAN PLAN_SHA256"),
    (["restore-bootstrap-sha-parameter"],
     "jx: restore-bootstrap-sha-parameter requires JOB PLAN PLAN_SHA256 SAVED_XML"),
    (["plan-parameter-default"],
     "jx: plan-parameter-default requires JOB PARAMETER SAVED_XML PLAN"),
    (["apply-parameter-default"],
     "jx: apply-parameter-default requires JOB PLAN PLAN_SHA256"),
    (["restore-parameter-default"],
     "jx: restore-parameter-default requires JOB PLAN PLAN_SHA256 SAVED_XML"),
    (["plan-pipeline-scm-adoption"],
     "jx: plan-pipeline-scm-adoption requires JOB SAVED_XML PLAN"),
    (["apply-pipeline-scm-adoption"],
     "jx: apply-pipeline-scm-adoption requires JOB PLAN PLAN_SHA256"),
    (["restore-pipeline-scm-adoption"],
     "jx: restore-pipeline-scm-adoption requires JOB PLAN PLAN_SHA256 SAVED_XML"),
]


def identity(source):
    return {"sha256": hashlib.sha256(source).hexdigest(), "byteSize": len(source)}


def trusted_identity(expected):
    if not isinstance(expected, dict) or set(expected) != set(LEGACY_JX_V1_IDENTITY):
        raise ValueError("malformed expected legacy wrapper identity")
    if (not isinstance(expected["sha256"], str) or
            not re.match(r"^[0-9a-f]{64}$", expected["sha256"]) or
            isinstance(expected["byteSize"], bool) or
            not isinstance(expected["byteSize"], int)):
        raise ValueError("malformed expected legacy wrapper identity")
    if expected != LEGACY_JX_V1_IDENTITY:
        raise ValueError("untrusted expected legacy wrapper identity")


def reap(process):
    if process.poll() is None:
        process.kill()
    try:
        process.wait(timeout=1)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def run(wrapper, argv, environ):
    process = subprocess.Popen(
        [str(wrapper)] + argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environ,
    )
    selector = None
    try:
        selector = selectors.DefaultSelector()
        chunks = {"stdout": [], "stderr": []}
        captured = 0
        deadline = time.monotonic() + SUBPROCESS_TIMEOUT_SECONDS
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                reap(process)
                raise RuntimeError("legacy subprocess timeout")
            events = selector.select(remaining)
            if not events:
                continue
            for key, unused in events:
                chunk = os.read(key.fileobj.fileno(), 8192)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                captured += len(chunk)
                if captured > MAX_CAPTURE_BYTES:
                    reap(process)
                    raise RuntimeError("legacy subprocess output overflow")
                chunks[key.data].append(chunk)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            reap(process)
            raise RuntimeError("legacy subprocess timeout")
        process.wait(timeout=remaining)
    except BaseException:
        reap(process)
        raise
    finally:
        try:
            if selector is not None:
                selector.close()
        finally:
            try:
                process.stdout.close()
            finally:
                process.stderr.close()
    return {
        "argv": argv,
        "exitCode": process.returncode,
        "stdout": b"".join(chunks["stdout"]).decode("utf-8", "replace"),
        "stderr": b"".join(chunks["stderr"]).decode("utf-8", "replace"),
    }


def write_executable(path, source):
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(source)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        if path.exists():
            path.unlink()
        raise
    path.chmod(0o700)


def local_tool(bin_dir, name, executable):
    target = bin_dir / name
    os.symlink(executable, str(target))


def executable_path(name):
    for directory in ("/usr/bin", "/bin"):
        candidate = pathlib.Path(directory) / name
        if candidate.is_file() and os.access(str(candidate), os.X_OK):
            return str(candidate)
    raise RuntimeError("trusted utility unavailable: " + name)


def closed_environment(root):
    bin_dir = root / "bin"
    bin_dir.mkdir(mode=0o700)
    for name in ("bash", "cat", "chmod", "dirname", "mkdir", "mktemp", "rm", "sed"):
        local_tool(bin_dir, name, executable_path(name))
    local_tool(bin_dir, "python3", sys.executable)
    backend = "#!/bin/sh\nprintf '%s\\n' \"$@\"\n"
    for name in ("jkit", "java"):
        executable = bin_dir / name
        executable.write_text(backend, encoding="utf-8")
        executable.chmod(0o700)
    fail = "#!/bin/sh\nprintf '%s\\n' 'blocked by legacy contract capture' >&2\nexit 127\n"
    for name in ("curl", "git", "nc", "ncat", "open", "osascript", "scp", "sh", "ssh",
                 "telnet", "wget", "xdg-open", "zsh"):
        executable = bin_dir / name
        executable.write_text(fail, encoding="utf-8")
        executable.chmod(0o700)
    temp_files = root / "tmp"
    temp_files.mkdir(mode=0o700)
    home = root / "home"
    home.mkdir(mode=0o700)
    return {
        "HOME": str(home),
        "LC_ALL": "C",
        "PATH": str(bin_dir),
        "TMPDIR": str(temp_files),
    }


def backend_argv(result, jar_path):
    normalized = []
    for value in result["stdout"].splitlines():
        if value == str(jar_path):
            normalized.append("CLI_JAR")
        elif value.startswith("@/"):
            normalized.append("@AUTH_FILE")
        else:
            normalized.append(value)
    return normalized


def checked_run(wrapper, measured_identity, argv, environ):
    copied_identity = identity(wrapper.read_bytes())
    if copied_identity != measured_identity:
        raise RuntimeError("private legacy wrapper copy identity mismatch")
    return run(wrapper, argv, environ)


def capture(wrapper_path, expected_identity):
    trusted_identity(expected_identity)
    wrapper = pathlib.Path(wrapper_path)
    source = wrapper.read_bytes()
    measured_identity = identity(source)
    if measured_identity != expected_identity:
        raise ValueError("legacy wrapper identity mismatch")
    if _after_measurement_hook is not None:
        _after_measurement_hook(wrapper)
    source_text = source.decode("utf-8")
    with tempfile.TemporaryDirectory() as directory:
        root = pathlib.Path(directory)
        copied = root / "ci" / "tools" / "jx"
        copied.parent.mkdir(parents=True, mode=0o700)
        write_executable(copied, source)
        environ = closed_environment(root)
        jar_path = root / "jenkins-cli.jar"
        jar_path.write_bytes(b"fixture")
        if _before_execution_hook is not None:
            _before_execution_hook(copied)
        source_sha = "a" * 40
        job_url = "https://jenkins.example.com/job/ALPHA/job/ci-ops/job/lib_test/42/"
        probes = []
        for name, argv, overrides in (
                ("default-jkit-auth", ["auth-check"], {}),
                ("jkit-build-url", ["build", job_url, "SOURCE_SHA=" + source_sha], {}),
                ("jkit-abort-url", ["abort", job_url, "--wait"], {}),
                ("explicit-cli-build", ["build", "ALPHA/ci-ops/lib_test",
                                        "SOURCE_SHA=" + source_sha], {
                                            "JX_ENGINE": "cli",
                                            "JENKINS_USER_ID": "fixture-user",
                                            "JENKINS_API_TOKEN": "fixture-token",
                                            "JENKINS_CLI_JAR": str(jar_path),
                                        })):
            values = dict(environ)
            values.update(overrides)
            result = checked_run(copied, measured_identity, argv, values)
            if result["exitCode"] != 0 or result["stderr"]:
                raise RuntimeError("legacy backend probe failed: " + name)
            probes.append({"name": name, "backendArgv": backend_argv(result, jar_path)})
        help_results = [checked_run(copied, measured_identity, argv, environ)
                        for argv in ([], ["-h"], ["--help"], ["help"])]
        help_text = help_results[0]["stdout"]
        if any(item["exitCode"] != 0 for item in help_results):
            raise RuntimeError("legacy help must succeed")
        if any(item["stdout"] != help_text for item in help_results):
            raise RuntimeError("legacy help entrypoints differ")
        validation = []
        for argv, expected in VALIDATION:
            result = checked_run(copied, measured_identity, argv, environ)
            if result["exitCode"] != 1 or expected not in result["stderr"]:
                raise RuntimeError("legacy validation changed: " + " ".join(argv))
            validation.append({"argv": argv, "exitCode": result["exitCode"],
                               "stderrContains": expected})
    commands = [match.group(1) for match in re.finditer(
        r"^  ([a-z][a-z0-9-]+)\)$", source_text, re.MULTILINE)]
    missing_help = [command for command in commands if command not in help_text]
    if missing_help:
        raise RuntimeError("legacy help omits: " + ", ".join(missing_help))
    required_dispatch = ("JX_ENGINE=", "JENKINS_CLI_FLAGS=",
                         'job_control.py" authorize-exact-build', "cli update-job",
                         "cli get-job")
    missing_dispatch = [marker for marker in required_dispatch if marker not in source_text]
    if missing_dispatch:
        raise RuntimeError("legacy dispatch guards changed: " + ", ".join(missing_dispatch))
    return {
        "schemaVersion": 1,
        "wrapper": {"path": "ci/tools/jx", "sha256": measured_identity["sha256"],
                    "byteSize": measured_identity["byteSize"],
                    "lineCount": len(source.splitlines())},
        "defaults": {"engine": "jkit", "jenkinsCliFlags": "-http",
                     "jenkinsUrl": "https://jenkins.example.com"},
        "commands": commands,
        "validation": validation,
        "probes": probes,
        "dispatchGuards": {"exactShaAuthorizer": "job_control.py authorize-exact-build",
                           "toolIdentityFlags": ["--tool-root", "--tool-sha"],
                           "mutationSequence": ["plan", "apply", "readback", "restore"]},
    }


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2:
        raise SystemExit("usage: capture_legacy_jx_contract.py WRAPPER OUTPUT_JSON")
    data = capture(pathlib.Path(argv[0]), LEGACY_JX_V1_IDENTITY)
    pathlib.Path(argv[1]).write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
