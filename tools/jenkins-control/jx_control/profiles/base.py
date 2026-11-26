import hashlib
import os
import re
import selectors
import stat
import struct
import subprocess
import time

from ..errors import ControlError, EXIT_USAGE
from . import registered_profiles as _registered_profiles


SOURCE_SHA = re.compile(r"^[0-9a-f]{40}\Z")
PROFILE_FILE_PATHS = (
    "tools/jenkins-control/jx_control/profiles/__init__.py",
    "tools/jenkins-control/jx_control/profiles/base.py",
    "tools/jenkins-control/jx_control/profiles/alpha_beta.py",
)
_GIT_ALLOWLIST = ("/usr/bin/git",)
_GIT_ENV = {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
    "LANG": "C",
    "LC_ALL": "C",
}
_GIT_OPTIONS = (
    "-c", "core.fsmonitor=false",
    "-c", "core.untrackedCache=false",
    "-c", "core.hooksPath=/dev/null",
)
_MAX_GIT_OUTPUT = 65536
_GIT_TIMEOUT_SECONDS = 5
_READ_SIZE = 16384
_REQUIRED_PROFILE_KEYS = (
    "name", "version", "repoRemotes", "workspaceRepositories",
    "jenkinsOrigins", "jobPrefixes", "redactionKeys",
)


def _error(code, message, details=None, next_actions=None):
    return ControlError(
        code, message, EXIT_USAGE, details=details,
        next_actions=next_actions,
    )


def _provenance_error():
    return _error(
        "profile_provenance_unavailable",
        "Trusted profile provenance is unavailable",
    )


def _repository_root():
    return os.path.realpath(os.path.join(os.path.dirname(__file__), "../../../.."))


def _trusted_git():
    for candidate in _GIT_ALLOWLIST:
        try:
            metadata = os.lstat(candidate)
        except OSError:
            continue
        if (stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0 and
                metadata.st_mode & 0o022 == 0 and
                os.access(candidate, os.X_OK)):
            return candidate
    raise _provenance_error()


def _terminate(process):
    try:
        if process.poll() is None:
            process.kill()
    except OSError:
        pass
    process.wait()


def _bounded_output(process, deadline=None):
    selector = None
    terminated = False
    try:
        buffers = [[], []]
        total = 0
        maximum = time.monotonic() + _GIT_TIMEOUT_SECONDS
        deadline = maximum if deadline is None else min(maximum, deadline)
        selector = selectors.DefaultSelector()
        for index, stream in enumerate((process.stdout, process.stderr)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, index)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate(process)
                terminated = True
                return None
            try:
                events = selector.select(remaining)
            except InterruptedError:
                continue
            if not events:
                _terminate(process)
                terminated = True
                return None
            for key, unused_mask in events:
                try:
                    chunk = os.read(
                        key.fd,
                        min(_READ_SIZE, _MAX_GIT_OUTPUT - total + 1),
                    )
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                total += len(chunk)
                if total > _MAX_GIT_OUTPUT:
                    _terminate(process)
                    terminated = True
                    return None
                buffers[key.data].append(chunk)
        try:
            return_code = process.wait(timeout=max(
                0, deadline - time.monotonic()
            ))
        except subprocess.TimeoutExpired:
            _terminate(process)
            terminated = True
            return None
        return return_code, b"".join(buffers[0]), b"".join(buffers[1])
    except BaseException:
        if not terminated:
            _terminate(process)
        raise
    finally:
        try:
            if selector is not None:
                selector.close()
        finally:
            for stream in (process.stdout, process.stderr):
                try:
                    stream.close()
                except OSError:
                    pass


def _run_command(argv, cwd, env, deadline=None):
    process = subprocess.Popen(
        list(argv), cwd=cwd, env=dict(env), stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
    )
    result = _bounded_output(process) if deadline is None else _bounded_output(process, deadline)
    if result is None:
        raise RuntimeError("bounded Git subprocess failed")
    return result


def _git_output(command_runner, git, root, arguments):
    argv = (git,) + _GIT_OPTIONS + tuple(arguments)
    try:
        result = command_runner(argv, root, dict(_GIT_ENV))
    except Exception:
        raise _provenance_error()
    if (type(result) is not tuple or len(result) != 3 or
            type(result[0]) is not int or type(result[0]) is bool or
            type(result[1]) is not bytes or type(result[2]) is not bytes or
            result[0] != 0 or result[2] or
            len(result[1]) > _MAX_GIT_OUTPUT or
            len(result[2]) > _MAX_GIT_OUTPUT):
        raise _provenance_error()
    return result[1]


def _implementation_digest(root):
    digest = hashlib.sha256()
    try:
        for relative in PROFILE_FILE_PATHS:
            path_bytes = relative.encode("utf-8")
            path = os.path.join(root, relative)
            descriptor = os.open(
                path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            )
            try:
                if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                    raise OSError("profile is not a regular file")
                chunks = []
                while True:
                    chunk = os.read(descriptor, 65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
            finally:
                os.close(descriptor)
            content = b"".join(chunks)
            digest.update(struct.pack(">I", len(path_bytes)))
            digest.update(path_bytes)
            digest.update(struct.pack(">Q", len(content)))
            digest.update(content)
    except (OSError, OverflowError, struct.error):
        raise _provenance_error()
    return digest.hexdigest()


def _resolve_provenance(command_runner):
    root = _repository_root()
    git = _trusted_git()
    shown_root = _git_output(
        command_runner, git, root, ("rev-parse", "--show-toplevel")
    )
    expected_root = (root + "\n").encode("utf-8")
    if shown_root != expected_root:
        raise _provenance_error()
    source = _git_output(
        command_runner, git, root,
        ("rev-parse", "--verify", "HEAD^{commit}"),
    )
    try:
        source_sha = source.decode("ascii").rstrip("\n")
    except UnicodeDecodeError:
        raise _provenance_error()
    if source != (source_sha + "\n").encode("ascii") or not SOURCE_SHA.match(
            source_sha):
        raise _provenance_error()
    status_output = _git_output(
        command_runner, git, root,
        ("status", "--porcelain=v1", "--untracked-files=all", "--") +
        PROFILE_FILE_PATHS,
    )
    return {
        "sourceSha": source_sha,
        "implementationSha256": _implementation_digest(root),
        "dirty": bool(status_output),
    }


def _validate_profile(profile):
    if type(profile) is not dict:
        raise ValueError("profile must be an object")
    missing = [key for key in _REQUIRED_PROFILE_KEYS if key not in profile]
    if missing:
        raise ValueError("profile omits keys: " + ", ".join(missing))
    if (type(profile["name"]) is not str or not profile["name"] or
            type(profile["version"]) is not str or not profile["version"]):
        raise ValueError("profile identity is invalid")
    for key in ("repoRemotes", "workspaceRepositories", "jobPrefixes"):
        values = profile[key]
        if (type(values) is not tuple or not values or any(
                type(item) is not tuple or len(item) != 2 or
                type(item[0]) is not str or not item[0] or
                item[1] not in ("alpha", "beta") for item in values)):
            raise ValueError("profile rules are invalid")
    for key in ("jenkinsOrigins", "redactionKeys"):
        values = profile[key]
        if (type(values) is not tuple or not values or any(
                type(item) is not str or not item for item in values)):
            raise ValueError("profile rules are invalid")


def _signal(value, field):
    if value is None:
        return None
    if type(value) is not str:
        raise _error(
            "invalid_target_context", "Target context is invalid",
            details={"field": field},
        )
    return value


def _compatibility(profile, context):
    reasons = []
    incompatible = []
    products = set()
    exact_repository = False

    remote = _signal(context.get("repoRemote"), "repoRemote")
    if remote:
        matches = [item for item in profile["repoRemotes"] if item[0] == remote]
        if matches:
            reasons.append("repoRemote")
            products.add(matches[0][1])
            exact_repository = True
        else:
            incompatible.append("repoRemote")

    workspace = _signal(context.get("workspacePath"), "workspacePath")
    if workspace:
        components = set(item for item in re.split(r"[\\/]", workspace) if item)
        matches = [
            item for item in profile["workspaceRepositories"]
            if item[0] in components
        ]
        if matches:
            reasons.append("workspacePath")
            products.update(item[1] for item in matches)

    origin = _signal(context.get("jenkinsOrigin"), "jenkinsOrigin")
    if origin:
        origin = origin.rstrip("/")
        if origin in profile["jenkinsOrigins"]:
            reasons.append("jenkinsOrigin")
        else:
            incompatible.append("jenkinsOrigin")

    job = _signal(context.get("job"), "job")
    if job:
        matches = [item for item in profile["jobPrefixes"] if job.startswith(item[0])]
        if matches:
            reasons.append("job")
            products.add(matches[0][1])
        else:
            incompatible.append("job")

    if len(products) > 1:
        incompatible.append("mixedProduct")
    strong = exact_repository or len(reasons) >= 2
    score = (100 if exact_repository else 0) + len(reasons)
    return strong, score, reasons, incompatible


def _validate_context(context):
    if type(context) is not dict:
        raise _error("invalid_target_context", "Target context is invalid")
    source_sha = context.get("sourceSha")
    if source_sha is not None and (
            type(source_sha) is not str or SOURCE_SHA.match(source_sha) is None):
        raise _error(
            "invalid_source_identity",
            "Target source identity must be a lowercase 40-character Git SHA",
        )


def _identity(profile, selection, reasons, deadline=None):
    identity = {
        "name": profile["name"],
        "version": profile["version"],
        "selection": selection,
        "reasons": list(reasons),
        "redactionKeys": list(profile["redactionKeys"]),
    }
    runner = _run_command
    if deadline is not None:
        runner = lambda argv, cwd, env: _run_command(argv, cwd, env, deadline)
    identity.update(_resolve_provenance(runner))
    return identity


def resolve_profile(context, explicit_name=None, deadline=None):
    _validate_context(context)
    choices = _registered_profiles()
    for profile in choices:
        _validate_profile(profile)

    if explicit_name is not None:
        matches = [
            profile for profile in choices
            if type(explicit_name) is str and profile["name"] == explicit_name
        ]
        if len(matches) != 1:
            raise _error(
                "profile_not_found", "Requested profile is not registered",
                details={"requested": explicit_name},
            )
        strong, score, reasons, incompatible = _compatibility(
            matches[0], context
        )
        if incompatible or not strong:
            signals = list(incompatible)
            if not strong:
                signals.append("insufficientEvidence")
            raise _error(
                "profile_incompatible",
                "Requested profile is incompatible with supplied target signals",
                details={"signals": signals},
            )
        return _identity(matches[0], "explicit", reasons, deadline)

    candidates = []
    for profile in choices:
        strong, score, reasons, incompatible = _compatibility(profile, context)
        if strong and not incompatible:
            candidates.append((score, profile, reasons))
    candidates.sort(key=lambda item: (-item[0], item[1]["name"]))
    if not candidates:
        raise _error(
            "profile_not_found", "No profile has a strong compatible match"
        )
    top_score = candidates[0][0]
    top = [item for item in candidates if item[0] == top_score]
    if len(top) != 1:
        raise _error(
            "profile_ambiguous", "Profile selection is ambiguous",
            details={"candidates": [
                {
                    "name": item[1]["name"], "score": item[0],
                    "reasons": list(item[2]),
                } for item in top
            ]},
            next_actions=[{
                "command": "--profile NAME",
                "reason": "select one compatible registered profile",
            }],
        )
    return _identity(top[0][1], "automatic", top[0][2], deadline)
