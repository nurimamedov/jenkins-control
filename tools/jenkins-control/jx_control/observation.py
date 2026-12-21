"""Explicitly tested jkit read contracts. No arbitrary backend arguments."""
import json
import math
import os
import re
import shutil
import stat
import subprocess
import time
from urllib.parse import quote, unquote, urlsplit

from .errors import ControlError, read_error
from .process import CaptureError, bounded_output
from .redaction import REDACTED, sanitize


COMMANDS = ("status", "stages", "tests", "diff", "log", 'queue', 'artifacts')
BACKEND_VERSIONS = ("0.6.0-ext.2", "0.6.0-ext.3", "0.6.0-ext.4", "0.10.1-ext.1", "0.10.1-ext.2", "0.10.1-ext.3", "0.10.1-ext.4", "0.10.1-ext.5")
MAX_BACKEND_BYTES = 8 * 1024 * 1024
MAX_ENVELOPE_BYTES = 64 * 1024
MAX_TEXT_CHARS = 4096
MAX_ITEMS = 1000
FAILURES = ("FAILED", "REGRESSION")
TEST_STATES = FAILURES + ("PASSED", "FIXED", "SKIPPED")
BUILD_STATES = ("", "SUCCESS", "FAILURE", "UNSTABLE", "ABORTED", "NOT_BUILT", "BUILDING", "UNKNOWN")
BUILD = re.compile(r"^[1-9][0-9]{0,9}$")
SENSITIVE = re.compile(
    r"password|passwd|token|secret|credential|auth|cookie|privatekey|apikey|accesskey",
    re.IGNORECASE,
)
ASSIGNMENT = re.compile(
    r'''(?ix)(\b[a-z0-9_-]*(?:password|passwd|token|secret|credential|auth|cookie|api[_-]?key|access[_-]?key)[a-z0-9_-]*["']?\s*[:=]\s*)'''
    r'''(?:(?:Bearer|Basic)\s+)?(?:\[REDACTED\]|"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;\}\]]+)'''
)
URL_SECRET = re.compile(r"([a-z][a-z0-9+.-]*://)[^/?#\s<>]*@", re.IGNORECASE)
SECRET_SEGMENT = (
    r'"(?:\\[^\r\n]|[^"\\\r\n])*(?:"|(?=\r?$))'
    r"|'[^'\r\n]*(?:'|(?=\r?$))"
    r"""|(?:\\[^\r\n]|[^\s;'"\\])+"""
)
SECRET_VALUE = '(?:' + SECRET_SEGMENT + ')+'
SECRET_ARGUMENT = re.compile(
    r"(--(?:password|passwd|token|secret|api-key|access-token)(?:=|\s+)|(?<!\S)(?:--user(?:=|\s+)|-u\s*))"
    + '(?:' + SECRET_VALUE + ')', re.I | re.M,
)
SECRET_HEADER = re.compile(
    r"(\b(?:X-JFrog-Art-Api|X-Api-Key|Private-Token|Job-Token)\s*:\s*)"
    + '(?:' + SECRET_VALUE + ')', re.I | re.M,
)
DIFF_WARNING = (
    "Commit entries describe the newer build's change sets. "
    "Parameter values use the backend's string representation. "
    "An empty diff does not prove complete build equality."
)
DIFF_IDENTITIES = {'stage': {'path': 'string'}, 'test': {'className': 'string'}}

# These fields are the public projection; raw build actions/environment stay out.
FIELDS = {
    "status": {"number": "positive", "result": "string", "building": "bool",
               "duration": "count", "timestamp": "count", "url": "string"},
    "stages": {"id": "string", "name": "string", "path": "string",
               "type": "string", "status": "string", "durationMillis": "count"},
    "tests": {"suite": "string", "className": "string", "name": "string",
              "status": "string", "duration": "number", "errorDetails": "string"},
    "parameter": {"kind": "string", "name": "string", "old": "string", "new": "string"},
    "stage": {"kind": "string", "name": "string", "old": "string", "new": "string"},
    "test": {"kind": "string", "suite": "string", "test": "string",
             "old": "string", "new": "string"},
    "commit": {"kind": "string", "hash": "string", "author": "string", "message": "string"},
    'log': {'text': 'string', 'sampleLine': 'positive', 'scope': 'string'},
    'artifacts': {'fileName': 'string', 'relativePath': 'string', 'url': 'string'},
    'queue': {'queueId': 'positive', 'reason': 'string', 'state': 'string',
              'buildNumber': 'optional_build', 'buildUrl': 'string', 'url': 'string'},
}
SUMMARIES = {
    "status": {"buildCount": "count"},
    "stages": {"stageCount": "count"},
    "tests": {"passCount": "count", "failCount": "count", "skipCount": "count",
              "matchedCount": "count", "failedOnly": "bool", "newFailures": "bool",
              "baselineBuild": "optional_build"},
    "diff": {"build1": "positive", "build2": "positive", "result1": "string",
             "result2": "string", "changeCount": "count"},
    'log': {'lineCount': 'count', 'matchedCount': 'count', 'tailLines': 'positive',
            'stageSelected': 'bool', 'filtered': 'bool'},
    'queue': {'queueCount': 'count', 'selectedQueueId': 'optional_build'},
    'artifacts': {'artifactCount': 'count'},
}


def _invalid():
    raise read_error("backend_invalid_response")


def _number(value, positive=False):
    if (type(value) not in (int, float) or
            (type(value) is float and not math.isfinite(value)) or
            value < (1 if positive else 0)):
        _invalid()
    if positive and type(value) is not int:
        _invalid()
    return value


def _project(value, fields):
    if type(value) is not dict:
        _invalid()
    result = {}
    for name, kind in fields.items():
        item = value.get(name)
        if kind == "string" and type(item) is not str:
            _invalid()
        if kind == "bool" and type(item) is not bool:
            _invalid()
        if kind == "count" and (type(item) is not int or item < 0):
            _invalid()
        if kind in ("optional_build", "optional_timestamp") and item is not None:
            _number(item, True)
        if kind in ("number", "positive"):
            _number(item, kind == "positive")
        result[name] = item
    return result


def _rows(value):
    if value is None:
        return []
    if type(value) is not list:
        _invalid()
    return value


def _build(value):
    if type(value) is not str or BUILD.fullmatch(value) is None:
        raise read_error("invalid_read_target")
    return int(value)


def canonical_origin(value):
    """scheme://host with the scheme's default port dropped: https://h:443 and https://h are the same origin."""
    parsed = urlsplit(value)
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is not None and not ((parsed.scheme == "https" and port == 443) or (parsed.scheme == "http" and port == 80)):
        host = "%s:%d" % (host, port)
    return parsed.scheme.lower() + "://" + host


def build_url(target, number):
    path = '/job/'.join(quote(part, safe='') for part in target['job'].split('/'))
    return target["jenkinsOrigin"] + "/job/" + path + "/%d/" % number


def parse_target(value, builds, origin):
    """Strict classic Jenkins URLs or job paths; preserve encoded branch slashes."""
    if (type(value) is not str or not value or len(value) > 4096 or
            any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise read_error("invalid_read_target")
    embedded = None
    if "://" in value:
        try:
            parsed = urlsplit(value)
            supplied_origin = canonical_origin(parsed.scheme + "://" + parsed.netloc)
            if (supplied_origin != canonical_origin(origin) or parsed.username or parsed.password or
                    parsed.query or parsed.fragment):
                raise ValueError()
            parts = parsed.path.strip("/").split("/")
            names = []
            index = 0
            while index + 1 < len(parts) and parts[index] == "job":
                names.append(parts[index + 1])
                index += 2
            rest = parts[index:]
            if rest:
                if len(rest) != 1:
                    raise ValueError()
                embedded = _build(rest[0])
        except ValueError:
            raise read_error("invalid_read_target")
    else:
        names = value.split("/")
    normalized = []
    for name in names:
        if re.search(r"%(?![0-9A-Fa-f]{2})", name):
            raise read_error("invalid_read_target")
        try:
            decoded = unquote(name, encoding="utf-8", errors="strict")
        except UnicodeError:
            raise read_error("invalid_read_target")
        if (not decoded or any(part in (".", "..") for part in decoded.split("/")) or "\\" in decoded or
                any(ord(char) < 32 or ord(char) == 127 for char in decoded)):
            raise read_error("invalid_read_target")
        normalized.append(decoded.replace("/", "%2F"))
    job = "/".join(normalized)
    if not job.startswith(("ALPHA/", "BETA/")):
        raise read_error("invalid_read_target")
    numbers = [_build(item) for item in builds]
    if embedded is not None:
        if numbers and numbers != [embedded]:
            raise read_error("invalid_read_target")
        numbers = [embedded]
    return {"jenkinsOrigin": origin, "job": job, "builds": numbers}


def prepare(namespace, environ):
    from .profiles.alpha_beta import PROFILE
    origin = environ.get("JENKINS_URL", PROFILE["jenkinsOrigins"][0]).rstrip("/")
    if origin not in PROFILE["jenkinsOrigins"]:
        raise read_error("invalid_read_target")
    target = parse_target(namespace.target, namespace.builds, origin)
    if namespace.command == "diff":
        if len(target["builds"]) != 2 or len(set(target["builds"])) != 2:
            raise read_error("invalid_read_target")
        target["builds"].sort()
    elif len(target["builds"]) > 1:
        raise read_error("invalid_read_target")
    if namespace.command == 'artifacts':
        if (namespace.download is None) != (namespace.out is None):
            raise read_error('invalid_request')
        if namespace.download is not None and (
                not namespace.download or not namespace.out or not target['builds'] or namespace.cursor):
            raise read_error('invalid_request')
    if namespace.command == 'queue':
        if target['builds']:
            raise read_error('invalid_read_target')
        if namespace.queue_id is not None:
            namespace.queue_id = _build(namespace.queue_id)
    if not 1 <= namespace.limit <= MAX_ITEMS or not 1 <= namespace.timeout <= 120:
        raise read_error("invalid_read_limits")
    if namespace.command == 'tests' and namespace.baseline is not None:
        baseline = _build(namespace.baseline)
        if not namespace.new_failures or target['builds'] and baseline >= target['builds'][0]:
            raise read_error('invalid_read_target')
        namespace.baseline = baseline
    if namespace.command == 'log':
        if namespace.head is None and namespace.tail is None:
            namespace.tail = 80
        if not 1 <= (namespace.head if namespace.head is not None else namespace.tail) <= MAX_ITEMS:
            raise read_error('invalid_read_limits')
        for text in [namespace.stage, namespace.stage_id, namespace.contains] + namespace.any_of:
            if text is not None and (not text or len(text) > 1024 or
                    any(ord(char) < 32 or ord(char) == 127 for char in text)):
                raise read_error('invalid_read_target')
        if len(namespace.any_of) > 16 or namespace.ignore_case and namespace.contains is None and not namespace.any_of:
            raise read_error('invalid_read_target')
    return target


def _strict_json(payload):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                _invalid()
            result[key] = value
        return result

    def constant(unused_value):
        _invalid()

    try:
        value = json.loads(payload.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=constant)
        pending = [(value, 0)]
        while pending:
            item, depth = pending.pop()
            if depth > 32:
                _invalid()
            if type(item) is dict:
                pending.extend((child, depth + 1) for child in item.values())
            elif type(item) is list:
                pending.extend((child, depth + 1) for child in item)
            elif type(item) is float and not math.isfinite(item):
                _invalid()
        return value
    except (ValueError, UnicodeError, RecursionError):
        _invalid()


class Jkit(object):
    def __init__(self, environ, timeout):
        self.environ = dict(environ)
        self.environ.update({"NO_COLOR": "1", "TERM": "dumb"})
        self.deadline = time.monotonic() + timeout
        if 'JX_JKIT_BIN' in environ:
            self.executable = environ['JX_JKIT_BIN']
            try:
                if (not os.path.isabs(self.executable) or
                        not stat.S_ISREG(os.lstat(self.executable).st_mode) or
                        not os.access(self.executable, os.X_OK)):
                    raise ValueError()
            except (OSError, TypeError, ValueError):
                raise read_error('backend_unavailable')
        else:
            self.executable = shutil.which("jkit", path=environ.get("PATH", os.defpath))
        if not self.executable:
            raise read_error("backend_unavailable")
        version, unused_warning = self._capture(["--version"])
        self.version = next((item for item in BACKEND_VERSIONS
                             if version.strip() == ("jkit version " + item).encode("ascii")), None)
        if self.version is None:
            raise read_error("backend_incompatible")

    def _capture(self, arguments):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise read_error("backend_timeout")
        try:
            process = subprocess.Popen(
                [self.executable] + arguments, env=self.environ,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, close_fds=True,
            )
            code, stdout, stderr = bounded_output(process, remaining, MAX_BACKEND_BYTES)
        except CaptureError as failure:
            raise read_error("backend_" + str(failure))
        except OSError:
            raise read_error("backend_unavailable")
        if code != 0:
            # Only recognized client diagnostics become safe codes; never expose stderr.
            diagnostic = stderr.decode('utf-8', errors='replace').splitlines()[0] if stderr else ''
            for prefix in ('Error: ', 'getting build: ', 'getting builds: ', 'getting job: '):
                if diagnostic.startswith(prefix):
                    diagnostic = diagnostic[len(prefix):]
            if arguments[0] == 'artifacts' and diagnostic in (
                    'http: request body too large', 'writing artifact: http: request body too large'):
                raise read_error('artifact_size_limit')
            host = r'https://jenkins\.example\.com'
            if re.match(r'(?:resource|job|build) "[^"\r\n]*" not found on ' + host + r' — ', diagnostic):
                raise read_error('backend_not_found')
            if diagnostic.startswith('not authenticated to https://jenkins.example.com — '):
                raise read_error('backend_auth')
            if re.match(r'access denied for "[^"\r\n]*" on ' + host + r' — check Jenkins permissions', diagnostic):
                raise read_error('backend_permission')
            if diagnostic.startswith('cannot reach https://jenkins.example.com — check network or VPN: '):
                raise read_error('backend_unreachable')
            if arguments[0] == 'stages' and (
                    diagnostic.startswith('no stages found — ') or
                    re.fullmatch(r'no stages — build #[0-9]+ finished [A-Z_]+ without entering a stage', diagnostic)):
                raise read_error('backend_no_data')
            raise read_error("backend_failed")
        return stdout, bool(stderr.strip())

    def read(self, command, target, builds=(), limit=None):
        if command not in ("status", "stages", "test", "diff", 'artifacts'):
            raise read_error("invalid_request")
        arguments = [command, target["job"]] + [str(item) for item in builds]
        arguments += ["--host", target["jenkinsOrigin"], "--json", "--no-color",
                      "--pipeline-source", "auto", "--timeout",
                      "%ss" % max(1, math.ceil(self.deadline - time.monotonic()))]
        if limit is not None:
            if command != "status":
                raise read_error("invalid_request")
            arguments += ["--limit", str(limit)]
        stdout, warned = self._capture(arguments)
        if not stdout.strip():
            raise read_error("backend_no_data")
        payload = _strict_json(stdout)
        if command == "test" and payload is None:
            raise read_error("backend_no_data")
        return payload, warned

    def download_artifact(self, target, path, out):
        if self.version not in ('0.10.1-ext.3', '0.10.1-ext.4', '0.10.1-ext.5'):
            raise read_error('artifact_backend_required')
        arguments = ['artifacts', target['job'], str(target['builds'][0]),
                     '--host', target['jenkinsOrigin'], '--no-color', '--download', path,
                     '--output-dir', out, '--timeout', '%ds' % max(1, math.ceil(self.deadline - time.monotonic()))]
        payload, unused_warned = self._capture(arguments)
        count = _project(_strict_json(payload), {'downloadedBytes': 'count'})['downloadedBytes']
        if count > 512 * 1024 * 1024:
            _invalid()
        return count

    def queue(self, target, queue_id=None):
        if queue_id is not None and self.version == '0.6.0-ext.2':
            raise read_error('queue_backend_required')
        arguments = ['queue'] + (['--id', str(queue_id)] if queue_id is not None else [])
        arguments += ['--host', target['jenkinsOrigin'], '--json', '--no-color', '--timeout',
                      '%ss' % max(1, math.ceil(self.deadline - time.monotonic()))]
        payload, warned = self._capture(arguments)
        if not payload.strip():
            raise read_error('backend_no_data')
        return _strict_json(payload), warned

    def log_tail(self, target, build):
        return self.log_snapshot(target, build, 80)

    def log_snapshot(self, target, build, tail, stage=None, head=None, stage_id=None):
        # An explicit tail prevents jkit's implicit follow on running builds.
        arguments = [
            "log", target["job"], str(build), "--host", target["jenkinsOrigin"],
            "--no-color", "--head" if head is not None else "--tail", str(head if head is not None else tail), "--timeout",
            "%ss" % max(1, math.ceil(self.deadline - time.monotonic())),
        ]
        if stage is not None:
            arguments += ['--stage', stage]
        if stage_id is not None:
            arguments += ['--stage-id', stage_id]
        stdout, warned = self._capture(arguments)
        try:
            return stdout.decode("utf-8"), warned
        except UnicodeError:
            _invalid()


URL_DERIVED_WARNING = ("Backend build list omitted build URLs; they were derived from the requested job "
                       "and build numbers.")


def _status(payload, target, warnings=None):
    rows = [payload] if type(payload) is dict else _rows(payload)
    result = []
    for row in rows:
        # jkit ext.4 list queries (GetBuilds) omit "url". Only for a job-wide list, derive it from the
        # requested job: the number still comes from the backend and every other check below still applies.
        if (type(row) is dict and not target["builds"] and row.get("url") in (None, "") and
                type(row.get("number")) is int and row["number"] > 0):
            row = dict(row, url=build_url(target, row["number"]))
            if warnings is not None and URL_DERIVED_WARNING not in warnings:
                warnings.append(URL_DERIVED_WARNING)
        item = _project(row, FIELDS["status"])
        # Never label another job/build's data with the requested target.
        if item["result"] not in BUILD_STATES:
            _invalid()
        try:
            identity = parse_target(item["url"], [], target["jenkinsOrigin"])
        except ControlError:
            _invalid()
        if identity["job"] != target["job"] or identity["builds"] != [item["number"]]:
            _invalid()
        if target["builds"] and target["builds"] != [item["number"]]:
            _invalid()
        # Report the URL with the configured origin (no default port); the path keeps the backend's encoding.
        parsed = urlsplit(item["url"])
        item["url"] = target["jenkinsOrigin"] + item["url"][len(parsed.scheme + "://" + parsed.netloc):]
        result.append(item)
    if target["builds"] and len(result) != 1:
        _invalid()
    if len(set(item["number"] for item in result)) != len(result):
        _invalid()
    return result


def _tests(payload):
    counts = _project(payload, {"passCount": "count", "failCount": "count", "skipCount": "count"})
    items = []
    for suite in _rows(payload.get("suites")):
        _project(suite, {"name": "string"})
        for raw in _rows(suite.get("cases")):
            if type(raw) is not dict:
                _invalid()
            row = dict(raw, suite=suite["name"])
            item = _project(row, FIELDS["tests"])
            if item["status"] not in TEST_STATES:
                _invalid()
            items.append(item)
    if sum(counts.values()) != len(items):
        _invalid()
    actual = {"passCount": 0, "failCount": 0, "skipCount": 0}
    for item in items:
        key = "failCount" if item["status"] in FAILURES else (
            "skipCount" if item["status"] == "SKIPPED" else "passCount")
        actual[key] += 1
    if counts != actual:
        _invalid()
    return items, counts


def _test_key(item):
    return item["suite"], item["className"], item["name"]


def artifact_url(target, number, path, base_url=None):
    if (type(path) is not str or not path or '\\' in path or
            any(part in ('', '.', '..') for part in path.split('/')) or
            any(ord(char) < 32 or ord(char) == 127 for char in path) or REDACTED in path):
        _invalid()
    base = build_url(target, number) if base_url is None else base_url.rstrip('/') + '/'
    identity = parse_target(base, [], target['jenkinsOrigin'])
    if identity['job'] != target['job'] or identity['builds'] != [number]:
        _invalid()
    parsed = urlsplit(base)
    base = target['jenkinsOrigin'] + parsed.path
    url = base + 'artifact/' + '/'.join(quote(part, safe='') for part in path.split('/'))
    if len(url) > MAX_TEXT_CHARS:
        _invalid()
    return url


def _artifacts(payload, target, number, base_url=None):
    if payload is None:
        raise read_error('backend_no_data')
    items = []
    for raw in _rows(payload):
        row = _project(raw, {'fileName': 'string', 'relativePath': 'string'})
        if not row['fileName'] or len(row['fileName']) > MAX_TEXT_CHARS:
            _invalid()
        row['url'] = artifact_url(target, number, row['relativePath'], base_url)
        items.append(row)
    if len(set(row['relativePath'] for row in items)) != len(items):
        _invalid()
    return items


def validate_artifact_link(row, target, number):
    suffix = 'artifact/' + '/'.join(quote(part, safe='') for part in row['relativePath'].split('/'))
    if not row['url'].endswith(suffix):
        _invalid()
    if row['url'] != artifact_url(target, number, row['relativePath'], row['url'][:-len(suffix)]):
        _invalid()


def _queue(payload, target, queue_id=None):
    if payload is None:
        raise read_error('backend_no_data')
    if queue_id is not None and type(payload) is not dict:
        _invalid()
    items = []
    for raw in ([payload] if queue_id is not None else _rows(payload)):
        if type(raw) is not dict or type(raw.get('task')) is not dict:
            _invalid()
        try:
            identity = parse_target(raw['task'].get('url'), [], target['jenkinsOrigin'])
        except ControlError:
            if queue_id is not None:
                _invalid()
            continue
        if identity != dict(target, builds=[]):
            if queue_id is not None:
                _invalid()
            continue
        row = _project(raw, {'id': 'positive', 'why': 'string', 'cancelled': 'bool'})
        if queue_id is not None and row['id'] != queue_id:
            _invalid()
        number, url = None, ''
        if raw.get('executable') is not None:
            executable = _project(raw['executable'], {'number': 'positive', 'url': 'string'})
            number = executable['number']
            try:
                build = parse_target(executable['url'], [], target['jenkinsOrigin'])
            except ControlError:
                _invalid()
            if build != dict(target, builds=[number]):
                _invalid()
            parsed = urlsplit(executable['url'])
            url = target['jenkinsOrigin'] + parsed.path.rstrip('/') + '/'
        items.append({'queueId': row['id'], 'reason': row['why'], 'buildNumber': number, 'buildUrl': url,
                      'state': 'cancelled' if row['cancelled'] else ('started' if number else 'waiting'),
                      'url': target['jenkinsOrigin'] + '/queue/item/%d/' % row['id']})
    if len(set(row['queueId'] for row in items)) != len(items):
        _invalid()
    return items


def _diff(payload, target):
    summary = _project(payload, {"job": "string", "build1": "positive", "build2": "positive",
                                 "result1": "string", "result2": "string"})
    if summary["result1"] not in BUILD_STATES or summary["result2"] not in BUILD_STATES:
        _invalid()
    if (summary.pop("job") != target["job"] or
            [summary["build1"], summary["build2"]] != target["builds"]):
        _invalid()
    items = []
    for field, kind in (("paramDiffs", "parameter"), ("stageDiffs", "stage"),
                        ("testDiffs", "test"), ("newCommits", "commit")):
        for row in _rows(payload.get(field)):
            if type(row) is not dict:
                _invalid()
            fields = dict(FIELDS[kind], **{key: value for key, value in DIFF_IDENTITIES.get(kind, {}).items() if key in row})
            items.append(_project(dict(row, kind=kind), fields))
    summary["changeCount"] = len(items)
    return items, summary


def _sensitive(name):
    return SENSITIVE.search(re.sub(r"[^a-z0-9]", "", name.lower())) is not None


# Environment flags such as CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH=1 match the sensitive-name pattern but are
# not secrets; masking "1" everywhere corrupted build numbers and evidence URLs. Real tokens are long.
MIN_ENV_SECRET_LENGTH = 8


def _env_secret(name, value):
    return (_sensitive(name) and type(value) is str and len(value) >= MIN_ENV_SECRET_LENGTH and
            value.lower() not in ("true", "false", "enabled", "disabled"))


def _safe_items(items, profile, environ, truncate=True, tail=False):
    secrets = sorted(set(value for name, value in environ.items() if _env_secret(name, value)),
                     key=len, reverse=True)
    # Parameter values can also appear in a commit message or test diagnostic.
    for item in items:
        if item.get("kind") == "parameter" and _sensitive(item["name"]):
            values = [item[key] for key in ("old", "new", "value")
                      if type(item.get(key)) is str and item[key]]
            secrets.extend(values)
            # Structured parameter values may be copied as individual leaves
            # into logs/tests. Collect them before masking the containing value.
            for value in values:
                try:
                    pending = [_strict_json(value.encode("utf-8"))]
                except ControlError:
                    continue
                while pending:
                    child = pending.pop()
                    if type(child) is str and child:
                        secrets.append(child)
                    elif type(child) is dict:
                        pending.extend(child.values())
                    elif type(child) is list:
                        pending.extend(child)
    secrets = set(secrets) - {REDACTED}
    # Context parameters are JSON text; copies can contain escaped quotes,
    # newlines, or Unicode instead of the original secret bytes.
    secrets.update(json.dumps(secret, ensure_ascii=True)[1:-1] for secret in list(secrets))
    secrets.add("••••••")  # jkit 0.6.0-ext.2's display mask
    secrets.add(json.dumps("••••••", ensure_ascii=True)[1:-1])
    secrets = sorted(secrets, key=len, reverse=True)
    omitted_bytes = 0
    result = []
    for item in items:
        safe = {}
        for key, value in item.items():
            if type(value) is str:
                for secret in secrets:
                    value = value.replace(secret, REDACTED)
                value = URL_SECRET.sub(r"\1[REDACTED]@", value)
                value = SECRET_ARGUMENT.sub(lambda match: match.group(1) + REDACTED, value)
                value = SECRET_HEADER.sub(lambda match: match.group(1) + REDACTED, value)
                value = ASSIGNMENT.sub(lambda match: match.group(1) + REDACTED, value)
                if truncate and len(value) > MAX_TEXT_CHARS:
                    shortened = value[-MAX_TEXT_CHARS:] if tail else value[:MAX_TEXT_CHARS]
                    omitted_bytes += len(json.dumps(value, ensure_ascii=True)) - len(json.dumps(shortened, ensure_ascii=True))
                    value = shortened
            safe[key] = value
        if item.get("kind") == "parameter" and _sensitive(item["name"]):
            for key in ("old", "new", "value"):
                if key in safe:
                    safe[key] = REDACTED
        result.append(sanitize(safe, profile["redactionKeys"]))
    return result, omitted_bytes


def _sensitive_parameters(detail):
    parameters = []
    for action in _rows(detail.get('actions')):
        if type(action) is not dict:
            _invalid()
        for parameter in _rows(action.get('parameters')):
            name = _project(parameter, {'name': 'string'})['name']
            if 'value' not in parameter:
                _invalid()
            if _sensitive(name):
                parameters.append({'kind': 'parameter', 'name': name,
                                   'value': json.dumps(parameter['value'], ensure_ascii=True)})
    return parameters


def observe(namespace, target, profile, options, environ, started=None):
    from .capabilities import execution_data
    from .protocol import make_result, render_json
    remaining = namespace.timeout if started is None else started + namespace.timeout - time.monotonic()
    backend = Jkit(environ, remaining)
    command = namespace.command
    warnings = []
    if command in ("tests", "stages", 'log', 'artifacts') and not target["builds"]:
        payload, warned = backend.read("status", target, limit=1)
        recent = _status(payload, target, warnings)
        if not recent:
            raise read_error("backend_no_data")
        target["builds"] = [recent[0]["number"]]
        if warned:
            warnings.append("Backend reported a warning while resolving the latest build.")
    if command == 'tests' and namespace.baseline is not None and namespace.baseline >= target['builds'][0]:
        raise read_error('invalid_read_target')
    if command in ('log', 'artifacts'):
        detail, detail_warned = backend.read('status', target, target['builds'])
        _status(detail, target)
        if detail_warned:
            warnings.append('Backend warned while verifying the selected build.')
        if command == 'log':
            payload, warned = backend.log_snapshot(target, target['builds'][0], namespace.tail, namespace.stage,
                                                  head=namespace.head, stage_id=namespace.stage_id)
        else:
            payload, warned = backend.read('artifacts', target, target['builds'])
    elif command == 'queue':
        payload, warned = backend.queue(target, namespace.queue_id)
    else:
        payload, warned = backend.read("test" if command == "tests" else command, target,
                                      target["builds"], (MAX_ITEMS if hasattr(namespace, "page_query") else namespace.limit) if command == "status" and not target["builds"] else None)
    if warned:
        warnings.append("Backend reported a warning; raw diagnostics were withheld.")
    if command == "status":
        items = _status(payload, target, warnings)
        summary = {"buildCount": len(items)}
    elif command == "stages":
        stage_fields = dict(FIELDS["stages"], startTimeMillis="optional_timestamp")
        items = [_project(row, stage_fields) for row in _rows(payload)]
        if any(row['startTimeMillis'] is None for row in items):
            warnings.append('Stage start time is unavailable for one or more nodes.')
        summary = {"stageCount": len(items)}
    elif command == "tests":
        items, summary = _tests(payload)
        baseline = None
        if namespace.new_failures:
            if warned or len(set(_test_key(row) for row in items)) != len(items):
                _invalid()
            baseline = namespace.baseline if namespace.baseline is not None else target["builds"][0] - 1
            if baseline < 1:
                raise read_error("baseline_unavailable")
            try:
                previous, previous_warning = backend.read("test", target, [baseline])
                previous_items, unused_counts = _tests(previous)
            except ControlError as failure:
                if failure.code in ("backend_failed", "backend_not_found", "backend_no_data", "backend_invalid_response"):
                    raise read_error("baseline_unavailable")
                raise
            if previous_warning:
                raise read_error("baseline_unavailable")
            if len(set(_test_key(row) for row in previous_items)) != len(previous_items):
                raise read_error("baseline_unavailable")
            old_failures = set(_test_key(row) for row in previous_items if row["status"] in FAILURES)
            items = [row for row in items if row["status"] in FAILURES and _test_key(row) not in old_failures]
        elif namespace.failed:
            items = [row for row in items if row["status"] in FAILURES]
        summary.update({"matchedCount": len(items), "failedOnly": bool(namespace.failed or namespace.new_failures),
                        "newFailures": bool(namespace.new_failures), "baselineBuild": baseline})
    elif command == 'log':
        parameters = _sensitive_parameters(detail)
        safe, unused_bytes = _safe_items(parameters + [{'text': payload}], profile, environ, truncate=False)
        lines = safe[-1]['text'].splitlines()
        terms = [namespace.contains] if namespace.contains is not None else namespace.any_of
        terms = [term.casefold() if namespace.ignore_case else term for term in terms]
        scope = 'head_sample' if namespace.head is not None else 'tail_sample'
        items = [{'text': line, 'sampleLine': index + 1, 'scope': scope}
                 for index, line in enumerate(lines)
                 if not terms or any(term in (line.casefold() if namespace.ignore_case else line) for term in terms)]
        summary = {'lineCount': len(lines), 'matchedCount': len(items),
                   'stageSelected': namespace.stage is not None or namespace.stage_id is not None, 'filtered': bool(terms)}
        summary['headLines' if namespace.head is not None else 'tailLines'] = namespace.head if namespace.head is not None else namespace.tail
        if namespace.ignore_case:
            summary['caseInsensitive'] = True
        if namespace.any_of:
            summary['filterMode'] = 'any_literal'
        warnings.append('Partial %s sample; sampleLine is relative to the captured sample, not the full console.' % ('head' if namespace.head is not None else 'tail'))
    elif command == 'artifacts':
        items = _artifacts(payload, target, target['builds'][0], detail['url'])
        summary = {'artifactCount': len(items)}
    elif command == 'queue':
        items = _queue(payload, target, namespace.queue_id)
        summary = {'queueCount': len(items), 'selectedQueueId': namespace.queue_id}
    else:
        items, summary = _diff(payload, target)
        warnings.append(DIFF_WARNING)
    projected = items
    if command == 'artifacts':
        parameters = _sensitive_parameters(detail)
        cross_redacted, unused_bytes = _safe_items(parameters + items, profile, environ, truncate=False)
        projected = cross_redacted[len(parameters):]
    tail_sample = command == 'log' and namespace.head is None
    safe_items, omitted_bytes = _safe_items(projected, profile, environ, tail=tail_sample)
    if command in ('queue', 'artifacts'):
        identity_fields = ('queueId', 'state', 'buildNumber', 'buildUrl', 'url') if command == 'queue' else ('fileName', 'relativePath', 'url')
        if any(raw[key] != safe[key] for raw, safe in zip(items, safe_items) for key in identity_fields):
            _invalid()
    if command == 'artifacts' and namespace.download is not None:
        safe_items = [row for row in safe_items if row['relativePath'] == namespace.download]
        if not safe_items:
            raise read_error('backend_not_found')
        summary = {'artifactCount': 1, 'downloadedBytes': backend.download_artifact(
            target, namespace.download, namespace.out)}
    if hasattr(namespace, 'page_query'):
        from .pagination import paginate
        value = make_result(command, 'jx://schemas/v1/observation-result', profile,
            {'backend':{'name':'jkit','version':backend.version},'kind':command,'items':list(reversed(safe_items)) if tail_sample else safe_items,
             'summary':summary,'execution':execution_data(options),'complete':not warnings and not omitted_bytes},
            target=target,warnings=warnings, risk={'level':'R0','policy':'alpha-beta-observation','decision':'allow'},
            limits={'omittedItems':0,'omittedBytes':omitted_bytes,'nextCursor':None}, validate=False)
        page=paginate(value,namespace.page_query,profile,environ,namespace.limit)
        if tail_sample:page['data']['items'].reverse()
        return page
    original_payload_bytes = len(json.dumps(safe_items, ensure_ascii=True, separators=(",", ":")).encode("utf-8")) + omitted_bytes
    omitted_items = max(0, len(safe_items) - namespace.limit)
    safe_items = safe_items[-namespace.limit:] if tail_sample else safe_items[:namespace.limit]
    omitted_bytes = original_payload_bytes - len(json.dumps(safe_items, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))
    data = {"backend": {"name": "jkit", "version": backend.version}, "kind": command,
            "items": safe_items, "summary": summary, "execution": execution_data(options),
            "complete": not warnings and not omitted_bytes and not omitted_items}
    value = make_result(command, "jx://schemas/v1/observation-result", profile, data,
                        target=target, warnings=warnings, risk={"level": "R0", "policy": "alpha-beta-observation", "decision": "allow"},
                        limits={"omittedItems": omitted_items, "omittedBytes": omitted_bytes, "nextCursor": None})
    if omitted_items or omitted_bytes:
        value["warnings"].append("Output truncated; limits report omitted items and bytes.")
    while len(render_json(value, profile["redactionKeys"]).encode("utf-8")) > MAX_ENVELOPE_BYTES:
        if not safe_items:
            raise read_error("backend_output_limit")
        safe_items.pop(0 if command == 'log' else -1)
        value["limits"]["omittedItems"] += 1
        value["limits"]["omittedBytes"] = original_payload_bytes - len(json.dumps(safe_items, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))
        data["complete"] = False
        if "Output truncated; limits report omitted items and bytes." not in value["warnings"]:
            value["warnings"].append("Output truncated; limits report omitted items and bytes.")
    return value


def validate_data(data, command):
    """Validate the projected public result independently of backend decoding."""
    try:
        if (type(data) is not dict or not {"backend", "kind", "items", "summary", "execution", "complete"}.issubset(data) or
                command not in COMMANDS or data["kind"] != command or
                data["backend"] not in [{"name": "jkit", "version": item} for item in BACKEND_VERSIONS] or
                type(data["complete"]) is not bool or type(data["summary"]) is not dict or
                type(data["items"]) is not list or len(data["items"]) > MAX_ITEMS):
            _invalid()
        summary_fields = dict(SUMMARIES[command])
        if command == 'artifacts' and 'downloadedBytes' in data['summary']:
            summary_fields['downloadedBytes'] = 'count'
        if command == 'log' and 'headLines' in data['summary']:
            summary_fields.pop('tailLines')
            summary_fields['headLines'] = 'positive'
        if not set(summary_fields).issubset(data["summary"]):
            _invalid()
        _project(data["summary"], summary_fields)
        for row in data["items"]:
            if type(row) is not dict:
                _invalid()
            kind = row.get("kind") if command == "diff" else command
            if kind not in FIELDS or (command == "diff" and kind not in ("parameter", "stage", "test", "commit")):
                _invalid()
            if not set(FIELDS[kind]).issubset(row):
                _invalid()
            _project(row, FIELDS[kind])
            if command == 'stages':
                _project(row, {'startTimeMillis': 'optional_timestamp'})
            if command == 'diff':
                _project(row, {key: value for key, value in DIFF_IDENTITIES.get(kind, {}).items() if key in row})
            if command == "tests" and row["status"] not in TEST_STATES:
                _invalid()
            if any(type(value) is str and len(value) > MAX_TEXT_CHARS for value in row.values()):
                _invalid()
        if command == "status" and any(row["result"] not in BUILD_STATES for row in data["items"]):
            _invalid()
        if command == "diff" and (data["complete"] or any(data["summary"][key] not in BUILD_STATES for key in ("result1", "result2"))):
            _invalid()
        if command == 'log':
            summary = data['summary']
            indices = [row['sampleLine'] for row in data['items']]
            head = 'headLines' in summary
            if (head and 'tailLines' in summary or data['complete'] or not 1 <= summary['headLines' if head else 'tailLines'] <= MAX_ITEMS or
                    summary['matchedCount'] > summary['lineCount'] or
                    indices != sorted(set(indices)) or
                    any(row['scope'] != ('head_sample' if head else 'tail_sample') or row['sampleLine'] > summary['lineCount']
                        for row in data['items'])):
                _invalid()
        if command == 'queue' and any(row['state'] not in ('waiting', 'started', 'cancelled') for row in data['items']):
            _invalid()
        count_key = {"status": "buildCount", "stages": "stageCount", 'log': 'matchedCount',
                     "tests": "matchedCount", "diff": "changeCount", 'queue': 'queueCount', 'artifacts': 'artifactCount'}[command]
        if data["summary"][count_key] < len(data["items"]):
            _invalid()
    except ControlError:
        raise ValueError("invalid observation data")


def validate_read_target(target):
    """Shared fixed-origin, product-scope and numeric-build boundary."""
    if (type(target) is not dict or
            not {"jenkinsOrigin", "job", "builds"}.issubset(target) or
            target["jenkinsOrigin"] != "https://jenkins.example.com" or
            type(target["job"]) is not str or not target["job"].startswith(("ALPHA/", "BETA/")) or
            type(target["builds"]) is not list or any(type(number) is not int or number < 1 for number in target["builds"])):
        raise ValueError("invalid observation target")


def validate_target(value):
    target, command, data = value["target"], value["command"], value["data"]
    validate_read_target(target)
    numbers = target["builds"]
    if command == "diff":
        if len(numbers) != 2 or numbers[0] >= numbers[1] or numbers != [data["summary"]["build1"], data["summary"]["build2"]]:
            raise ValueError("invalid comparison target")
    elif command in ("stages", "tests", 'log', 'artifacts') and len(numbers) != 1:
        raise ValueError("invalid selected build")
    elif command == "status" and (len(numbers) > 1 or (numbers and any(row["number"] != numbers[0] for row in data["items"]))):
        raise ValueError("invalid selected build")
    if command == 'queue':
        selected = data['summary']['selectedQueueId']
        if numbers or selected is not None and (data['summary']['queueCount'] != 1 or
                any(row['queueId'] != selected for row in data['items'])):
            raise ValueError('invalid queue target')
        for row in data['items']:
            number = row['buildNumber']
            if (row['url'] != target['jenkinsOrigin'] + '/queue/item/%d/' % row['queueId'] or
                    number is None and row['buildUrl'] != '' or
                    row['state'] == 'started' and number is None or row['state'] == 'waiting' and number is not None):
                raise ValueError('invalid queue identity')
            if number is not None:
                try:
                    identity = parse_target(row['buildUrl'], [], target['jenkinsOrigin'])
                except ControlError:
                    raise ValueError('invalid queue build identity')
                if identity['job'] != target['job'] or identity['builds'] != [number]:
                    raise ValueError('invalid queue build identity')
    if command == 'artifacts':
        for row in data['items']:
            try:
                validate_artifact_link(row, target, numbers[0])
            except ControlError:
                raise ValueError('invalid artifact identity')
    count_key = {"status": "buildCount", "stages": "stageCount", "tests": "matchedCount", "diff": "changeCount", 'log': 'matchedCount', 'queue': 'queueCount', 'artifacts': 'artifactCount'}[command]
    if data["summary"][count_key] != len(data["items"]) + value["limits"]["omittedItems"]:
        raise ValueError("invalid observation item count")
