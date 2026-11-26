"""Exact-source gate evidence and fixed-origin, read-only GitLab checks."""
import base64
import hashlib
import json
import re
import subprocess
import sys
import time
from urllib.parse import quote

from . import observation as obs
from .errors import ControlError, read_error
from .process import CaptureError, bounded_output

MAX_RESPONSE_BYTES = 1024 * 1024
MAX_ARTIFACT_BYTES = 64 * 1024
PROJECTS = {
    6215: ("https://gitlab.example.com/products/alpha/alpha_ci.git", "ALPHA/ci-ops/lib_test"),
    5046: ("https://gitlab.example.com/products/beta/beta_ci.git", "BETA/staging/ci-ops/lib_test"),
}
SHA = re.compile(r"[0-9a-f]{40}\Z")

# The parent kills this isolated process at the shared absolute deadline, even
# while DNS, TLS, HTTP headers or a trickling response body block inside urllib.
_WORKER = r'''
import base64,json,os,re,sys,urllib.request
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
try:
    path = sys.argv[1]
    if not re.fullmatch(r"/api/v4/projects/(6215|5046)/repository/(branches/[A-Za-z0-9._~%/-]+|commits/[0-9a-f]{40}/statuses\?[A-Za-z0-9._~%=&-]+)", path):
        raise ValueError()
    token = os.environ['GITLAB_TOKEN']
    request = urllib.request.Request('https://gitlab.example.com' + path,
        headers={'PRIVATE-TOKEN':token,'Accept':'application/json','Accept-Encoding':'identity'}, method='GET')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=float(sys.argv[2])) as response:
        if response.status != 200:
            raise ValueError()
        body = response.read(1048577)
        if len(body) > 1048576:
            result = {'error':'backend_output_limit'}
        else:
            result = {'body':base64.b64encode(body).decode('ascii'),
                      'nextPage':response.headers.get('X-Next-Page')}
except Exception:
    result = {'error':'backend_failed'}
sys.stdout.write(json.dumps(result,ensure_ascii=True,separators=(',',':')))
'''


def _result(code, ok=False, definitive=False):
    return {"code": code, "ok": ok, "definitive": definitive}


def _request(request):
    if type(request) is not dict:
        raise read_error("invalid_read_target")
    project = request.get("projectId")
    if type(project) is not int or project not in PROJECTS:
        raise read_error("invalid_read_target")
    if (request.get("repo"), request.get("job")) != PROJECTS[project] or request.get("jenkinsOrigin") != "https://jenkins.example.com":
        raise read_error("invalid_read_target")
    branch, sha = request.get("branch"), request.get("sha")
    if (type(sha) is not str or SHA.fullmatch(sha) is None or type(branch) is not str or
            not 1 <= len(branch) <= 255 or branch == "@" or branch.startswith(("/", "-")) or
            any(ord(c) < 33 or ord(c) == 127 or c in "~^:?*[\\" for c in branch) or
            any(part in branch for part in ("..", "@{", "//")) or
            any(not part or part.startswith(".") or part.endswith((".lock", ".")) for part in branch.split("/"))):
        raise read_error("invalid_read_target")


def _build_url(request, build_url):
    identity = obs.parse_target(build_url, [], request["jenkinsOrigin"])
    if identity["job"] != request["job"] or len(identity["builds"]) != 1:
        raise read_error("invalid_read_target")
    expected = request["jenkinsOrigin"] + "/job/" + request["job"].replace("/", "/job/") + "/%s/" % identity["builds"][0]
    if build_url != expected:
        raise read_error("invalid_read_target")


class GitLab(object):
    def __init__(self, environ, deadline):
        self.token = environ.get("GITLAB_TOKEN")
        self.deadline = deadline

    def _remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise read_error("backend_timeout")
        return remaining

    def _get(self, path):
        remaining = self._remaining()
        if type(self.token) is not str or not self.token or "\n" in self.token or "\r" in self.token:
            raise read_error("backend_unavailable")
        try:
            process = subprocess.Popen([sys.executable, "-I", "-c", _WORKER, path, str(remaining)],
                env={"GITLAB_TOKEN": self.token}, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
            # Enter the capture helper even if process creation spent the last
            # budget: it owns termination, so an expired launch cannot leak a child.
            code, output, stderr = bounded_output(process, max(0, self.deadline - time.monotonic()),
                                                   2 * MAX_RESPONSE_BYTES + 4096)
        except CaptureError as failure:
            raise read_error("backend_" + str(failure))
        except (OSError, ValueError):
            raise read_error("backend_unavailable")
        self._remaining()
        if code != 0 or stderr:
            raise read_error("backend_failed")
        result = obs._strict_json(output)
        if type(result) is not dict:
            raise read_error("backend_invalid_response")
        if "error" in result:
            raise read_error(result["error"] if result["error"] in ("backend_failed", "backend_output_limit") else "backend_invalid_response")
        if type(result.get("body")) is not str or result.get("nextPage") is not None and type(result["nextPage"]) is not str:
            raise read_error("backend_invalid_response")
        try:
            body = base64.b64decode(result["body"], validate=True)
        except (ValueError, TypeError):
            raise read_error("backend_invalid_response")
        if len(body) > MAX_RESPONSE_BYTES:
            raise read_error("backend_output_limit")
        return obs._strict_json(body), result.get("nextPage")

    def branch(self, request):
        _request(request)
        payload, unused_next = self._get("/api/v4/projects/%s/repository/branches/%s" %
                                        (request["projectId"], quote(request["branch"], safe="")))
        if type(payload) is not dict or payload.get("name") != request["branch"] or type(payload.get("commit")) is not dict:
            raise read_error("backend_invalid_response")
        sha = payload["commit"].get("id")
        if type(sha) is not str or SHA.fullmatch(sha) is None:
            raise read_error("backend_invalid_response")
        return sha

    def status(self, request, build_url):
        try:
            _request(request)
            _build_url(request, build_url)
            seen, matches = set(), []
            for page in range(1, 6):
                path = "/api/v4/projects/%s/repository/commits/%s/statuses?name=lib-tests&all=true&per_page=100&page=%s" % (
                    request["projectId"], request["sha"], page)
                payload, next_page = self._get(path)
                if type(payload) is not list or len(payload) > 100:
                    return _result("gitlab_invalid_response")
                for row in payload:
                    if (type(row) is not dict or type(row.get("id")) is not int or row["id"] < 1 or
                            row["id"] in seen or any(type(row.get(key)) is not str for key in ("name", "target_url", "sha", "status"))):
                        return _result("gitlab_invalid_response")
                    seen.add(row["id"])
                    if row["sha"] != request["sha"]:
                        return _result("gitlab_invalid_response")
                    if row["name"] == "lib-tests" and row["target_url"] == build_url and row["sha"] == request["sha"]:
                        if row["status"] not in ("pending", "running", "success", "failed", "canceled", "skipped", "manual", "scheduled"):
                            return _result("gitlab_invalid_response")
                        matches.append(row)
                if next_page in (None, ""):
                    if next_page is None and len(payload) == 100:
                        return _result("gitlab_pagination_unavailable")
                    break
                if next_page != str(page + 1):
                    return _result("gitlab_invalid_pagination")
                if page == 5:
                    return _result("gitlab_page_limit")
            if not matches:
                return _result("gitlab_status_missing")
            latest = max(matches, key=lambda row: row["id"])
            result = _result("gitlab_" + latest["status"], ok=latest["status"] == "success")
            result["statusId"] = latest["id"]
            return result
        except ControlError as failure:
            return _result("gitlab_" + failure.code)


def verify_evidence(request, build_url, artifact_bytes, junit_payload):
    try:
        _request(request)
        _build_url(request, build_url)
    except ControlError:
        return _result("evidence_invalid_target")
    if artifact_bytes is None:
        return _result("evidence_missing")
    if type(artifact_bytes) is not bytes or not artifact_bytes:
        return _result("evidence_invalid_response")
    if len(artifact_bytes) > MAX_ARTIFACT_BYTES:
        return _result("evidence_output_limit")
    try:
        artifact = obs._strict_json(artifact_bytes)
    except ControlError:
        return _result("evidence_invalid_response")
    fields = ("expectedSha", "checkoutSha", "testedSha", "buildUrl", "testCount")
    if type(artifact) is not dict or any(type(artifact.get(key)) is not str for key in fields):
        return _result("evidence_invalid_response")
    if any(artifact[key] != request["sha"] for key in ("expectedSha", "checkoutSha", "testedSha")):
        return _result("evidence_sha_mismatch", definitive=True)
    if artifact["buildUrl"] != build_url:
        return _result("evidence_build_mismatch", definitive=True)
    if artifact["testCount"] == "0":
        return _result("evidence_no_tests", definitive=True)
    if re.fullmatch(r"[1-9][0-9]*", artifact["testCount"]) is None:
        return _result("evidence_invalid_test_count")
    if junit_payload is None:
        return _result("junit_missing")
    try:
        cases, counts = obs._tests(junit_payload)
    except (ControlError, AttributeError, TypeError):
        return _result("junit_invalid_response")
    if len(set(obs._test_key(row) for row in cases)) != len(cases):
        return _result("junit_invalid_response")
    if counts["failCount"]:
        return _result("junit_failed", definitive=True)
    if not counts["passCount"]:
        return _result("junit_no_passes", definitive=True)
    if str(sum(counts.values())) != artifact["testCount"]:
        return _result("evidence_test_count_mismatch", definitive=True)
    result = _result("evidence_verified", ok=True)
    result.update({"artifactSha256": hashlib.sha256(artifact_bytes).hexdigest(),
                   "testCount": sum(counts.values()), "passCount": counts["passCount"],
                   "skipCount": counts["skipCount"]})
    return result
