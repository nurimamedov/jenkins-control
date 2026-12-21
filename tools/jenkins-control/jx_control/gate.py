"""Foreground exact-SHA gates. The durable submit claim is never replayed."""
import hashlib
import json
import math
import re
import time

from . import observation as obs
from .capabilities import execution_data
from .errors import ControlError, gate_error, read_error
from .gate_evidence import GitLab, verify_evidence
from .journal import Journal, _utc_now
from .protocol import make_result, new_request_id

COMMANDS = ("gate", "op")
SCHEMA = "jx://schemas/v1/gate-result"
POLICY = "alpha-beta-exact-gate-v1"
ORIGIN = "https://jenkins.example.com"
PRODUCTS = {
    "alpha": ("ALPHA/ci-ops/lib_test", 6215, "ALPHA_CI_GIT_BRANCH", "ALPHA_CI_GIT_COMMIT"),
    "beta": ("BETA/staging/ci-ops/lib_test", 5046, "BETA_CI_GIT_BRANCH", "BETA_CI_GIT_COMMIT"),
}
STATES = ("planned", "submitting", "queued", "running", "verifying",
          "succeeded", "failed", "needs_reconciliation")
TERMINAL = ("succeeded", "failed")
ID = re.compile(r"op_[0-9a-f]{64}\Z")
SHA = re.compile(r"[0-9a-f]{40}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":"), allow_nan=False).encode("ascii")).hexdigest()


def _branch(value):
    # A conservative branch-name subset; no revision expressions or options.
    return (type(value) is str and 0 < len(value) <= 255 and
            re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*", value) is not None and
            ".." not in value and "//" not in value and
            all(part and not part.startswith(".") and not part.endswith((".", ".lock"))
                for part in value.split("/")))


def prepare(namespace, environ):
    if (not 1 <= namespace.timeout <= 120 or
            environ.get("JENKINS_URL", ORIGIN).rstrip("/") != ORIGIN):
        raise gate_error("gate_invalid_request")
    if namespace.command == "gate":
        if (namespace.product not in PRODUCTS or not _branch(namespace.branch) or
                SHA.fullmatch(namespace.sha) is None or KEY.fullmatch(namespace.idempotency_key) is None):
            raise gate_error("gate_invalid_request")
        return {"jenkinsOrigin": ORIGIN, "job": PRODUCTS[namespace.product][0]}
    if namespace.action not in ("status", "resume", "wait", "reconcile") or ID.fullmatch(namespace.operation_id) is None:
        raise gate_error("gate_invalid_request")
    # Both fixed gate products resolve to this profile. Stored request is checked
    # against the current policy before any remote call.
    return {"jenkinsOrigin": ORIGIN, "job": PRODUCTS["alpha"][0]}


def request_for(product, branch, sha, profile):
    job, project, branch_key, sha_key = PRODUCTS[product]
    return {"product": product, "branch": branch, "sha": sha,
            "jenkinsOrigin": ORIGIN, "job": job, "projectId": project,
            "repo": "https://gitlab.example.com/products/%s/%s_ci.git" % (product, product),
            "policy": POLICY,
            "profile": {key: profile[key] for key in
                        ("name", "version", "sourceSha", "implementationSha256", "dirty")},
            "parameters": {branch_key: branch, sha_key: sha}}


def job_url(request):
    return request["jenkinsOrigin"] + "/job/" + "/job/".join(request["job"].split("/")) + "/"


def _positive(value):
    return type(value) is int and 0 < value <= 9223372036854775807


def receipt_for(payload, request):
    if (type(payload) is not dict or payload.get("job") != request["job"] or
            not _positive(payload.get("queueId")) or
            payload.get("queueUrl") != ORIGIN + "/queue/item/%d/" % payload["queueId"]):
        raise read_error("backend_invalid_response")
    return {key: payload[key] for key in ("job", "queueId", "queueUrl")}


def _parameters(row, request, form_values=False):
    values = {}
    actions = row.get("actions")
    if type(actions) is not list:
        return False
    for action in actions:
        if type(action) is not dict:
            return False
        if action.get("_class") != "hudson.model.ParametersAction":
            continue
        if type(action.get("parameters")) is not list:
            return False
        for item in action["parameters"]:
            if type(item) is not dict or type(item.get("name")) is not str:
                return False
            name = item["name"]
            if name in request["parameters"]:
                value = item.get("value")
                if form_values and type(value) in (bool, int):
                    value = json.dumps(value)
                if name in values or type(value) is not str:
                    return False
                values[name] = value
    return values == request["parameters"]


def valid_build(row, request, queue_id, number):
    return (type(row) is dict and _positive(number) and type(row.get("number")) is int and
            row["number"] == number and _positive(row.get("queueId")) and row["queueId"] == queue_id and
            row.get("url") == job_url(request) + "%d/" % number and
            type(row.get("building")) is bool and row.get("result") in obs.BUILD_STATES and
            _parameters(row, request))


class GateBackend(obs.Jkit):
    def __init__(self, environ, deadline):
        # GitLab authority belongs only to the narrow GitLab reader, including
        # during the local backend version probe.
        backend_environ = dict(environ)
        backend_environ.pop("GITLAB_TOKEN", None)
        super(GateBackend, self).__init__(backend_environ, max(0, deadline - time.monotonic()))
        self.deadline = deadline
        if self.version not in ("0.6.0-ext.3", "0.6.0-ext.4", "0.10.1-ext.1", "0.10.1-ext.2", "0.10.1-ext.3", "0.10.1-ext.4", "0.10.1-ext.5"):
            raise gate_error("gate_backend_required")

    def call(self, arguments, request, raw=False):
        arguments = arguments + ["--host", request["jenkinsOrigin"], "--no-color", "--timeout",
                                 "%ss" % max(1, math.ceil(self.deadline - time.monotonic()))]
        if not raw:
            arguments += ["--json"]
        payload, warned = self._capture(arguments)
        if warned or not payload.strip():
            raise read_error("backend_invalid_response")
        return payload if raw else obs._strict_json(payload)

    def submit(self, request):
        args = ["run", request["job"]]
        for name, value in sorted(request["parameters"].items()):
            args += ["--param", name + "=" + value]
        return self.call(args, request)

    def queue(self, request, queue_id):
        return self.call(["queue", "--id", str(queue_id)], request)

    def build(self, request, number):
        return self.call(["status", request["job"], str(number)], request)

    def recent(self, request):
        return self.call(["status", request["job"], "--limit", "20"], request)

    def artifact(self, request, number):
        return self.call(["artifacts", request["job"], str(number), "--download",
                          "ci-gate-evidence.json", "--stdout"], request, raw=True)

    def tests(self, request, number):
        return self.call(["test", request["job"], str(number)], request)


def _advance(store, row, state, code, **changes):
    updated = dict(row, state=state, checks=[{"code": code, "ok": state == "succeeded"}])
    updated.update(changes)
    result = store.advance_gate(row["operationId"], row["revision"], updated)
    # Retain confirmed progress when the shared deadline forbids a later read.
    store._gate_progress = result
    return result


def _recover(backend, request, queue_id):
    rows = backend.recent(request)
    if type(rows) is not list or len(rows) > 20:
        raise read_error("backend_invalid_response")
    numbers = [row.get("number") if type(row) is dict else None for row in rows]
    if any(not _positive(number) for number in numbers) or len(set(numbers)) != len(numbers):
        raise read_error("backend_invalid_response")
    matches = []
    for number in numbers:
        row = backend.build(request, number)
        if valid_build(row, request, queue_id, number):
            matches.append(number)
    return matches[0] if len(matches) == 1 else None


def _poll(store, row, backend, gitlab):
    request, receipt, number = row["request"], row["receipt"], row.get("buildNumber")
    queue_id = receipt["queueId"]
    if number is None:
        try:
            queue = backend.queue(request, queue_id)
        except ControlError:
            number = _recover(backend, request, queue_id)
            if number is None:
                return _advance(store, row, "needs_reconciliation", "queue_recovery_unresolved")
        else:
            if (type(queue) is not dict or type(queue.get("id")) is not int or queue["id"] != queue_id or
                    type(queue.get("task")) is not dict or queue["task"].get("url") != job_url(request) or
                    type(queue.get("cancelled", False)) is not bool):
                return _advance(store, row, "failed", "queue_identity_mismatch")
            if queue.get("cancelled"):
                return _advance(store, row, "failed", "queue_cancelled")
            executable = queue.get("executable")
            if executable is None:
                return _advance(store, row, "queued", "queue_pending")
            if (type(executable) is not dict or not _positive(executable.get("number")) or
                    executable.get("url") != job_url(request) + "%d/" % executable["number"]):
                return _advance(store, row, "failed", "build_identity_mismatch")
            number = executable["number"]
        # Bind the selected build before the next read; crash recovery keeps it.
        row = _advance(store, row, "running", "build_selected", buildNumber=number)
    detail = backend.build(request, number)
    if not valid_build(detail, request, queue_id, number):
        return _advance(store, row, "failed", "build_identity_mismatch")
    if detail["building"]:
        if row["state"] == "verifying":
            return _advance(store, row, "failed", "build_state_regression")
        return _advance(store, row, "running", "build_running")
    if detail["result"] != "SUCCESS":
        return _advance(store, row, "failed", "build_failed")
    row = _advance(store, row, "verifying", "evidence_pending")
    check = verify_evidence(request, detail["url"], backend.artifact(request, number), backend.tests(request, number))
    if not check["ok"]:
        return _advance(store, row, "failed" if check.get("definitive") else "verifying", check["code"])
    row = _advance(store, row, "verifying", "evidence_verified", checks=[check])
    status = gitlab.status(request, detail["url"])
    return _advance(store, row, "succeeded" if status["ok"] else "verifying", status["code"], checks=[check, status])


def _step(store, row, approval, environ, deadline):
    state = row["state"]
    if state in TERMINAL:
        return row
    if state == "submitting":
        return _advance(store, row, "needs_reconciliation", "submission_receipt_lost")
    if state == "needs_reconciliation" and row.get("receipt") is None:
        return row
    if state == "planned" and approval != row["requestHash"]:
        raise gate_error("gate_approval_required")
    backend = GateBackend(environ, deadline)
    gitlab = GitLab(environ, deadline)
    if state == "planned":
        if gitlab.branch(row["request"]) != row["request"]["sha"]:
            return _advance(store, row, "planned", "source_branch_mismatch")
        store.check_deadline()
        row = _advance(store, row, "submitting", "submission_claimed")
        try:
            # From this durable point every exception is uncertain, even if the
            # transport reports a retryable error or the user interrupts it.
            receipt = receipt_for(backend.submit(row["request"]), row["request"])
            return _advance(store, row, "queued", "queue_receipt_saved", receipt=receipt)
        except BaseException:
            # If saving the receipt fails, submitting remains durable. The next
            # resume records reconciliation without ever issuing another POST.
            try:
                row = store.read_gate(row["operationId"])
                return _advance(store, row, "needs_reconciliation", "submission_uncertain")
            except ControlError:
                # Deadline/storage failure cannot erase the durable claim. This
                # is the last known snapshot; the next command can reconcile it.
                return dict(store._gate_progress, checks=[{"code": "submission_uncertain", "ok": False}])
    return _poll(store, row, backend, gitlab)


def _outcome(command, row, profile, options, code=0, warnings=None):
    state = row["state"]
    if command != "op status":
        code = code or {"failed": 5, "submitting": 7, "needs_reconciliation": 7, "verifying": 6}.get(state, 0)
        if state == "planned" and row.get("checks"):
            code = code or 5
    data = {key: row.get(key) for key in ("state", "requestHash", "request", "receipt", "buildNumber", "checks", "revision")}
    data["execution"] = execution_data(options)
    value = make_result(command, SCHEMA, profile, data, operation_id=row["operationId"],
                        target={"jenkinsOrigin": ORIGIN, "job": row["request"]["job"],
                                "builds": [row["buildNumber"]] if row.get("buildNumber") else []},
                        risk={"level": "R1", "policy": POLICY, "decision": "allow"}, warnings=warnings)
    if code:
        value["status"] = "failed"
        value["error"] = {"code": "gate_" + state, "message": "Gate has not passed; inspect its state and checks",
                          "retryable": state in ("queued", "running", "verifying"), "details": {}}
    return value, code


def execute(namespace, profile, options, environ, deadline):
    operation_id = ("op_" + hashlib.sha256(("alpha-beta-jx-gate-key-v1\0" + namespace.idempotency_key).encode("ascii")).hexdigest()
                    if namespace.command == "gate" else namespace.operation_id)
    try:
        with Journal.open_gate(profile["redactionKeys"], environ=environ, deadline=deadline) as store:
            if namespace.command == "gate":
                request = request_for(namespace.product, namespace.branch, namespace.sha, profile)
                request_hash = _hash(request)
                row = store.create_gate({"operationId": operation_id, "requestId": new_request_id(),
                                         "command": "gate", "profile": profile["name"], "requestSha256": request_hash,
                                         "status": "planned", "createdAt": _utc_now()},
                                        {"state": "planned", "requestHash": request_hash, "request": request,
                                         "receipt": None, "buildNumber": None, "checks": []})
                return _outcome("gate", row, profile, options)
            row = store.read_gate(operation_id)
            command = "op " + namespace.action
            if namespace.action == "status":
                return _outcome(command, row, profile, options)
            request = row["request"]
            if (request != request_for(request["product"], request["branch"], request["sha"], profile) or
                    _hash(request) != row["requestHash"]):
                raise gate_error("gate_request_drift")
            with store.gate_lock():
                # Re-read after locking: another foreground resume may have won.
                row = store.read_gate(operation_id)
                while True:
                    store._gate_progress = row
                    try:
                        row = _step(store, row, namespace.approve, environ, deadline)
                    except ControlError as failure:
                        if failure.code == "gate_approval_required":
                            raise
                        # Re-read durable progress instead of persisting an old
                        # snapshot after a later HTTP read or receipt save failed.
                        warnings = []
                        row = store._gate_progress
                        try:
                            row = store.read_gate(operation_id)
                            if row["state"] not in TERMINAL:
                                row = _advance(store, row, row["state"], failure.code)
                        except ControlError:
                            warnings.append("Last confirmed snapshot; the journal may contain later progress. Checks include this foreground attempt.")
                            row = dict(row, checks=row.get("checks", []) + [{"code": failure.code, "ok": False}])
                        return _outcome(command, row, profile, options, failure.exit_code, warnings)
                    if (not (options["wait"] or namespace.action == "wait") or
                            row["state"] in TERMINAL + ("needs_reconciliation", "planned")):
                        return _outcome(command, row, profile, options)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return _outcome(command, row, profile, options, 6)
                    time.sleep(min(1, remaining))
    except ControlError as failure:
        failure.operation_id = operation_id
        raise
    except BaseException as failure:
        safe = gate_error("gate_interrupted" if isinstance(failure, (KeyboardInterrupt, SystemExit)) else "gate_execution_failed")
        safe.operation_id = operation_id
        raise safe from None


def validate(value):
    data = value["data"]
    if (value["command"] not in ("gate", "op status", "op resume", "op wait") or
            type(value["operationId"]) is not str or ID.fullmatch(value["operationId"]) is None or
            data.get("state") not in STATES or not _positive(data.get("revision")) or
            type(data.get("requestHash")) is not str or HASH.fullmatch(data["requestHash"]) is None or
            type(data.get("request")) is not dict or type(data.get("checks")) is not list or
            len(data["checks"]) > 16 or not {"receipt", "buildNumber", "execution"}.issubset(data)):
        raise ValueError("invalid gate result")
    request = data["request"]
    profile = request.get("profile")
    if (request.get("product") not in PRODUCTS or not _branch(request.get("branch")) or
            type(request.get("sha")) is not str or SHA.fullmatch(request["sha"]) is None or
            type(profile) is not dict or profile.get("name") != "alpha-beta" or
            type(profile.get("version")) is not str or not profile["version"] or
            type(profile.get("sourceSha")) is not str or SHA.fullmatch(profile["sourceSha"]) is None or
            type(profile.get("implementationSha256")) is not str or HASH.fullmatch(profile["implementationSha256"]) is None or
            type(profile.get("dirty")) is not bool):
        raise ValueError("invalid gate request")
    expected_request = request_for(request["product"], request["branch"], request["sha"], profile)
    expected_request["policy"] = request.get("policy")
    if (type(request.get("policy")) is not str or re.fullmatch(r"alpha-beta-exact-gate-v[1-9][0-9]*", request["policy"]) is None or
            _hash(request) != data["requestHash"] or request != expected_request):
        raise ValueError("invalid gate request")
    if data.get("receipt") is not None:
        try:
            receipt_for(data["receipt"], request)
        except ControlError:
            raise ValueError("invalid gate receipt")
    if data.get("buildNumber") is not None and not _positive(data["buildNumber"]):
        raise ValueError("invalid gate build")
    expected_target = {"jenkinsOrigin": ORIGIN, "job": request["job"],
                       "builds": [data["buildNumber"]] if data["buildNumber"] else []}
    if (type(value["target"]) is not dict or
            any(value["target"].get(key) != item for key, item in expected_target.items()) or
            any(value["risk"].get(key) != item for key, item in {"level": "R1", "policy": POLICY, "decision": "allow"}.items())):
        raise ValueError("invalid gate target or risk")
    if data["state"] in ("queued", "running", "verifying", "succeeded") and data["receipt"] is None:
        raise ValueError("missing gate receipt")
    if data["state"] in ("running", "verifying", "succeeded") and data["buildNumber"] is None:
        raise ValueError("missing gate build")
    for check in data["checks"]:
        if (type(check) is not dict or type(check.get("code")) is not str or
                re.fullmatch(r"[a-z][a-z0-9_]*", check["code"]) is None or type(check.get("ok")) is not bool):
            raise ValueError("invalid gate check")
        for key in ("testCount", "passCount", "skipCount", "statusId"):
            if key in check and (type(check[key]) is not int or check[key] < (0 if key == "skipCount" else 1)):
                raise ValueError("invalid gate count")
        if "artifactSha256" in check and (type(check["artifactSha256"]) is not str or HASH.fullmatch(check["artifactSha256"]) is None):
            raise ValueError("invalid gate artifact digest")
    if data["state"] == "succeeded" and (not data.get("receipt") or not data.get("buildNumber") or
            not data["checks"] or not all(item.get("ok") is True for item in data["checks"])):
        raise ValueError("invalid gate success")
    if data["state"] == "succeeded":
        if [check["code"] for check in data["checks"]] != ["evidence_verified", "gitlab_success"]:
            raise ValueError("missing gate success evidence")
        artifact, status = data["checks"]
        if (not {"artifactSha256", "testCount", "passCount", "skipCount"}.issubset(artifact) or
                "statusId" not in status or artifact["testCount"] != artifact["passCount"] + artifact["skipCount"]):
            raise ValueError("invalid gate success evidence")
