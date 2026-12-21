import argparse
import copy
import json
import os
import pathlib
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit

from .capabilities import capability_data
from .doctor import run_checks
from .errors import (
    ControlError, EXIT_INTERNAL, EXIT_USAGE, LOCAL_ERROR_SPECS, local_error,
    READ_ERROR_SPECS, read_error, GATE_ERROR_SPECS, gate_error,
    CONFIG_ERROR_SPECS, config_error,
)
from .profiles.base import resolve_profile
from .process import CaptureError, bounded_output
from . import observation, context as workflow, gate, config, operations, controls, extended, pagination, diagnosis, history
from .protocol import (
    make_error, make_result, negotiate_protocol, render_json,
    validate_envelope,
)


SAFE_ERRORS = {
    "invalid_request": "Request arguments are invalid",
    "invalid_protocol": "Protocol major must be an integer",
    "unsupported_protocol": "Requested protocol major is unsupported",
    "profile_not_found": "No compatible profile was found",
    "profile_incompatible": "Requested profile is incompatible",
    "profile_ambiguous": "Profile selection is ambiguous",
    "invalid_target_context": "Target context is invalid",
    "invalid_source_identity": "Target source identity is invalid",
    "profile_provenance_unavailable":
        "Trusted profile provenance is unavailable",
}
_GIT = "/usr/bin/git"
_GIT_OPTIONS = (
    "-c", "core.fsmonitor=false",
    "-c", "core.untrackedCache=false",
    "-c", "core.hooksPath=/dev/null",
)
_GIT_ENV = {
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
    "LANG": "C",
    "LC_ALL": "C",
}
_MAX_GIT_OUTPUT = 65536
_GIT_TIMEOUT_SECONDS = 5


class HelpRequested(Exception):
    def __init__(self, parser):
        self.parser = parser


class HelpAction(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        raise HelpRequested(parser)


class ControlArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        kwargs['add_help'] = False
        kwargs['allow_abbrev'] = False
        kwargs.setdefault('formatter_class', argparse.RawDescriptionHelpFormatter)
        super(ControlArgumentParser, self).__init__(*args, **kwargs)
        self.add_argument('-h', '--help', action=HelpAction, nargs=0,
                          help='show help for this command')

    def error(self, unused_message):
        raise ControlError(
            "invalid_request", SAFE_ERRORS["invalid_request"], EXIT_USAGE
        )

    def exit(self, status=0, message=None):
        del status, message
        raise ControlError(
            "invalid_request", SAFE_ERRORS["invalid_request"], EXIT_USAGE
        )


COMMAND_HELP = {
    'capabilities': 'Discover local commands, protocol and policy support',
    'doctor': 'Check local runtime or query Jenkins health with --remote',
    'history': 'Compare a bounded recent-build window and differing stage graphs',
    'diagnose': 'Find bounded, redacted diagnostic leads, including suspicious SUCCESS builds',
    'status': 'Read one build or a bounded recent-build window',
    'stages': 'Read stages and their outcomes for one build',
    'tests': 'Read test totals and selected failures for one build',
    'diff': 'Compare two distinct numbered builds, older to newer',
    'log': 'Read a redacted log-tail sample; never follow',
    'queue': 'Read queue entries or a receipt for the exact job',
    'artifacts': 'List artifact metadata or download an exact relative path',
    'context': 'Collect bounded build, stage, test and log evidence',
    'triage': 'Diagnose a build with an optional older baseline',
    'running': 'List active builds within an ALPHA/BETA root, folder or job',
    'inspect': 'Read definition and SCM metadata; no raw XML or scripts',
    'sources': 'Read actual build SCM/library provenance, including unresolved revisions',
    'wait': 'Observe an explicit numbered build until completion or the read deadline',
    'operations': 'Find saved gate, config and control operations locally',
    'build': 'Submit one parameterized build with durable recovery',
    'abort': 'Stop one explicitly numbered build with durable recovery',
    'create-scm-job': 'Create one Pipeline from SCM in an existing ALPHA/BETA folder',
    'copy-job': 'Create an absent same-folder job from a guarded source',
    'gate': 'Plan an exact-branch/SHA ALPHA or BETA validation gate locally',
    'op': 'Inspect, advance, wait for or retrieve a saved operation',
    'config': 'Plan, approve, verify or roll back declared configuration changes',
}

COMMAND_EXAMPLES = {
    'capabilities': 'jx --json capabilities',
    'doctor': 'jx --json doctor',
    'history': 'jx --json history ALPHA/example --build-limit 5',
    'diagnose': 'jx --json diagnose ALPHA/example 42 --stage-limit 4 --tail 1000',
    'status': 'jx --json status ALPHA/ci-ops/lib_test --limit 5',
    'stages': 'jx --json stages ALPHA/example 42',
    'tests': 'jx --json tests ALPHA/example 42 --new-failures --baseline 41',
    'diff': 'jx --json diff ALPHA/example 41 42',
    'log': 'jx --json log ALPHA/example 42 --stage Compile --tail 200 --contains ERROR',
    'queue': 'jx --json queue ALPHA/example --id 123',
    'artifacts': 'jx --json artifacts ALPHA/example 42 --download profile/vmprof.tgz --out ./profiles',
    'context': 'jx --json context ALPHA/example 42',
    'triage': 'jx --json triage ALPHA/example 42 --last-green --baseline-limit 100',
    'running': 'jx --json running ALPHA --limit 10',
    'inspect': 'jx --json inspect ALPHA/example',
    'sources': 'jx --json sources ALPHA/example 42',
    'wait': 'jx --json wait ALPHA/example 42 --timeout 120',
    'build': 'jx --async build ALPHA/example BRANCH=main --idempotency-key build-once',
    'abort': 'jx --json abort ALPHA/example 42 --idempotency-key stop-42',
    'create-scm-job': 'jx --json create-scm-job ALPHA/tools/example --branch develop --script-path tools/example.groovy --confirm CREATE --plan',
    'copy-job': 'jx --json copy-job ALPHA/folder/source ALPHA/folder/copy --confirm CREATE --idempotency-key copy-once',
}

CONFIG_HELP = {
    'plan': 'Read the original configuration and save a declared change; no update POST',
    'status': 'Read the local configuration operation and its approval hashes',
    'apply': 'Apply once with the exact requestHash and an unchanged live preimage',
    'verify': 'Reconcile live configuration read-only against the saved plan',
    'rollback-plan': 'Prepare a separate rollbackHash for an applied change',
    'rollback': 'Restore the saved preimage once with the exact rollbackHash',
    'export': 'Export redacted JSON evidence to a new private file; no raw XML',
}


def build_parser():
    parser = ControlArgumentParser(prog="jx", description=(
        'Bounded Jenkins diagnosis and recoverable ALPHA/BETA operations. '
        'Global options precede commands. Use COMMAND --help for details.'),
        epilog='''Start inside a compatible alpha_ci or beta_ci Git checkout:
  jx --json capabilities
  jx --json doctor
  jx --json diagnose ALPHA/ci-ops/lib_test 42
  jx --json history ALPHA/ci-ops/lib_test --build-limit 5
  jx --json triage ALPHA/ci-ops/lib_test 42 --last-green
  jx --async wait ALPHA/ci-ops/lib_test 42 --idempotency-key watch-42

Use help without --json/--jsonl/--yes. For bounded log help: jx --text log --help.
Default success output is JSON. Exit 0 means the request succeeded; inspect the
build result, operation state, warnings, completeness and limits.nextCursor.
--yes does not approve writes. Never retry an uncertain write with a new key.
Agent guide: tools/jenkins-control/AGENT_GUIDE.md (installed: ci/tools/JX_AGENT_GUIDE.md).
Legacy workspace commands: jx help.''')
    parser.add_argument("--protocol", help="requested protocol major (supported: 1)")
    output = parser.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="one strict JSON result envelope (recommended for agents)")
    output.add_argument("--jsonl", action="store_true", help="one JSON envelope per line; not a live event stream")
    output.add_argument("--text", action="store_true", help="readable output; no terminal interaction")
    parser.add_argument("-y", "--yes", action="store_true", help="non-interactive JSON; requests async unless --wait; no approval bypass")
    timing = parser.add_mutually_exclusive_group()
    timing.add_argument("--async", dest="async_requested", action="store_true", help="detach supported operations; retain operationId for recovery")
    timing.add_argument("--wait", action="store_true", help="request foreground execution; still bounded by --timeout")
    parser.add_argument("--profile", help="select compatible profile (alpha-beta); target/context validation still applies")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("capabilities", help=COMMAND_HELP["capabilities"], description=COMMAND_HELP["capabilities"], epilog="Example: " + COMMAND_EXAMPLES["capabilities"])
    from .admin import add_parsers
    add_parsers(commands)
    doctor = commands.add_parser("doctor", help=COMMAND_HELP["doctor"], description=COMMAND_HELP["doctor"], epilog="Example: " + COMMAND_EXAMPLES["doctor"])
    doctor.add_argument("--remote", action="store_true", help="read Jenkins controller health instead of local checks")
    operation_history = commands.add_parser('operations', help=COMMAND_HELP['operations'], description=COMMAND_HELP['operations'], epilog='Example: jx --json operations --kind control --state needs_reconciliation')
    operation_history.add_argument('--kind', choices=('gate', 'config', 'control'), help='filter saved operation kind')
    operation_history.add_argument('--state', choices=operations.STATES, help='filter saved durable state')
    operation_history.add_argument('--limit', type=int, default=100, help='page size (1-1000; default 100), not total history size')
    operation_history.add_argument('--timeout', type=int, default=30, help='per-command/worker-step deadline in seconds (1-120; default 30)')
    operation_history.add_argument('--cursor', help='limits.nextCursor from identical query/profile/source; expires in 1 hour')
    for name in observation.COMMANDS + workflow.COMMANDS + extended.COMMANDS + diagnosis.COMMANDS + history.COMMANDS:
        command = commands.add_parser(name, help=COMMAND_HELP[name],
                                      description=COMMAND_HELP[name],
                                      epilog="Example: " + COMMAND_EXAMPLES[name])
        command.add_argument("target", help="ALPHA/BETA job path or classic Jenkins URL; running also accepts ALPHA or BETA")
        command.add_argument("builds", nargs="*", help="numeric build(s); diff needs two, wait needs one; other reads may resolve latest")
        command.add_argument("--limit", type=int, default=100, help='page size (1-1000; default 100), not total history size')
        command.add_argument("--timeout", type=int, default=30, help='per-command/worker-step deadline in seconds (1-120; default 30)')
        command.add_argument("--cursor", help='limits.nextCursor from identical query/profile/source; expires in 1 hour')
        if name == 'history':
            command.add_argument('--build-limit', type=int, default=5, help='recent builds compared (1–20; default 5); --limit controls page size')
        if name == 'diagnose':
            command.add_argument('--tail', type=int, default=1000, help='console/stage tail lines (1–1000); sampled evidence only')
            command.add_argument('--stage-limit', type=int, default=4, help='failed stages sampled (1–4), exact node IDs')
        if name == "wait":
            command.add_argument("--worker-timeout", type=int, default=3600, help='detached worker lifetime in seconds (1-86400; default 3600)')
            command.add_argument("--idempotency-key", help='stable request key; reuse it for recovery, omitted key starts a new operation')
            command.add_argument("--async", dest="command_async", action="store_true", help='start a detached worker for this operation')
        if name == "triage":
            baseline = command.add_mutually_exclusive_group()
            baseline.add_argument("--baseline", help='older numeric control build')
            baseline.add_argument('--last-green', action='store_true', help='find latest older completed SUCCESS')
            command.add_argument('--baseline-limit', type=int, default=100,
                                 help='recent builds searched by --last-green (1–1000)')
        if name == "tests":
            command.add_argument("--failed", action="store_true", help='select FAILED and REGRESSION test cases')
            command.add_argument("--new-failures", action="store_true", help='compare failures against --baseline or the preceding numeric build')
            command.add_argument('--baseline', help='older control for --new-failures')
        if name == 'log':
            sample = command.add_mutually_exclusive_group()
            sample.add_argument('--tail', type=int, help='sample last 1–1000 lines (default 80); never follow')
            sample.add_argument('--head', type=int, help='sample first 1–1000 lines; pages start at the beginning')
            stage = command.add_mutually_exclusive_group()
            stage.add_argument('--stage', help='select a Pipeline stage by unambiguous name/path')
            stage.add_argument('--stage-id', help='select the exact stage/node ID from stages output')
            search = command.add_mutually_exclusive_group()
            search.add_argument('--contains', help='one literal match after redaction')
            search.add_argument('--any-of', action='append', default=[], help='repeat 1–16 literals; select lines matching any term after redaction')
            command.add_argument('--ignore-case', action='store_true', help='case-insensitive literal search with --contains or --any-of')
        if name == 'artifacts':
            command.add_argument('--download', metavar='PATH', help='exact artifact-relative path (explicit build required, 512 MiB maximum)')
            command.add_argument('--out', metavar='DIR', help='save the complete file under its basename in this directory')
        if name == 'queue':
            command.add_argument('--id', dest='queue_id', help='inspect one queue receipt for this exact job')
    for name in controls.COMMANDS:
        command = commands.add_parser(name, help=COMMAND_HELP[name],
                                      description=COMMAND_HELP[name],
                                      epilog="Example: " + COMMAND_EXAMPLES[name])
        command.add_argument('target', help='explicit ALPHA/BETA job path or classic Jenkins URL')
        if name == 'build':
            command.add_argument('parameters',nargs='*', help='KEY=VALUE build parameters; secret values are refused')
            command.add_argument('--param','-p',action='append',default=[], help='repeatable KEY=VALUE parameter')
        elif name == 'abort':
            command.add_argument('builds',nargs='*', help='required explicit positive build number (or numbered target URL)')
        elif name == 'create-scm-job':
            command.add_argument('--branch', required=True, help='literal branch in the corresponding alpha_ci or beta_ci repository')
            command.add_argument('--script-path', required=True, help='repository-relative Jenkinsfile or Groovy script')
            command.add_argument('--confirm', required=True, choices=('CREATE',), help='confirm creation of this job')
        else:
            command.add_argument('destination', help='absent plain job path in the same folder; never overwrites')
            command.add_argument('--confirm',choices=('CREATE',), help='required copy creation confirmation; automatic triggers/managed branch jobs refused')
        command.add_argument('--idempotency-key', help='stable request key; reuse it for recovery, omitted key starts a new operation')
        command.add_argument('--plan',action='store_true', help='save request without a mutation; op resume can later submit it')
        command.add_argument('--timeout',type=int,default=30, help='per-command/worker-step deadline in seconds (1-120; default 30)')
        command.add_argument('--worker-timeout',type=int,default=3600, help='detached worker lifetime in seconds (1-86400; default 3600)')
        timing = command.add_mutually_exclusive_group()
        timing.add_argument('--async',dest='command_async',action='store_true', help='start a detached worker for this operation')
        timing.add_argument('--wait',dest='command_wait',action='store_true', help='foreground progression within the step deadline')
    planning = commands.add_parser("gate", help=COMMAND_HELP['gate'], description=COMMAND_HELP['gate'],
        epilog='Plan only. Review data.request and data.requestHash, then use op resume ID --approve HASH.\nExample: jx --json gate alpha --branch "$BRANCH" --sha "$SHA" --idempotency-key "$KEY"')
    planning.add_argument("product", choices=("alpha", "beta"), help="declared product validation gate")
    planning.add_argument("--branch", required=True, help="remote GitLab branch to validate")
    planning.add_argument("--sha", required=True, help="exact lowercase 40-character commit SHA; checked again before submission")
    planning.add_argument("--idempotency-key", required=True, help='required stable request key; reuse it for recovery')
    planning.add_argument("--timeout", type=int, default=30, help='per-command/worker-step deadline in seconds (1-120; default 30)')
    operation = commands.add_parser("op", help=COMMAND_HELP['op'], description=COMMAND_HELP['op'],
        epilog='''status resolves acknowledged queue receipts and reports worker progress.
result reads the durable outcome; reconcile searches for an uncertain build without submitting.
resume/wait may advance controls or submit an approved gate; config operations
only verify/reconcile here. Use config apply/rollback for approved config writes.
Never recover an uncertain mutation by submitting a fresh idempotency key.
Examples:
  jx --json op status "$OPERATION_ID"
  jx --json op result "$OPERATION_ID"
  jx --json op reconcile "$OPERATION_ID"
  jx --async op resume "$OPERATION_ID" --worker-timeout 3600''')
    operation.add_argument("action", choices=("status", "resume", "wait", "result", "reconcile"), help="reconcile checks uncertain build submissions without posting; resume/wait may advance an authorized operation")
    operation.add_argument("operation_id", help='saved top-level operationId (op_...)')
    operation.add_argument("--approve", help="exact saved gate requestHash after review; --yes supplies no approval")
    operation.add_argument("--timeout", type=int, default=30, help='per-command/worker-step deadline in seconds (1-120; default 30)')
    operation.add_argument("--worker-timeout",type=int,default=3600, help='detached worker lifetime in seconds (1-86400; default 3600)')
    operation.add_argument("--async",dest="command_async",action="store_true", help='start a detached worker for this operation')
    configuration = commands.add_parser('config', help=COMMAND_HELP['config'], description=COMMAND_HELP['config'],
        epilog='Start with config plan --help. Apply uses requestHash; rollback needs a separate rollbackHash.\nGeneric op resume/wait never applies configuration.')
    actions = configuration.add_subparsers(dest='action')
    for action in config.ACTIONS:
        command = actions.add_parser(action, help=CONFIG_HELP[action], description=CONFIG_HELP[action],
            epilog='Review saved intent, changes and hashes. --yes does not grant approval.\nSee tools/jenkins-control/AGENT_GUIDE.md and README.md for the full lifecycle.')
        command.add_argument('--timeout', type=int, default=30, help='per-command/worker-step deadline in seconds (1-120; default 30)')
        command.add_argument('--worker-timeout',type=int,default=3600, help='detached worker lifetime in seconds (1-86400; default 3600)')
        command.add_argument('--async',dest='command_async',action='store_true', help='start a detached worker for this operation')
        if action == 'plan':
            command.add_argument('type', choices=config.policy.TYPES, help='allowlisted configuration intent; not arbitrary XML replacement')
            command.add_argument('job', help='explicit job path permitted by the selected declared intent')
            command.add_argument('--idempotency-key', required=True, help='required stable request key; reuse it for recovery')
            command.add_argument('--from-xml', help='bounded original XML file instead of a live configuration read')
            command.add_argument('--parameter', help='declared parameter for parameter-default or bootstrap-sha-parameter')
            command.add_argument('--source-sha', help='exact lowercase 40-character bootstrap SCM SHA')
            command.add_argument('--expected-timer', help='exact timer spec to remove; must match live configuration')
        else:
            command.add_argument('operation_id', help='saved top-level operationId (op_...)')
            if action in ('apply', 'rollback'):
                command.add_argument('--approve', help='exact requestHash for apply, separate rollbackHash for rollback')
            if action == 'export':
                command.add_argument('--out', required=True, help='new private JSON manifest file; existing files are refused')
    return parser


def normalize_options(namespace):
    output = "jsonl" if namespace.jsonl else (
        "json" if namespace.json or namespace.yes else "human"
    )
    return {
        "nonInteractive": bool(namespace.yes),
        "output": output,
        "async": bool(
            namespace.async_requested or getattr(namespace,"command_async",False) or
            (namespace.yes and not (namespace.wait or getattr(namespace,"command_wait",False)))
        ),
        "wait": bool(namespace.wait or getattr(namespace,"command_wait",False)),
    }


def _safe_remote(value):
    if type(value) is not str or not value:
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        host = parsed.hostname
        if parsed.port:
            host += ":" + str(parsed.port)
        return parsed.scheme + "://" + host + parsed.path
    except ValueError:
        return None


def _bounded_output(process, deadline=None):
    try:
        timeout = _GIT_TIMEOUT_SECONDS if deadline is None else min(_GIT_TIMEOUT_SECONDS, max(0, deadline - time.monotonic()))
        return bounded_output(process, timeout, _MAX_GIT_OUTPUT)
    except CaptureError:
        return None


def _git_remote(cwd, deadline=None):
    try:
        if deadline is not None and deadline <= time.monotonic():
            return None
        metadata = os.lstat(_GIT)
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or
                metadata.st_mode & 0o022 or not os.access(_GIT, os.X_OK)):
            return None
        process = subprocess.Popen(
            [_GIT] + list(_GIT_OPTIONS) + [
                "config", "--get", "remote.origin.url",
            ],
            cwd=str(cwd), env=dict(_GIT_ENV), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True,
        )
        result = _bounded_output(process, deadline)
        if result is None:
            return None
    except (OSError, ValueError):
        return None
    return_code, stdout, stderr = result
    if return_code != 0 or stderr:
        return None
    try:
        value = stdout.decode("utf-8").rstrip("\n")
    except UnicodeError:
        return None
    if stdout != (value + "\n").encode("utf-8"):
        return None
    return _safe_remote(value)


def _default_context(cwd, environ, deadline=None):
    del environ
    path = pathlib.Path(cwd)
    return {
        "repoRemote": _git_remote(path, deadline),
        "workspacePath": str(path.resolve()),
        "jenkinsOrigin": None,
        "job": None,
        "sourceSha": None,
    }


def _safe_failure(failure):
    if failure.code in CONFIG_ERROR_SPECS:
        return config_error(failure.code, failure.details)
    if failure.code in GATE_ERROR_SPECS:
        return gate_error(failure.code, failure.details)
    if failure.code in READ_ERROR_SPECS:
        return read_error(failure.code)
    if failure.code in LOCAL_ERROR_SPECS:
        return local_error(
            failure.code, failure.details, next_actions=failure.next_actions
        )
    message = SAFE_ERRORS.get(failure.code)
    if message is None:
        return ControlError(
            "internal_error", "Internal control-plane failure", EXIT_INTERNAL
        )
    return ControlError(
        failure.code, message, failure.exit_code,
        retryable=failure.retryable, next_actions=failure.next_actions,
    )


def _internal_error():
    return ControlError(
        "internal_error", "Internal control-plane failure", EXIT_INTERNAL
    )


def _write_envelope(value, profile, machine, stdout, stderr, text=False):
    keys = () if profile is None else tuple(profile["redactionKeys"])
    rendered = render_json(value, keys)
    if text and value['status'] == 'succeeded':
        from .rendering import render_text
        stdout.write(render_text(json.loads(rendered)))
        return
    if machine or value["status"] == "succeeded":
        stdout.write(rendered)
    else:
        safe = json.loads(rendered)
        stderr.write("jx-control: %s\n" % safe["error"]["message"])


def _write_error(command, failure, profile, machine, stdout, stderr):
    safe_failure = _safe_failure(failure)
    value = make_error(command, safe_failure, profile=profile)
    operation_id = getattr(failure, "operation_id", None)
    if type(operation_id) is str and gate.ID.fullmatch(operation_id):
        value["operationId"] = operation_id
    _write_envelope(value, profile, machine, stdout, stderr)
    return safe_failure.exit_code


def _doctor_envelope(profile, data):
    failed = [
        item["name"] for item in data["checks"] if item["status"] == "fail"
    ]
    if not failed:
        return make_result(
            "doctor", "jx://schemas/v1/doctor-result", profile, data
        ), 0
    failure = local_error("doctor_failed", {"failedChecks": failed})
    value = make_error("doctor", failure, profile=profile)
    value["schema"] = "jx://schemas/v1/doctor-result"
    value["data"] = data
    validate_envelope(value)
    return value, failure.exit_code


def _page_query(namespace,target):
    keys=('command','target','builds','kind','state','failed','new_failures','baseline','last_green','baseline_limit','tail','head','stage','stage_id','contains','any_of','ignore_case','stage_limit','build_limit','queue_id')
    return {key:getattr(namespace,key,None) for key in keys}


def _launch(value,arguments,namespace,profile,environ,cwd):
    from . import worker
    return worker.launch(value,arguments,profile,environ,cwd or os.getcwd(),getattr(namespace,'worker_timeout',3600))


def _operation(namespace,profile,options,environ,deadline,cwd):
    from .journal import Journal
    from . import worker
    with Journal.open_gate(profile['redactionKeys'],environ=environ,deadline=deadline) as store:
        kind = store.workflow_kind(namespace.operation_id)
        control = store.read_control(namespace.operation_id) if kind == 'control' else None
    worker_profile = profile
    if (control and control['request']['action'] == 'build' and namespace.action in ('result','status','wait')
            and all(control['request']['profile'][k] == profile[k] for k in ('name', 'version'))):
        worker_profile = dict(profile, **control['request']['profile'])
    if namespace.action == 'result' and worker.status(namespace.operation_id,worker_profile,environ) is not None:
        value = worker.result(namespace.operation_id,worker_profile,environ)
        metadata = value.get('data',{}).get('execution',{}).get('worker',{})
        if control and control['request']['action'] == 'build' and (
                control.get('receipt') or control['state'] in controls.TERMINAL):
            value, code = controls.outcome('op result', control, profile, options)
            value['data']['execution']['worker'] = metadata
            return value, code
        if metadata.get('state') in ('failed','deadline','interrupted'):
            value['status']='failed'
            if not value.get('error'):
                value['error']={'code':metadata.get('code') or 'worker_failed','message':'Background operation did not complete; inspect the last durable state','retryable':False,'details':metadata.get('exception',{})}
            return value,7
        return value,0 if value['status']=='succeeded' else 7
    if kind not in ('gate','config','control'):
        raise gate_error('operation_not_found')
    if namespace.action == 'reconcile':
        if kind != 'control' or options['async'] or namespace.approve:
            raise read_error('control_invalid_request')
        return controls.operate(namespace,profile,options,environ,deadline)
    background=options['async'] and namespace.action in ('resume','wait') and environ.get('JX_WORKER')!='1'
    action=copy.copy(namespace)
    if background or namespace.action=='result' and kind != 'control':action.action='status'
    if kind=='control':
        value,code=controls.operate(action,profile,options,environ,deadline)
    elif kind=='gate':
        value,code=gate.execute(action,profile,options,environ,deadline)
    else:
        action.action='verify' if action.action in ('resume','wait') else 'status'
        while True:
            value,code=config.execute(action,profile,options,environ,deadline)
            if namespace.action!='wait' or background or value['data']['state'] not in ('applying','rolling_back') or time.monotonic()>=deadline:break
            time.sleep(min(1,max(0,deadline-time.monotonic())))
    if background and value['data']['state'] in ('succeeded','failed','not_submitted','needs_reconciliation','applied','rolled_back'):
        return value,code
    if background:
        if control and control['request']['profile'] != {k:profile[k] for k in controls.PROFILE_FIELDS}:
            raise read_error('control_request_drift')
        if value['status']=='failed' and value['data']['state'] in ('queued','running','verifying'):
            value=dict(value,status='succeeded',error=None)
        if kind=='config':
            child=['--json','config','verify',namespace.operation_id,'--timeout','120']
        else:
            if kind=='gate' and value['data']['state']=='planned' and namespace.approve!=value['data']['requestHash']:
                raise gate_error('gate_approval_required')
            child=['--json','op','resume',namespace.operation_id,'--timeout','120']
            if namespace.approve:child+=['--approve',namespace.approve]
        return _launch(value,child,namespace,profile,environ,cwd),0
    meta=worker.status(namespace.operation_id,worker_profile,environ)
    if meta is not None:
        value['data']['execution']['worker']=meta
    return value,code


def main(argv=None, environ=None, cwd=None, stdout=None, stderr=None,
         context=None, started=None):
    started = time.monotonic() if started is None else started
    arguments = list(sys.argv[1:] if argv is None else argv)
    values = os.environ if environ is None else environ
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    machine = any(
        item in arguments for item in ("--json", "--jsonl", "-y", "--yes")
    )
    command = next(
        (item for item in arguments if item in (("admin", "console", "capabilities", "doctor", 'operations') + observation.COMMANDS + workflow.COMMANDS + extended.COMMANDS + diagnosis.COMMANDS + history.COMMANDS + controls.COMMANDS + gate.COMMANDS + config.COMMANDS)),
        "unknown",
    )
    profile = None
    known_operation = None
    try:
        try:
            namespace = build_parser().parse_args(arguments)
        except HelpRequested as requested:
            if machine:
                raise ControlError('invalid_request', SAFE_ERRORS['invalid_request'], EXIT_USAGE)
            requested.parser.print_help(file=out)
            return 0
        except SystemExit:
            raise ControlError(
                "invalid_request", SAFE_ERRORS["invalid_request"], EXIT_USAGE
            )
        if not namespace.command:
            raise ControlError(
                "invalid_request", SAFE_ERRORS["invalid_request"], EXIT_USAGE
            )
        if namespace.text and namespace.yes:
            raise ControlError('invalid_request', SAFE_ERRORS['invalid_request'], EXIT_USAGE)
        command = namespace.command
        negotiate_protocol(namespace.protocol)
        options = normalize_options(namespace)
        if options['async'] and options['wait']:
            raise read_error('invalid_request')
        target = None
        if not 1 <= getattr(namespace,'worker_timeout',3600) <= 86400:
            raise read_error('invalid_read_limits')
        if namespace.command in controls.COMMANDS:
            target=controls.prepare(namespace,values)
            known_operation=controls.operation_id(namespace.idempotency_key)
            selected_context={'jenkinsOrigin':target['jenkinsOrigin'],'job':target['job']}
        elif namespace.command in history.COMMANDS:
            target = history.prepare(namespace, values)
            selected_context = {'jenkinsOrigin': target['jenkinsOrigin'], 'job': target['job']}
        elif namespace.command in diagnosis.COMMANDS:
            target = diagnosis.prepare(namespace, values)
            selected_context = {'jenkinsOrigin': target['jenkinsOrigin'], 'job': target['job']}
        elif namespace.command in extended.COMMANDS:
            target=extended.prepare(namespace,values)
            selected_context={'jenkinsOrigin':target['jenkinsOrigin'],'job':target['job']+'/' if target['job'] in ('ALPHA','BETA') else target['job']}
        elif namespace.command == 'config':
            if not namespace.action:
                raise config_error('config_invalid_request')
            if namespace.action == 'plan':
                if config.KEY.fullmatch(namespace.idempotency_key):
                    known_operation = config.operation_id(namespace.idempotency_key)
            elif config.ID.fullmatch(namespace.operation_id):
                known_operation = namespace.operation_id
            selected_context = config.prepare(namespace, values)
        elif namespace.command in gate.COMMANDS:
            selected_context = gate.prepare(namespace, values) if getattr(namespace,"action",None) != "result" else {"jenkinsOrigin":gate.ORIGIN,"job":"ALPHA/ci-ops/lib_test"}
            if namespace.command=="op" and gate.ID.fullmatch(namespace.operation_id) is None:
                raise gate_error("gate_invalid_request")
            if namespace.command == "op":
                known_operation = namespace.operation_id
        elif namespace.command in observation.COMMANDS + workflow.COMMANDS + extended.COMMANDS + diagnosis.COMMANDS + history.COMMANDS + controls.COMMANDS:
            adapter = workflow if namespace.command in workflow.COMMANDS else observation
            target = adapter.prepare(namespace, values)
            # The explicitly selected job is authoritative; the tooling checkout
            # can be ALPHA while the requested observation belongs to BETA.
            selected_context = {"jenkinsOrigin": target["jenkinsOrigin"],
                                "job": target["job"]}
        else:
            if namespace.command == 'operations':
                operations.prepare(namespace)
            selected_context = (
                _default_context(cwd or os.getcwd(), values,
                                 deadline=started + namespace.timeout if namespace.command == 'operations' else None)
                if context is None else context
            )
        if namespace.command in observation.COMMANDS + workflow.COMMANDS + extended.COMMANDS + diagnosis.COMMANDS + history.COMMANDS + controls.COMMANDS:
            if started + namespace.timeout <= time.monotonic():
                raise read_error('backend_timeout')
            profile = resolve_profile(selected_context, namespace.profile, deadline=started + namespace.timeout)
        elif namespace.command in gate.COMMANDS + config.COMMANDS + ('operations',):
            profile = resolve_profile(selected_context, namespace.profile, deadline=started + namespace.timeout)
        else:
            profile = resolve_profile(selected_context, namespace.profile)
        if namespace.command in ("admin", "console") or getattr(namespace, "remote", False):
            from .admin import execute
            value = execute(namespace, profile, values, started, out)
            exit_code = 0
        elif namespace.command == "capabilities":
            value = make_result(
                "capabilities", "jx://schemas/v1/capabilities-result",
                profile, capability_data(profile, options),
            )
            exit_code = 0
        elif namespace.command in controls.COMMANDS or namespace.command == 'wait' and options['async'] and values.get('JX_WORKER') != '1':
            if namespace.command=='wait':
                if namespace.cursor:raise read_error('invalid_request')
                controls.prepare(namespace,values)
            value,exit_code=controls.execute(namespace,profile,options,values,started+namespace.timeout)
            known_operation=value['operationId']
            if options['async'] and not getattr(namespace,'plan',False) and values.get('JX_WORKER') != '1' and value['data']['state'] not in controls.TERMINAL:
                value=_launch(value,['--json','op','resume',known_operation,'--timeout','120'],namespace,profile,values,cwd)
                exit_code=0
        elif namespace.command in observation.COMMANDS + workflow.COMMANDS + extended.COMMANDS + diagnosis.COMMANDS + history.COMMANDS + ('operations',):
            query=_page_query(namespace,target)
            if namespace.cursor:
                value=pagination.resume(namespace.cursor,query,profile,values,namespace.limit)
                if namespace.command=='log' and namespace.head is None:value['data']['items'].reverse()
            else:
                namespace.page_query=query
                if namespace.command=='operations':
                    value=operations.observe(namespace,profile,options,values,started+namespace.timeout)
                else:
                    adapter=history if namespace.command in history.COMMANDS else diagnosis if namespace.command in diagnosis.COMMANDS else extended if namespace.command in extended.COMMANDS else workflow if namespace.command in workflow.COMMANDS else observation
                    value=adapter.observe(namespace,target,profile,options,values,started=started)
            exit_code=0
        elif namespace.command == 'op':
            value,exit_code=_operation(namespace,profile,options,values,started+namespace.timeout,cwd)
        elif namespace.command == 'gate':
            value,exit_code=gate.execute(namespace,profile,options,values,started+namespace.timeout)
        elif namespace.command == 'config':
            if options['async'] and namespace.action in ('apply','rollback','verify') and values.get('JX_WORKER') != '1':
                status=copy.copy(namespace);status.action='status'
                value,exit_code=config.execute(status,profile,options,values,started+namespace.timeout)
                expected=value['data']['requestHash'] if namespace.action=='apply' else value['data']['rollbackHash']
                if namespace.action in ('apply','rollback') and (expected is None or namespace.approve != expected):
                    raise config_error('config_approval_required')
                child=['--json','config',namespace.action,namespace.operation_id,'--timeout','120']
                if getattr(namespace,'approve',None):child+=['--approve',namespace.approve]
                value=_launch(value,child,namespace,profile,values,cwd);exit_code=0
            else:
                value,exit_code=config.execute(namespace,profile,options,values,started+namespace.timeout)
        else:
            value, exit_code = _doctor_envelope(
                profile, run_checks(profile, options, values)
            )
        _write_envelope(value, profile, machine, out, err, text=namespace.text)
        return exit_code
    except ControlError as failure:
        if known_operation is not None:
            failure.operation_id = known_operation
        return _write_error(
            command, failure, profile, machine, out, err
        )
    except (Exception, KeyboardInterrupt) as failure:
        safe = _internal_error()
        if known_operation is not None:
            if command == 'config':
                safe = config_error('config_interrupted' if isinstance(failure, KeyboardInterrupt) else 'config_execution_failed')
            else:
                safe = gate_error("gate_interrupted" if isinstance(failure, KeyboardInterrupt) else "gate_execution_failed")
            safe.operation_id = known_operation
        return _write_error(
            command, safe, profile, machine, out, err
        )
