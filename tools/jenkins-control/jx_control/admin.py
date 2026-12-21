"""Foreground administration. The measured backend owns stdin, plans and receipts."""
import os
import re
import select
import subprocess
import sys
import time

from .errors import ControlError, read_error
from .gate import ORIGIN
from .observation import Jkit, MAX_BACKEND_BYTES, _safe_items, _strict_json
from .process import CaptureError, bounded_output, terminate
from .protocol import make_result, render_json

DOMAINS = ('credentials', 'jobs', 'pipeline', 'system', 'evidence', 'archives', 'local')


def add_parsers(commands):
    admin = commands.add_parser('admin', help='inspect or plan Jenkins administration',
        description='Pass one JSON object of strings on stdin. Plan writes with a stable key. '
                    'Read the receipt with admin local receipt and the same key. See ADMINISTRATION.md.')
    admin.add_argument('domain', choices=DOMAINS)
    admin.add_argument('action')
    admin.add_argument('--idempotency-key', help='stable identity shared by plan, apply and receipt')
    admin.add_argument('--approve', help='exact requestHash from a reviewed plan')
    console = commands.add_parser('console', help='stream filtered log envelopes with --jsonl')
    console.add_argument('job')
    console.add_argument('build', type=int)
    console.add_argument('--regex', help='RE2 pattern on masked lines')
    console.add_argument('--follow', action='store_true')
    console.add_argument('--tail', type=int)
    for parser in (admin, console):
        parser.add_argument('--timeout', type=int, default=30, help='deadline in seconds, 1-120')


def _envelope(command, data, profile, env, level='R0'):
    # Scrub nested string leaves as well as top-level fields.
    leaves = []
    def collect(value):
        if isinstance(value, dict):
            for v in value.values():
                collect(v)
        elif isinstance(value, list):
            for v in value:
                collect(v)
        elif isinstance(value, str):
            leaves.append({'text': value})
    collect(data)
    masked = iter(_safe_items(leaves, profile, env, truncate=False)[0])

    def clean(value):
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items()}
        if isinstance(value, str):
            return next(masked)['text']
        return value
    return make_result(command, 'jx://schemas/v1/envelope', profile, clean(data),
        risk={'level': level, 'policy': 'hash-confirmation' if level == 'R2' else 'read-only',
              'decision': 'allow'})


def _console(args, backend, flags, profile, env, out):
    if not args.jsonl or args.job.startswith('-') or args.build < 1:
        raise read_error('invalid_request')
    cmd = [backend.executable, 'console', args.job, str(args.build)] + flags
    if args.regex is not None:
        cmd.append('--regex=' + args.regex)
    if args.follow:
        cmd.append('--follow')
    if args.tail is not None:
        cmd.append('--tail=' + str(args.tail))
    with subprocess.Popen(cmd, env=backend.environ, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            buf = b''
            summary = None
            total = 0
            while True:
                delay = backend.deadline - time.monotonic()
                if delay <= 0 or not select.select([proc.stdout], [], [], delay)[0]:
                    raise read_error('backend_timeout')
                block = os.read(proc.stdout.fileno(), 32768)
                if not block:
                    break
                total += len(block)
                if total > MAX_BACKEND_BYTES:
                    raise read_error('backend_output_limit')
                buf += block
                while b'\n' in buf:
                    line, buf = buf.split(b'\n', 1)
                    row = _strict_json(line)
                    if summary or type(row) is not dict or row.get('type') not in ('line', 'summary'):
                        raise read_error('backend_invalid_response')
                    record = _envelope('console', row, profile, env)
                    if row['type'] == 'summary':
                        summary = record
                    else:
                        out.write(render_json(record, profile['redactionKeys']))
                        out.flush()
            if buf or not summary or proc.wait(timeout=max(0, backend.deadline-time.monotonic())):
                raise read_error('backend_invalid_response')
            return summary
        except subprocess.TimeoutExpired:
            raise read_error('backend_timeout')
        finally:
            terminate(proc)


def execute(args, profile, env, started, out):
    remote = args.command == 'doctor'
    timeout = 30 if remote else args.timeout
    if (args.yes or args.async_requested or not 1 <= timeout <= 120 or
            env.get('JENKINS_URL', ORIGIN).rstrip('/') != ORIGIN):
        raise read_error('invalid_request')
    backend = Jkit(env, started + timeout - time.monotonic())
    if backend.version != '0.10.1-ext.5':
        raise read_error('admin_backend')
    flags = ['--json', '--host', ORIGIN, '--timeout', str(max(1, timeout-1))+'s']
    if args.command == 'console':
        return _console(args, backend, flags, profile, env, out)
    domain, action, key, approval = ('system', 'health', None, None) if remote else (
        args.domain, args.action, args.idempotency_key, args.approve)
    if (not re.fullmatch('[a-z][a-z0-9-]{0,63}', action) or
            key is not None and not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', key) or
            approval is not None and (not key or not re.fullmatch('[0-9a-f]{64}', approval))):
        raise read_error('invalid_request')
    cmd = [backend.executable, 'admin', domain, action] + flags
    if key:
        cmd.extend(['--idempotency-key', key])
    if approval:
        cmd.extend(['--apply', approval])
    # Never spool a credential request or add it to a detached worker's arguments.
    default = remote or domain == 'local' or sys.stdin.isatty()
    try:
        proc = subprocess.Popen(cmd, env=backend.environ, stdin=subprocess.PIPE if default else sys.stdin,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        code, raw, _ = bounded_output(proc, backend.deadline-time.monotonic(),
                                      MAX_BACKEND_BYTES, input_bytes=b'{}' if default else None)
        if code:
            raise read_error({3:'backend_permission', 4:'admin_approval', 5:'backend_not_found',
                              7:'admin_uncertain'}.get(code, 'admin_uncertain' if approval else 'admin_preflight'))
        data = _strict_json(raw)
        if (type(data) is not dict or data.get('domain') != domain or data.get('action') != action or
                type(data.get('data')) is not dict or
                (approval and data.get('requestHash') != approval) or
                (not approval and data.get('state') != ('planned' if key and domain != 'local' else 'read')) or
                (approval and data.get('state') not in ('accepted', 'verified', 'submitted')) or
                (data.get('state') == 'planned' and not re.fullmatch('[0-9a-f]{64}', data.get('requestHash','')))):
            raise read_error('admin_uncertain' if approval else 'backend_invalid_response')
        return _envelope(args.command, data, profile, env, 'R2' if key and domain != 'local' else 'R0')
    except ControlError as failure:
        if approval and failure.code not in ('admin_approval', 'backend_permission', 'backend_not_found'):
            raise read_error('admin_uncertain')
        raise
    except (OSError, CaptureError, KeyboardInterrupt):
        raise read_error('admin_uncertain' if approval else 'backend_unavailable')
