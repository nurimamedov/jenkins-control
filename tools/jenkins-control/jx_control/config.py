"""Declared configuration lifecycle with durable, never-replayed write claims."""
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import time

from . import config_policy as policy, evidence, observation as obs
from .capabilities import execution_data
from .errors import ControlError, config_error, gate_error, read_error
from .gate import HASH, ID, KEY, ORIGIN, _hash
from .journal import Journal, _utc_now
from .process import CaptureError, bounded_output
from .protocol import make_result, new_request_id

COMMANDS = ('config',)
ACTIONS = ('plan', 'status', 'apply', 'verify', 'rollback-plan', 'rollback', 'export')
STATES = ('planned', 'applying', 'applied', 'rollback_planned', 'rolling_back',
          'rolled_back', 'needs_reconciliation')
SCHEMA = 'jx://schemas/v1/config-result'


def operation_id(key):
    return 'op_' + hashlib.sha256(('alpha-beta-jx-config-key-v1\0' + key).encode('ascii')).hexdigest()


def prepare(args, environ):
    if (not 1 <= args.timeout <= 120 or args.action not in ACTIONS or
            environ.get('JENKINS_URL', ORIGIN).rstrip('/') != ORIGIN):
        raise config_error('config_invalid_request')
    if args.action == 'plan':
        if KEY.fullmatch(args.idempotency_key) is None:
            raise config_error('config_invalid_request')
        wanted = policy.intent(args.type, args.job, args.parameter, args.source_sha, args.expected_timer)
        return {'jenkinsOrigin': ORIGIN, 'job': wanted['job']}
    if ID.fullmatch(args.operation_id) is None:
        raise config_error('config_invalid_request')
    approval = getattr(args, 'approve', None)
    if approval is not None and HASH.fullmatch(approval) is None:
        raise config_error('config_approval_required')
    return {'jenkinsOrigin': ORIGIN, 'job': 'ALPHA/ci-ops/lib_test'}


class ConfigBackend(obs.Jkit):
    def __init__(self, environ, deadline):
        values = dict(environ)
        values.pop('GITLAB_TOKEN', None)
        super(ConfigBackend, self).__init__(values, max(0, deadline - time.monotonic()))
        self.deadline = deadline
        if self.version not in ('0.6.0-ext.4', '0.10.1-ext.1', '0.10.1-ext.2', '0.10.1-ext.3', '0.10.1-ext.4', '0.10.1-ext.5'):
            raise config_error('config_backend_required')

    def _capture(self, arguments, payload=None):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise config_error('config_deadline')
        process = None
        try:
            process = subprocess.Popen([self.executable] + arguments, env=self.environ,
                                       stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
            code, out, err = bounded_output(process, remaining, policy.MAX_XML, input_bytes=payload)
        except (CaptureError, OSError) as failure:
            if isinstance(failure, CaptureError):
                code = {'timeout': 'backend_timeout', 'output_limit': 'backend_output_limit'}.get(
                    str(failure), 'backend_invalid_response')
            else:
                code = 'backend_unavailable'
            running_post = arguments[0] == 'run' and process is not None
            if running_post and code == 'backend_unavailable':
                code = 'backend_failed'
            error = read_error(code)
            if arguments[0] == 'run':
                error.details = {'phase': 'process_started' if running_post else 'before_post',
                                 'exception': type(failure).__name__, 'processExit': process.returncode if running_post else None}
            raise error from None
        if code != 0 or err:
            self._command_failure(arguments, code, out, err)
        return out, False

    def _command_failure(self, arguments, code, out, err):
        raise read_error('backend_failed')

    def _args(self, request, action):
        return ['job-config', action, request['intent']['job'], '--host', ORIGIN,
                '--no-color', '--timeout', '%ss' % max(1, math.ceil(self.deadline - time.monotonic()))]

    def get(self, request):
        out, unused = self._capture(self._args(request, 'get') + ['--stdout'])
        policy.xml(out)
        return out

    def update(self, request, payload):
        policy.xml(payload)
        out, unused = self._capture(self._args(request, 'update') + ['--stdin', '--json'], payload)
        return obs._strict_json(out)


def _local_xml(path, deadline):
    if time.monotonic() >= deadline:
        raise config_error('config_deadline')
    descriptor = None
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= policy.MAX_XML:
            raise config_error('config_invalid_request')
        chunks, count = [], 0
        while True:
            if time.monotonic() >= deadline:
                raise config_error('config_deadline')
            chunk = os.read(descriptor, min(65536, policy.MAX_XML + 1 - count))
            if not chunk:
                break
            chunks.append(chunk)
            count += len(chunk)
            if count > policy.MAX_XML:
                raise config_error('config_invalid_request')
        after = os.fstat(descriptor)
        if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise config_error('config_invalid_request')
        payload = b''.join(chunks)
        policy.xml(payload)
        return payload
    except OSError:
        raise config_error('config_invalid_request') from None
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _provenance(profile):
    return {'profile': {key: profile[key] for key in
                       ('name', 'version', 'sourceSha', 'implementationSha256', 'dirty')},
            'tool': policy.identity(profile),
            'policyImplementationSha256': policy.implementation_digest()}


def _request(wanted, source, before, candidate, legacy_plan, profile):
    return {'intent': wanted, 'input': source, 'jenkinsOrigin': ORIGIN,
            'policy': policy.POLICY, 'provenance': _provenance(profile),
            'legacyPlan': legacy_plan, 'beforeBlob': policy.digest(before),
            'candidateBlob': policy.digest(candidate)}


def _check_request(store, row, profile):
    request = row['request']
    wanted = request['intent']
    policy.intent(wanted['type'], wanted['job'], wanted['parameter'], wanted['sourceSha'], wanted['expectedTimer'])
    before = store.read_blob(request['beforeBlob'])
    candidate = store.read_blob(request['candidateBlob'])
    plan, regenerated = policy.plan(wanted, before, policy.identity(profile))
    if (candidate != regenerated or _hash(request) != row['requestHash'] or
            request != _request(wanted, request['input'], before, candidate, plan, profile)):
        raise config_error('config_request_drift')
    store.check_deadline()
    return before, candidate


def _advance(store, row, state, code, check=None, **changes):
    check = check or {'code': code, 'ok': code in ('applied_verified', 'restored_verified', 'rollback_planned')}
    row = store.advance_config(row['operationId'], row['revision'], dict(row, state=state, checks=[check], **changes))
    store._config_progress = row
    return row


def _verify(store, row, backend, before, candidate, persist=True):
    request = row['request']
    rollback = row['direction'] == 'rollback' and row.get('rollbackClaim') is True
    observed = backend.get(request)
    if row.get('applyClaim') is not True:
        return row, {'code': 'not_applied_by_operation', 'ok': False,
                     'observedSha256': policy.digest(observed)}
    check = policy.verify(request['intent'], request['legacyPlan'], observed,
                          before if rollback else candidate, before,
                          request['provenance']['tool'], rollback=rollback)
    if persist and row['state'] != 'rolled_back':
        changes = {}
        if not rollback and row.get('applyResult') is None:
            store.put_blob(observed)
            changes['applyResult'] = {'observedSha256': check['observedSha256'], 'verified': True}
        state = 'rolled_back' if rollback else ('rollback_planned' if row['state'] == 'rollback_planned' else 'applied')
        row = _advance(store, row, state, check['code'], check=check, **changes)
    return row, check


def _rollback_hash(row):
    return _hash({'operationId': row['operationId'], 'requestHash': row['requestHash'],
                  'restoreSha256': row['request']['beforeBlob'],
                  'postimageSha256': row['applyResult']['observedSha256'], 'direction': 'rollback'})


def _step(store, row, args, environ, deadline, profile):
    action, state = args.action, row['state']
    if action in ('apply', 'rollback'):
        expected = row['requestHash'] if action == 'apply' else row.get('rollbackHash')
        if expected is None or args.approve != expected:
            raise config_error('config_approval_required')
    before, candidate = _check_request(store, row, profile)
    if action == 'rollback-plan' and (row.get('applyClaim') is not True or row.get('applyResult') is None or
                                     state not in ('applied', 'rollback_planned')):
        raise gate_error('invalid_transition')
    if action == 'rollback' and row.get('rollbackBaseline') is None:
        raise gate_error('invalid_transition')
    backend = ConfigBackend(environ, deadline)
    if action == 'verify':
        return _verify(store, row, backend, before, candidate)
    if action == 'rollback-plan':
        observed = backend.get(row['request'])
        if policy.digest(observed) != row['applyResult']['observedSha256']:
            raise config_error('config_preimage_mismatch')
        policy.verify(row['request']['intent'], row['request']['legacyPlan'], observed, candidate,
                      before, row['request']['provenance']['tool'])
        policy.authorize(row['request']['intent'], row['request']['legacyPlan'], observed,
                         before, row['request']['provenance']['tool'], rollback=True)
        if state == 'applied':
            row = _advance(store, row, 'rollback_planned', 'rollback_planned', direction='rollback',
                           rollbackBaseline=policy.digest(observed), rollbackHash=_rollback_hash(row))
        return row, None
    rollback = action == 'rollback'
    expected_state = 'rollback_planned' if rollback else 'planned'
    if state != expected_state:
        # Claims are single-use. Subsequent calls only reconcile the current
        # direction, never select another write based on readback equality.
        return _verify(store, row, backend, before, candidate)
    if rollback and row['rollbackHash'] != _rollback_hash(row):
        raise config_error('config_request_drift')
    observed = backend.get(row['request'])
    baseline = row['rollbackBaseline'] if rollback else row['request']['beforeBlob']
    if policy.digest(observed) != baseline:
        raise config_error('config_preimage_mismatch')
    payload = policy.authorize(row['request']['intent'], row['request']['legacyPlan'], observed,
                               before, row['request']['provenance']['tool'], rollback=rollback)
    if payload != (before if rollback else candidate):
        raise config_error('config_request_drift')
    store.check_deadline()
    row = _advance(store, row, 'rolling_back' if rollback else 'applying', 'update_claimed',
                   **{'rollbackClaim' if rollback else 'applyClaim': True})
    try:
        receipt = backend.update(row['request'], payload)
        if (type(receipt) is not dict or set(receipt) != {'job', 'submittedSha256', 'accepted'} or
                receipt['job'] != row['request']['intent']['job'] or receipt['accepted'] is not True or
                receipt['submittedSha256'] != policy.digest(payload)):
            raise read_error('backend_invalid_response')
        return _verify(store, row, backend, before, candidate)
    except BaseException:
        # Any post-claim failure is uncertain, including interrupted readback or
        # failed receipt persistence. The next process may only reconcile.
        try:
            row = store.read_config(row['operationId'])
            row = _advance(store, row, 'needs_reconciliation', 'update_uncertain')
        except ControlError:
            row = store._config_progress
        return row, {'code': 'update_uncertain', 'ok': False}


def _data(row, options, inspection=None, exported=None):
    request = row['request']
    data = {key: row.get(key) for key in ('state', 'requestHash', 'direction', 'applyClaim', 'rollbackClaim',
            'applyResult', 'rollbackBaseline', 'rollbackHash', 'checks', 'revision')}
    data.update({'planId': request['legacyPlan']['planId'], 'intent': request['intent'],
                 'changes': policy.changes(request['intent']),
                 'provenance': request['provenance'], 'beforeSha256': request['beforeBlob'],
                 'candidateSha256': request['candidateBlob'], 'inspection': inspection,
                 'export': exported, 'execution': execution_data(options)})
    return data


def _outcome(action, row, profile, options, inspection=None, exported=None, failure_code=0, deadline=None):
    code = failure_code
    if deadline is not None and time.monotonic() >= deadline:
        code = 7
        inspection = {'code': 'config_deadline', 'ok': False}
    if action not in ('status', 'export', 'plan'):
        if row['state'] in ('applying', 'rolling_back', 'needs_reconciliation'):
            code = code or 7
        if inspection and not inspection['ok']:
            code = code or 5
    value = make_result('config ' + action, SCHEMA, profile, _data(row, options, inspection, exported),
                        operation_id=row['operationId'], target={'jenkinsOrigin': ORIGIN, 'job': row['request']['intent']['job'], 'builds': []},
                        risk={'level': 'R2', 'policy': policy.POLICY, 'decision': 'allow'})
    if code:
        value['status'] = 'failed'
        value['error'] = {'code': 'config_not_verified', 'message': 'Configuration is not verified; inspect operation state and checks',
                          'retryable': False, 'details': {}}
    return value, code


def _export(path, row, profile, options, store):
    # Validate the public projection before creating any file. Private journal
    # corruption must not publish fields that the result contract rejects.
    public, unused_code = _outcome('export', row, profile, options)
    data = {'protocolVersion': '1.0', 'operationId': row['operationId'],
            'data': public['data'], 'createdAt': row['createdAt'], 'updatedAt': row['updatedAt']}
    payload = evidence.canonical_bytes(evidence.redact(data, profile['redactionKeys']))
    if len(payload) > 65536:
        raise config_error('config_invalid_request')
    destination = evidence._canonical_path(path)
    parent, name = os.path.split(destination)
    parent_fd = evidence._open_directory_path(parent, create=False, final_private=False)
    temporary, descriptor = None, None
    try:
        identity = evidence._descriptor_identity(parent_fd)
        store.check_deadline()
        temporary, descriptor, file_identity = evidence._create_temporary(parent_fd)
        evidence._write_all(descriptor, payload)
        evidence._close(descriptor)
        descriptor = None
        store.check_deadline()
        evidence._revalidate(parent, identity, private=False)
        evidence._link_new(parent_fd, temporary, name)
        evidence._verify_output(parent_fd, name, file_identity)
        os.unlink(temporary, dir_fd=parent_fd)
        temporary = None
        evidence._fsync_directory(parent_fd)
        evidence._revalidate(parent, identity, private=False)
        evidence._verify_output(parent_fd, name, file_identity)
    finally:
        evidence._close(descriptor)
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except OSError:
                pass
        evidence._close(parent_fd)
    return {'sha256': policy.digest(payload), 'size': len(payload)}


def execute(args, profile, options, environ, deadline):
    identifier = operation_id(args.idempotency_key) if args.action == 'plan' else args.operation_id
    try:
        with Journal.open_gate(profile['redactionKeys'], environ=environ, deadline=deadline) as store:
            if args.action == 'plan':
                wanted = policy.intent(args.type, args.job, args.parameter, args.source_sha, args.expected_timer)
                before = _local_xml(args.from_xml, deadline) if args.from_xml else None
                source = {'kind': 'file', 'sha256': policy.digest(before)} if before is not None else {'kind': 'live'}
                with store.gate_lock():
                    try:
                        row = store.read_config(identifier)
                    except ControlError as failure:
                        if failure.code != 'operation_not_found':
                            raise
                    else:
                        request = row['request']
                        if (request['intent'] != wanted or request['input'] != source or
                                request['provenance'] != _provenance(profile) or request['policy'] != policy.POLICY):
                            raise gate_error('idempotency_conflict')
                        _check_request(store, row, profile)
                        return _outcome('plan', row, profile, options, deadline=deadline)
                    if before is None:
                        before = ConfigBackend(environ, deadline).get({'intent': wanted, 'jenkinsOrigin': ORIGIN})
                    legacy_plan, candidate = policy.plan(wanted, before, policy.identity(profile))
                    request = _request(wanted, source, before, candidate, legacy_plan, profile)
                    store.put_blob(before)
                    store.put_blob(candidate)
                    request_hash = _hash(request)
                    row = store.create_config({'operationId': identifier, 'requestId': new_request_id(),
                        'command': 'config', 'profile': profile['name'], 'requestSha256': request_hash,
                        'status': 'planned', 'createdAt': _utc_now()},
                        {'state': 'planned', 'request': request, 'requestHash': request_hash, 'direction': 'apply',
                         'applyClaim': None, 'rollbackClaim': None, 'applyResult': None,
                         'rollbackBaseline': None, 'rollbackHash': None, 'checks': []})
                    return _outcome('plan', row, profile, options, deadline=deadline)
            row = store.read_config(identifier)
            if args.action == 'status':
                return _outcome('status', row, profile, options, deadline=deadline)
            if args.action == 'export':
                return _outcome('export', row, profile, options, exported=_export(args.out, row, profile, options, store), deadline=deadline)
            with store.gate_lock():
                row = store.read_config(identifier)
                store._config_progress = row
                try:
                    row, inspection = _step(store, row, args, environ, deadline, profile)
                    return _outcome(args.action, row, profile, options, inspection, deadline=deadline)
                except ControlError as failure:
                    if failure.code in ('config_approval_required', 'config_request_drift', 'invalid_transition'):
                        raise
                    row = store._config_progress
                    inspection = {'code': failure.code, 'ok': False}
                    if row.get('applyClaim') and row['state'] != 'rolled_back':
                        try:
                            row = _advance(store, row, 'needs_reconciliation', failure.code)
                        except ControlError:
                            pass
                    return _outcome(args.action, row, profile, options, inspection, failure_code=failure.exit_code, deadline=deadline)
    except ControlError as failure:
        if failure.code == 'gate_deadline':
            failure = config_error('config_deadline')
        failure.operation_id = identifier
        raise failure
    except BaseException as failure:
        safe = config_error('config_interrupted' if isinstance(failure, (KeyboardInterrupt, SystemExit)) else 'config_execution_failed')
        safe.operation_id = identifier
        raise safe from None


def validate(value):
    data = value['data']
    if set(data) != {'state', 'requestHash', 'planId', 'intent', 'changes', 'provenance', 'beforeSha256',
                    'candidateSha256', 'direction', 'applyClaim', 'rollbackClaim', 'applyResult',
                    'rollbackBaseline', 'rollbackHash', 'checks', 'revision', 'inspection', 'export', 'execution'}:
        raise ValueError('invalid config fields')
    if (value['command'] not in tuple('config ' + action for action in ACTIONS) or
            type(value['operationId']) is not str or ID.fullmatch(value['operationId']) is None or
            data.get('state') not in STATES or type(data.get('revision')) is not int or data['revision'] < 1):
        raise ValueError('invalid config result')
    for key in ('requestHash', 'planId', 'beforeSha256', 'candidateSha256'):
        if type(data.get(key)) is not str or HASH.fullmatch(data[key]) is None:
            raise ValueError('invalid config digest')
    wanted = data['intent']
    try:
        if wanted != policy.intent(wanted['type'], wanted['job'], wanted['parameter'], wanted['sourceSha'], wanted['expectedTimer']):
            raise ValueError()
    except (ControlError, KeyError, TypeError):
        raise ValueError('invalid config intent') from None
    if data['changes'] != policy.changes(wanted):
        raise ValueError('invalid declared config changes')
    if (value['target'] != {'jenkinsOrigin': ORIGIN, 'job': wanted['job'], 'builds': []} or
            value['risk'] != {'level': 'R2', 'policy': policy.POLICY, 'decision': 'allow'} or
            data.get('direction') not in ('apply', 'rollback')):
        raise ValueError('invalid config target')
    for key in ('applyClaim', 'rollbackClaim'):
        if key not in data or (data[key] is not None and data[key] is not True):
            raise ValueError('invalid config claim')
    for key in ('rollbackBaseline', 'rollbackHash'):
        if key not in data or (data[key] is not None and (type(data[key]) is not str or HASH.fullmatch(data[key]) is None)):
            raise ValueError('invalid config rollback')
    result = data.get('applyResult')
    if result is not None and (type(result) is not dict or set(result) != {'verified', 'observedSha256'} or result.get('verified') is not True or
            type(result.get('observedSha256')) is not str or HASH.fullmatch(result['observedSha256']) is None):
        raise ValueError('invalid config apply result')
    if data['state'] == 'planned' and (data['applyClaim'] is not None or result is not None):
        raise ValueError('invalid planned claim')
    if data['state'] != 'planned' and data['applyClaim'] is not True:
        raise ValueError('missing apply claim')
    if data['state'] in ('planned', 'applying', 'applied') and data['direction'] != 'apply':
        raise ValueError('invalid apply direction')
    if data['state'] in ('rollback_planned', 'rolling_back', 'rolled_back') and data['direction'] != 'rollback':
        raise ValueError('invalid rollback direction')
    if data['state'] == 'rollback_planned' and data['rollbackClaim'] is not None:
        raise ValueError('invalid planned rollback claim')
    if data['direction'] == 'apply' and any(data[key] is not None for key in ('rollbackClaim', 'rollbackBaseline', 'rollbackHash')):
        raise ValueError('invalid apply rollback fields')
    if data['state'] in ('applied', 'rollback_planned', 'rolling_back', 'rolled_back') and (data['applyClaim'] is not True or result is None):
        raise ValueError('unproven config apply')
    if data['state'] in ('rolling_back', 'rolled_back') and data['rollbackClaim'] is not True:
        raise ValueError('unproven config rollback')
    if data['direction'] == 'rollback' and (result is None or data['rollbackBaseline'] != result['observedSha256'] or data['rollbackHash'] is None):
        raise ValueError('invalid rollback baseline')
    if data['direction'] == 'rollback' and data['state'] != 'rollback_planned' and data['rollbackClaim'] is not True:
        raise ValueError('missing rollback claim')
    checks = data.get('checks')
    if type(checks) is not list or len(checks) > 16 or 'inspection' not in data or 'export' not in data:
        raise ValueError('invalid config checks')
    for check in checks + ([data['inspection']] if data['inspection'] is not None else []):
        if (type(check) is not dict or not {'code', 'ok'}.issubset(check) or set(check) - {'code', 'ok', 'observedSha256'} or
                type(check.get('code')) is not str or len(check['code']) > 80 or
                not re.fullmatch(r'[a-z][a-z0-9_]*', check['code']) or type(check.get('ok')) is not bool):
            raise ValueError('invalid config check')
        if 'observedSha256' in check and (type(check['observedSha256']) is not str or HASH.fullmatch(check['observedSha256']) is None):
            raise ValueError('invalid config observation')
    if data['state'] in ('applied', 'rolled_back'):
        expected = 'applied_verified' if data['state'] == 'applied' else 'restored_verified'
        if len(checks) != 1 or checks[0]['code'] != expected or checks[0]['ok'] is not True or 'observedSha256' not in checks[0]:
            raise ValueError('missing verified config evidence')
    exported = data['export']
    if exported is not None and (type(exported) is not dict or set(exported) != {'sha256', 'size'} or
            type(exported['sha256']) is not str or HASH.fullmatch(exported['sha256']) is None or
            type(exported['size']) is not int or not 0 < exported['size'] <= 65536):
        raise ValueError('invalid config export')
    provenance = data['provenance']
    if type(provenance) is not dict or set(provenance) != {'profile', 'tool', 'policyImplementationSha256'}:
        raise ValueError('invalid config provenance')
    profile, tool = provenance['profile'], provenance['tool']
    if (type(profile) is not dict or set(profile) != {'name', 'version', 'sourceSha', 'implementationSha256', 'dirty'} or
            profile['name'] != 'alpha-beta' or type(profile['version']) is not str or not 0 < len(profile['version']) <= 80 or
            type(profile['dirty']) is not bool or type(tool) is not dict or
            set(tool) != {'repo', 'resolvedSha', 'entrypointSha256'} or tool['repo'] != 'products/alpha/alpha_ci' or
            tool['resolvedSha'] != profile['sourceSha']):
        raise ValueError('invalid config provenance identity')
    if type(profile['sourceSha']) is not str or re.fullmatch(r'[0-9a-f]{40}', profile['sourceSha']) is None:
        raise ValueError('invalid config provenance source')
    for digest in (profile['implementationSha256'], tool['entrypointSha256'], provenance['policyImplementationSha256']):
        if type(digest) is not str or HASH.fullmatch(digest) is None:
            raise ValueError('invalid config provenance digest')
