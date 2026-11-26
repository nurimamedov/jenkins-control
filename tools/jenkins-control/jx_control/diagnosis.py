"""Bounded diagnostic leads from observed, redacted build evidence."""
import re
import time

from . import observation as obs
from .capabilities import execution_data
from .errors import ControlError, READ_ERROR_SPECS, read_error
from .protocol import make_result

COMMANDS = ('diagnose',)
SCHEMA = 'jx://schemas/v1/diagnosis-result'
MAX_FINDINGS = 40
FAILED = ('FAILURE', 'FAILED', 'ABORTED')
RULES = (
    ('helm_failure', 'product', r'(?:Error:.*(?:chart\(s\).*failed|template:|helm|chart)|function ["\x27].+? not defined|Fail: FAIL\. pdbs\.|no template .+ associated)'),
    ('authentication', 'infra', r'(?:401\s+Unauthorized|403\s+Forbidden|Authentication failed|Error:.*login failed|Error response from daemon:.*(?:unauthorized|denied)|PKIX path building failed)'),
    ('toolchain', 'CI-config', r'(?:Unsupported class file major version|invalid target release|release version .+? not supported|groovy\.lang\.MissingPropertyException|No such DSL method)'),
    ('build_failure', 'unknown', r'(?:BUILD FAILURE|BUILD FAILED|FAILURE: Build failed|Failed to execute goal|Compilation failure|cannot find symbol)'),
    ('test_failure', 'unknown', r'(?:Tests run:.*(?:Failures: [1-9]|Errors: [1-9])|[1-9][0-9]* tests completed, [1-9][0-9]* failed|\s>\s.+\sFAILED\s*$)'),
    ('fixture_failure', 'fixture', r'(?:offerings-loader.*(?:\bERROR\b|\bfailed\b)|CheckAfterLoad.*(?:\bFAILURE\b|\bFAILED\b))'),
    ('stand_connection', 'stand', r'(?:Connection refused|Connection timed out|com\.jcraft\.jsch\.JSchException: Auth fail)'),
    ('agent_resource', 'infra', r'(?:No space left on device|OutOfMemoryError|Cannot allocate memory|No valid host was found|ChannelClosedException)'),
    ('deadline_or_abort', 'unknown', r'(?:Timeout has been exceeded|queue timeout after|Aborted by |FlowInterruptedException)'),
    ('quality_critical', 'unknown', r'(?:CRITICAL:|\[CRITICAL\])'),
    ('missing_package', 'CI-config', r'(?:cannot access [^\r\n]*\.tgz|No such file or directory.*\.tgz)'),
)
PATTERNS = tuple((name, category, re.compile(pattern, re.I)) for name, category, pattern in RULES)
PASSING_TEST = re.compile(r'\b[\w.$]+(?:Spec|Test|Tests)\s*>\s')
FIELDS = {
    'build': dict(obs.FIELDS['status'], kind='string'),
    'stage': dict(obs.FIELDS['stages'], kind='string', evidence='string'),
    'finding': {'kind': 'string', 'signature': 'string', 'category': 'string', 'text': 'string',
                'scope': 'string', 'sampleLine': 'positive', 'stageId': 'string', 'stagePath': 'string', 'evidence': 'string'},
    'gap': {'kind': 'string', 'section': 'string', 'code': 'string', 'stageId': 'string', 'stagePath': 'string', 'evidence': 'string'},
}
SUMMARY = {'selectedBuild': 'positive', 'result': 'string', 'building': 'bool', 'findingCount': 'count',
           'gapCount': 'count', 'sampledStageCount': 'count', 'candidateStageCount': 'count',
           'sampledConsoleLines': 'count', 'suspectedMaskedFailure': 'bool', 'itemCount': 'count'}
GAPS = ('stage_limit', 'finding_limit', 'redacted_identity', 'sample_limit')


def prepare(namespace, environ):
    target = obs.prepare(namespace, environ)
    if not 1 <= namespace.tail <= 1000 or not 1 <= namespace.stage_limit <= 4:
        raise read_error('invalid_read_limits')
    return target


def _optional(read):
    try:
        return read(), None
    except ControlError as error:
        if not error.code.startswith('backend_'):
            raise
        return None, error.code


def _stages(backend, target, number):
    payload, warned = backend.read('stages', target, [number])
    raw = obs._rows(payload)
    rows = [obs._project(row, obs.FIELDS['stages']) for row in raw]
    if any(type(row.get('graphIncomplete', False)) is not bool for row in raw):
        obs._invalid()
    if len(rows) > obs.MAX_ITEMS or len({row['id'] for row in rows}) != len(rows):
        obs._invalid()
    if any(not row['id'] or any(len(value) > obs.MAX_TEXT_CHARS for value in row.values() if type(value) is str) for row in rows):
        obs._invalid()
    return rows, warned, any(row.get('graphIncomplete') for row in raw)


def observe(namespace, target, profile, options, environ, started=None):
    remaining = namespace.timeout if started is None else started + namespace.timeout - time.monotonic()
    backend = obs.Jkit(environ, remaining)
    if not target['builds']:
        recent, _ = backend.read('status', target, limit=1)
        rows = obs._status(recent, target)
        if len(rows) != 1:
            raise read_error('backend_no_data')
        target['builds'] = [rows[0]['number']]
    number = target['builds'][0]
    detail, warned = backend.read('status', target, [number])
    build = obs._status(detail, target)[0]
    url = build['url'].rstrip('/') + '/'
    parameters = obs._sensitive_parameters(detail)
    items = [dict(build, kind='build')]
    warnings = ['Signatures are diagnostic leads, not proof of a root cause or a false green. Logs are bounded samples; no match does not prove a clean build.']
    if warned:
        warnings.append('Backend warned while reading required build metadata.')
    summary = dict(selectedBuild=number, result=build['result'], building=build['building'], findingCount=0,
                   gapCount=0, sampledStageCount=0, candidateStageCount=0, sampledConsoleLines=0,
                   suspectedMaskedFailure=False, itemCount=0)

    def gap(section, code, stage=None):
        items.append({'kind': 'gap', 'section': section, 'code': code,
                      'stageId': stage['id'] if stage else '', 'stagePath': stage['path'] if stage else '',
                      'evidence': url + ('pipeline-overview/' if section == 'stages' else 'console')})
        summary['gapCount'] += 1

    seen = set()
    capped = [False]

    def sample(stage=None):
        read = lambda: backend.log_snapshot(target, number, namespace.tail, stage_id=stage['id'] if stage else None)
        result, error = _optional(read)
        if error:
            gap('stage_log' if stage else 'console', error, stage)
            return
        text, warned = result
        # Cross-redact sensitive parameter values before matching or caching any evidence.
        safe, _ = obs._safe_items(parameters + [{'text': text}], profile, environ, truncate=False)
        lines = safe[-1]['text'].splitlines()
        if len(lines) > namespace.tail:
            # CR/progress separators can produce more Python lines than jkit's newline count.
            lines = lines[-namespace.tail:]
            gap('stage_log' if stage else 'console', 'sample_limit', stage)
            warnings.append('Additional normalized log lines were omitted to enforce the requested tail bound.')
        if stage:
            summary['sampledStageCount'] += 1
        else:
            summary['sampledConsoleLines'] = len(lines)
        if warned:
            warnings.append('Backend warned while reading a diagnostic log sample.')
        for index, line in enumerate(lines, 1):
            if time.monotonic() >= backend.deadline:
                gap('stage_log' if stage else 'console', 'backend_timeout', stage)
                break
            probe = line[:obs.MAX_TEXT_CHARS]
            if len(probe) != len(line):
                warning = 'Only the first 4096 characters of overlong diagnostic lines are matched; use targeted log sampling for more evidence.'
                if warning not in warnings:
                    warnings.append(warning)
            if line.rstrip().endswith((' PASSED', ' SKIPPED')) and PASSING_TEST.search(probe):
                continue
            for signature, category, pattern in PATTERNS:
                if not pattern.search(probe):
                    continue
                key = (signature, line, stage['id'] if stage else '')
                if key in seen:
                    break
                seen.add(key)
                if summary['findingCount'] >= MAX_FINDINGS:
                    capped[0] = True
                    break
                items.append({'kind': 'finding', 'signature': signature, 'category': category,
                              'text': line, 'scope': 'stage_tail' if stage else 'console_tail',
                              'sampleLine': index, 'stageId': stage['id'] if stage else '',
                              'stagePath': stage['path'] if stage else '', 'evidence': url + 'console'})
                summary['findingCount'] += 1
                break

    sample()
    result, error = _optional(lambda: _stages(backend, target, number))
    if error:
        gap('stages', error)
        stages = []
    else:
        stages, warned, incomplete = result
        if not stages:
            gap('stages', 'backend_no_data')
        if warned or incomplete:
            warnings.append('Stage graph snapshot may be incomplete.')
        safe, _ = obs._safe_items(parameters + stages, profile, environ, truncate=False)
        projected = []
        for original, redacted in zip(stages, safe[len(parameters):]):
            if any(original[key] != redacted[key] for key in ('id', 'path', 'name', 'type')):
                gap('stages', 'redacted_identity')
                continue
            projected.append(redacted)
        stages = projected
        items.extend(dict(stage, kind='stage', evidence=url + 'pipeline-overview/') for stage in stages)
    candidates = sorted((stage for stage in stages if stage['status'] in FAILED),
                        key=lambda stage: -stage['path'].count('/'))
    summary['candidateStageCount'] = len(candidates)
    for stage in candidates[:namespace.stage_limit]:
        sample(stage)
    if len(candidates) > namespace.stage_limit:
        gap('stage_log', 'stage_limit')
    if capped[0]:
        gap('console', 'finding_limit')
    summary['suspectedMaskedFailure'] = not build['building'] and build['result'] == 'SUCCESS' and summary['findingCount'] > 0
    summary['itemCount'] = len(items)
    items.sort(key=lambda row: {'build': 0, 'finding': 1, 'gap': 2}.get(row['kind'], 3 if row.get('status') in FAILED else 4))
    safe, omitted_bytes = obs._safe_items(parameters + items, profile, environ)
    items = safe[len(parameters):]
    # Fail closed if redaction changes the required build identity.
    obs._status(items[0], target)
    value = make_result('diagnose', SCHEMA, profile,
        {'kind': 'diagnose', 'backend': {'name': 'jkit', 'version': backend.version}, 'items': items,
         'summary': summary, 'execution': execution_data(options), 'complete': False}, target=target,
        warnings=list(dict.fromkeys(warnings)), limits={'omittedItems': 0, 'omittedBytes': omitted_bytes, 'nextCursor': None}, validate=False)
    from .pagination import paginate
    return paginate(value, namespace.page_query, profile, environ, namespace.limit)


def validate(value):
    try:
        obs.validate_read_target(value['target'])
        data, target = value['data'], value['target']
        if (value['command'] != 'diagnose' or value['status'] != 'succeeded' or data['kind'] != 'diagnose' or
                data['complete'] is not False or len(target['builds']) != 1 or
                data['backend'] not in [{'name': 'jkit', 'version': v} for v in obs.BACKEND_VERSIONS]):
            raise ValueError('invalid diagnosis')
        summary = obs._project(data['summary'], SUMMARY)
        if (summary != data['summary'] or summary['selectedBuild'] != target['builds'][0] or
                summary['result'] not in obs.BUILD_STATES or summary['findingCount'] > MAX_FINDINGS or
                summary['sampledStageCount'] > 4 or summary['itemCount'] != len(data['items']) + value['limits']['omittedItems'] or
                summary['suspectedMaskedFailure'] != (not summary['building'] and summary['result'] == 'SUCCESS' and summary['findingCount'] > 0)):
            raise ValueError('invalid diagnosis summary')
        signatures = dict((name, category) for name, category, _ in PATTERNS)
        for row in data['items']:
            kind = row.get('kind')
            if kind not in FIELDS or set(row) != set(FIELDS[kind]) or obs._project(row, FIELDS[kind]) != row:
                raise ValueError('invalid diagnosis row')
            if any(len(v) > obs.MAX_TEXT_CHARS for v in row.values() if type(v) is str):
                raise ValueError('oversized diagnosis row')
            if kind == 'build':
                obs._status(row, target)
            else:
                suffix = 'pipeline-overview/' if kind == 'stage' or kind == 'gap' and row['section'] == 'stages' else 'console'
                if row['evidence'] != obs.build_url(target, target['builds'][0]) + suffix:
                    raise ValueError('invalid diagnosis evidence')
            if kind == 'finding' and (row['signature'] not in signatures or row['category'] != signatures[row['signature']] or
                    row['scope'] not in ('console_tail', 'stage_tail') or (row['scope'] == 'console_tail') != (row['stageId'] == '')):
                raise ValueError('invalid signature evidence')
            if kind == 'gap' and row['code'] not in GAPS + tuple(READ_ERROR_SPECS):
                raise ValueError('invalid diagnosis gap')
    except (KeyError, TypeError, ControlError):
        raise ValueError('invalid diagnosis result')
