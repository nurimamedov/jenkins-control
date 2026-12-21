"""Bounded, read-only projections of the pinned jkit extended commands."""
import json
import math
import time

from . import observation as reads
from .errors import ControlError, read_error


COMMANDS = ('running', 'inspect', 'sources', 'wait')
BACKEND_VERSIONS = ('0.10.1-ext.1', '0.10.1-ext.2', '0.10.1-ext.3', '0.10.1-ext.4', '0.10.1-ext.5')
SCHEMA = 'jx://schemas/v1/extended-result'
POLL_INTERVAL = 1
TERMINAL = ('SUCCESS', 'FAILURE', 'UNSTABLE', 'ABORTED', 'NOT_BUILT')
RESOLUTIONS = ('pinned', 'matched-by-branch', 'matched-in-build-log', 'unresolved')
FIELDS = {
    'running': {'job': 'string', 'number': 'positive', 'url': 'string', 'timestamp': 'count'},
    'definition': {'jobPath': 'string', 'class': 'string', 'jobKind': 'string',
                   'container': 'bool', 'disabled': 'optional_bool'},
    'script': {'origin': 'string', 'class': 'string', 'scriptPath': 'string',
               'remote': 'string', 'branch': 'string', 'sandbox': 'optional_bool',
               'lightweight': 'optional_bool', 'scriptLines': 'count'},
    'source': {'sourceKind': 'string', 'class': 'string', 'provider': 'string',
               'apiUri': 'string', 'repoOwner': 'string', 'repository': 'string', 'remote': 'string'},
    'pipeline_revision': {'actionClass': 'string', 'revisionClass': 'string', 'hash': 'string'},
    'library': {'name': 'string', 'version': 'string', 'trusted': 'bool', 'sha1': 'string',
                'remoteUrl': 'string', 'resolution': 'string', 'reason': 'string'},
    'checkout': {'actionClass': 'string', 'sha1': 'string', 'library': 'string',
                 'remoteUrls': 'strings', 'branches': 'strings'},
    'build': dict(reads.FIELDS['status']),
}
KINDS = {'running': ('running',), 'inspect': ('definition', 'script', 'source'),
         'sources': ('pipeline_revision', 'library', 'checkout'), 'wait': ('build',)}


def _project(value, fields):
    if type(value) is not dict:
        reads._invalid()
    result = {}
    for key, kind in fields.items():
        item = value.get(key)
        if kind == 'optional_bool':
            if item is not None and type(item) is not bool:
                reads._invalid()
        elif kind == 'strings':
            if type(item) is not list or any(type(child) is not str for child in item):
                reads._invalid()
        else:
            reads._project({key: item}, {key: kind})
        result[key] = item
    return result


def _row(kind, value, defaults=None):
    if type(value) is not dict:
        reads._invalid()
    source = dict(defaults or {})
    source.update(value)
    return dict(_project(source, FIELDS[kind]), kind=kind)


def prepare(namespace, environ):
    """Keep the existing observation target rules; only running permits profile roots."""
    from .profiles.alpha_beta import PROFILE
    origin = environ.get('JENKINS_URL', PROFILE['jenkinsOrigins'][0]).rstrip('/')
    if origin not in PROFILE['jenkinsOrigins'] or namespace.command not in COMMANDS:
        raise read_error('invalid_read_target')
    if namespace.command == 'running' and namespace.target in ('ALPHA', 'BETA'):
        target = reads.parse_target(namespace.target + '/__scope__', namespace.builds, origin)
        target['job'] = namespace.target
    else:
        target = reads.parse_target(namespace.target, namespace.builds, origin)
    count = len(target['builds'])
    if (namespace.command in ('running', 'inspect') and count or
            namespace.command == 'sources' and count > 1 or
            namespace.command == 'wait' and count != 1):
        raise read_error('invalid_read_target')
    if (type(namespace.limit) is not int or not 1 <= namespace.limit <= reads.MAX_ITEMS or
            type(namespace.timeout) is not int or not 1 <= namespace.timeout <= 120):
        raise read_error('invalid_read_limits')
    return target


def _read(backend, command, target):
    if command not in ('running', 'inspect', 'sources'):
        raise read_error('invalid_request')
    arguments = [command]
    if command == 'running':
        arguments += ['--folder', target['job']]
    else:
        arguments += [target['job']] + [str(number) for number in target['builds']]
    arguments += ['--host', target['jenkinsOrigin'], '--json', '--no-color', '--timeout',
                  '%ss' % max(1, math.ceil(backend.deadline - time.monotonic()))]
    payload, warned = backend._capture(arguments)
    if not payload.strip():
        raise read_error('backend_no_data')
    return reads._strict_json(payload), warned


def _identity(url, target, job, number):
    try:
        identity = reads.parse_target(url, [], target['jenkinsOrigin'])
    except ControlError:
        reads._invalid()
    if identity['job'] != job or identity['builds'] != [number]:
        reads._invalid()


def _running(payload, target):
    items = []
    for raw in reads._rows(payload):
        row = _row('running', raw)
        if not (row['job'] == target['job'] or row['job'].startswith(target['job'] + '/')):
            reads._invalid()
        _identity(row['url'], target, row['job'], row['number'])
        row['url'] = reads.build_url(dict(target, job=row['job']), row['number'])
        items.append(row)
    if len(set((row['job'], row['number']) for row in items)) != len(items):
        reads._invalid()
    return items


def _inspect(payload, target):
    if type(payload) is not dict or payload.get('jobPath') != target['job']:
        reads._invalid()
    row = dict(payload, jobKind=payload.get('kind'))
    items = [_row('definition', row)]
    if payload.get('script') is not None:
        script = _row('script', payload['script'], {
            'scriptPath': '', 'remote': '', 'branch': '', 'scriptLines': 0})
        if script['origin'] not in ('inline', 'scm', 'branch-source', 'unknown'):
            reads._invalid()
        items.append(script)
    for raw in reads._rows(payload.get('sources')):
        if type(raw) is not dict or type(raw.get('kind')) is not str:
            reads._invalid()
        if raw['kind'] not in ('branch source', 'navigator', 'checkout'):
            reads._invalid()
        if raw.get('source') is None:
            continue
        source = raw['source']
        if type(source) is not dict:
            reads._invalid()
        items.append(_row('source', dict(source, sourceKind=raw['kind']), {
            'apiUri': '', 'repoOwner': '', 'repository': '', 'remote': ''}))
    return items


def _sources(payload, target, warnings):
    identity = reads._project(payload, {'job': 'string', 'build': 'positive',
                                       'librariesActionPresent': 'bool'})
    if identity['job'] != target['job'] or target['builds'] != [identity['build']]:
        reads._invalid()
    if not {'pipelineRevisions', 'libraries', 'checkouts'}.issubset(payload):
        reads._invalid()
    items = []
    for raw in reads._rows(payload.get('pipelineRevisions')):
        items.append(_row('pipeline_revision', raw, {'hash': ''}))
    for raw in reads._rows(payload.get('libraries')):
        row = _row('library', raw, {'sha1': '', 'remoteUrl': '', 'reason': ''})
        if row['resolution'] not in RESOLUTIONS:
            reads._invalid()
        if (row['resolution'] == 'unresolved' and row['sha1'] or
                row['resolution'] != 'unresolved' and not row['sha1']):
            reads._invalid()
        items.append(row)
    for raw in reads._rows(payload.get('checkouts')):
        items.append(_row('checkout', raw, {'sha1': '', 'library': '', 'remoteUrls': [], 'branches': []}))
    backend_warnings = payload.get('warnings', [])
    if type(backend_warnings) is not list or any(type(row) is not str for row in backend_warnings):
        reads._invalid()
    if backend_warnings:
        warnings.append('Backend source evidence has warnings; raw diagnostics were withheld.')
    unresolved = sum(row['kind'] == 'library' and row['resolution'] == 'unresolved' for row in items)
    if unresolved:
        warnings.append('Some library revisions remain unresolved; no commit was inferred.')
    if not identity['librariesActionPresent']:
        warnings.append('Library action is absent; an empty list does not establish that no libraries ran.')
    return items, {'itemCount': len(items), 'librariesActionPresent': identity['librariesActionPresent'],
                   'unresolvedLibraryCount': unresolved}


def _wait(backend, target, warnings):
    while True:
        payload, warned = backend.read('status', target, target['builds'])
        item = reads._status(payload, target)[0]
        if warned and not warnings:
            warnings.append('Backend reported a warning; raw diagnostics were withheld.')
        finished = not item['building'] and item['result'] in TERMINAL
        state = 'completed' if finished else ('running' if item['building'] or item['result'] == 'BUILDING' else 'unknown')
        if finished or backend.deadline - time.monotonic() <= POLL_INTERVAL:
            return [dict(item, kind='build')], {'itemCount': 1, 'finished': finished,
                                              'state': state, 'result': item['result']}
        time.sleep(POLL_INTERVAL)


def _safe(items, parameters, profile, environ):
    leaves = []

    def collect(value):
        if type(value) is str:
            leaves.append({'text': value})
        elif type(value) is list:
            for child in value:
                collect(child)
        elif type(value) is dict:
            for child in value.values():
                collect(child)

    collect(items)
    safe, omitted = reads._safe_items(parameters + leaves, profile, environ)
    strings = iter(row['text'] for row in safe[len(parameters):])

    def rebuild(value):
        if type(value) is str:
            return next(strings)
        if type(value) is list:
            return [rebuild(child) for child in value]
        if type(value) is dict:
            return {key: rebuild(child) for key, child in value.items()}
        return value

    return rebuild(items), omitted


def observe(namespace, target, profile, options, environ, started=None):
    from .capabilities import execution_data
    from .protocol import make_result, render_json
    remaining = namespace.timeout if started is None else started + namespace.timeout - time.monotonic()
    backend = reads.Jkit(environ, remaining)
    if backend.version not in BACKEND_VERSIONS:
        raise read_error('backend_incompatible')
    command, warnings, parameters = namespace.command, [], []
    if command == 'sources':
        if not target['builds']:
            recent, warned = backend.read('status', target, limit=1)
            builds = reads._status(recent, target, warnings)
            if not builds:
                raise read_error('backend_no_data')
            target['builds'] = [builds[0]['number']]
            if warned:
                warnings.append('Backend warned while resolving the latest build.')
        detail, warned = backend.read('status', target, target['builds'])
        reads._status(detail, target)
        parameters = reads._sensitive_parameters(detail)
        if warned:
            warnings.append('Backend warned while verifying the selected build.')
    if command == 'wait':
        items, summary = _wait(backend, target, warnings)
    else:
        payload, warned = _read(backend, command, target)
        if warned:
            warnings.append('Backend reported a warning; raw diagnostics were withheld.')
        if command == 'running':
            items = _running(payload, target)
        elif command == 'inspect':
            items = _inspect(payload, target)
            warnings.append('Narrow definition metadata only; script contents, credentials and discovery rules are omitted.')
        else:
            items, summary = _sources(payload, target, warnings)
        if command != 'sources':
            summary = {'itemCount': len(items)}
    safe, shortened = _safe(items, parameters, profile, environ)
    identity_fields = {'running': ('kind', 'job', 'number', 'url'), 'definition': ('kind', 'jobPath'),
                       'build': ('kind', 'number', 'url', 'result', 'building')}
    for raw, row in zip(items, safe):
        if any(raw[key] != row[key] for key in identity_fields.get(raw['kind'], ('kind',))):
            reads._invalid()
    if hasattr(namespace, 'page_query'):
        from .pagination import paginate
        if shortened:
            warnings.append('Output truncated; limits report omitted items and bytes.')
        data = {'backend': {'name': 'jkit', 'version': backend.version}, 'kind': command,
                'items': safe, 'summary': summary, 'execution': execution_data(options),
                'complete': not warnings and not shortened and (command != 'wait' or summary['finished'])}
        value = make_result(command, SCHEMA, profile, data, target=target, warnings=warnings,
                            risk={'level': 'R0', 'policy': 'alpha-beta-observation', 'decision': 'allow'},
                            limits={'omittedItems': 0, 'omittedBytes': shortened, 'nextCursor': None}, validate=False)
        return paginate(value, namespace.page_query, profile, environ, namespace.limit)
    total_bytes = len(json.dumps(safe, ensure_ascii=True, separators=(',', ':')).encode('utf-8')) + shortened
    safe = safe[:namespace.limit]
    data = {'backend': {'name': 'jkit', 'version': backend.version}, 'kind': command,
            'items': safe, 'summary': summary, 'execution': execution_data(options), 'complete': False}
    limits = {'omittedItems': len(items) - len(safe), 'omittedBytes': 0, 'nextCursor': None}
    value = make_result(command, SCHEMA, profile, data, target=target, warnings=warnings,
                        risk={'level': 'R0', 'policy': 'alpha-beta-observation', 'decision': 'allow'}, limits=limits)
    while True:
        limits['omittedItems'] = len(items) - len(safe)
        limits['omittedBytes'] = total_bytes - len(json.dumps(safe, ensure_ascii=True, separators=(',', ':')).encode('utf-8'))
        if (limits['omittedItems'] or limits['omittedBytes']) and 'Output truncated; limits report omitted items and bytes.' not in warnings:
            warnings.append('Output truncated; limits report omitted items and bytes.')
        data['complete'] = not warnings and not limits['omittedItems'] and not limits['omittedBytes'] and (command != 'wait' or summary['finished'])
        validate(value)
        if len(render_json(value, profile['redactionKeys']).encode('utf-8')) <= reads.MAX_ENVELOPE_BYTES:
            return value
        if not safe:
            raise read_error('backend_output_limit')
        safe.pop()


def validate(value):
    """Validate the public projection independently of backend fields."""
    try:
        command, target, data = value['command'], value['target'], value['data']
        if (command not in COMMANDS or value['status'] != 'succeeded' or
                type(data) is not dict or set(data) != {'backend', 'kind', 'items', 'summary', 'execution', 'complete'} or
                data['kind'] != command or data['backend'] not in [{'name': 'jkit', 'version': version} for version in BACKEND_VERSIONS] or
                type(data['complete']) is not bool or type(data['items']) is not list or
                len(data['items']) > reads.MAX_ITEMS):
            reads._invalid()
        if type(target) is not dict or set(target) != {'jenkinsOrigin', 'job', 'builds'}:
            reads._invalid()
        if target['jenkinsOrigin'] != 'https://jenkins.example.com':
            reads._invalid()
        if command == 'running' and target['job'] in ('ALPHA', 'BETA'):
            canonical = dict(target, builds=[])
        else:
            canonical = reads.parse_target(target['job'], [], target['jenkinsOrigin'])
        builds = target['builds']
        if (canonical['job'] != target['job'] or type(builds) is not list or
                any(type(number) is not int or number < 1 for number in builds) or
                len(builds) != (1 if command in ('sources', 'wait') else 0)):
            reads._invalid()
        summary_fields = {'itemCount': 'count'}
        if command == 'sources':
            summary_fields.update({'librariesActionPresent': 'bool', 'unresolvedLibraryCount': 'count'})
        if command == 'wait':
            summary_fields.update({'finished': 'bool', 'state': 'string', 'result': 'string'})
        summary = _project(data['summary'], summary_fields)
        if set(data['summary']) != set(summary_fields) or summary['itemCount'] != len(data['items']) + value['limits']['omittedItems']:
            reads._invalid()
        for row in data['items']:
            if type(row) is not dict or row.get('kind') not in KINDS[command]:
                reads._invalid()
            kind = row['kind']
            if set(row) != set(FIELDS[kind]) | {'kind'}:
                reads._invalid()
            _project(row, FIELDS[kind])
            for item in row.values():
                strings = item if type(item) is list else [item]
                if any(type(text) is str and len(text) > reads.MAX_TEXT_CHARS for text in strings):
                    reads._invalid()
            if kind == 'running':
                _running([row], target)
            elif kind == 'definition' and row['jobPath'] != target['job']:
                reads._invalid()
            elif kind == 'script' and row['origin'] not in ('inline', 'scm', 'branch-source', 'unknown'):
                reads._invalid()
            elif kind == 'source' and row['sourceKind'] not in ('branch source', 'navigator', 'checkout'):
                reads._invalid()
            elif kind == 'library':
                if (row['resolution'] not in RESOLUTIONS or
                        row['resolution'] == 'unresolved' and row['sha1'] or
                        row['resolution'] != 'unresolved' and not row['sha1']):
                    reads._invalid()
            elif kind == 'build':
                reads._status(row, target)
        if command == 'running' and len(set((row['job'], row['number']) for row in data['items'])) != len(data['items']):
            reads._invalid()
        if command == 'sources':
            visible_unresolved = sum(row['kind'] == 'library' and row['resolution'] == 'unresolved' for row in data['items'])
            if (summary['unresolvedLibraryCount'] < visible_unresolved or
                    summary['unresolvedLibraryCount'] > summary['itemCount'] or
                    not value['limits']['omittedItems'] and summary['unresolvedLibraryCount'] != visible_unresolved):
                reads._invalid()
        if command == 'wait':
            if summary['itemCount'] != 1 or len(data['items']) != 1:
                reads._invalid()
            row = data['items'][0]
            finished = not row['building'] and row['result'] in TERMINAL
            state = 'completed' if finished else ('running' if row['building'] or row['result'] == 'BUILDING' else 'unknown')
            if summary != {'itemCount': 1, 'finished': finished, 'state': state, 'result': row['result']}:
                reads._invalid()
            if data['complete'] and not finished:
                reads._invalid()
        if data['complete'] and (value['warnings'] or value['limits']['omittedItems'] or value['limits']['omittedBytes']):
            reads._invalid()
    except (ControlError, KeyError, TypeError, AttributeError):
        raise ValueError('invalid extended result')
