"""Bounded cross-build stage matrices, preserving absent and unavailable data."""
import hashlib
import json
import re
import time

from . import observation as obs
from .capabilities import execution_data
from .diagnosis import _optional, _stages
from .errors import ControlError, READ_ERROR_SPECS, read_error
from .protocol import make_result

COMMANDS = ('history',)
SCHEMA = 'jx://schemas/v1/history-result'
MAX_CELLS = 2000
BUILD_FIELDS = dict(obs.FIELDS['status'], kind='string', stageState='string', stageCount='count',
                    graphSha256='string', stageError='string')
CELL_KEYS = {'kind', 'build', 'id', 'name', 'path', 'type', 'availability', 'status', 'durationMillis', 'evidence'}
SUMMARY = {'buildCount': 'count', 'stageColumnCount': 'count', 'graphVariantCount': 'count',
           'missingGraphCount': 'count', 'matrixOmittedCells': 'count', 'itemCount': 'count'}


def prepare(namespace, environ):
    target = obs.prepare(namespace, environ)
    if target['builds']:
        raise read_error('invalid_read_target')
    if not 1 <= namespace.build_limit <= 20:
        raise read_error('invalid_read_limits')
    return target


def observe(namespace, target, profile, options, environ, started=None):
    remaining = namespace.timeout if started is None else started + namespace.timeout - time.monotonic()
    backend = obs.Jkit(environ, remaining)
    payload, warned = backend.read('status', target, limit=namespace.build_limit)
    warnings = ['Retained recent-build window and separate stage snapshots; absence is not SKIPPED. Stage durations can overlap and must not be summed as executor or CPU time.']
    builds = sorted(obs._status(payload, target, warnings), key=lambda row: -row['number'])
    if len(builds) > namespace.build_limit:
        obs._invalid()
    if warned:
        warnings.append('Backend warned while reading the build window.')
    target['builds'] = [row['number'] for row in builds]
    items, graphs, columns, partial = [], {}, {}, set()
    for build in builds:
        number = build['number']
        result, error = _optional(lambda: _stages(backend, target, number))
        stages, warning, incomplete = result if result is not None else ([], False, False)
        state = 'missing' if error or not stages else 'available'
        error = error or ('backend_no_data' if not stages else '')
        if stages and (incomplete or build['building']):
            state, error = 'partial', 'incomplete_stage_graph'
        if warning:
            warnings.append('Backend warned about a stage graph; its snapshot may be incomplete.')
            state, error = 'missing', 'backend_warning'
        safe, _ = obs._safe_items(stages, profile, environ, truncate=False)
        if safe != stages:
            state, error = 'missing', 'redacted_identity'
        keys = [(stage['path'], stage['type']) for stage in stages]
        if len(set(keys)) != len(keys):
            state, error = 'ambiguous', 'ambiguous_stage_identity'
        if state == 'partial':
            partial.add(number)
        graph = dict(zip(keys, stages)) if state in ('available', 'partial') else None
        graphs[number] = graph
        fingerprint = hashlib.sha256(json.dumps(keys, ensure_ascii=True, separators=(',', ':')).encode('ascii')).hexdigest() if state == 'available' else ''
        if graph is not None:
            for key, stage in graph.items():
                columns.setdefault(key, stage['name'])
        items.append(dict(build, kind='build', stageState=state, stageCount=len(stages) if graph is not None else 0,
                          graphSha256=fingerprint, stageError=error))
    all_keys = sorted(columns)
    cell_limit = MAX_CELLS // max(1, len(builds))
    keys = all_keys[:cell_limit]
    for build in builds:
        number, graph = build['number'], graphs[build['number']]
        for path, stage_type in keys:
            stage = graph.get((path, stage_type)) if graph is not None else None
            items.append({'kind': 'stage', 'build': number, 'path': path, 'type': stage_type,
                          'name': stage['name'] if stage else columns[(path, stage_type)], 'id': stage['id'] if stage else '',
                          'availability': 'present' if stage else ('absent' if graph is not None and number not in partial else 'unavailable'),
                          'status': stage['status'] if stage else None,
                          'durationMillis': stage['durationMillis'] if stage else None,
                          'evidence': build['url'].rstrip('/') + '/pipeline-overview/'})
    if partial or any(graph is None for graph in graphs.values()):
        warnings.append('Unobserved stages are unavailable on missing or partial graphs. See stageError on each build; retention expiry needs independent evidence.')
    omitted = (len(all_keys) - len(keys)) * len(builds)
    if omitted:
        warnings.append('Stage matrix cell limit reached; additional columns are omitted, not assumed absent.')
    summary = {'buildCount': len(builds), 'stageColumnCount': len(all_keys),
               'graphVariantCount': len({r['graphSha256'] for r in items if r['kind'] == 'build' and r['graphSha256']}),
               'missingGraphCount': sum(graph is None for graph in graphs.values()),
               'matrixOmittedCells': omitted, 'itemCount': len(items) + omitted}
    safe, omitted_bytes = obs._safe_items(items, profile, environ)
    if safe != items:
        # Identity labels and evidence URLs are never silently shortened or relabelled.
        obs._invalid()
    value = make_result('history', SCHEMA, profile,
        {'kind': 'history', 'backend': {'name': 'jkit', 'version': backend.version}, 'items': safe,
         'summary': summary, 'execution': execution_data(options), 'complete': False}, target=target,
        warnings=list(dict.fromkeys(warnings)), limits={'omittedItems': omitted, 'omittedBytes': omitted_bytes, 'nextCursor': None}, validate=False)
    from .pagination import paginate
    return paginate(value, namespace.page_query, profile, environ, namespace.limit)


def validate(value):
    try:
        obs.validate_read_target(value['target'])
        data, target = value['data'], value['target']
        if (value['command'] != 'history' or value['status'] != 'succeeded' or data['kind'] != 'history' or
                data['complete'] is not False or len(target['builds']) > 20 or
                target['builds'] != sorted(set(target['builds']), reverse=True) or
                data['backend'] not in [{'name': 'jkit', 'version': v} for v in obs.BACKEND_VERSIONS]):
            raise ValueError('invalid history')
        summary = obs._project(data['summary'], SUMMARY)
        if (summary != data['summary'] or summary['buildCount'] != len(target['builds']) or
                summary['itemCount'] != len(data['items']) + value['limits']['omittedItems'] or
                summary['graphVariantCount'] > summary['buildCount'] or summary['missingGraphCount'] > summary['buildCount']):
            raise ValueError('invalid history summary')
        for row in data['items']:
            if row.get('kind') == 'build':
                if set(row) != set(BUILD_FIELDS) or obs._project(row, BUILD_FIELDS) != row or row['number'] not in target['builds']:
                    raise ValueError('invalid historical build')
                obs._status(row, dict(target, builds=[row['number']]))
                if (row['stageState'] not in ('available', 'missing', 'ambiguous', 'partial') or
                        row['stageState'] == 'available' and (re.fullmatch('[0-9a-f]{64}', row['graphSha256']) is None or row['stageError']) or
                        row['stageState'] == 'partial' and (row['graphSha256'] or not row['stageCount'] or row['stageError'] != 'incomplete_stage_graph') or
                        row['stageState'] in ('ambiguous', 'missing') and (row['graphSha256'] or row['stageCount']) or
                        row['stageError'] not in ('', 'backend_warning', 'redacted_identity', 'ambiguous_stage_identity', 'incomplete_stage_graph') + tuple(READ_ERROR_SPECS)):
                    raise ValueError('invalid historical graph')
            elif row.get('kind') == 'stage':
                if set(row) != CELL_KEYS or type(row['build']) is not int or row['build'] not in target['builds']:
                    raise ValueError('invalid history cell')
                obs._project(row, dict((k, 'string') for k in ('kind', 'id', 'name', 'path', 'type', 'availability', 'evidence')))
                if row['availability'] == 'present':
                    obs._project(row, obs.FIELDS['stages'])
                    if not row['id']:
                        raise ValueError('invalid present stage')
                elif row['availability'] in ('absent', 'unavailable'):
                    if row['id'] or row['status'] is not None or row['durationMillis'] is not None:
                        raise ValueError('fabricated historical stage')
                else:
                    raise ValueError('invalid stage availability')
                suffix = 'pipeline-overview/'
                if not row['evidence'].endswith(suffix) or obs.parse_target(row['evidence'][:-len(suffix)], [], target['jenkinsOrigin']) != dict(target, builds=[row['build']]):
                    raise ValueError('invalid history evidence')
            else:
                raise ValueError('invalid history row kind')
            if any(len(v) > obs.MAX_TEXT_CHARS for v in row.values() if type(v) is str):
                raise ValueError('oversized history cell')
    except (KeyError, TypeError, ControlError):
        raise ValueError('invalid history result')
