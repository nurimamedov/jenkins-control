"""Discover recoverable operations without reading private payloads or Jenkins."""
import json

from . import observation as obs
from .capabilities import execution_data
from .errors import gate_error
from .journal import Journal, GATE_TRANSITIONS, CONFIG_TRANSITIONS, CONTROL_TRANSITIONS, workflow_transitions, GATE_OPERATION_ID, SHA256

SCHEMA = 'jx://schemas/v1/operations-result'
STATES = tuple(sorted(set(GATE_TRANSITIONS) | set(CONFIG_TRANSITIONS) | set(CONTROL_TRANSITIONS)))
FIELDS = {'operationId': 'string', 'command': 'string', 'state': 'string',
          'requestHash': 'string', 'createdAt': 'string', 'updatedAt': 'string'}


def prepare(namespace):
    if not 1 <= namespace.limit <= obs.MAX_ITEMS or not 1 <= namespace.timeout <= 120:
        raise gate_error('gate_invalid_request')


def observe(namespace, profile, options, environ, deadline):
    from .protocol import make_result, render_json
    with Journal.open_gate(profile['redactionKeys'], environ=environ, deadline=deadline) as store:
        items, count = store.list_operations(profile['name'], 10000 if hasattr(namespace, 'page_query') else namespace.limit, namespace.kind, namespace.state)
    items, unused_bytes = obs._safe_items(items, profile, environ, truncate=False)
    if hasattr(namespace, 'page_query'):
        from .pagination import paginate
        value = make_result('operations', SCHEMA, profile,
            {'kind':'operations','items':items,'summary':{'matchedCount':count},
             'execution':execution_data(options),'complete':count==len(items)},
            limits={'omittedItems':count-len(items),'omittedBytes':0,'nextCursor':None}, validate=False)
        return paginate(value,namespace.page_query,profile,environ,namespace.limit)
    original_bytes = len(json.dumps(items, ensure_ascii=True, separators=(',', ':')).encode('utf-8'))
    data = {'kind': 'operations', 'items': items, 'summary': {'matchedCount': count},
            'execution': execution_data(options), 'complete': count == len(items)}
    value = make_result('operations', SCHEMA, profile, data,
                        risk={'level': 'R0', 'policy': 'local-operation-discovery', 'decision': 'allow'},
                        warnings=['Local operation window truncated; inspect limits.'] if count > len(items) else [],
                        limits={'omittedItems': count - len(items), 'omittedBytes': 0, 'nextCursor': None})
    while len(render_json(value, profile['redactionKeys']).encode('utf-8')) > obs.MAX_ENVELOPE_BYTES:
        if not items:
            raise obs.read_error('backend_output_limit')
        items.pop()
        value['warnings'] = ['Local operation window truncated; inspect limits.']
        value['limits']['omittedItems'] = count - len(items)
        value['limits']['omittedBytes'] = original_bytes - len(json.dumps(items, ensure_ascii=True, separators=(',', ':')).encode('utf-8'))
        data['complete'] = False
    return value


def validate(value):
    data = value['data']
    try:
        if (value['command'] != 'operations' or value['status'] != 'succeeded' or
                value['target'] is not None or value['operationId'] is not None or
                data['kind'] != 'operations' or type(data['complete']) is not bool or
                type(data['items']) is not list or len(data['items']) > obs.MAX_ITEMS):
            raise ValueError('invalid operations result')
        count = obs._project(data['summary'], {'matchedCount': 'count'})['matchedCount']
        if (count != len(data['items']) + value['limits']['omittedItems'] or
                data['complete'] != (not value['limits']['omittedItems'] and not value['limits']['omittedBytes'])):
            raise ValueError('invalid operations limits')
        seen = set()
        for row in data['items']:
            obs._project(row, FIELDS)
            transitions = workflow_transitions(row['command'])
            if (row['command'] not in ('gate', 'config', 'control') or row['state'] not in transitions or
                    GATE_OPERATION_ID.fullmatch(row['operationId']) is None or
                    SHA256.fullmatch(row['requestHash']) is None or row['operationId'] in seen or
                    any(len(row[key]) > 128 for key in FIELDS)):
                raise ValueError('invalid operation metadata')
            seen.add(row['operationId'])
    except (KeyError, TypeError, obs.ControlError):
        raise ValueError('invalid operations result')
