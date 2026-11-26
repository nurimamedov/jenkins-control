"""Resolve a lost build response from observed Jenkins state without another POST."""
import datetime
import time
from urllib.parse import quote, urlsplit

from . import controls, observation as obs
from .errors import ControlError, read_error
from .gate import ORIGIN, _positive, receipt_for


# A jx submission can last 120 seconds. Allow a small clock skew on either side.
SKEW_MS = 5000
WINDOW_MS = 120000
HISTORY_LIMIT = 100
QUEUE_LIMIT = 1000


def _start(store, operation_id):
    instant = store.submission_time(operation_id)
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in instant else '%Y-%m-%dT%H:%M:%SZ'
    return int(datetime.datetime.strptime(instant, fmt).replace(tzinfo=datetime.timezone.utc).timestamp() * 1000)


def _get(backend, request, path, tree):
    value = backend.call(['api', path + '?tree=' + quote(tree, safe='')], request)
    if type(value) is not dict:
        obs._invalid()
    return value


def _params_match(source, expected):
    """Jenkins stores form-encoded booleans as JSON booleans; never guess missing fields."""
    actions = source.get('actions')
    if type(actions) is not list:
        obs._invalid()
    found = {}
    for action in actions:
        if type(action) is not dict:
            obs._invalid()
        if 'parameters' not in action:
            continue
        if type(action['parameters']) is not list:
            obs._invalid()
        for param in action['parameters']:
            if type(param) is not dict or type(param.get('name')) is not str:
                obs._invalid()
            name = param['name']
            if name not in expected:
                continue
            if name in found or type(param.get('value')) not in (str, bool, int):
                obs._invalid()
            value = param['value']
            if type(value) is str and (value.lower() in ('[redacted]', '<redacted>') or
                                       value and not value.strip('*')):
                obs._invalid()
            found[name] = str(value).lower() if type(value) is bool else str(value)
    if set(expected) != set(found):
        obs._invalid()
    return found == expected


def _queue(backend, request, evidence):
    target_url = obs.build_url(request, 1).rsplit('1/', 1)[0]
    items = _get(backend, request, '/queue/api/json',
                 'items[id,inQueueSince,task[url]]{0,%d}' % (QUEUE_LIMIT + 1)).get('items')
    if type(items) is not list or len(items) > QUEUE_LIMIT:
        obs._invalid()
    matches, observed_ids = {}, set()
    for item in items:
        if type(item) is not dict or type(item.get('task')) is not dict or not item['task'].get('url'):
            obs._invalid()
        if item['task']['url'].replace(':443/', '/') != target_url:
            continue
        qid, stamp = item.get('id'), item.get('inQueueSince')
        if not _positive(qid) or not _positive(stamp):
            obs._invalid()
        if qid in observed_ids:
            obs._invalid()
        observed_ids.add(qid)
        evidence['jobQueueItems'] += 1
        if not evidence['windowStartMillis'] <= stamp <= evidence['windowEndMillis']:
            continue
        detail = _get(backend, request, '/queue/item/%d/api/json' % qid,
                      'id,inQueueSince,task[url],actions[parameters[name,value]]')
        if detail.get('id') != qid or detail.get('task') != item['task'] or detail.get('inQueueSince') != stamp:
            obs._invalid()
        if _params_match(detail, request['parameters']):
            matches[qid] = None
    return matches, observed_ids


def _builds(backend, request, evidence, matches, observed_ids):
    job_path = urlsplit(obs.build_url(request, 1)).path.rsplit('1/', 1)[0]
    job = _get(backend, request, job_path + 'api/json',
               'url,inQueue,queueItem[id],nextBuildNumber,builds[number,timestamp,url,queueId]{0,%d}' % HISTORY_LIMIT)
    target = {'job': request['job'], 'jenkinsOrigin': ORIGIN, 'builds': []}
    if obs.parse_target(job.get('url'), [], ORIGIN) != target:
        obs._invalid()
    rows, expected = job.get('builds'), job.get('nextBuildNumber')
    if type(rows) is not list or len(rows) > HISTORY_LIMIT or not _positive(expected):
        obs._invalid()
    queued = job.get('inQueue')
    item = job.get('queueItem')
    if type(queued) is not bool or queued and (type(item) is not dict or not _positive(item.get('id')) or item['id'] not in observed_ids):
        return 'queue_visibility_gap'
    if not queued and item is not None:
        return 'queue_visibility_gap'
    evidence['jobInQueue'] = queued
    evidence['nextBuildNumber'] = expected
    evidence['historyRows'] = len(rows)
    previous_stamp = None
    covered_start = False
    for build in rows:
        if type(build) is not dict:
            obs._invalid()
        number, stamp, qid = build.get('number'), build.get('timestamp'), build.get('queueId')
        if (not _positive(number) or not _positive(stamp) or number >= expected or
                obs.parse_target(build.get('url'), [], ORIGIN) != dict(target, builds=[number])):
            return 'history_gap'
        if previous_stamp is None:
            evidence['newestBuild'] = number
            evidence['newestBuildTimestamp'] = stamp
        if number != expected - 1 and not covered_start:
            return 'history_gap'
        if previous_stamp is not None and stamp > previous_stamp:
            return 'history_order'
        expected, previous_stamp = number, stamp
        evidence['oldestInspectedBuild'] = number
        if stamp < evidence['windowStartMillis']:
            covered_start = True
            continue
        if not _positive(qid):
            return 'missing_queue_identity'
        detail = _get(backend, request, job_path + '%d/api/json' % number,
                      'url,number,timestamp,queueId,actions[parameters[name,value]]')
        if any(detail.get(k) != build.get(k) for k in ('url', 'number', 'timestamp', 'queueId')):
            obs._invalid()
        if _params_match(detail, request['parameters']):
            # A build can spend time in the queue. Its start alone cannot rule out an earlier POST.
            if stamp > evidence['windowEndMillis'] and qid not in matches:
                return 'later_matching_build'
            if matches.get(qid) not in (None, number):
                obs._invalid()
            matches[qid] = number
    return None if covered_start or expected == 1 else 'history_gap'


def reconcile(store, row, environ, deadline):
    request = row['request']
    if request['action'] != 'build' or (row['state'] not in ('submitting', 'needs_reconciliation') and
                                        'reconciliation' not in row):
        raise read_error('control_invalid_request')
    if row['state'] not in ('submitting', 'needs_reconciliation'):
        return row
    if row['receipt'] is not None:
        raise read_error('control_invalid_request')
    if row['state'] == 'submitting':
        row = controls._advance(store, row, 'needs_reconciliation')
    start = _start(store, row['operationId'])
    evidence = {'windowStartMillis': start - SKEW_MS, 'windowEndMillis': start + WINDOW_MS + SKEW_MS,
                'checkedAtMillis': int(time.time() * 1000), 'jobQueueItems': 0, 'oldestInspectedBuild': None}
    matches = {}
    try:
        backend = controls.Backend(environ, deadline)
        matches, observed_ids = _queue(backend, request, evidence)
        reason = _builds(backend, request, evidence, matches, observed_ids)
    except ControlError as exc:
        reason = exc.code
    if reason is None:
        if len(matches) > 1:
            reason = 'multiple_matches'
        elif len(matches) == 1:
            qid, number = next(iter(matches.items()))
            if store.claimed_queue(request, row['operationId'], qid):
                reason = 'queue_already_bound'
            elif any(abs(start - _start(store, other)) <= WINDOW_MS + 2 * SKEW_MS
                     for other in store.matching_uncertain_builds(row['operationId'], request, overlapping=True)):
                reason = 'overlapping_submissions'
            else:
                evidence['reason'] = 'matching_parameters_and_time'
                receipt = receipt_for({'job': request['job'], 'queueId': qid,
                                       'queueUrl': ORIGIN + '/queue/item/%d/' % qid}, request)
                return controls._advance(store, row, 'running' if number else 'queued', receipt=receipt,
                                         buildNumber=number, reconciliation=evidence)
        elif evidence['checkedAtMillis'] > evidence['windowEndMillis']:
            evidence['reason'] = 'no_queue_or_build_match'
            return controls._advance(store, row, 'not_submitted', reconciliation=evidence)
        else:
            reason = 'submission_window_open'
    evidence.update(reason=reason, candidateCount=len(matches))
    return controls._advance(store, row, 'needs_reconciliation', reconciliation=evidence)
