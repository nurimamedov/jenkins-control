"""Reconciliation never repeats a POST and releases a claim only on covered evidence."""
import argparse
import tempfile
import time
import unittest
from unittest import mock

from jx_control import controls
from jx_control.cli import _safe_failure
from jx_control.errors import ControlError
from jx_control.protocol import validate_envelope
from test_jx_control_controls import Backend, OPTIONS, PROFILE, ORIGIN


JOB_URL = ORIGIN + '/job/ALPHA/job/demo/'


class Evidence(Backend):
    def __init__(self, *args):
        self.queue_items = []
        self.builds = []
        self.queue_details = {}
        self.build_details = {}
        self.next_build = 1
        self.in_queue = False

    def inspect(self, request):
        return dict(super(Evidence, self).inspect(request), buildable=True, disabled=False)

    def call(self, args, request):
        if args[0] != 'api':
            raise AssertionError(args)
        path = args[1].split('?')[0]
        if path == '/queue/api/json':
            return {'items': self.queue_items}
        if path == '/job/ALPHA/job/demo/api/json':
            return {'url': JOB_URL, 'inQueue': self.in_queue, 'queueItem': None,
                    'nextBuildNumber': self.next_build, 'builds': self.builds}
        if path in self.queue_details:
            return self.queue_details[path]
        return self.build_details[path]


def operation(oid, action='reconcile'):
    return argparse.Namespace(operation_id=oid, command='op', action=action, timeout=10)


def request(key):
    return argparse.Namespace(command='build', target='ALPHA/demo', parameters=['BRANCH=main'],
                              param=[], timeout=10, idempotency_key=key, plan=False)


def actions(branch):
    return [{'parameters': [{'name': 'BRANCH', 'value': branch}]}]


class ReconcileTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.env = {'JX_STATE_DIR': directory.name}
        self.remote = Evidence()
        patch = mock.patch.object(controls, 'Backend', return_value=self.remote)
        patch.start()
        self.addCleanup(patch.stop)
        Backend.lost = True
        Backend.posts = 0
        args = request('lost')
        controls.prepare(args, self.env)
        value, rc = controls.execute(args, PROFILE, OPTIONS, self.env, time.monotonic() + 10)
        self.oid = value['operationId']
        self.stamp = int(time.time() * 1000)
        self.assertEqual((rc, value['data']['state']), (7, 'needs_reconciliation'))
        self.assertIn(self.oid, value['nextActions'][0]['command'])

    def test_release_requires_settled_covered_history_and_unlocks_different_key(self):
        args = request('new')
        controls.prepare(args, self.env)
        with self.assertRaises(ControlError) as blocker:
            controls.execute(args, PROFILE, OPTIONS, self.env, time.monotonic() + 10)
        failure = _safe_failure(blocker.exception)
        self.assertEqual(failure.details['operationId'], self.oid)
        self.assertEqual(failure.next_actions[0]['command'], 'jx op reconcile ' + self.oid)
        self.assertEqual(Backend.posts, 1)
        past = dict(PROFILE, sourceSha='d' * 40)
        value, rc = controls.operate(operation(self.oid), past, OPTIONS, self.env, time.monotonic() + 10)
        self.assertEqual((rc, value['data']['reconciliation']['reason']), (7, 'submission_window_open'))
        self.remote.next_build = 8
        with mock.patch('jx_control.reconcile.time.time', return_value=self.stamp / 1000 + 130):
            value, rc = controls.operate(operation(self.oid), past, OPTIONS, self.env, time.monotonic() + 10)
            self.assertEqual((rc, value['data']['reconciliation']['reason']), (7, 'history_gap'))
            self.remote.next_build = 1
            value, rc = controls.operate(operation(self.oid), past, OPTIONS, self.env, time.monotonic() + 10)
        self.assertEqual((rc, value['data']['state']), (0, 'not_submitted'))
        validate_envelope(value)
        Backend.lost = False
        value, rc = controls.execute(args, PROFILE, OPTIONS, self.env, time.monotonic() + 10)
        self.assertEqual((rc, value['data']['state'], Backend.posts), (0, 'queued', 2))

    def test_queue_match_and_started_build_are_one_receipt(self):
        queue = dict(id=53, task={'url': JOB_URL}, inQueueSince=self.stamp)
        self.remote.queue_items = [queue]
        self.remote.queue_details['/queue/item/53/api/json'] = dict(queue, actions=actions('main'))
        self.remote.next_build = 2
        build = dict(number=1, url=JOB_URL + '1/', queueId=53, timestamp=self.stamp)
        self.remote.builds = [build]
        self.remote.build_details['/job/ALPHA/job/demo/1/api/json'] = dict(build, actions=actions('main'))
        value, rc = controls.operate(operation(self.oid), PROFILE, OPTIONS, self.env, time.monotonic() + 10)
        validate_envelope(value)
        data = value['data']
        self.assertEqual((rc, data['state'], data['receipt']['queueId'], data['buildNumber'], Backend.posts),
                         (0, 'running', 53, 1, 1))

    def test_ambiguous_or_unreadable_queue_preserves_claim(self):
        for qid in (51, 52):
            item = dict(id=qid, inQueueSince=self.stamp, task={'url': JOB_URL})
            self.remote.queue_items.append(item)
            self.remote.queue_details['/queue/item/%d/api/json' % qid] = dict(item, actions=actions('main'))
        value, rc = controls.operate(operation(self.oid), PROFILE, OPTIONS, self.env, time.monotonic() + 10)
        self.assertEqual((rc, value['data']['reconciliation']['reason']), (7, 'multiple_matches'))
        self.remote.queue_details['/queue/item/52/api/json'].pop('actions')
        value, rc = controls.operate(operation(self.oid), PROFILE, OPTIONS, self.env, time.monotonic() + 10)
        self.assertEqual((rc, value['data']['state'], Backend.posts), (7, 'needs_reconciliation', 1))

    def test_hidden_queue_item_and_nonmonotonic_build_history_cannot_prove_absence(self):
        self.remote.in_queue = True
        value, rc = controls.operate(operation(self.oid), PROFILE, OPTIONS, self.env, time.monotonic() + 10)
        self.assertEqual((rc, value['data']['reconciliation']['reason']), (7, 'queue_visibility_gap'))
        self.remote.in_queue = False
        self.remote.next_build = 3
        self.remote.builds = [dict(number=2, url=JOB_URL+'2/', timestamp=self.stamp-10000),
                              dict(number=1, url=JOB_URL+'1/', timestamp=self.stamp)]
        value, rc = controls.operate(operation(self.oid), PROFILE, OPTIONS, self.env, time.monotonic() + 10)
        self.assertEqual((rc, value['data']['reconciliation']['reason']), (7, 'history_order'))

    def test_queue_only_match_reuses_existing_receipt_on_reconcile_replay(self):
        item = dict(id=19, inQueueSince=self.stamp, task={'url': JOB_URL})
        self.remote.queue_items = [item]
        self.remote.queue_details['/queue/item/19/api/json'] = dict(item, actions=actions('main'))
        value, rc = controls.operate(operation(self.oid), PROFILE, OPTIONS, self.env, time.monotonic() + 10)
        self.assertEqual((rc, value['data']['state'], value['data']['receipt']['queueId']), (0, 'queued', 19))
        revision = value['data']['revision']
        value, rc = controls.operate(operation(self.oid), PROFILE, OPTIONS, self.env, time.monotonic() + 10)
        self.assertEqual((rc, value['data']['revision'], Backend.posts), (0, revision, 1))
