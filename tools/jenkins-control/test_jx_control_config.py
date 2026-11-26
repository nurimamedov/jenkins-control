import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import test_job_control as fixtures
from jx_control import cli, config
from jx_control.protocol import validate_envelope
from jx_control.errors import ControlError, read_error


class Backend(object):
    def __init__(self, xml):
        self.current, self.posts, self.reads = xml, [], 0
        self.fail = False
        self.readback = None

    def get(self, request):
        self.reads += 1
        return self.current

    def update(self, request, payload):
        self.posts.append(payload)
        self.current = payload if self.readback is None else self.readback
        if self.fail:
            raise read_error('backend_timeout')
        return {'job': request['intent']['job'], 'accepted': True,
                'submittedSha256': config.policy.digest(payload)}


class ConfigLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        fixture = fixtures.BootstrapPlanTest()
        fixture.setUp()
        self.before = fixture.current.encode()
        self.source = self.root / 'before.xml'
        self.source.write_bytes(self.before)
        self.environ = {'JX_STATE_DIR': str(self.root / 'state')}
        self.backend = Backend(self.before)
        self.backend_patch = mock.patch.object(config, 'ConfigBackend', return_value=self.backend)
        self.backend_patch.start()
        self.addCleanup(self.backend_patch.stop)

    def call(self, *args):
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(['--json', 'config'] + list(args), environ=self.environ,
                        stdout=out, stderr=err)
        self.assertEqual(err.getvalue(), '')
        self.assertNotIn('encrypted-old', out.getvalue())
        return code, json.loads(out.getvalue())

    def plan(self, key='test-config', local=True):
        args = ['plan', 'bootstrap-sha-parameter', 'ALPHA/ci-ops/lib_test',
                '--parameter', 'ALPHA_CI_GIT_COMMIT', '--source-sha', 'a' * 40,
                '--idempotency-key', key]
        if local:
            args += ['--from-xml', str(self.source)]
        code, value = self.call(*args)
        self.assertEqual(code, 0, value)
        return value

    def apply(self, plan):
        return self.call('apply', plan['operationId'], '--approve', plan['data']['requestHash'])

    def test_full_lifecycle_separate_approval_and_exact_restore(self):
        plan = self.plan()
        self.assertEqual(self.backend.reads, 0)
        self.assertEqual(plan['data']['changes'], [
            'Add empty ALPHA_CI_GIT_COMMIT string parameter with trim=false',
            'Set pipeline SCM revision from develop to ' + 'a' * 40])
        code, applied = self.apply(plan)
        self.assertEqual(code, 0, applied)
        self.assertEqual(applied['data']['state'], 'applied')
        self.assertEqual(len(self.backend.posts), 1)
        self.apply(plan)
        self.assertEqual(len(self.backend.posts), 1)
        code, rollback = self.call('rollback-plan', plan['operationId'])
        self.assertEqual(code, 0, rollback)
        self.assertNotEqual(rollback['data']['rollbackHash'], plan['data']['requestHash'])
        code, denied = self.call('rollback', plan['operationId'], '--approve', plan['data']['requestHash'])
        self.assertEqual(code, 4, denied)
        code, restored = self.call('rollback', plan['operationId'], '--approve', rollback['data']['rollbackHash'])
        self.assertEqual(code, 0, restored)
        self.assertEqual(restored['data']['state'], 'rolled_back')
        self.assertEqual(self.backend.posts, [self.backend.posts[0], self.before])
        self.assertEqual(restored['data']['applyResult'], applied['data']['applyResult'])
        self.call('rollback', plan['operationId'], '--approve', rollback['data']['rollbackHash'])
        self.apply(plan)
        self.assertEqual(len(self.backend.posts), 2)

    def test_missing_approval_and_live_drift_make_zero_posts(self):
        plan = self.plan()
        code, denied = self.call('apply', plan['operationId'])
        self.assertEqual(code, 4, denied)
        self.assertEqual(self.backend.reads, 0)
        self.backend.current += b'\n'
        code, failed = self.apply(plan)
        self.assertEqual(code, 5, failed)
        self.assertEqual(self.backend.posts, [])

    def test_invalid_approval_keeps_known_operation_linkage(self):
        plan = self.plan()
        code, value = self.call('apply', plan['operationId'], '--approve', 'wrong')
        self.assertEqual(code, 4, value)
        self.assertEqual(value['operationId'], plan['operationId'])
        self.assertEqual(self.backend.reads, 0)

    def test_replay_returns_original_before_live_read_and_conflicts_on_changed_intent(self):
        plan = self.plan(local=False)
        self.backend.current = b'<changed/>'
        self.assertEqual(self.plan(local=False)['operationId'], plan['operationId'])
        self.assertEqual(self.backend.reads, 1)
        self.source.write_bytes(self.before + b'\n')
        code, value = self.call('plan', 'bootstrap-sha-parameter', 'ALPHA/ci-ops/lib_test',
                                '--parameter', 'ALPHA_CI_GIT_COMMIT', '--source-sha', 'b' * 40,
                                '--idempotency-key', 'test-config')
        self.assertEqual(code, 5, value)
        self.assertEqual(value['error']['code'], 'idempotency_conflict')

    def test_uncertain_post_never_retries_but_verify_can_reconcile(self):
        plan = self.plan()
        self.backend.fail = True
        code, uncertain = self.apply(plan)
        self.assertEqual(code, 7, uncertain)
        self.assertEqual(uncertain['data']['state'], 'needs_reconciliation')
        self.apply(plan)
        self.assertEqual(len(self.backend.posts), 1)
        code, verified = self.call('verify', plan['operationId'])
        self.assertEqual(code, 0, verified)
        self.assertEqual(verified['data']['state'], 'applied')

    def test_wrong_receipt_never_establishes_success_or_replays(self):
        real_update = self.backend.update
        for field, value in [('job', 'ALPHA/foreign'), ('accepted', False),
                             ('submittedSha256', 'f' * 64), ('unexpected', True)]:
            with self.subTest(field=field):
                self.backend.current = self.before
                plan = self.plan(key='receipt-' + field)
                def wrong(request, payload):
                    receipt = real_update(request, payload)
                    receipt[field] = value
                    return receipt
                before_posts = len(self.backend.posts)
                with mock.patch.object(self.backend, 'update', side_effect=wrong):
                    code, uncertain = self.apply(plan)
                self.assertEqual(code, 7, uncertain)
                self.assertEqual(uncertain['data']['state'], 'needs_reconciliation')
                self.assertIsNone(uncertain['data']['applyResult'])
                code, reconciled = self.call('verify', plan['operationId'])
                self.assertEqual(code, 0, reconciled)
                self.assertEqual(len(self.backend.posts), before_posts + 1)

    def test_candidate_existing_before_claim_does_not_unlock_rollback(self):
        plan = self.plan()
        wanted = config.policy.intent('bootstrap-sha-parameter', 'ALPHA/ci-ops/lib_test', 'ALPHA_CI_GIT_COMMIT', 'a' * 40, None)
        self.backend.current = config.policy.plan(wanted, self.before, config.policy.identity(plan['profile']))[1]
        code, value = self.call('verify', plan['operationId'])
        self.assertEqual(value['data']['state'], 'planned', value)
        code, denied = self.call('rollback-plan', plan['operationId'])
        self.assertEqual(code, 5, denied)
        self.assertEqual(self.backend.posts, [])

    def test_secret_rotation_and_later_postimage_drift_block_rollback(self):
        plan = self.plan()
        code, applied = self.apply(plan)
        self.assertEqual(code, 0, applied)
        self.backend.current = self.backend.current.replace(b'{encrypted-old}', b'{encrypted-new}')
        code, failed = self.call('verify', plan['operationId'])
        self.assertNotEqual(code, 0, failed)
        code, denied = self.call('rollback-plan', plan['operationId'])
        self.assertEqual(code, 5, denied)
        self.assertEqual(len(self.backend.posts), 1)

    def test_export_is_private_new_file_only_and_omits_xml(self):
        plan = self.plan()
        destination = self.root / 'evidence.json'
        code, value = self.call('export', plan['operationId'], '--out', str(destination))
        self.assertEqual(code, 0, value)
        data = destination.read_bytes()
        self.assertNotIn(b'encrypted-old', data)
        self.assertNotIn(b'test-config', data)
        self.assertNotIn(b'<flow-definition', data)
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        self.assertNotEqual(self.call('export', plan['operationId'], '--out', str(destination))[0], 0)
        self.assertEqual(destination.read_bytes(), data)

    def test_public_contract_rejects_unproven_success_and_invalid_provenance(self):
        plan = self.plan()
        code, applied = self.apply(plan)
        self.assertEqual(code, 0, applied)
        mutations = [('changes', []), ('checks', []), ('applyClaim', None), ('applyResult', None),
                     ('provenance', {}), ('export', {'sha256': 'x', 'size': -1}),
                     ('rawXml', '<secret>PRIVATE</secret>')]
        for key, item in mutations:
            value = copy.deepcopy(applied)
            value['data'][key] = item
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_envelope(value)
        value = copy.deepcopy(plan)
        value['data']['applyClaim'] = True
        with self.assertRaises(ValueError):
            validate_envelope(value)


if __name__ == '__main__':
    unittest.main()
