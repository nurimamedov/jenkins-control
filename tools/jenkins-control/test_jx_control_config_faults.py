"""Adversarial lifecycle checks using isolated state and a synthetic backend."""
import json
import multiprocessing
import os
import unittest
from unittest import mock

import test_jx_control_config as lifecycle
from jx_control import config


class ConfigFaultTest(unittest.TestCase):
    setUp = lifecycle.ConfigLifecycleTest.setUp
    call = lifecycle.ConfigLifecycleTest.call
    plan = lifecycle.ConfigLifecycleTest.plan
    apply = lifecycle.ConfigLifecycleTest.apply

    def test_normalized_first_postimage_remains_available_for_rollback(self):
        plan = self.plan()
        wanted = config.policy.intent('bootstrap-sha-parameter',
            'ALPHA/ci-ops/lib_test', 'ALPHA_CI_GIT_COMMIT', 'a' * 40, None)
        candidate = config.policy.plan(wanted, self.before,
                                      config.policy.identity(plan['profile']))[1]
        self.backend.readback = candidate.replace(b'<tracker>old</tracker>',
                                                   b'<tracker>normalized</tracker>')
        code, applied = self.apply(plan)
        self.assertEqual(code, 0, applied)
        self.assertNotEqual(applied['data']['candidateSha256'],
                            applied['data']['applyResult']['observedSha256'])
        code, rollback = self.call('rollback-plan', plan['operationId'])
        self.assertEqual(code, 0, rollback)
        self.backend.readback = None
        code, restored = self.call('rollback', plan['operationId'], '--approve',
                                  rollback['data']['rollbackHash'])
        self.assertEqual(code, 0, restored)
        self.assertEqual(self.backend.posts[-1], self.before)
        self.assertEqual(restored['data']['applyResult'], applied['data']['applyResult'])

    def test_interrupt_after_apply_claim_before_post_never_resubmits(self):
        plan = self.plan()
        with mock.patch.object(self.backend, 'update', side_effect=KeyboardInterrupt):
            code, interrupted = self.apply(plan)
        self.assertNotEqual(code, 0, interrupted)
        self.assertTrue(interrupted['data']['applyClaim'])
        self.assertEqual(interrupted['data']['state'], 'needs_reconciliation')
        self.assertEqual(self.backend.posts, [])
        code, repeated = self.apply(plan)
        self.assertNotEqual(code, 0, repeated)
        self.assertEqual(self.backend.posts, [])
        self.assertEqual(repeated['data']['state'], 'needs_reconciliation')

    def test_interrupt_after_rollback_claim_never_replays_either_direction(self):
        plan = self.plan()
        self.assertEqual(self.apply(plan)[0], 0)
        code, rollback = self.call('rollback-plan', plan['operationId'])
        self.assertEqual(code, 0, rollback)
        with mock.patch.object(self.backend, 'update', side_effect=SystemExit):
            code, interrupted = self.call('rollback', plan['operationId'], '--approve',
                                          rollback['data']['rollbackHash'])
        self.assertNotEqual(code, 0, interrupted)
        self.assertTrue(interrupted['data']['rollbackClaim'])
        self.call('rollback', plan['operationId'], '--approve', rollback['data']['rollbackHash'])
        self.apply(plan)
        self.assertEqual(len(self.backend.posts), 1)

    def test_later_benign_normalization_cannot_refresh_first_postimage(self):
        plan = self.plan()
        code, applied = self.apply(plan)
        self.assertEqual(code, 0, applied)
        first_result = applied['data']['applyResult']
        self.backend.current = self.backend.current.replace(b'<tracker>old</tracker>',
                                                             b'<tracker>later</tracker>')
        code, verified = self.call('verify', plan['operationId'])
        self.assertEqual(code, 0, verified)
        self.assertEqual(verified['data']['applyResult'], first_result)
        code, denied = self.call('rollback-plan', plan['operationId'])
        self.assertNotEqual(code, 0, denied)
        self.assertEqual(denied['data']['applyResult'], first_result)
        self.assertIsNone(denied['data']['rollbackHash'])
        self.assertEqual(len(self.backend.posts), 1)

    def test_rollback_plan_hash_never_refreshes_after_benign_drift(self):
        plan = self.plan()
        self.assertEqual(self.apply(plan)[0], 0)
        code, rollback = self.call('rollback-plan', plan['operationId'])
        self.assertEqual(code, 0, rollback)
        original_hash = rollback['data']['rollbackHash']
        original_baseline = rollback['data']['rollbackBaseline']
        self.backend.current = self.backend.current.replace(b'<tracker>old</tracker>',
                                                             b'<tracker>later</tracker>')
        code, denied = self.call('rollback-plan', plan['operationId'])
        self.assertNotEqual(code, 0, denied)
        self.assertEqual(denied['data']['rollbackHash'], original_hash)
        self.assertEqual(denied['data']['rollbackBaseline'], original_baseline)
        code, denied = self.call('rollback', plan['operationId'], '--approve', original_hash)
        self.assertNotEqual(code, 0, denied)
        self.assertEqual(len(self.backend.posts), 1)

    def test_elapsed_deadline_after_commit_keeps_result_and_reports_timeout(self):
        plan = self.plan()
        original_advance = config.Journal.advance_config
        original_clock = config.time.monotonic
        elapsed = [0]

        def slow_commit(store, operation_id, revision, snapshot):
            result = original_advance(store, operation_id, revision, snapshot)
            if snapshot['state'] == 'applied':
                elapsed[0] = 2
            return result

        with mock.patch.object(config.Journal, 'advance_config', slow_commit), \
                mock.patch.object(config.time, 'monotonic', side_effect=lambda: original_clock() + elapsed[0]):
            code, result = self.call('apply', plan['operationId'], '--approve',
                                     plan['data']['requestHash'], '--timeout', '1')
        self.assertNotEqual(code, 0, result)
        self.assertEqual(result['operationId'], plan['operationId'])
        code, status = self.call('status', plan['operationId'])
        self.assertEqual(code, 0, status)
        self.assertEqual(status['data']['state'], 'applied')
        self.assertTrue(status['data']['applyResult']['verified'])
        self.assertEqual(len(self.backend.posts), 1)

    def test_process_death_around_post_never_replays_durable_apply_claim(self):
        context = multiprocessing.get_context('fork')
        for after_post in (False, True):
            with self.subTest(after_post=after_post):
                self.backend.current = self.before
                plan = self.plan(key='death-%s' % after_post)
                remote = self.root / ('remote-%s.xml' % after_post)

                def die(request, payload):
                    if after_post:
                        remote.write_bytes(payload)
                    os._exit(73)

                with mock.patch.object(self.backend, 'update', side_effect=die):
                    child = context.Process(target=self.apply, args=(plan,))
                    child.start()
                    child.join(5)
                    if child.is_alive():
                        child.terminate()
                        child.join(5)
                        self.fail('configuration child did not exit')
                self.assertEqual(child.exitcode, 73)
                code, claimed = self.call('status', plan['operationId'])
                self.assertEqual(code, 0, claimed)
                self.assertEqual(claimed['data']['state'], 'applying')
                self.assertTrue(claimed['data']['applyClaim'])
                if after_post:
                    self.backend.current = remote.read_bytes()
                code, resumed = self.apply(plan)
                self.assertEqual(self.backend.posts, [])
                if after_post:
                    self.assertEqual(code, 0, resumed)
                    self.assertEqual(resumed['data']['state'], 'applied')
                else:
                    self.assertNotEqual(code, 0, resumed)
                    self.assertEqual(resumed['data']['state'], 'needs_reconciliation')

    def test_competing_processes_cannot_both_post_one_operation(self):
        context = multiprocessing.get_context('fork')
        plan = self.plan(key='concurrent-config')
        entered, release = context.Event(), context.Event()
        results = context.Queue()
        remote, posts = self.root / 'concurrent.xml', self.root / 'posts.txt'

        def update(request, payload):
            entered.set()
            if not release.wait(5):
                raise RuntimeError('fixture release was not signaled')
            with posts.open('ab') as output:
                output.write(b'POST\n')
            remote.write_bytes(payload)
            self.backend.current = payload
            return {'job': request['intent']['job'], 'accepted': True,
                    'submittedSha256': config.policy.digest(payload)}

        def run():
            results.put(self.apply(plan))

        children = []
        try:
            with mock.patch.object(self.backend, 'update', side_effect=update):
                first = context.Process(target=run)
                children.append(first)
                first.start()
                self.assertTrue(entered.wait(3), 'first process did not reach POST')
                second = context.Process(target=run)
                children.append(second)
                second.start()
                second.join(3)
                self.assertFalse(second.is_alive(), 'competing process did not fail promptly')
                release.set()
                first.join(5)
                self.assertFalse(first.is_alive(), 'first process did not complete')
            outcomes = [results.get(timeout=2), results.get(timeout=2)]
            self.assertEqual(sum(code == 0 for code, unused in outcomes), 1, outcomes)
            self.assertEqual(posts.read_bytes(), b'POST\n')
            self.backend.current = remote.read_bytes()
            code, repeated = self.apply(plan)
            self.assertEqual(code, 0, repeated)
            self.assertEqual(self.backend.posts, [])
        finally:
            release.set()
            for child in children:
                if child.is_alive():
                    child.terminate()
                child.join(5)
            results.close()
            results.join_thread()

    def test_invalid_private_snapshot_cannot_publish_export(self):
        plan = self.plan(key='malformed-export')
        with config.Journal.open_gate(plan['profile']['redactionKeys'], environ=self.environ,
                                      deadline=config.time.monotonic() + 10) as store:
            row = store.read_config(plan['operationId'])
            row['request']['intent']['unexpected'] = 'unreviewed-value'
            row['requestHash'] = config._hash(row['request'])
            metadata = {'operationId', 'revision', 'requestId', 'createdAt', 'updatedAt'}
            snapshot = {key: value for key, value in row.items() if key not in metadata}
            store._connection.execute('UPDATE operations SET request_sha256=? WHERE operation_id=?',
                                      (row['requestHash'], plan['operationId']))
            store._connection.execute('UPDATE operation_events SET payload_json=? WHERE operation_id=? AND seq=?',
                                      (json.dumps(snapshot), plan['operationId'], row['revision']))
        destination = self.root / 'invalid-evidence.json'
        code, rejected = self.call('export', plan['operationId'], '--out', str(destination))
        self.assertNotEqual(code, 0, rejected)
        self.assertEqual(rejected['operationId'], plan['operationId'])
        self.assertFalse(destination.exists(), 'invalid evidence was published before schema validation')


if __name__ == '__main__':
    unittest.main()
