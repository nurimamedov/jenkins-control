import unittest

import test_job_control as fixtures
from jx_control import config_policy as policy
from jx_control.errors import ControlError


class ConfigPolicyTest(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.BootstrapPlanTest()
        fixture.setUp()
        self.before = fixture.current.encode('utf-8')
        self.intent = policy.intent('bootstrap-sha-parameter', 'ALPHA/ci-ops/lib_test',
                                    'ALPHA_CI_GIT_COMMIT', 'a' * 40, None)
        self.tool = {'resolvedSha': 'a' * 40, 'entrypointSha256': 'c' * 64,
                     'repo': 'products/alpha/alpha_ci'}

    def test_existing_policy_apply_and_exact_restore(self):
        before = b'\xef\xbb\xbf' + self.before.replace(b'<properties>', b'<properties>\r\n')
        plan, candidate = policy.plan(self.intent, before, self.tool)
        self.assertEqual(candidate, policy.authorize(self.intent, plan, before, before, self.tool))
        policy.verify(self.intent, plan, candidate, candidate, before, self.tool)
        self.assertEqual(before, policy.authorize(self.intent, plan, candidate, before, self.tool, rollback=True))
        policy.verify(self.intent, plan, before, before, before, self.tool, rollback=True)

    def test_secret_rotation_cannot_hide_in_legacy_runtime_normalization(self):
        plan, candidate = policy.plan(self.intent, self.before, self.tool)
        rotated = candidate.replace(b'{encrypted-old}', b'{encrypted-new}')
        with self.assertRaises(ControlError) as caught:
            policy.verify(self.intent, plan, rotated, candidate, self.before, self.tool)
        self.assertEqual('config_readback_mismatch', caught.exception.code)
        self.assertNotIn('encrypted', str(caught.exception))

    def test_sensitive_mixed_content_tail_cannot_hide_in_runtime_metadata(self):
        before = self.before.replace(b'<tracker>old</tracker>', b'<credentials><name>fixture</name>OLD_VALUE</credentials>')
        plan, candidate = policy.plan(self.intent, before, self.tool)
        with self.assertRaises(ControlError):
            policy.verify(self.intent, plan, candidate.replace(b'OLD_VALUE', b'CHANGED_VALUE'), candidate, before, self.tool)

    def test_scope_validation_precedes_io(self):
        for args in [('timer-trigger-removal', 'ALPHA', None, None, 'H * * * *'),
                     ('parameter-default', 'ALPHA/ci-ops/lib_test', 'JDK_TOOL', None, None),
                     ('bootstrap-sha-parameter', 'ALPHA/ci-ops/lib_test', 'ALPHA_CI_GIT_COMMIT', 'main', None),
                     ('timer-trigger-removal', 'ALPHA/job', None, None, 'H * * * *\n')]:
            with self.subTest(args=args), self.assertRaises(ControlError):
                policy.intent(*args)

    def test_bootstrap_markers_inside_comments_cannot_fake_actual_change(self):
        payloads = [self.before.replace(b'<name>develop</name>', b'<name>deve&#108;op</name><!-- <name>develop</name> -->'),
                    self.before.replace(b'</parameterDefinitions>', b'</parameterDefinitions ><!-- </parameterDefinitions> -->')]
        for before in payloads:
            with self.subTest(before=before), self.assertRaises(ControlError):
                policy.plan(self.intent, before, self.tool)

    def test_untrusted_xml_is_bounded_and_errors_do_not_echo(self):
        for payload in [b'<!DOCTYPE x [<!ENTITY leak "SECRET">]><x>&leak;</x>',
                        b'<x>SECRET', b'x' * (1024 * 1024 + 1),
                        '<x/>'.encode('utf-16'), b'<x><secretToken>********</secretToken></x>']:
            with self.subTest(size=len(payload)), self.assertRaises(ControlError) as caught:
                policy.xml(payload)
            self.assertNotIn('SECRET', str(caught.exception))

    def test_parameter_and_timer_reuse_targeted_policies(self):
        fixture = fixtures.ParameterDefaultPlanTest()
        fixture.setUp()
        for intent in [policy.intent('parameter-default', 'ALPHA/Compile_ALPHA_Develop_Multibranch', 'JDK_TOOL', None, None),
                       policy.intent('timer-trigger-removal', 'ALPHA/example', None, None, 'H 8 * * *')]:
            before = fixture.current.replace('</flow-definition>', '<triggers/></flow-definition>').encode('utf-8')
            plan, candidate = policy.plan(intent, before, self.tool)
            policy.verify(intent, plan, candidate, candidate, before, self.tool)
            policy.verify(intent, plan, before, before, before, self.tool, rollback=True)


if __name__ == '__main__':
    unittest.main()
