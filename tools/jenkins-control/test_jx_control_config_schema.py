import copy
import json
from pathlib import Path
import unittest

from jx_control import doctor

try:
    import jsonschema
except ImportError:
    jsonschema = None


SCHEMA_ROOT = Path(__file__).parent / 'jx_control' / 'schemas' / 'v1'
DIGEST = 'a' * 64


def planned():
    return {
        'state': 'planned', 'requestHash': DIGEST, 'planId': 'b' * 64,
        'intent': {'type': 'bootstrap-sha-parameter',
                   'job': 'ALPHA/ci-ops/lib_test',
                   'parameter': 'ALPHA_CI_GIT_COMMIT',
                   'sourceSha': 'a' * 40, 'expectedTimer': None},
        'changes': ['Add empty ALPHA_CI_GIT_COMMIT string parameter with trim=false',
                    'Set pipeline SCM revision from develop to ' + 'a' * 40],
        'provenance': {
            'profile': {'name': 'alpha-beta', 'version': '1.0',
                        'sourceSha': 'a' * 40,
                        'implementationSha256': DIGEST, 'dirty': False},
            'tool': {'repo': 'products/alpha/alpha_ci', 'resolvedSha': 'a' * 40,
                     'entrypointSha256': DIGEST},
            'policyImplementationSha256': DIGEST,
        },
        'beforeSha256': 'c' * 64, 'candidateSha256': 'd' * 64,
        'direction': 'apply', 'applyClaim': None, 'rollbackClaim': None,
        'applyResult': None, 'rollbackBaseline': None, 'rollbackHash': None,
        'checks': [], 'revision': 1, 'inspection': None, 'export': None,
        'execution': {'requested': 'immediate', 'actual': 'immediate'},
    }


def applied():
    data = planned()
    data.update(state='applied', applyClaim=True, revision=2,
                applyResult={'observedSha256': 'd' * 64, 'verified': True},
                checks=[{'code': 'applied_verified', 'ok': True,
                         'observedSha256': 'd' * 64}])
    return data


def restored():
    data = applied()
    data.update(state='rolled_back', direction='rollback', rollbackClaim=True,
                rollbackBaseline='d' * 64, rollbackHash='e' * 64, revision=4,
                checks=[{'code': 'restored_verified', 'ok': True,
                         'observedSha256': 'c' * 64}])
    return data


class ConfigSchemaContractTest(unittest.TestCase):
    def setUp(self):
        self.schema = json.loads((SCHEMA_ROOT / 'config.json').read_text())

    def test_discovery_and_public_fields(self):
        self.assertIn(('config.json', 'jx://schemas/v1/config-result'), doctor.SCHEMAS)
        self.assertEqual(self.schema['$id'], 'jx://schemas/v1/config-result')
        self.assertEqual(self.schema['$schema'],
                         'http://json-schema.org/draft-07/schema#')
        self.assertEqual(set(self.schema['required']), set(planned()))
        self.assertEqual(set(self.schema['properties']), set(planned()))
        for private in ('request', 'legacyPlan', 'xml', 'idempotencyKey'):
            self.assertNotIn(private, self.schema['properties'])
        self.assertIs(self.schema['additionalProperties'], False)

    def test_success_guards_require_claims_and_policy_readback(self):
        guards = {rule['if']['properties']['state'].get('const'): rule['then']
                  for rule in self.schema['allOf']
                  if 'const' in rule['if']['properties'].get('state', {})}
        for state, claim, code in (('applied', 'applyClaim', 'applied_verified'),
                                   ('rolled_back', 'rollbackClaim', 'restored_verified')):
            properties = guards[state]['properties']
            self.assertIs(properties[claim]['const'], True)
            check = properties['checks']['contains']
            self.assertIn('observedSha256', check['required'])
            self.assertEqual(check['properties']['code']['const'], code)
            self.assertIs(check['properties']['ok']['const'], True)


@unittest.skipIf(jsonschema is None, 'optional jsonschema validator unavailable')
class ConfigSchemaValidationTest(unittest.TestCase):
    def setUp(self):
        schema = json.loads((SCHEMA_ROOT / 'config.json').read_text())
        jsonschema.Draft7Validator.check_schema(schema)
        self.validator = jsonschema.Draft7Validator(schema)

    def test_valid_lifecycle_and_readonly_inspection(self):
        for data in (planned(), applied(), restored()):
            with self.subTest(state=data['state']):
                self.validator.validate(data)
        data = restored()
        data['inspection'] = {'code': 'config_readback_mismatch', 'ok': False}
        data['export'] = {'sha256': DIGEST, 'size': 1234}
        self.validator.validate(data)

    def test_reject_missing_required_fields_and_private_material(self):
        for field in planned():
            data = planned()
            del data[field]
            with self.subTest(missing=field):
                self.assertTrue(list(self.validator.iter_errors(data)))
        for field in ('request', 'legacyPlan', 'xml', 'idempotencyKey'):
            data = planned()
            data[field] = '<secret>raw-secret</secret>'
            with self.subTest(private=field):
                self.assertTrue(list(self.validator.iter_errors(data)))

    def test_reject_false_or_missing_success_claims(self):
        variants = []
        for original, fields in ((applied(), ('applyClaim', 'applyResult')),
                                 (restored(), ('applyClaim', 'rollbackClaim',
                                               'rollbackBaseline', 'rollbackHash'))):
            for field in fields:
                data = copy.deepcopy(original)
                data[field] = None
                variants.append(data)
        for claim in ('applyClaim', 'rollbackClaim'):
            data = planned()
            data[claim] = False
            variants.append(data)
        for data in variants:
            with self.subTest(data=data):
                self.assertTrue(list(self.validator.iter_errors(data)))

    def test_reject_unverified_success_and_wrong_direction(self):
        for original in (applied(), restored()):
            for change in ('missing', 'failed', 'no_digest', 'wrong_code', 'wrong_direction'):
                data = copy.deepcopy(original)
                if change == 'missing':
                    data['checks'] = []
                elif change == 'failed':
                    data['checks'][0]['ok'] = False
                elif change == 'no_digest':
                    del data['checks'][0]['observedSha256']
                elif change == 'wrong_code':
                    data['checks'][0]['code'] = 'unrelated_verified'
                else:
                    data['direction'] = 'rollback' if data['direction'] == 'apply' else 'apply'
                with self.subTest(state=original['state'], change=change):
                    self.assertTrue(list(self.validator.iter_errors(data)))

    def test_envelope_dispatch_requires_config_command_target_and_risk(self):
        schemas = {}
        for path in SCHEMA_ROOT.glob('*.json'):
            schema = json.loads(path.read_text())
            jsonschema.Draft7Validator.check_schema(schema)
            schemas[schema['$id']] = schema
        envelope_schema = schemas['jx://schemas/v1/envelope']
        resolver = jsonschema.RefResolver.from_schema(envelope_schema, store=schemas)
        validator = jsonschema.Draft7Validator(envelope_schema, resolver=resolver)
        data = planned()
        profile = dict(data['provenance']['profile'], selection='explicit',
                       reasons=['explicitProfile'], redactionKeys=[])
        envelope = {
            'protocolVersion': '1.0', 'schema': 'jx://schemas/v1/config-result',
            'requestId': 'req_config_schema', 'operationId': 'op_' + DIGEST,
            'command': 'config plan', 'status': 'succeeded', 'profile': profile,
            'target': {'jenkinsOrigin': 'https://jenkins.example.com',
                       'job': data['intent']['job'], 'builds': []},
            'risk': {'level': 'R2', 'policy': 'alpha-beta-declared-config-v1',
                     'decision': 'allow'},
            'data': data, 'evidence': None, 'warnings': [], 'nextActions': [],
            'limits': {'omittedItems': 0, 'omittedBytes': 0, 'nextCursor': None},
            'error': None,
        }
        validator.validate(envelope)
        for key, value in (('command', 'gate'), ('operationId', None),
                           ('risk', {'level': 'R0', 'policy': 'anything', 'decision': 'allow'}),
                           ('target', {'jenkinsOrigin': 'https://example.com',
                                       'job': data['intent']['job'], 'builds': []})):
            bad = copy.deepcopy(envelope)
            bad[key] = value
            with self.subTest(field=key):
                self.assertTrue(list(validator.iter_errors(bad)))

    def test_reject_invalid_metadata_and_unsafe_xml_projection(self):
        paths = (
            ('provenance', 'profile', 'sourceSha'),
            ('provenance', 'tool', 'entrypointSha256'),
            ('beforeSha256',), ('candidateSha256',), ('planId',),
        )
        for path in paths:
            data = planned()
            target = data
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = '<secret>raw-secret</secret>'
            with self.subTest(path=path):
                self.assertTrue(list(self.validator.iter_errors(data)))
        data = applied()
        data['applyResult']['xml'] = '<secret>raw-secret</secret>'
        self.assertTrue(list(self.validator.iter_errors(data)))
        for size in (0, -1, True, 65537):
            data = planned()
            data['export'] = {'sha256': DIGEST, 'size': size}
            with self.subTest(size=size):
                self.assertTrue(list(self.validator.iter_errors(data)))


if __name__ == '__main__':
    unittest.main()
