"""Published schemas validate actual CLI pages and control envelopes."""
import json
from pathlib import Path
import unittest
from unittest import mock
try:
    from jsonschema import Draft7Validator
    from referencing import Registry,Resource
except ImportError:
    Draft7Validator=None
from jx_control import controls
from test_jx_control_controls import Backend
import test_jx_control_observation as fixture
from test_jx_control_extended import definition,sources
from test_jx_control_observation import JOB,URL,build

@unittest.skipUnless(Draft7Validator,'schema validator unavailable')
class UnifiedSchemaTest(unittest.TestCase):
    invoke=fixture.ObservationTest.invoke
    recorded=fixture.ObservationTest.recorded
    def setUp(self):
        fixture.ObservationTest.setUp(self)
        schemas=[json.loads(p.read_text()) for p in (Path(__file__).parent/'jx_control/schemas/v1').glob('*.json')]
        registry=Registry().with_resources((s['$id'],Resource.from_contents(s)) for s in schemas)
        self.validator=Draft7Validator(next(s for s in schemas if s['$id']=='jx://schemas/v1/envelope'),registry=registry)
    def test_new_commands_and_continuation_match_published_schemas(self):
        self.data['version']='jkit version 0.10.1-ext.2'
        self.data['responses'].update({'inspect:':{'value':definition()},'sources:42':{'value':sources()},'running:':{'value':[{'job':JOB,'number':42,'url':URL+'42/','timestamp':1}]}})
        for args in (['inspect',JOB,'--limit','1'],['sources',JOB,'42','--limit','1'],['running','ALPHA'],['wait',JOB,'42']):
            code,value,text=self.invoke(args);self.assertEqual(code,0,text);self.validator.validate(value)
            if value['limits']['nextCursor']:
                code,value,text=self.invoke(args+['--cursor',value['limits']['nextCursor']]);self.assertEqual(code,0,text);self.validator.validate(value)
    def test_durable_control_matches_published_schema(self):
        Backend.posts=0;Backend.finished=False;Backend.lost=False
        with mock.patch.object(controls,'Backend',Backend):
            code,value,text=self.invoke(['build','ALPHA/demo','BRANCH=main','--idempotency-key','schema-job'])
        self.assertEqual(code,0,text);self.validator.validate(value)

    def test_diagnostic_history_and_head_pages_match_schemas(self):
        self.data['version']='jkit version 0.10.1-ext.2'
        self.data['responses']['log:42']={'raw':'Error: login failed\nsecond\nthird\n'}
        for args in (['diagnose',JOB,'42','--limit','1'],['history',JOB,'--limit','1'],
                     ['log',JOB,'42','--head','3','--limit','1']):
            code,value,text=self.invoke(args);self.assertEqual(code,0,text);self.validator.validate(value)
            while value['limits']['nextCursor']:
                code,value,text=self.invoke(args+['--cursor',value['limits']['nextCursor']])
                self.assertEqual(code,0,text);self.validator.validate(value)
