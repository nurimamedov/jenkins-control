"""Public CLI routing, stable pages, and generic mutation identity."""
import json
import unittest
from unittest import mock

from jx_control import controls
import test_jx_control_observation as fixture
from test_jx_control_observation import JOB,URL,build
from test_jx_control_extended import definition,sources
from test_jx_control_controls import Backend

class UnifiedCliTest(unittest.TestCase):
    setUp=fixture.ObservationTest.setUp
    invoke=fixture.ObservationTest.invoke
    recorded=fixture.ObservationTest.recorded
    def test_cursor_uses_original_snapshot_without_another_backend_call(self):
        self.data['responses']['status:']['value']=[build(n) for n in (45,44,43,42,41)]
        code,value,text=self.invoke(['status',JOB,'--limit','2']);self.assertEqual(code,0,text)
        seen=[r['number'] for r in value['data']['items']]
        self.assertEqual(seen,[45,44]);self.assertTrue(value['limits']['nextCursor'])
        before=self.recorded()
        self.data['responses']['status:']['value']=[]
        while value['limits']['nextCursor']:
            code,value,text=self.invoke(['status',JOB,'--limit','2','--cursor',value['limits']['nextCursor']])
            self.assertEqual(code,0,text);seen.extend(r['number'] for r in value['data']['items'])
        self.assertEqual(seen,[45,44,43,42,41]);self.assertEqual(self.recorded(),before)
    def test_cursor_rejects_another_command_or_job(self):
        self.data['responses']['status:']['value']=[build(42),build(41)]
        code,value,text=self.invoke(['status',JOB,'--limit','1']);cursor=value['limits']['nextCursor']
        code,value,text=self.invoke(['stages',JOB,'42','--cursor',cursor])
        self.assertEqual(code,2,text);self.assertEqual(value['error']['code'],'invalid_cursor')
    def test_new_read_routes_use_same_envelope(self):
        self.data['version']='jkit version 0.10.1-ext.2'
        self.data['responses'].update({'inspect:':{'value':definition()},'sources:42':{'value':sources()},
            'running:':{'value':[{'job':JOB,'number':42,'url':URL+'42/','timestamp':1}]}})
        for args in (['inspect',JOB],['sources',JOB,'42'],['running','ALPHA'],['wait',JOB,'42']):
            code,value,text=self.invoke(args);self.assertEqual(code,0,text)
            self.assertEqual(value['schema'],'jx://schemas/v1/extended-result')
    def test_build_routes_to_journal_and_op_status(self):
        Backend.posts=0;Backend.finished=False;Backend.lost=False
        with mock.patch.object(controls,'Backend',Backend):
            code,value,text=self.invoke(['build','ALPHA/demo','BRANCH=main','--idempotency-key','cli-one'])
            self.assertEqual(code,0,text);self.assertEqual(value['schema'],controls.SCHEMA)
            oid=value['operationId']
            code,value,text=self.invoke(['op','status',oid]);self.assertEqual(code,0,text)
            self.assertEqual(value['data']['state'],'running');self.assertEqual(value['data']['buildNumber'],42);self.assertEqual(Backend.posts,1)
            code,value,text=self.invoke(['operations','--kind','control']);self.assertEqual(code,0,text)
            self.assertEqual(value['data']['items'][0]['operationId'],oid)
    def test_worker_deadline_is_a_failed_result_not_successful_snapshot(self):
        from jx_control import worker
        Backend.posts=0;Backend.finished=False;Backend.lost=False
        with mock.patch.object(controls,'Backend',Backend):
            code,value,text=self.invoke(['build','ALPHA/demo','--plan','--idempotency-key','deadline-one'])
        self.assertEqual(code,0,text)
        metadata={'state':'deadline','code':'worker_deadline'}
        value['data']['execution']['worker']=metadata
        with mock.patch.object(worker,'status',return_value=metadata),mock.patch.object(worker,'result',return_value=value):
            code,result,text=self.invoke(['op','result',value['operationId']])
        self.assertEqual(code,7,text);self.assertEqual(result['status'],'failed')
        self.assertEqual(result['data']['state'],'planned')
    def test_cross_position_execution_flags_conflict_before_backend(self):
        for args in (['--async','build','ALPHA/demo','--wait'],['--wait','build','ALPHA/demo','--async']):
            code,value,text=self.invoke(args)
            self.assertEqual(code,2,text);self.assertEqual(value['error']['code'],'invalid_request')
        self.assertEqual(self.recorded(),[])
