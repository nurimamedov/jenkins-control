"""Real extended backend controls against loopback Jenkins only."""
import argparse
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler,HTTPServer
from urllib.parse import urlsplit,parse_qs

from jx_control import controls
from test_jx_control_controls import PROFILE,OPTIONS

@unittest.skipUnless(os.environ.get('JX_TEST_JKIT_BIN'),'compiled backend not supplied')
class ControlsBinaryTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);root=Path(self.tmp.name)
        root.chmod(0o700);self.disabled=False;self.reject=None;self.running=True;self.copied=None;self.posts=[];test=self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                path=urlsplit(self.path).path
                job='ALPHA/copy' if '/job/copy/' in path else 'ALPHA/demo'
                if path=='/crumbIssuer/api/json':value={'crumb':'c','crumbRequestField':'Jenkins-Crumb'}
                elif path=='/queue/item/123/api/json':value={'id':123,'cancelled':False,'task':{'url':test.origin+'/job/ALPHA/job/demo/'},'executable':{'number':7,'url':test.origin+'/job/ALPHA/job/demo/7/'}}
                elif path.endswith('/config.xml'):
                    body=test.copied if job=='ALPHA/copy' else b'<?xml version="1.1"?><project><description>fixture</description><triggers/></project>'
                    if body is None:self.send_error(404);return
                    if getattr(test, 'change_readback', False):
                        body = body.replace(b'<scriptPath>Jenkinsfile', b'<scriptPath>Oldfile')
                    self.send_response(200);self.end_headers();self.wfile.write(body);return
                elif '/7/api/json' in path:value={'number':7,'queueId':123,'building':test.running,'result':'' if test.running else 'SUCCESS','duration':1,'timestamp':1,'url':test.origin+'/job/ALPHA/job/demo/7/','actions':[]}
                elif path=='/job/ALPHA/api/json':value={'fullName':'ALPHA', '_class':'com.cloudbees.hudson.plugins.folder.Folder'}
                elif path.endswith('/api/json'):
                    if job=='ALPHA/copy' and test.copied is None:self.send_error(404);return
                    value={'fullName':job,'buildable':not test.disabled,'disabled':test.disabled,'_class':'hudson.model.FreeStyleProject','property':[]}
                else:self.send_error(404);return
                body=json.dumps(value).encode();self.send_response(200);self.end_headers();self.wfile.write(body)
            def do_POST(self):
                parts=urlsplit(self.path);test.posts.append(parts.path)
                if self.headers.get('Transfer-Encoding','').lower()=='chunked':
                    chunks=[]
                    while True:
                        length=int(self.rfile.readline().split(b';')[0].strip(),16)
                        if not length:self.rfile.readline();break
                        chunks.append(self.rfile.read(length));self.rfile.read(2)
                    body=b''.join(chunks)
                else:body=self.rfile.read(int(self.headers.get('Content-Length','0')))
                if test.reject:
                    self.send_response(test.reject); self.end_headers()
                    self.wfile.write(b'invalid parameter; token=private-fixture-value')
                    return
                if parts.path.endswith('/build'):
                    self.send_response(201);self.send_header('Location',test.origin+'/queue/item/123/');self.end_headers()
                elif parts.path.endswith('/stop'):
                    test.running=False;self.send_response(302);self.send_header('Location',test.origin+'/job/ALPHA/job/demo/7/');self.end_headers()
                elif parts.path.endswith('/createItem') and parse_qs(parts.query).get('name')==['copy']:
                    test.copied=body;self.send_response(200);self.end_headers()
                else:self.send_error(400)
        server=HTTPServer(('127.0.0.1',0),Handler);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        self.addCleanup(server.server_close);self.addCleanup(lambda:thread.join(2));self.addCleanup(server.shutdown)
        self.origin='http://127.0.0.1:%d'%server.server_port
        config=root/'config.yml';config.write_text('hosts:\n  "'+self.origin+'":\n    user: fixture\n    token: fixture\n');config.chmod(0o600)
        self.env={'JX_JKIT_BIN':os.environ['JX_TEST_JKIT_BIN'],'JKIT_CONFIG_DIR':str(root),'JX_STATE_DIR':str(root/'state'),
                  'JKIT_SCM_ROOTS':json.dumps({'ALPHA':{'url':'https://gitlab.example.com/products/alpha/alpha_ci.git',
                                                        'credentials':'alpha_tech_user_username_with_password'}})}
        capture=controls.Backend._capture
        def local(backend,arguments,payload=None):
            arguments=list(arguments)
            if '--host' in arguments:arguments[arguments.index('--host')+1]=test.origin
            data,warn=capture(backend,arguments,payload)
            if data.startswith(b'{'):
                data=data.replace(test.origin.encode(),b'https://jenkins.example.com')
            return data,warn
        patch=mock.patch.object(controls.Backend,'_capture',local);patch.start();self.addCleanup(patch.stop)
    def args(self,command):
        return argparse.Namespace(command=command,target='ALPHA/demo',builds=['7'] if command=='abort' else [],parameters=[],param=[],timeout=10,idempotency_key='binary-'+command,destination='ALPHA/copy' if command=='copy-job' else None,confirm='CREATE' if command=='copy-job' else None,plan=False)
    def call(self,args):
        controls.prepare(args,self.env);return controls.execute(args,PROFILE,OPTIONS,self.env,time.monotonic()+10)
    def resume(self,oid):
        args=argparse.Namespace(action='resume',operation_id=oid,timeout=10)
        return controls.operate(args,PROFILE,OPTIONS,self.env,time.monotonic()+10)
    def test_real_build_receipt_and_exact_queue_resume(self):
        value,code=self.call(self.args('build'));self.assertEqual(code,0,value);oid=value['operationId']
        self.resume(oid);self.running=False;value,code=self.resume(oid)
        self.assertEqual(value['data']['state'],'succeeded');self.assertEqual(self.posts.count('/job/ALPHA/job/demo/build'),1)
    def test_real_abort_acknowledgement_then_readback(self):
        value,code=self.call(self.args('abort'));self.assertEqual(code,0,value)
        self.assertEqual(value['data']['state'],'succeeded');self.assertTrue(value['data']['receipt']['submitted'])
        self.resume(value['operationId']);self.assertEqual(self.posts.count('/job/ALPHA/job/demo/7/stop'),1)
    def test_real_copy_source_digest_and_verified_configuration(self):
        value,code=self.call(self.args('copy-job'));self.assertEqual(code,0,value)
        self.assertEqual(value['data']['state'],'succeeded');self.assertTrue(value['data']['receipt']['verified'])
        self.call(self.args('copy-job'));self.assertEqual(self.posts.count('/job/ALPHA/createItem'),1)

    def test_create_scm_exact_readback_idempotency_and_existing_destination(self):
        from xml.etree import ElementTree
        args = self.args('create-scm-job')
        args.target, args.branch, args.script_path, args.confirm = 'ALPHA/copy', 'release/test', '.ci/my pipeline.groovy', 'CREATE'
        args.plan = True
        plan, code = self.call(args)
        self.assertEqual((code, plan['data']['state'], self.posts), (0, 'planned', []))
        args.plan = False
        value, code = self.call(args)
        self.assertEqual((code, value['data']['state']), (0, 'succeeded'), value)
        definition = ElementTree.fromstring(self.copied).find('definition')
        self.assertEqual(definition.findtext('scriptPath'), args.script_path)
        self.assertEqual(definition.findtext('.//hudson.plugins.git.BranchSpec/name'), 'refs/heads/release/test')
        self.assertEqual(definition.findtext('.//url'), 'https://gitlab.example.com/products/alpha/alpha_ci.git')
        self.assertEqual(self.call(args)[0]['operationId'], plan['operationId'])
        args.idempotency_key += '-existing'
        result, code = self.call(args)
        self.assertEqual((code, result['error']['code']), (5, 'destination_exists'))
        self.assertEqual(self.posts, ['/job/ALPHA/createItem'])

    def test_scm_uncertain_acknowledgement_never_reposts(self):
        args = self.args('create-scm-job')
        args.target, args.branch, args.script_path, args.confirm = 'ALPHA/copy', 'develop', 'Jenkinsfile', 'CREATE'
        self.reject = 500
        result, code = self.call(args)
        self.assertEqual((code, result['data']['state']), (7, 'needs_reconciliation'))
        self.reject = None
        self.assertEqual(self.resume(result['operationId'])[1], 7)
        self.assertEqual(self.posts, ['/job/ALPHA/createItem'])

    def test_scm_readback_mismatch_stays_uncertain(self):
        args = self.args('create-scm-job')
        args.target, args.branch, args.script_path, args.confirm = 'ALPHA/copy', 'main', 'Jenkinsfile', 'CREATE'
        self.change_readback = True
        result, code = self.call(args)
        self.assertEqual((code, result['data']['state']), (7, 'needs_reconciliation'))
        self.assertEqual(self.posts, ['/job/ALPHA/createItem'])

    def test_disabled_job_fails_before_post(self):
        self.disabled = True
        value, code = self.call(self.args('build'))
        self.assertEqual(value['error']['code'], 'job_disabled')
        self.assertEqual(value['data']['state'], 'failed')
        self.assertEqual(self.posts, [])

    def test_http_rejections_remain_redacted_and_durable(self):
        from jx_control.journal import Journal
        for status in (400, 405, 409):
            with self.subTest(status=status):
                self.reject = status
                args = self.args('build')
                args.idempotency_key += str(status)
                value, code = self.call(args)
                self.assertEqual((code, value['error']['code']), (6, 'submission_rejected'))
                with Journal.open_gate(PROFILE['redactionKeys'], environ=self.env,
                                       deadline=time.monotonic()+5) as store:
                    saved = store.read_control(value['operationId'])
                self.assertEqual(saved['state'], 'failed')
                cause = saved['submissionError']
                self.assertEqual(cause['httpStatus'], status)
                self.assertIn('invalid parameter', cause['responseBody'])
                self.assertNotIn('private-fixture-value', json.dumps(saved))
                self.assertGreater(cause['processExit'], 0)
        self.assertEqual(len(self.posts), 3)
