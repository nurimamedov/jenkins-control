"""Durable generic controls never replay an uncertain mutation."""
import argparse
import tempfile
import time
import unittest
from unittest import mock

from jx_control import controls
from jx_control.errors import read_error, ControlError
from test_jx_control_observation import ORIGIN

PROFILE = {'name':'alpha-beta','version':'1','sourceSha':'a'*40,'implementationSha256':'b'*64,
           'dirty':False,'selection':'explicit','reasons':['test'],'redactionKeys':['jenkinsApiToken','gitlabToken','credentialsIdValue']}
OPTIONS = {'async':False,'wait':False,'nonInteractive':True,'output':'json'}

class Backend:
    posts=0
    lost=False
    finished=False
    def __init__(self,*args): pass
    def inspect(self,request): return {'kind':'pipeline','class':'org.jenkinsci.plugins.workflow.job.WorkflowJob','container':False,'buildable':True,'jobPath':request['job']}
    def submit(self,request):
        Backend.posts+=1
        if Backend.lost: raise read_error('backend_failed')
        return {'job':request['job'],'queueId':123,'queueUrl':ORIGIN+'/queue/item/123/'}
    def queue(self,request,number):
        return {'id':123,'task':{'url':ORIGIN+'/job/ALPHA/job/demo/'},'cancelled':False,
                'executable':{'number':42,'url':ORIGIN+'/job/ALPHA/job/demo/42/'}}
    def build(self,request,number):
        return {'number':number,'url':ORIGIN+'/job/ALPHA/job/demo/42/','queueId':123,
                'duration':1,'timestamp':1,'building':not Backend.finished,'result':'SUCCESS' if Backend.finished else '',
                'actions':[{'_class':'hudson.model.ParametersAction','parameters':[{'name':'BRANCH','value':'main'}]}]}
    def abort(self,request):
        Backend.posts+=1
        if Backend.lost: raise read_error('backend_failed')
        return {'job':request['job'],'buildNumber':42,'submitted':True,'alreadyCompleted':False}

class ControlTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.env={'JX_STATE_DIR':self.tmp.name}
        Backend.posts=0;Backend.lost=False;Backend.finished=False
        p=mock.patch.object(controls,'Backend',Backend);p.start();self.addCleanup(p.stop)
    def request(self,command='build',key='same-request'):
        return argparse.Namespace(command=command,target='ALPHA/demo',builds=['42'] if command=='abort' else [],
            parameters=['BRANCH=main'] if command=='build' else [],param=[],timeout=10,
            idempotency_key=key,destination=None,confirm=None,plan=False)
    def call(self,args):
        controls.prepare(args,self.env)
        return controls.execute(args,PROFILE,OPTIONS,self.env,time.monotonic()+10)
    def op(self,oid,action='resume'):
        return controls.operate(argparse.Namespace(command='op',action=action,operation_id=oid,approve=None,timeout=10),PROFILE,OPTIONS,self.env,time.monotonic()+10)
    def test_same_key_submits_once_and_resumes_exact_queue(self):
        value,code=self.call(self.request());self.assertEqual(code,0)
        oid=value['operationId'];self.assertEqual(value['data']['state'],'queued')
        self.call(self.request());self.assertEqual(Backend.posts,1)
        value,code=self.op(oid);self.assertEqual(value['data']['buildNumber'],42)
        Backend.finished=True
        value,code=self.op(oid);self.assertEqual(value['data']['state'],'succeeded');self.assertEqual(code,0)
        self.assertEqual(Backend.posts,1)
    def test_lost_submission_never_reposts(self):
        Backend.lost=True
        value,code=self.call(self.request());self.assertEqual(code,7)
        self.assertEqual(value['data']['state'],'needs_reconciliation')
        self.op(value['operationId']);self.call(self.request());self.assertEqual(Backend.posts,1)
    def test_changed_request_conflicts_on_key(self):
        self.call(self.request());args=self.request();args.parameters=['BRANCH=other']
        with self.assertRaises(ControlError) as caught:self.call(args)
        self.assertEqual(caught.exception.code,'idempotency_conflict');self.assertEqual(Backend.posts,1)
    def test_abort_requires_numeric_build_and_never_replays_signal(self):
        args=self.request('abort');args.builds=[]
        with self.assertRaises(ControlError):self.call(args)
        value,code=self.call(self.request('abort'));self.assertEqual(Backend.posts,1)
        self.op(value['operationId']);self.assertEqual(Backend.posts,1)
    def test_secret_parameters_and_outside_profile_rejected_before_write(self):
        args=self.request();args.parameters=['API_TOKEN=secret']
        with self.assertRaises(ControlError):self.call(args)
        args=self.request();args.target='OTHER/job'
        with self.assertRaises(ControlError):self.call(args)
        self.assertEqual(Backend.posts,0)
    def test_build_rejects_indexing_before_submission(self):
        with mock.patch.object(Backend,'inspect',return_value={'kind':'folder','class':'com.cloudbees.hudson.plugins.folder.Folder'}):
            with self.assertRaises(ControlError):self.call(self.request())
        self.assertEqual(Backend.posts,0)

    def test_known_secret_in_benign_parameter_is_rejected_before_journaling(self):
        self.env['GITLAB_TOKEN']='control-canary-secret'
        args=self.request();args.plan=True;args.parameters=['BRANCH=control-canary-secret']
        with self.assertRaises(ControlError):self.call(args)
        self.assertEqual(Backend.posts,0)
    def test_scm_plan_rejects_ambiguous_branches_and_paths(self):
        for branch, script in [('*/main', 'Jenkinsfile'), ('release/../main', 'Jenkinsfile'),
                               ('develop', '/tmp/Jenkinsfile'), ('develop', 'ci/../Jenkinsfile')]:
            with self.subTest(branch=branch, script=script):
                args = self.request('create-scm-job', 'invalid-scm')
                args.confirm, args.branch, args.script_path = 'CREATE', branch, script
                with self.assertRaises(ControlError):
                    controls.prepare(args, self.env)
        self.assertEqual(Backend.posts, 0)

    def test_rejected_copy_cannot_claim_an_existing_matching_destination(self):
        args=self.request('copy-job','copy-rejection');args.destination='ALPHA/copy';args.confirm='CREATE'
        fingerprint={'job':'ALPHA/demo','sha256':'c'*64,'configurationSha256':'d'*64}
        def rejected(backend,request):
            Backend.posts+=1
            raise read_error('backend_failed')
        with mock.patch.object(Backend,'fingerprint',return_value=fingerprint,create=True),mock.patch.object(Backend,'copy',new=rejected,create=True):
            value,code=self.call(args);self.assertEqual(code,7)
            value,code=self.op(value['operationId']);self.assertEqual(code,7)
            self.assertEqual(value['data']['state'],'needs_reconciliation')
            self.assertEqual(value['data']['observedConfigurationSha256'],'d'*64)
            self.assertEqual(Backend.posts,1)
    def test_running_detail_revalidates_queue_and_parameters_before_success(self):
        value,code=self.call(self.request());oid=value['operationId']
        original=Backend.build
        count=[0]
        def changed(backend,request,number):
            value=original(backend,request,number);count[0]+=1
            if count[0]>1:value.update(queueId=999,building=False,result='SUCCESS')
            return value
        with mock.patch.object(Backend,'build',new=changed):
            value,code=self.op(oid)
            self.assertEqual(code,0)
            self.assertEqual(value['data']['state'],'running')
            self.assertIn('backend_invalid_response',value['warnings'][0])
    def test_wait_does_not_finish_without_terminal_result(self):
        args=self.request('wait');args.builds=['42']
        original=Backend.build
        def pending(backend,request,number):
            return dict(original(backend,request,number),building=False,result='')
        with mock.patch.object(Backend,'build',new=pending):
            value,code=self.call(args)
        self.assertEqual(code,0);self.assertEqual(value['data']['state'],'running')

    def test_expired_queue_recovers_by_identity_and_normalizes_boolean_form(self):
        args = self.request()
        args.parameters = ['CHECK=true']
        value, _ = self.call(args)
        original = Backend.build
        def completed(backend, request, number):
            data = original(backend, request, number)
            data['actions'][0]['parameters'] = [{'name':'CHECK', 'value':True}]
            return dict(data, building=False, result='SUCCESS')
        with mock.patch.object(Backend, 'queue', side_effect=read_error('backend_not_found')), \
             mock.patch.object(Backend, 'queued_build', return_value=42, create=True), \
             mock.patch.object(Backend, 'build', new=completed):
            value, code = self.op(value['operationId'], 'status')
        self.assertEqual((value['data']['buildNumber'], value['data']['state'], code), (42, 'succeeded', 0))
        self.assertEqual(Backend.posts, 1)

    def test_capture_failure_after_process_start_keeps_duplicate_lock(self):
        from jx_control.config import ConfigBackend
        transport = object.__new__(ConfigBackend)
        transport.executable, transport.environ = '/fixture/jkit', {}
        transport.deadline = time.monotonic()+10
        with mock.patch('jx_control.config.subprocess.Popen', return_value=mock.Mock(returncode=-9)), \
             mock.patch('jx_control.config.bounded_output', side_effect=OSError('broken pipe')):
            with self.assertRaises(ControlError) as caught:
                transport._capture(['run', 'ALPHA/demo'])
        self.assertEqual(caught.exception.code, 'backend_failed')
        self.assertEqual(caught.exception.details['phase'], 'process_started')
        self.assertEqual(caught.exception.details['exception'], 'OSError')
        with mock.patch.object(Backend, 'submit', side_effect=caught.exception):
            value, code = self.call(self.request())
        self.assertEqual((code, value['data']['state']), (7, 'needs_reconciliation'))
