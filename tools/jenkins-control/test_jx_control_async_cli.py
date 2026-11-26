"""Real detached client/worker processes exercising the complete jx CLI and journal."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT=Path(__file__).resolve().parent
BACKEND=r'''import json,os,sys
args=sys.argv[1:];origin='https://jenkins.example.com';job='ALPHA/demo';url=origin+'/job/ALPHA/job/demo/'
def emit(x):print(json.dumps(x))
def count(name):
 p=os.path.join(os.environ['JX_FIXTURE'],name)
 try:n=int(open(p).read())
 except FileNotFoundError:n=0
 n+=1
 with open(p,'w') as f:f.write(str(n))
 return n
if args==['--version']: print('jkit version 0.10.1-ext.3')
elif args[0]=='api':emit({'fullName':job,'_class':'org.jenkinsci.plugins.workflow.job.WorkflowJob','buildable':not os.environ.get('JX_FIXTURE_DISABLED')})
elif args[0]=='run':count('posts');emit({'job':job,'queueId':123,'queueUrl':origin+'/queue/item/123/'})
elif args[0]=='queue':emit({'id':123,'cancelled':False,'task':{'url':url},'executable':{'number':42,'url':url+'42/'}})
elif args[0]=='status':
 n=count('reads');building=n<int(os.environ.get('JX_FIXTURE_STEPS','4'))
 emit({'number':42,'queueId':123,'url':url+'42/','building':building,'result':'' if building else 'SUCCESS','duration':1,'timestamp':1})
else:sys.exit(2)
'''

class AsyncCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve();self.repo=self.root/'repo';self.tools=self.repo/'tools/jenkins-control'
        self.tools.mkdir(parents=True)
        shutil.copytree(ROOT/'jx_control',self.tools/'jx_control',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
        for name in ('job_control.py','jx_wrapper_launcher.py'):
            shutil.copyfile(ROOT/name,self.tools/name)
        self.git('init','-q');self.git('add','.')
        self.git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','Measured fixture')
        self.git('remote','add','origin','https://gitlab.example.com/products/alpha/alpha_ci.git')
        backend=self.root/'jkit';backend.write_text('#!'+sys.executable+'\n'+BACKEND);backend.chmod(0o700)
        self.env=dict(os.environ,JX_STATE_DIR=str(self.root/'state'),JX_JKIT_BIN=str(backend),JX_FIXTURE=str(self.root))
        self.env.pop('GITLAB_TOKEN',None)
        self.child=None;self.addCleanup(self.stop)
    def git(self,*args):
        subprocess.run(['/usr/bin/git']+list(args),cwd=str(self.repo),check=True,capture_output=True)
    def invoke(self,*args):
        source='import sys;sys.path.insert(0,'+repr(str(self.tools))+');from jx_control.cli import main;sys.exit(main())'
        result=subprocess.run([sys.executable,'-I','-S','-B','-c',source,'--json','--profile','alpha-beta']+list(args),env=self.env,cwd=str(self.repo),capture_output=True,text=True,timeout=15)
        self.assertFalse(result.stderr,result.stderr)
        return result.returncode,json.loads(result.stdout)
    def stop(self):
        if self.child:
            try:os.kill(self.child,signal.SIGKILL)
            except ProcessLookupError:pass
    def test_async_build_survives_client_exit_and_persists_result_without_repost(self):
        started=time.monotonic()
        code,value=self.invoke('--async','build','ALPHA/demo','--idempotency-key','detached-build')
        self.assertEqual(code,0,value);self.assertLess(time.monotonic()-started,3)
        self.assertEqual(value['data']['execution']['actual'],'async')
        self.child=value['data']['execution']['worker']['pid'];oid=value['operationId']
        deadline=time.monotonic()+12
        while time.monotonic()<deadline:
            code,value=self.invoke('op','result',oid)
            if value['data']['execution']['worker']['state']!='running':break
            time.sleep(.1)
        self.assertEqual(code,0,value);self.assertEqual(value['data']['state'],'succeeded')
        self.assertEqual((self.root/'posts').read_text(),'1')
        code,value=self.invoke('op','resume',oid)
        self.assertEqual(code,0,value);self.assertEqual((self.root/'posts').read_text(),'1')

    def test_async_disabled_result_preserves_refusal_without_post(self):
        self.env['JX_FIXTURE_DISABLED'] = '1'
        code, launch = self.invoke('--async','build','ALPHA/demo','--idempotency-key','disabled')
        self.assertEqual(code, 0)
        self.child = launch['data']['execution']['worker']['pid']
        for _ in range(50):
            code, value = self.invoke('op','result',launch['operationId'])
            if value['data']['execution']['worker']['state'] != 'running':
                break
            time.sleep(.05)
        self.assertEqual((code, value['data']['state'], value['error']['code']), (5, 'failed','job_disabled'))
        self.assertFalse((self.root/'posts').exists())
