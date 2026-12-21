"""Profile-scoped, durable job controls with one submission per operation."""
from contextlib import ExitStack
import html
import hashlib
import json
import re
import time
import uuid
from urllib.parse import urlsplit

from . import observation as obs
from .config import ConfigBackend
from .gate import GateBackend, receipt_for, _hash, _parameters, ID, KEY, ORIGIN
from .journal import Journal, _utc_now
from .errors import ControlError, gate_error, read_error, reconcile_action
from .protocol import make_result, new_request_id
from .capabilities import execution_data

COMMANDS = ('build', 'abort', 'copy-job', 'create-scm-job')
CREATIONS = ('copy-job', 'create-scm-job')
SCM_BRANCH = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*')
SCHEMA = 'jx://schemas/v1/control-result'
POLICY = 'alpha-beta-job-control-v1'
TERMINAL = ('succeeded', 'failed', 'needs_reconciliation', 'not_submitted')
BUILD_TERMINAL = ('SUCCESS','FAILURE','UNSTABLE','ABORTED','NOT_BUILT')
PROFILE_FIELDS = ('name', 'version', 'sourceSha', 'implementationSha256', 'dirty')


def valid_scm(scm):
    if type(scm) is not dict or set(scm) != {'branch', 'scriptPath'}:
        return False
    branch, script = scm['branch'], scm['scriptPath']
    return (type(branch) is str and len(branch) <= 255 and SCM_BRANCH.fullmatch(branch) is not None
            and '..' not in branch and not branch.endswith(('.', '.lock')) and '.lock/' not in branch
            and type(script) is str and len(script.encode('utf-8')) <= 1024
            and not any(part in ('', '.', '..') for part in script.split('/'))
            and not any(c in '\\:' or ord(c) < 32 or 127 <= ord(c) <= 159 for c in script))



def prepare(args, environ):
    if not 1 <= args.timeout <= 120 or environ.get('JENKINS_URL', ORIGIN).rstrip('/') != ORIGIN:
        raise read_error('control_invalid_request')
    target = obs.parse_target(args.target, getattr(args, 'builds', []), ORIGIN)
    action = args.command
    if action in ('abort', 'wait'):
        if len(target['builds']) != 1:
            raise read_error('control_invalid_request')
    elif target['builds']:
        raise read_error('control_invalid_request')
    parameters = {}
    for entry in list(getattr(args, 'parameters', [])) + list(getattr(args, 'param', [])):
        name, sep, value = entry.partition('=')
        if (not sep or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}', name) is None or
                name in parameters or obs.SENSITIVE.search(name) or len(value) > 4096 or
                any(ord(c) < 32 or ord(c) == 127 for c in value)):
            raise read_error('control_invalid_request')
        parameters[name] = value
    if len(parameters) > 64 or action != 'build' and parameters:
        raise read_error('control_invalid_request')
    args.control_parameters = parameters
    if action == 'create-scm-job':
        args.scm = {'branch': args.branch, 'scriptPath': args.script_path}
        if args.confirm != 'CREATE' or not valid_scm(args.scm) or len(target['job']) > 1024 or any(c in target['job'] for c in '%?#'):
            raise read_error('control_invalid_request')
    if action == 'copy-job':
        dest = obs.parse_target(args.destination, [], ORIGIN)
        if (dest['builds'] or dest['job'] == target['job'] or
                dest['job'].rsplit('/',1)[0] != target['job'].rsplit('/',1)[0] or
                any(re.fullmatch(r'(ALPHA|BETA)(/[A-Za-z0-9._-]+)+',job) is None for job in (target['job'],dest['job'])) or
                getattr(args, 'confirm', None) != 'CREATE'):
            raise read_error('control_confirmation_required')
        args.destination = dest['job']
    key = getattr(args, 'idempotency_key', None)
    if key is not None and KEY.fullmatch(key) is None:
        raise read_error('control_invalid_request')
    if key is None:
        args.idempotency_key = uuid.uuid4().hex
    args.control_target = target
    return target


def operation_id(key):
    return 'op_' + hashlib.sha256(('jx-control-key-v1\0' + key).encode('ascii')).hexdigest()


class Backend(ConfigBackend):
    def __init__(self,environ,deadline):
        super(Backend,self).__init__(environ,deadline)
        if self.version not in ('0.10.1-ext.2', '0.10.1-ext.3', '0.10.1-ext.4', '0.10.1-ext.5'):raise read_error('control_backend_required')
    call = GateBackend.call
    def submit(self, request):
        args = ['run', request['job'], '--submission-report']
        for name, value in sorted(request['parameters'].items()):
            args += ['--param', name + '=' + value]
        return self.call(args, request)

    def _command_failure(self, arguments, code, out, err):
        if arguments[0] == 'queue' and code and b'not found on ' in err:
            raise read_error('backend_not_found')
        if arguments[0] != 'run':
            return super(Backend, self)._command_failure(arguments, code, out, err)
        # A diagnostic on stderr cannot invalidate a canonical receipt on stdout.
        if not code:
            return
        report = {}
        if out:
            try:
                report = obs._strict_json(out)
            except ControlError:
                pass
        if type(report) is not dict:
            report = {}
        if type(report.get('queueId')) is int and 'queueUrl' in report:
            return  # submit() still validates the entire receipt against this job.
        phase = report.get('phase')
        status = report.get('httpStatus')
        body = report.get('responseBody', '')
        if phase not in ('before_post', 'response', 'post_transport', 'receipt'):
            phase = 'unknown'
        if type(status) is not int or not 100 <= status < 600:
            status = None
        error = ('submission_rejected' if phase == 'response' and status and 400 <= status < 500
                 else 'submission_not_sent' if phase == 'before_post' else 'backend_failed')
        failure = read_error(error)
        # HTML error pages often contain form values; keep only the page title.
        if type(body) is not str:
            body = ''
        if '<' in body:
            title = re.search(r'<title[^>]*>([^<>]*)</title>', body, re.I)
            body = html.unescape(title.group(1)) if title else '[HTML response withheld]'
        # The backend repeats the HTTP body on stderr. Never retain that second copy.
        diagnostic = ('HTTP %d' % status if status else
                      err.decode('utf-8', errors='replace').strip()[:1024])
        safe, _ = obs._safe_items([{'responseBody': body, 'exception': diagnostic[:2048]}],
                                  {'redactionKeys': []}, self.environ)
        failure.details = dict(safe[0], phase=phase, httpStatus=status, processExit=code)
        raise failure

    queue = GateBackend.queue
    build = GateBackend.build
    def inspect(self, request):
        if self.version not in ('0.10.1-ext.3', '0.10.1-ext.4', '0.10.1-ext.5'):
            raise read_error('control_backend_required')
        path = urlsplit(obs.build_url(request, 1)).path.rsplit('/', 2)[0] + '/'
        live = self.call(['api', path + 'api/json?tree=fullName,_class,buildable,disabled'], request)
        if type(live) is not dict:
            raise read_error('backend_invalid_response')
        return {'jobPath': live.get('fullName'), 'class': live.get('_class'), 'container': False,
                'buildable': live.get('buildable'), 'disabled': live.get('disabled')}

    def queued_build(self, request, queue_id):
        path = urlsplit(obs.build_url(request, 1)).path.rsplit('/', 2)[0] + '/'
        job = self.call(['api', path + 'api/json?tree=fullName,builds[number,queueId]{0,1000}'], request)
        if type(job) is not dict or job.get('fullName') != request['job'] or type(job.get('builds')) is not list:
            raise read_error('backend_invalid_response')
        numbers = [item.get('number') for item in job['builds']
                   if type(item) is dict and item.get('queueId') == queue_id]
        if not numbers:
            raise read_error('backend_no_data')
        if len(numbers) != 1 or type(numbers[0]) is not int or numbers[0] <= 0:
            raise read_error('backend_invalid_response')
        return numbers[0]
    def xml(self, job):
        out, unused = self._capture(['job-config', 'get', job, '--stdout', '--host', ORIGIN,
                                     '--timeout', '%ss' % max(1, int(self.deadline-time.monotonic()))])
        from .config_policy import xml
        xml(out)
        return out
    def fingerprint(self,job):
        request={'job':job,'jenkinsOrigin':ORIGIN}
        value=self.call(['job-config','digest',job],request)
        if (type(value) is not dict or value.get('job')!=job or
                any(type(value.get(k)) is not str or re.fullmatch('[0-9a-f]{64}',value[k]) is None
                    for k in ('sha256','configurationSha256'))):
            raise read_error('backend_invalid_response')
        return value
    def abort(self, request):
        return self.call(['abort', request['job'], str(request['builds'][0])], request)
    def create_scm(self, request):
        return self.call(['job-config', 'create-scm', request['job'], '--scm-branch',
                          request['scm']['branch'], '--script-path', request['scm']['scriptPath']], request)

    def copy(self, request):
        return self.call(['job-config', 'copy', request['job'], request['destination'],
                          '--expected-sha256', request['sourceSha256']], request)


def _request(args, profile, environ, source_hash=None):
    request = {'action':args.command, 'jenkinsOrigin':ORIGIN, 'job':args.control_target['job'],
               'builds':args.control_target['builds'], 'parameters':args.control_parameters,
               'destination':getattr(args, 'destination', None), 'sourceSha256':source_hash, 'configurationSha256':None,
               'profile':{key:profile[key] for key in PROFILE_FIELDS}, 'policy':POLICY}
    if args.command == 'create-scm-job':
        request['scm'] = args.scm
    leaves=[{'name':k,'value':v} for k,v in request['parameters'].items()]
    safe_leaves,unused=obs._safe_items(leaves,profile,environ,truncate=False)
    if safe_leaves!=leaves:raise read_error('control_invalid_request')
    safe, unused = obs._safe_items([request], profile, environ, truncate=False)
    if safe != [request]:
        raise read_error('control_invalid_request')
    return request


def _advance(store, row, state, **changes):
    value = dict(row, state=state)
    value.update(changes)
    return store.advance_control(row['operationId'], row['revision'], value)


def _detail(backend, request, number):
    value = backend.build(request, number)
    target = {'jenkinsOrigin':ORIGIN, 'job':request['job'], 'builds':[number]}
    obs._status(value, target)
    return value


def _preflight(backend, request):
    if request['action'] == 'build':
        job = backend.inspect(request)
        if (type(job) is not dict or job.get('container') is not False or
                job.get('class') not in ('hudson.model.FreeStyleProject', 'org.jenkinsci.plugins.workflow.job.WorkflowJob') or
                job.get('jobPath') != request['job']):
            raise read_error('control_invalid_request')
        if job.get('buildable') is False or job.get('disabled') is True:
            raise read_error('job_disabled')
        if job.get('buildable') is not True and job.get('disabled') is not False:
            raise read_error('backend_invalid_response')
    elif request['action'] == 'create-scm-job':
        if backend.version not in ('0.10.1-ext.4', '0.10.1-ext.5'):
            raise read_error('control_backend_required')
    elif request['action'] in ('abort', 'wait'):
        _detail(backend, request, request['builds'][0])


def _step(store, row, backend):
    request = row['request']
    action, state = request['action'], row['state']
    if state in ('succeeded', 'failed', 'not_submitted'):
        return row
    if state == 'planned':
        try:
            _preflight(backend, request)
        except ControlError as failure:
            if action != 'build' or failure.code == 'control_invalid_request':
                raise
            return _advance(store, row, 'failed', submissionError={
                'code': failure.code, 'phase': 'preflight', 'exception': failure.message})
        if action == 'wait':
            row = _advance(store,row,'running',buildNumber=request['builds'][0])
        else:
            # Claim durably before one network mutation; a lost response is never replayed.
            row = _advance(store,row,'submitting')
            try:
                if action == 'build':
                    receipt = receipt_for(backend.submit(request), request)
                    return _advance(store,row,'queued',receipt=receipt)
                if action == 'abort':
                    receipt = backend.abort(request)
                    if (type(receipt) is not dict or receipt.get('job') != request['job'] or
                            receipt.get('buildNumber') != request['builds'][0] or
                            type(receipt.get('submitted')) is not bool or type(receipt.get('alreadyCompleted')) is not bool or
                            not (receipt['submitted'] or receipt['alreadyCompleted'])):
                        raise read_error('backend_invalid_response')
                    row = _advance(store,row,'running',receipt=receipt,buildNumber=request['builds'][0])
                elif action == 'create-scm-job':
                    receipt = backend.create_scm(request)
                    if type(receipt) is not dict or receipt.get('job') != request['job']:
                        raise read_error('backend_invalid_response')
                    state = receipt.get('state')
                    if state in ('parent_unavailable', 'destination_exists', 'destination_unavailable', 'creation_rejected'):
                        return _advance(store, row, 'failed', submissionError={'code': state})
                    if state != 'verified':
                        raise read_error('backend_invalid_response')
                    return _advance(store, row, 'succeeded', receipt=receipt)
                else:
                    receipt = backend.copy(request)
                    if (type(receipt) is not dict or any(receipt.get(k)!=v for k,v in {'source':request['job'],'destination':request['destination'],
                                   'submittedSha256':request['sourceSha256'],'configurationSha256':request['configurationSha256']}.items()) or
                            receipt.get('accepted') is not True or receipt.get('verified') is not True or
                            type(receipt.get('destinationSha256')) is not str or re.fullmatch('[0-9a-f]{64}',receipt['destinationSha256']) is None):
                        raise read_error('backend_invalid_response')
                    return _advance(store,row,'succeeded',receipt=receipt)
            except ControlError as failure:
                if action != 'build':
                    return _advance(store, row, 'needs_reconciliation')
                definite = failure.code in ('submission_rejected', 'submission_not_sent', 'backend_unavailable', 'config_deadline')
                return _advance(store, row, 'failed' if definite else 'needs_reconciliation',
                                submissionError=dict(failure.details, code=failure.code))
    elif state == 'submitting':
        return _advance(store,row,'needs_reconciliation')
    if row['state'] == 'needs_reconciliation':
        if action in ('build', 'create-scm-job'):
            return row
        if action == 'copy-job':
            actual = backend.fingerprint(request['destination'])
            # Equal destination bytes cannot attribute a lost creation to this operation.
            return _advance(store,row,'needs_reconciliation',observedConfigurationSha256=actual['configurationSha256'])
        # A lost abort response can be resolved from this exact build, without another signal.
        value = _detail(backend,request,request['builds'][0])
        return _advance(store,row,'succeeded',result=value['result']) if not value['building'] and value['result'] in BUILD_TERMINAL else row
    if row['state'] == 'queued':
        qid = row['receipt']['queueId']
        try:
            queue = backend.queue(request, qid)
        except ControlError as failure:
            if failure.code != 'backend_not_found':
                raise
            number = backend.queued_build(request, qid)
        else:
            if type(queue) is not dict or queue.get('id') != qid:
                raise read_error('backend_invalid_response')
            identity = obs.parse_target((queue.get('task') or {}).get('url',''), [], ORIGIN)
            if identity['job'] != request['job'] or identity['builds']:
                raise read_error('backend_invalid_response')
            if queue.get('cancelled') is True:
                return _advance(store,row,'failed',result='CANCELLED')
            executable = queue.get('executable')
            if executable is None:
                return row
            number = executable.get('number') if type(executable) is dict else None
            if type(number) is not int or number <= 0:
                raise read_error('backend_invalid_response')
            selected = obs.parse_target(executable.get('url', ''), [], ORIGIN)
            if selected['job'] != request['job'] or selected['builds'] != [number]:
                raise read_error('backend_invalid_response')
        value = _detail(backend,request,number)
        if value.get('queueId') != row['receipt']['queueId'] or request['parameters'] and not _parameters(value,request, form_values=True):
            raise read_error('backend_invalid_response')
        row = _advance(store,row,'running',buildNumber=number)
    if row['state'] == 'running':
        value = _detail(backend,request,row['buildNumber'])
        if action=='build' and (value.get('queueId')!=row['receipt']['queueId'] or request['parameters'] and not _parameters(value,request, form_values=True)):
            raise read_error('backend_invalid_response')
        if not value['building'] and value['result'] in BUILD_TERMINAL:
            success = action in ('wait','abort') or value['result'] == 'SUCCESS'
            return _advance(store,row,'succeeded' if success else 'failed',result=value['result'])
    return row


def failure_for(code):
    from .errors import config_error
    return config_error(code) if code == 'config_deadline' else read_error(code)


def outcome(command,row,profile,options):
    state=row['state']
    data={key:row.get(key) for key in ('state','requestHash','request','receipt','buildNumber','result','revision','observedConfigurationSha256')}
    if 'reconciliation' in row:
        data['reconciliation'] = row['reconciliation']
    if row.get('workerException'):
        data['workerException'] = row['workerException']
    if row.get('submissionError'):
        data['submissionError'] = row['submissionError']
    data['execution']=execution_data(options)
    value=make_result(command,SCHEMA,profile,data,operation_id=row['operationId'],
        target={'jenkinsOrigin':ORIGIN,'job':row['request']['job'],'builds':[row['buildNumber']] if row.get('buildNumber') else row['request']['builds']},
        risk={'level':'R2' if row['request']['action'] in ('abort', *CREATIONS) else 'R1','policy':POLICY,'decision':'allow'})
    code={'failed':6,'needs_reconciliation':7,'submitting':7}.get(state,0)
    if state in ('needs_reconciliation', 'submitting') and row['request']['action'] == 'build':
        value['nextActions'] = reconcile_action(row['operationId'])
    if state == 'not_submitted' and command not in ('op status', 'op result', 'op reconcile'):
        code = 5
    if code:
        value['status']='failed'
        value['error']={'code':'control_'+state,'message':'Inspect the durable operation state before another action','retryable':False,'details':{}}
    if state == 'failed' and row.get('submissionError'):
        cause = failure_for(row['submissionError']['code'])
        value['error'].update(code=cause.code, message=cause.message, details=row['submissionError'])
        code = cause.exit_code
    return value,code


def execute(args,profile,options,environ,deadline):
    oid=operation_id(args.idempotency_key)
    with Journal.open_gate(profile['redactionKeys'],environ=environ,deadline=deadline) as store:
        request=_request(args,profile,environ)
        existing=store.workflow_kind(oid)
        if existing:
            row=store.read_control(oid)
            request['sourceSha256']=row['request'].get('sourceSha256')
            request['configurationSha256']=row['request'].get('configurationSha256')
        elif args.command=='copy-job':
            source=Backend(environ,deadline).fingerprint(request['job'])
            request['sourceSha256']=source['sha256']
            request['configurationSha256']=source['configurationSha256']
        row=store.create_control({'operationId':oid,'requestId':new_request_id(),'command':'control',
            'profile':profile['name'],'requestSha256':_hash(request),'status':'planned','createdAt':_utc_now()},
            {'state':'planned','requestHash':_hash(request),'request':request,'receipt':None,'buildNumber':None,'result':None})
        if getattr(args,'plan',False) or options['async']:
            return outcome(args.command,row,profile,options)
    op = type('Operation',(),{'action':'resume','operation_id':oid,'timeout':args.timeout})()
    return operate(op,profile,options,environ,deadline,command=args.command)


def operate(args,profile,options,environ,deadline,command=None):
    command=command or 'op '+args.action
    # Keep a short local commit budget after the network timeout to record its outcome.
    with Journal.open_gate(profile['redactionKeys'],environ=environ,deadline=deadline + 1) as store:
        row=store.read_control(args.operation_id)
        if args.action == 'reconcile':
            from .reconcile import reconcile
            stored = row['request']['profile']
            if any(stored[key] != profile[key] for key in ('name', 'version')):
                raise read_error('control_request_drift')
            with store.gate_lock():
                row = reconcile(store, store.read_control(args.operation_id), environ, deadline)
            return outcome(command,row,profile,options)
        stored = row['request']['profile']
        old_build_read = (row['request']['action'] == 'build' and
                          args.action in ('status', 'result', 'wait') and
                          (args.action != 'wait' or row.get('receipt') is not None) and
                          all(stored[k] == profile[k] for k in ('name', 'version')))
        if not old_build_read and stored != {key:profile[key] for key in PROFILE_FIELDS}:
            raise read_error('control_request_drift')
        backend = None
        while True:
            observing = row['request']['action'] == 'build' and row['state'] in ('queued','running')
            if (args.action == 'result' or args.action == 'status' and not observing or
                    row['state'] in ('failed','succeeded','not_submitted') or
                    row['state'] == 'needs_reconciliation' and row['request']['action'] == 'build'):
                return outcome(command,row,profile,options)
            warning = None
            try:
                # Receipt observers only issue GETs. Revision checks serialize their local updates.
                with ExitStack() as stack:
                    if not observing:
                        stack.enter_context(store.gate_lock())
                        row = store.read_control(args.operation_id)
                    if backend is None:
                        backend = Backend(environ,deadline)
                    row = _step(store,row,backend)
            except ControlError as failure:
                if not observing or not (failure.code.startswith('backend_') or failure.code in
                                         ('stale_operation','journal_busy','config_deadline','invalid_read_target')):
                    raise
                row = store.read_control(args.operation_id)
                warning = 'Build observation incomplete: ' + failure.code
            remaining = deadline - time.monotonic()
            if (args.action == 'status' or not (options['wait'] or args.action == 'wait') or
                    row['state'] in TERMINAL or remaining <= 0):
                value, code = outcome(command,row,profile,options)
                if warning:
                    value['warnings'].append(warning)
                return value, code
            time.sleep(min(1,remaining))



def validate_request(request):
    expected={'action','jenkinsOrigin','job','builds','parameters','destination','sourceSha256','configurationSha256','profile','policy'}
    if type(request) is dict and request.get('action') == 'create-scm-job':
        expected.add('scm')
        if not valid_scm(request.get('scm')):
            raise ValueError('invalid SCM specification')
    if (type(request) is not dict or set(request)!=expected or request['action'] not in COMMANDS+('wait',) or
            request['jenkinsOrigin']!=ORIGIN or request['policy']!=POLICY or
            type(request['builds']) is not list or any(type(x) is not int or x<=0 for x in request['builds']) or
            len(request['builds']) != (1 if request['action'] in ('abort','wait') else 0)):
        raise ValueError('invalid control request')
    canonical=obs.parse_target(request['job'],[],ORIGIN)
    if canonical['job']!=request['job'] or canonical['builds']:
        raise ValueError('invalid control job')
    params=request['parameters']
    if (type(params) is not dict or len(params)>64 or request['action']!='build' and params or
            any(type(k) is not str or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,127}',k) is None or obs.SENSITIVE.search(k) or
                type(v) is not str or len(v)>4096 or any(ord(c)<32 or ord(c)==127 for c in v) for k,v in params.items())):
        raise ValueError('invalid control parameters')
    provenance=request['profile']
    if (type(provenance) is not dict or set(provenance)!=set(PROFILE_FIELDS) or provenance['name']!='alpha-beta' or
            type(provenance['version']) is not str or not provenance['version'] or type(provenance['dirty']) is not bool or
            type(provenance['sourceSha']) is not str or re.fullmatch('[0-9a-f]{40}',provenance['sourceSha']) is None or
            type(provenance['implementationSha256']) is not str or re.fullmatch('[0-9a-f]{64}',provenance['implementationSha256']) is None):
        raise ValueError('invalid control provenance')
    if request['action']=='copy-job':
        destination=obs.parse_target(request['destination'],[],ORIGIN)
        if (destination['job']!=request['destination'] or destination['builds'] or request['job']==request['destination'] or
                destination['job'].rsplit('/',1)[0]!=request['job'].rsplit('/',1)[0] or
                any(re.fullmatch(r'(ALPHA|BETA)(/[A-Za-z0-9._-]+)+',job) is None for job in (request['job'],request['destination'])) or
                any(type(request[k]) is not str or re.fullmatch('[0-9a-f]{64}',request[k]) is None for k in ('sourceSha256','configurationSha256'))):
            raise ValueError('invalid copy request')
    elif any(request[k] is not None for k in ('destination','sourceSha256','configurationSha256')):
        raise ValueError('invalid control fields')


def validate(value):
    data=value['data'];request=data['request']
    validate_request(request)
    if (data['requestHash']!=_hash(request) or ID.fullmatch(value['operationId']) is None or
            data['state'] not in Journal.control_states() or type(data['revision']) is not int or data['revision']<1 or
            value['command'] not in COMMANDS+('wait','op status','op resume','op wait','op result','op reconcile') or
            data.get('result') is not None and data['result'] not in obs.BUILD_STATES+('CANCELLED',)):
        raise ValueError('invalid control result')
    number=data.get('buildNumber')
    if number is not None and (type(number) is not int or number<1):
        raise ValueError('invalid control build')
    if request['action'] in ('wait','abort') and number is not None and request['builds']!=[number]:
        raise ValueError('invalid control build identity')
    target={'jenkinsOrigin':ORIGIN,'job':request['job'],'builds':[number] if number else request['builds']}
    risk={'level':'R2' if request['action'] in ('abort', *CREATIONS) else 'R1','policy':POLICY,'decision':'allow'}
    if value['target']!=target or value['risk']!=risk:
        raise ValueError('invalid control scope')
    if request['action'] == 'create-scm-job' and data['state'] == 'succeeded':
        if data.get('receipt') != {'job': request['job'], 'state': 'verified'}:
            raise ValueError('invalid SCM creation receipt')
    if request['action']=='build' and (data['state'] in ('queued','running','succeeded') or
            data['state']=='failed' and not data.get('submissionError')):
        receipt_for(data.get('receipt'),request)
    if data['state'] in ('running','succeeded') and request['action'] not in CREATIONS and number is None:
        raise ValueError('missing control build')
