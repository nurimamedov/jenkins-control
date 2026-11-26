"""Private detached progression; the operation journal owns mutation claims."""
import contextlib
import copy
import errno
import fcntl
import hashlib
import io
import json
import math
import os
import pathlib
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time


DIRECTORY = 'workers'
MAX_FILE = 2 * 1024 * 1024
MAX_TREE = 8 * 1024 * 1024
MAX_RECORD = 256 * 1024
MAX_RESULT = 64 * 1024
MAX_BACKEND = 128 * 1024 * 1024
UNAVAILABLE_BACKEND = os.devnull + '/jx-backend-unavailable'
POLL_INTERVAL = 1
ID = re.compile(r'op_[0-9a-f]{64}\Z')
PROFILE_KEYS = ('name', 'version', 'sourceSha', 'implementationSha256', 'dirty', 'redactionKeys')
PACKAGE = 'tools/jenkins-control/jx_control'
LAUNCHER = 'tools/jenkins-control/jx_wrapper_launcher.py'
JOB_CONTROL = 'tools/jenkins-control/job_control.py'
TERMINAL = frozenset(('completed', 'failed', 'deadline'))
BOOTSTRAP = '''import hashlib,os,stat,sys
p,h=sys.argv[1:3]
fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
with os.fdopen(fd,'rb') as f:
 s=os.fstat(f.fileno())
 if not stat.S_ISREG(s.st_mode) or s.st_uid not in (0,os.geteuid()) or s.st_mode&0o022 or s.st_nlink!=1 or s.st_size>2097152: raise SystemExit(1)
 b=f.read(2097153)
if hashlib.sha256(b).hexdigest()!=h: raise SystemExit(1)
n={'__name__':'__jx_worker__','__file__':p}
exec(compile(b,p,'exec'),n)
n['_entry'](int(sys.argv[3]),int(sys.argv[4]),sys.argv[5])
'''


class _Failure(Exception):
    def __init__(self, code):
        self.code = code


class _Deadline(BaseException):
    pass


def _error(code):
    from .errors import ControlError, EXIT_PRECONDITION
    messages = {
        'worker_unavailable': 'Detached worker is unavailable',
        'worker_invalid_request': 'Detached worker request is invalid',
        'worker_profile_mismatch': 'Detached worker belongs to another profile provenance',
        'worker_source_changed': 'Detached worker source changed; resume with the current implementation',
        'worker_failed': 'Detached worker stopped; inspect the saved operation',
    }
    return ControlError(code, messages[code], EXIT_PRECONDITION)


def _encoded(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, allow_nan=False,
                      separators=(',', ':')).encode('ascii')


def _provenance(profile):
    try:
        return {key: profile[key] for key in PROFILE_KEYS}
    except (KeyError, TypeError):
        raise _Failure('worker_profile_mismatch')


def _private(info):
    if info is None or not stat.S_ISREG(info.st_mode):
        raise _Failure('unsafe_path')
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise _Failure('unsafe_permissions')
    if info.st_nlink != 1 or info.st_size > MAX_RECORD:
        raise _Failure('unsafe_path')


def _stat(directory, name):
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _read_once(directory, name):
    before = _stat(directory, name)
    if before is not None and stat.S_ISREG(before.st_mode) and before.st_nlink == 0:
        raise _Failure('journal_identity_changed')
    _private(before)
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if stat.S_ISREG(info.st_mode) and info.st_nlink == 0:
            raise _Failure('journal_identity_changed')
        _private(info)
        if (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino):
            raise _Failure('journal_identity_changed')
        payload = stream.read(MAX_RECORD + 1)
        after = _stat(directory, name)
        if after is not None and stat.S_ISREG(after.st_mode) and after.st_nlink == 0:
            raise _Failure('journal_identity_changed')
        _private(after)
        if ((after.st_dev, after.st_ino) != (info.st_dev, info.st_ino) or
                len(payload) > MAX_RECORD):
            raise _Failure('journal_identity_changed')
    return json.loads(payload.decode('ascii'))


def _read(directory, name):
    # A writer atomically replaces complete snapshots; retry a raced pathname
    # while retaining all owner, mode, symlink and hardlink checks.
    for unused in range(8):
        try:
            return _read_once(directory, name)
        except _Failure as failure:
            if failure.code != 'journal_identity_changed':
                raise
    raise _Failure('journal_identity_changed')


def _write(directory, name, value):
    payload = _encoded(value)
    if len(payload) > MAX_RECORD:
        raise _Failure('worker_failed')
    before = _stat(directory, name)
    if before is not None:
        _private(before)
    temporary = '.worker-' + secrets.token_hex(16)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
    try:
        os.fchmod(descriptor, 0o600)
        offset = 0
        while offset < len(payload):
            count = os.write(descriptor, payload[offset:])
            if count <= 0:
                raise _Failure('durability_unavailable')
            offset += count
        os.fsync(descriptor)
        info = os.fstat(descriptor)
        _private(info)
        current = _stat(directory, name)
        if current is not None:
            _private(current)
        if ((before is None) != (current is None) or
                before is not None and (before.st_dev, before.st_ino) != (current.st_dev, current.st_ino)):
            raise _Failure('journal_identity_changed')
        temporary_info = _stat(directory, temporary)
        _private(temporary_info)
        if (temporary_info.st_dev, temporary_info.st_ino) != (info.st_dev, info.st_ino):
            raise _Failure('journal_identity_changed')
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        after = _stat(directory, name)
        _private(after)
        if (after.st_dev, after.st_ino) != (info.st_dev, info.st_ino):
            raise _Failure('journal_identity_changed')
        os.fsync(directory)
    finally:
        os.close(descriptor)
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


class _Store(object):
    def __init__(self, operation_id, environ, create=False):
        from . import evidence
        from .journal import default_state_dir
        if type(operation_id) is not str or ID.fullmatch(operation_id) is None:
            raise _Failure('worker_invalid_request')
        root = evidence._canonical_path(default_state_dir(environ))
        self.path = root.rstrip(os.sep) + os.sep + DIRECTORY + os.sep + operation_id
        self.fd = None
        parent = evidence._open_directory_path(root, create=create, final_private=True)
        workers = None
        try:
            workers_path = root.rstrip(os.sep) + os.sep + DIRECTORY
            if not create and evidence._stat_at(parent, DIRECTORY) is None:
                return
            workers = evidence._open_component(parent, DIRECTORY, workers_path, create, True, False)
            if not create and evidence._stat_at(workers, operation_id) is None:
                return
            self.fd = evidence._open_component(workers, operation_id, self.path, create, True, False)
            self.identity = evidence._descriptor_identity(self.fd)
        finally:
            evidence._close(workers)
            evidence._close(parent)

    def verify(self):
        from . import evidence
        if evidence._descriptor_identity(self.fd) != self.identity:
            raise _Failure('journal_identity_changed')
        evidence._revalidate(self.path, self.identity)

    def read(self, name):
        self.verify()
        value = _read(self.fd, name)
        self.verify()
        return value

    def write(self, name, value):
        self.verify()
        _write(self.fd, name, value)
        self.verify()

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def _source_root():
    return pathlib.Path(__file__).absolute().parents[3]


def _source_bytes(root, relative):
    path = root / relative
    parent = path.parent
    while True:
        info = parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()) or
                info.st_mode & 0o022):
            raise _Failure('worker_source_changed')
        if parent == root:
            break
        parent = parent.parent
    descriptor = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or
                info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > MAX_FILE):
            raise _Failure('worker_source_changed')
        payload = stream.read(MAX_FILE + 1)
        if len(payload) > MAX_FILE:
            raise _Failure('worker_source_changed')
        return payload


def _sources(root):
    paths = [JOB_CONTROL, LAUNCHER]
    visited = 0
    for directory, dirs, files in os.walk(str(root / PACKAGE), followlinks=False):
        visited += len(dirs) + len(files)
        if visited > 512 or any(os.path.islink(os.path.join(directory, name)) for name in dirs):
            raise _Failure('worker_source_changed')
        for name in files:
            if name.endswith(('.py', '.json')):
                paths.append(str((pathlib.Path(directory) / name).relative_to(root)))
    content = {}
    size = 0
    for relative in sorted(paths):
        payload = _source_bytes(root, relative)
        size += len(payload)
        if size > MAX_TREE:
            raise _Failure('worker_source_changed')
        content[relative] = payload
    return content


def _hashes(content):
    return {name: hashlib.sha256(payload).hexdigest() for name, payload in content.items()}


def _backend_file(path):
    try:
        before = os.lstat(path)
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, 'rb') as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or
                    info.st_mode & 0o022 or info.st_size > MAX_BACKEND or
                    not os.access(path, os.X_OK) or
                    (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino)):
                raise _Failure('worker_source_changed')
            digest, size = hashlib.sha256(), 0
            while size <= MAX_BACKEND:
                chunk = stream.read(min(1024 * 1024, MAX_BACKEND + 1 - size))
                if not chunk:
                    break
                size += len(chunk)
                digest.update(chunk)
            after = os.fstat(stream.fileno())
            current = os.lstat(path)
            fields = ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_mtime_ns', 'st_ctime_ns')
            if (size > MAX_BACKEND or any(getattr(info, key) != getattr(after, key) or
                    getattr(info, key) != getattr(current, key) for key in fields)):
                raise _Failure('worker_source_changed')
        return {'path': path, 'sha256': digest.hexdigest(), 'device': info.st_dev,
                'inode': info.st_ino, 'size': size}
    except (OSError, TypeError, ValueError):
        raise _Failure('worker_source_changed')


def _backend(environ, cwd):
    if 'JX_JKIT_BIN' in environ:
        candidate = environ['JX_JKIT_BIN']
        if type(candidate) is not str or not os.path.isabs(candidate):
            return None
    else:
        paths = [entry if os.path.isabs(entry) else os.path.join(cwd, entry)
                 for entry in environ.get('PATH', os.defpath).split(os.pathsep)]
        candidate = shutil.which('jkit', path=os.pathsep.join(paths))
        if candidate is None:
            return None
    try:
        info = os.lstat(candidate)
    except FileNotFoundError:
        return None
    except OSError:
        raise _Failure('worker_source_changed')
    if not stat.S_ISREG(info.st_mode):
        raise _Failure('worker_source_changed')
    frozen = _backend_file(os.path.realpath(candidate))
    if (info.st_dev, info.st_ino) != (frozen['device'], frozen['inode']):
        raise _Failure('worker_source_changed')
    return frozen


def _secrets(environ):
    return sorted(set(value for key, value in environ.items()
                      if re.search('password|token|secret|credential|authorization|cookie|private.?key', key, re.I)
                      and type(value) is str and len(value) >= 8 and
                      value.lower() not in ('true', 'false', 'enabled', 'disabled')),
                  key=len, reverse=True)


def _safe(value, profile, environ):
    from jx_control.redaction import sanitize
    def clean(item):
        if type(item) is str:
            for secret in values:
                item = item.replace(secret, '[REDACTED]')
            return item
        if type(item) is list:
            return [clean(child) for child in item]
        if type(item) is dict:
            return {key: clean(child) for key, child in item.items()}
        return item
    values = _secrets(environ)
    return clean(sanitize(value, profile['redactionKeys']))


def _attach(value, metadata):
    result = copy.deepcopy(value)
    data = result.setdefault('data', {})
    execution = data.setdefault('execution', {})
    execution.update(requested='async', actual='async', worker=metadata)
    if len(_encoded(result)) + 1 > MAX_RESULT:
        raise _Failure('worker_failed')
    return result


def _lock(store, create):
    from .journal import _open_database
    if not create and _stat(store.fd, 'worker.lock') is None:
        raise _Failure('worker_unavailable')
    descriptor, unused = _open_database(store.fd, 'worker.lock')
    try:
        _private(os.fstat(descriptor))
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return descriptor, True
    except OSError as error:
        if error.errno not in (errno.EAGAIN, errno.EACCES):
            os.close(descriptor)
            raise
        return descriptor, False
    except BaseException:
        os.close(descriptor)
        raise


def _record(store, operation_id, profile, locked):
    manifest = store.read('manifest.json')
    record = store.read('result.json')
    provenance = _provenance(profile)
    if (manifest.get('operationId') != operation_id or manifest.get('profile') != provenance or
            record.get('operationId') != operation_id or record.get('profile') != provenance):
        raise _Failure('worker_profile_mismatch')
    lock_info = _stat(store.fd, 'worker.lock')
    _private(lock_info)
    if manifest.get('lockIdentity') != [lock_info.st_dev, lock_info.st_ino]:
        raise _Failure('worker_unavailable')
    saved = record['result']
    if type(saved) is not dict or saved.get('operationId') not in (None, operation_id):
        raise _Failure('worker_unavailable')
    profileless_failure = (saved.get('profile') is None and saved.get('error') is not None and
                          not saved.get('data', {}).get('state'))
    if not profileless_failure and _provenance(saved.get('profile')) != provenance:
        raise _Failure('worker_profile_mismatch')
    metadata = record['metadata']
    if (type(metadata) is not dict or metadata.get('operationId') != operation_id or
            metadata.get('state') not in TERMINAL | {'running'} or
            metadata.get('pid') is not None and (type(metadata['pid']) is not int or metadata['pid'] <= 0) or
            any(type(metadata.get(key)) not in (int, float) or not math.isfinite(metadata[key])
                for key in ('startedAt', 'updatedAt', 'deadline')) or
            metadata.get('code') is not None and metadata['code'] not in (
                'worker_unavailable', 'worker_invalid_request', 'worker_profile_mismatch',
                'worker_source_changed', 'worker_failed', 'worker_deadline')):
        raise _Failure('worker_unavailable')
    exception = metadata.get('exception')
    metadata = {key: metadata[key] for key in
                ('operationId', 'state', 'pid', 'startedAt', 'updatedAt', 'deadline', 'code')}
    if type(exception) is dict and set(exception) == {'type', 'message'} and all(
            type(v) is str and len(v) <= 1024 for v in exception.values()):
        metadata['exception'] = exception
    if not locked and metadata['state'] not in TERMINAL:
        metadata = dict(metadata, state='interrupted', code='worker_interrupted')
    return record, metadata


def _public(operation_id, profile, environ, want_result):
    store, descriptor = None, None
    try:
        # A missing state root is ordinary absence, but symlinks are not.
        from .journal import default_state_dir
        if not os.path.lexists(str(default_state_dir(environ))):
            if type(operation_id) is not str or ID.fullmatch(operation_id) is None:
                raise _Failure('worker_invalid_request')
            return None
        store = _Store(operation_id, environ)
        if store.fd is None:
            return None
        descriptor, acquired = _lock(store, False)
        record, metadata = _record(store, operation_id, profile, not acquired)
        return _attach(record['result'], metadata) if want_result else metadata
    except _Failure as failure:
        if failure.code in ('unsafe_path', 'unsafe_permissions', 'journal_identity_changed', 'durability_unavailable'):
            from .errors import local_error
            raise local_error(failure.code)
        raise _error(failure.code)
    except (OSError, ValueError, TypeError, KeyError):
        raise _error('worker_unavailable')
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if store is not None:
            store.close()


def status(operation_id, profile, environ):
    """Return safe local metadata, or None when no worker has been recorded."""
    return _public(operation_id, profile, environ, False)


def result(operation_id, profile, environ):
    """Return the last saved envelope, with lock-based current worker metadata."""
    return _public(operation_id, profile, environ, True)


def launch(value, arguments, profile, environ, cwd, lifetime=3600):
    """Freeze source and context, transfer the operation lock, and return promptly."""
    store, descriptor = None, None
    try:
        operation_id = value.get('operationId')
        if (type(lifetime) not in (int, float) or not math.isfinite(lifetime) or
                not 0 < lifetime <= 86400 or type(arguments) is not list or
                not arguments or len(arguments) > 64 or '--json' not in arguments or
                any(type(item) is not str or not item or len(item) > 4096 or '\x00' in item for item in arguments) or
                any(re.search(r'^--(?:password|token|credential|secret|idempotency-key)(?:=|$)', item, re.I)
                    for item in arguments)):
            raise _Failure('worker_invalid_request')
        for index, item in enumerate(arguments):
            if item == '--timeout' and (index + 1 >= len(arguments) or
                    not arguments[index + 1].isdigit() or not 1 <= int(arguments[index + 1]) <= 120):
                raise _Failure('worker_invalid_request')
        for command in ('op', 'config'):
            if command in arguments:
                position = arguments.index(command)
                if position + 2 >= len(arguments) or arguments[position + 2] != operation_id:
                    raise _Failure('worker_invalid_request')
                break
        frozen_cwd = os.path.realpath(os.fspath(cwd))
        if any(secret in item for secret in _secrets(environ) for item in arguments + [frozen_cwd]):
            raise _Failure('worker_invalid_request')
        provenance = _provenance(profile)
        if _provenance(value.get('profile')) != provenance:
            raise _Failure('worker_profile_mismatch')
        safe = _safe(value, profile, environ)
        store = _Store(operation_id, environ, True)
        descriptor, acquired = _lock(store, True)
        if not acquired:
            record, metadata = _record(store, operation_id, profile, True)
            return _attach(record['result'], metadata)
        if _stat(store.fd, 'manifest.json') is not None:
            _record(store, operation_id, profile, False)
        root = _source_root()
        sources = _sources(root)
        backend = _backend(environ, frozen_cwd)
        now = time.time()
        metadata = {'operationId': operation_id, 'state': 'running', 'pid': None,
                    'startedAt': now, 'updatedAt': now, 'deadline': now + lifetime, 'code': None}
        _attach(safe, metadata)
        manifest = {'version': 1, 'operationId': operation_id, 'profile': provenance,
                    'arguments': list(arguments), 'cwd': frozen_cwd, 'root': str(root),
                    'files': _hashes(sources), 'directory': store.path,
                    'backend': backend,
                    'deadline': now + lifetime}
        lock_info = os.fstat(descriptor)
        manifest['lockIdentity'] = [lock_info.st_dev, lock_info.st_ino]
        store.write('manifest.json', manifest)
        store.write('result.json', {'operationId': operation_id, 'profile': provenance,
                                   'metadata': metadata, 'result': safe})
        worker_path = str(root / PACKAGE / 'worker.py')
        environment = dict(environ, JX_WORKER='1',
                           JX_JKIT_BIN=backend['path'] if backend else UNAVAILABLE_BACKEND)
        try:
            process = subprocess.Popen(
                [sys.executable, '-I', '-S', '-B', '-c', BOOTSTRAP, worker_path,
                 manifest['files'][PACKAGE + '/worker.py'], str(store.fd), str(descriptor),
                 hashlib.sha256(_encoded(manifest)).hexdigest()],
                cwd=frozen_cwd, env=environment, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                close_fds=True, pass_fds=(store.fd, descriptor), start_new_session=True)
        except (OSError, ValueError):
            metadata.update(state='failed', code='worker_unavailable', updatedAt=time.time())
            store.write('result.json', {'operationId': operation_id, 'profile': provenance,
                                       'metadata': metadata, 'result': safe})
            raise _Failure('worker_unavailable')
        threading.Thread(target=process.wait, daemon=True).start()
        return _attach(safe, dict(metadata, pid=process.pid))
    except _Failure as failure:
        if failure.code in ('unsafe_path', 'unsafe_permissions', 'journal_identity_changed', 'durability_unavailable'):
            from .errors import local_error
            raise local_error(failure.code)
        raise _error(failure.code)
    except (OSError, ValueError, TypeError, KeyError):
        raise _error('worker_unavailable')
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if store is not None:
            store.close()


def _finished(value):
    data = value.get('data', {})
    error = value.get('error')
    if error is not None:
        if error.get('code') == 'journal_busy' and error.get('retryable') is True:
            return None
        if (data.get('state') in ('queued', 'running', 'verifying') and
                error.get('code') == 'gate_' + data['state'] and error.get('retryable') is True):
            return None
        return 'failed'
    if data.get('state') in ('succeeded', 'failed', 'not_submitted', 'needs_reconciliation', 'applied', 'rolled_back'):
        return 'failed' if data['state'] in ('failed', 'needs_reconciliation') else 'completed'
    if data.get('summary', {}).get('finished') is True:
        return 'completed'
    return None


class _Output(io.StringIO):
    def write(self, value):
        if self.tell() + len(value) > MAX_RESULT:
            raise _Failure('worker_failed')
        return super(_Output, self).write(value)


def _entry(directory, lock, manifest_hash):
    """Bootstrap imports nothing from the checkout until all source is measured."""
    record = None
    try:
        manifest = _read(directory, 'manifest.json')
        record = _read(directory, 'result.json')
        root = pathlib.Path(manifest['root'])
        if hashlib.sha256(_encoded(manifest)).hexdigest() != manifest_hash or root != _source_root():
            raise _Failure('worker_source_changed')
        content = _sources(root)
        if _hashes(content) != manifest['files']:
            raise _Failure('worker_source_changed')
        backend = manifest['backend']
        if backend is not None and _backend_file(backend['path']) != backend:
            raise _Failure('worker_source_changed')
        os.environ['JX_JKIT_BIN'] = backend['path'] if backend else UNAVAILABLE_BACKEND
        namespace = {}
        exec(compile(content[LAUNCHER], str(root / LAUNCHER), 'exec'), namespace)
        sys.meta_path.insert(0, namespace['SourceOnly'](root, content))
        # The loader serves measured bytes without adding a directory that
        # could shadow standard-library modules or supply unmeasured imports.
        from jx_control.cli import main
        from jx_control import evidence
        identity = evidence._descriptor_identity(directory)
        evidence._revalidate(manifest['directory'], identity)
        profile = manifest['profile']
        def alarm(unused_signal, unused_frame):
            raise _Deadline()
        signal.signal(signal.SIGALRM, alarm)
        remaining = manifest['deadline'] - time.time()
        if remaining <= 0:
            raise _Deadline()
        signal.setitimer(signal.ITIMER_REAL, remaining)
        record['metadata'].update(pid=os.getpid(), updatedAt=time.time())
        _write(directory, 'result.json', record)
        while True:
            if _hashes(_sources(root)) != manifest['files']:
                raise _Failure('worker_source_changed')
            if backend is not None and _backend_file(backend['path']) != backend:
                raise _Failure('worker_source_changed')
            os.environ['JX_JKIT_BIN'] = backend['path'] if backend else UNAVAILABLE_BACKEND
            evidence._revalidate(manifest['directory'], identity)
            stdout, stderr = _Output(), _Output()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                main(manifest['arguments'], environ=os.environ, cwd=manifest['cwd'],
                     stdout=stdout, stderr=stderr)
            value = json.loads(stdout.getvalue())
            if value.get('operationId') not in (None, manifest['operationId']):
                raise _Failure('worker_invalid_request')
            profileless_failure = (value.get('profile') is None and value.get('error') is not None and
                                   not value.get('data', {}).get('state'))
            if not profileless_failure and _provenance(value.get('profile')) != profile:
                raise _Failure('worker_profile_mismatch')
            value = _safe(value, profile, os.environ)
            if len(_encoded(value)) + 1 > MAX_RESULT:
                raise _Failure('worker_failed')
            record['result'] = value
            state = _finished(value)
            record['metadata'].update(state=state or 'running', updatedAt=time.time())
            _attach(value, record['metadata'])
            evidence._revalidate(manifest['directory'], identity)
            _write(directory, 'result.json', record)
            if state:
                break
            time.sleep(POLL_INTERVAL)
    except _Deadline:
        if record is not None:
            record['metadata'].update(state='deadline', code='worker_deadline', updatedAt=time.time())
    except BaseException as failure:
        if record is not None:
            code = failure.code if isinstance(failure, _Failure) else 'worker_failed'
            record['metadata'].update(state='failed', code=code, updatedAt=time.time())
            diagnostic = {'type': type(failure).__name__, 'message': code}
            # Only use measured redaction and journal code after the bootstrap completed.
            if 'profile' in locals():
                from jx_control.observation import _safe_items
                from jx_control.journal import Journal
                safe, _ = _safe_items([{'message': str(failure)}], profile, os.environ)
                diagnostic['message'] = safe[0]['message'][:1024]
                record['metadata']['exception'] = diagnostic
                try:
                    with Journal.open_gate(profile['redactionKeys'], environ=os.environ,
                                           deadline=time.monotonic()+1) as journal:
                        with journal.gate_lock():
                            oid = manifest['operationId']
                            if journal.workflow_kind(oid) == 'control':
                                row = journal.read_control(oid)
                                if row['state'] in ('planned','submitting','queued','running','needs_reconciliation'):
                                    journal.advance_control(oid, row['revision'], dict(row, workerException=diagnostic))
                except Exception:
                    pass  # result.json still retains the exception
            record['metadata']['exception'] = diagnostic
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        if record is not None:
            try:
                _write(directory, 'result.json', record)
            except BaseException:
                pass
        os.close(lock)
        os.close(directory)
