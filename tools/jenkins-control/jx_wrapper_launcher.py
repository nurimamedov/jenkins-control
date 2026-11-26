"""Pinned wrapper startup. Only measured package source is importable."""
import hashlib
import importlib.abc
import importlib.util
import os
import pathlib
import stat
import subprocess
import sys
import time


TOOL_DIR = 'tools/jenkins-control'
PACKAGE = TOOL_DIR + '/jx_control'
LAUNCHER = TOOL_DIR + '/jx_wrapper_launcher.py'
JOB_CONTROL = TOOL_DIR + '/job_control.py'
PREPARER = TOOL_DIR + '/prepare_jx_wrapper.py'
TRACKED = (PACKAGE, JOB_CONTROL, LAUNCHER, PREPARER)
MAX_FILE = 2 * 1024 * 1024
MAX_TREE = 4 * 1024 * 1024
GIT_ENV = {
    'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_SYSTEM': '/dev/null',
    'GIT_CONFIG_NOSYSTEM': '1', 'GIT_OPTIONAL_LOCKS': '0',
    'GIT_TERMINAL_PROMPT': '0', 'LANG': 'C', 'LC_ALL': 'C',
}


def read_regular(path, maximum=MAX_FILE):
    descriptor = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        metadata = os.fstat(stream.fileno())
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o022 or
                metadata.st_uid not in (0, os.getuid()) or metadata.st_size > maximum):
            raise ValueError('unsafe pinned file')
        content = stream.read(maximum + 1)
        if len(content) > maximum:
            raise ValueError('pinned file exceeds limit')
        return content


def capture_helper(content):
    # Bootstrap the existing bounded subprocess helper from measured bytes.
    namespace = {}
    exec(compile(content, 'jx_control/process.py', 'exec'), namespace)
    return namespace['bounded_output']


def git(root, arguments, capture, deadline):
    metadata = os.lstat('/usr/bin/git')
    remaining = min(5, deadline - time.monotonic())
    if (remaining <= 0 or not stat.S_ISREG(metadata.st_mode) or
            metadata.st_uid != 0 or metadata.st_mode & 0o022):
        raise ValueError('trusted Git unavailable')
    process = subprocess.Popen(
        ['/usr/bin/git', '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false',
         '-c', 'core.hooksPath=/dev/null'] + list(arguments), cwd=str(root),
        env=GIT_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, close_fds=True,
    )
    code, stdout, stderr = capture(process, remaining, 65536)
    if code or stderr:
        raise ValueError('source identity unavailable')
    return stdout


def check_tree(root, manifest):
    content = {}
    total = 0
    if not manifest or len(manifest) > 128:
        raise ValueError('invalid runtime manifest')
    for relative, expected in manifest.items():
        path = root / relative
        if (relative != JOB_CONTROL and not relative.startswith(PACKAGE + '/')) or '..' in pathlib.PurePath(relative).parts:
            raise ValueError('invalid runtime path')
        parent = path.parent
        while True:
            metadata = parent.lstat()
            if (not stat.S_ISDIR(metadata.st_mode) or metadata.st_mode & 0o022 or
                    metadata.st_uid not in (0, os.getuid())):
                raise ValueError('unsafe runtime directory')
            if parent == root:
                break
            parent = parent.parent
        value = read_regular(path)
        total += len(value)
        if total > MAX_TREE or hashlib.sha256(value).hexdigest() != expected:
            raise ValueError('runtime source changed')
        content[relative] = value
    # The source-only loader ignores caches/extensions. Extra source is still
    # refused, including files hidden by local Git ignore rules.
    visited = 0
    for directory, dirs, files in os.walk(str(root / PACKAGE), followlinks=False):
        visited += len(dirs) + len(files)
        if visited > 512 or any(os.path.islink(os.path.join(directory, item)) for item in dirs):
            raise ValueError('unsafe runtime tree')
        for name in files:
            relative = str((pathlib.Path(directory) / name).relative_to(root))
            if name.endswith('.py') and relative not in manifest:
                raise ValueError('untracked runtime source')
    return content


class SourceOnly(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Never consult source caches, extensions or ambient package paths."""
    def __init__(self, root, content):
        self.modules = {}
        for relative, source in content.items():
            if relative.endswith('.py'):
                name = relative[len(TOOL_DIR) + 1:-3].replace('/', '.')
                package = name.endswith('.__init__')
                self.modules[name[:-9] if package else name] = (root / relative, source, package)

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in ('jx_control', 'job_control') and not fullname.startswith('jx_control.'):
            return None
        if fullname not in self.modules:
            raise ImportError('unmeasured runtime module')
        filename, unused, package = self.modules[fullname]
        return importlib.util.spec_from_file_location(
            fullname, str(filename), loader=self,
            submodule_search_locations=[str(filename.parent)] if package else None,
        )

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        filename, source, unused = self.modules[module.__name__]
        exec(compile(source, str(filename), 'exec'), module.__dict__)


def launch(pin, arguments, started):
    root = pathlib.Path(pin['root'])
    deadline = started + 5
    content = check_tree(root, pin['files'])
    capture = capture_helper(content[PACKAGE + '/process.py'])
    if git(root, ['rev-parse', '--show-toplevel'], capture, deadline) != (str(root) + '\n').encode():
        raise ValueError('source root changed')
    if git(root, ['rev-parse', '--verify', 'HEAD^{commit}'], capture, deadline) != (pin['sha'] + '\n').encode():
        raise ValueError('source HEAD changed')
    if git(root, ['status', '--porcelain=v1', '--untracked-files=all', '--'] + list(TRACKED), capture, deadline):
        raise ValueError('runtime source is dirty')
    backend = pathlib.Path(pin['jkit'])
    if (not backend.is_absolute() or not os.access(str(backend), os.X_OK) or
            hashlib.sha256(read_regular(backend, 128 * 1024 * 1024)).hexdigest() != pin['jkitSha256']):
        raise ValueError('backend identity changed')
    if time.monotonic() >= deadline:
        raise ValueError('wrapper startup deadline')
    sys.meta_path.insert(0, SourceOnly(root, content))
    from jx_control.cli import main
    environ = dict(os.environ, JX_JKIT_BIN=str(backend))
    # fd 3 preserves the caller's stderr while interpreter/bootstrap errors
    # remain suppressed. The CLI renders only its normalized public failures.
    with os.fdopen(3, 'w') as diagnostics:
        return main(arguments, environ=environ, stderr=diagnostics, started=started)
