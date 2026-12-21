#!/usr/bin/env python3
"""Prepare a new pinned wrapper candidate; never install or overwrite it."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shlex
import sys
import time


# The same v1 identity is characterized by capture_legacy_jx_contract.py.
LEGACY_SHA256 = 'dea6431f83fd29d041137ee51c846e634d5d73e9b166b9d462227cf5c378a32f'
APPROVED_LEGACY_IDENTITIES = (
    (28069, LEGACY_SHA256),
    (31039, 'ce1eeb775d179d6497b98162b79560b8c3021ac6e16d4013254bda0e93089713'),
)
APPROVED_JKIT_SHA256 = '071ae19d4f42c9ec774c291b52ee79a6b58d9232992e6736906df21f75526f6b'
FAILURE = json.dumps({
    'protocolVersion': '1.0', 'schema': 'jx://schemas/v1/envelope',
    'requestId': 'req_wrapper_startup', 'operationId': None, 'command': 'unknown',
    'status': 'failed', 'profile': None, 'target': None,
    'risk': {'level': 'R0', 'policy': 'wrapper-startup', 'decision': 'deny'},
    'data': {}, 'evidence': None, 'warnings': [], 'nextActions': [],
    'limits': {'omittedItems': 0, 'omittedBytes': 0, 'nextCursor': None},
    'error': {'code': 'wrapper_unavailable', 'message': 'Pinned wrapper runtime is unavailable',
              'retryable': False, 'details': {}},
}, separators=(',', ':')) + '\n'


def prepare(legacy_wrapper, jkit_binary, out):
    root = pathlib.Path(__file__).resolve().parents[2]
    launcher = root / 'tools/jenkins-control/jx_wrapper_launcher.py'
    # Preparation itself runs from reviewed source. Generated startup measures
    # these bytes before executing them; no package import or cache is involved.
    source = launcher.read_bytes()
    namespace = {'__file__': str(launcher), '__name__': 'jx_wrapper_launcher'}
    exec(compile(source, str(launcher), 'exec'), namespace)
    read = namespace['read_regular']
    legacy = read(pathlib.Path(legacy_wrapper))
    backend = pathlib.Path(os.path.abspath(str(jkit_binary)))
    if (len(legacy), hashlib.sha256(legacy).hexdigest()) not in APPROVED_LEGACY_IDENTITIES:
        raise ValueError('legacy identity mismatch')
    if (not os.access(str(backend), os.X_OK) or
            hashlib.sha256(read(backend, 128 * 1024 * 1024)).hexdigest() != APPROVED_JKIT_SHA256):
        raise ValueError('unapproved backend')
    deadline = time.monotonic() + 5
    capture = namespace['capture_helper'](read(root / namespace['PACKAGE'] / 'process.py'))
    git = lambda args: namespace['git'](root, args, capture, deadline)
    sha = git(['rev-parse', '--verify', 'HEAD^{commit}']).decode().strip()
    if not re.fullmatch('[0-9a-f]{40}', sha):
        raise ValueError('invalid source identity')
    files = {}
    entries = git(['ls-tree', '-rz', sha, '--'] + list(namespace['TRACKED']))
    for entry in entries.split(b'\0'):
        if not entry:
            continue
        metadata, relative = entry.split(b'\t', 1)
        mode, kind, blob = metadata.split()
        relative = relative.decode('utf-8')
        if mode not in (b'100644', b'100755') or kind != b'blob':
            raise ValueError('unsafe tracked file')
        data = read(root / relative)
        # Compare actual bytes with the committed blob, even for Git index
        # assume-unchanged/skip-worktree entries.
        actual = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest().encode()
        if actual != blob:
            raise ValueError('uncommitted source bytes')
        if relative not in (namespace['LAUNCHER'], namespace['PREPARER']):
            files[relative] = hashlib.sha256(data).hexdigest()
    if not entries or namespace['LAUNCHER'].encode() not in entries:
        raise ValueError('launcher must be committed')
    namespace['check_tree'](root, files)
    if git(['status', '--porcelain=v1', '--untracked-files=all', '--'] + list(namespace['TRACKED'])):
        raise ValueError('runtime source is dirty')
    interpreter = pathlib.Path(sys.executable).resolve()
    read(interpreter, 128 * 1024 * 1024)
    pin = {'root': str(root), 'sha': sha, 'files': files,
           'jkit': str(backend), 'jkitSha256': APPROVED_JKIT_SHA256}
    bootstrap = '''import hashlib, os, stat, sys, time
started = time.monotonic()
try:
    fd = os.open(%r, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_size > 2097152:
            raise ValueError()
        source = stream.read(2097153)
    if hashlib.sha256(source).hexdigest() != %r:
        raise ValueError()
    namespace = {'__name__': 'jx_wrapper_launcher', '__file__': %r}
    exec(compile(source, %r, 'exec'), namespace)
    result = namespace['launch'](%r, sys.argv[1:], started)
except BaseException:
    sys.stdout.write(%r)
    result = 5
sys.exit(result)
''' % (str(launcher), hashlib.sha256(source).hexdigest(), str(launcher), str(launcher), pin, FAILURE)
    routing = '''#!/usr/bin/env bash
# Generated from pinned source; see tools/jenkins-control/WRAPPER.md.
case "${1:-}" in
  --help|-h|capabilities|doctor|admin|console|build|abort|copy-job|create-scm-job|running|inspect|sources|wait|status|stages|tests|diff|context|triage|history|diagnose|gate|op|config|operations|queue|artifacts|--text|--protocol|--protocol=*|--profile|--profile=*|--json|--jsonl|-y|--yes|--async|--wait)
    if %s -I -S -B -c %s "$@" 3>&2 2>/dev/null; then
      exit 0
    else
      _jx_exit=$?
      case "$_jx_exit" in
        2|3|4|5|6|7|8) exit "$_jx_exit" ;;
        *) printf '%%s' %s; exit 5 ;;
      esac
    fi
    ;;
esac
# Original legacy wrapper follows byte-for-byte.
''' % (shlex.quote(str(interpreter)), shlex.quote(bootstrap), shlex.quote(FAILURE))
    destination = pathlib.Path(os.path.abspath(str(out)))
    # Do not traverse symlink parents or write into directories shared with
    # other writers. The existing destination (including symlinks) is refused.
    if destination.parent.resolve() != destination.parent:
        raise ValueError('unsafe destination parent')
    metadata = destination.parent.stat()
    if metadata.st_uid != os.getuid() or metadata.st_mode & 0o022:
        raise ValueError('unsafe destination permissions')
    descriptor = os.open(str(destination), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(routing.encode('utf-8') + legacy)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        destination.unlink()
        raise
    return pin


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--legacy-wrapper', required=True)
    parser.add_argument('--jkit-binary', required=True)
    parser.add_argument('--out', required=True)
    args = parser.parse_args()
    try:
        pin = prepare(args.legacy_wrapper, args.jkit_binary, args.out)
    except (Exception, KeyboardInterrupt):
        sys.stderr.write('Wrapper preparation failed; verify source, pins and a new private destination.\n')
        return 5
    print(json.dumps({'status': 'prepared', 'sourceSha': pin['sha'], 'jkitSha256': pin['jkitSha256']}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
