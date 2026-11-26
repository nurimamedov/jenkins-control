"""Private exact-byte XML blobs; raw rollback bytes are never redacted."""
import hashlib
import os
import re
import stat

from . import evidence
from .errors import ControlError, local_error


MAX_BLOB_BYTES = 1024 * 1024
DIRECTORY = "config-blobs"
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def _name(digest):
    if type(digest) is not str or DIGEST.fullmatch(digest) is None:
        raise local_error("forbidden_payload")
    return digest + ".xml"


def _private(info):
    if info is None or not stat.S_ISREG(info.st_mode):
        raise local_error("unsafe_path")
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise local_error("unsafe_permissions")
    if info.st_nlink != 1 or not 0 < info.st_size <= MAX_BLOB_BYTES:
        raise local_error("forbidden_payload")


def _directory(store, create):
    store.check_deadline()
    store._verify()
    path = store._root_path.rstrip(os.sep) + os.sep + DIRECTORY
    descriptor = evidence._open_component(store._root_fd, DIRECTORY, path,
        create=create, private=True, allow_aliases=False)
    return descriptor, path, evidence._descriptor_identity(descriptor)


def _verify(store, descriptor, path, identity):
    store.check_deadline()
    store._verify()
    if evidence._descriptor_identity(descriptor) != identity:
        raise local_error("journal_identity_changed")
    evidence._revalidate(path, identity)


def _read(store, directory, path, directory_identity, digest, sync=False):
    name = _name(digest)
    _verify(store, directory, path, directory_identity)
    before = evidence._stat_at(directory, name)
    _private(before)
    descriptor = None
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        descriptor = os.open(name, flags, dir_fd=directory)
        opened = os.fstat(descriptor)
        _private(opened)
        identity = evidence._identity(opened)
        if identity != evidence._identity(before):
            raise local_error("journal_identity_changed")
        chunks, size = [], 0
        while True:
            store.check_deadline()
            part = os.read(descriptor, min(65536, MAX_BLOB_BYTES + 1 - size))
            if not part:
                break
            chunks.append(part)
            size += len(part)
            if size > MAX_BLOB_BYTES:
                raise local_error("forbidden_payload")
        result = b"".join(chunks)
        if hashlib.sha256(result).hexdigest() != digest:
            raise local_error("forbidden_payload")
        _private(os.fstat(descriptor))
        after = evidence._stat_at(directory, name)
        _private(after)
        if evidence._identity(after) != identity:
            raise local_error("journal_identity_changed")
        if sync:
            os.fsync(descriptor)
        _verify(store, directory, path, directory_identity)
        return result
    except ControlError:
        raise
    except (OSError, TypeError, ValueError, NotImplementedError):
        raise local_error("unsafe_path")
    finally:
        evidence._close(descriptor)


def read_blob(store, digest):
    _name(digest)
    descriptor, path, identity = _directory(store, False)
    try:
        return _read(store, descriptor, path, identity, digest)
    finally:
        evidence._close(descriptor)


def put_blob(store, data):
    if type(data) is not bytes or not 0 < len(data) <= MAX_BLOB_BYTES:
        raise local_error("forbidden_payload")
    digest = hashlib.sha256(data).hexdigest()
    name = _name(digest)
    directory, path, identity = _directory(store, True)
    temporary, descriptor = None, None
    try:
        if evidence._stat_at(directory, name) is None:
            temporary, descriptor, file_identity = evidence._create_temporary(directory)
            store.check_deadline()
            evidence._write_all(descriptor, data)
            evidence._close(descriptor)
            descriptor = None
            _verify(store, directory, path, identity)
            evidence._verify_output(directory, temporary, file_identity)
            try:
                os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            except FileExistsError:
                # A competing writer may publish identical content. The full
                # owner/mode/inode/hash verification below decides whether reuse
                # is safe; an existing pathname never causes replacement.
                pass
            os.unlink(temporary, dir_fd=directory)
            temporary = None
        # Reused files are fsynced too: a previous failed publication must not
        # become an apparently durable reference merely because its name exists.
        if _read(store, directory, path, identity, digest, sync=True) != data:
            raise local_error("forbidden_payload")
        evidence._fsync_directory(directory)
        _verify(store, directory, path, identity)
        return digest
    except ControlError:
        raise
    except (OSError, TypeError, ValueError, NotImplementedError):
        raise local_error("durability_unavailable")
    finally:
        evidence._close(descriptor)
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=directory)
                os.fsync(directory)
            except (OSError, TypeError, NotImplementedError):
                pass
        evidence._close(directory)
