import errno
import hashlib
import os
import re
import secrets
import stat
import sys

from . import redaction as shared_redaction
from .errors import ControlError, local_error


SAFE_BUNDLE_ID = re.compile(r"^ev_[A-Za-z0-9_-]+$")
MANIFEST_KEYS = frozenset((
    "tier", "outcome", "protocolVersion", "profile", "timestamps",
    "redaction", "omissions", "artifacts",
))
_DARWIN_ALIASES = {
    "/tmp": "/private/tmp",
    "/var": "/private/var",
}
_DARWIN_LINK_TARGETS = {
    "/tmp": frozenset(("private/tmp", "/private/tmp")),
    "/var": frozenset(("private/var", "/private/var")),
}
_UNAVAILABLE_ERRNOS = frozenset((
    errno.EINVAL,
    getattr(errno, "ENOTSUP", errno.EINVAL),
    getattr(errno, "EOPNOTSUPP", errno.EINVAL),
    getattr(errno, "ENOSYS", errno.EINVAL),
))
_DIR_FD_CALLS = (os.open, os.stat, os.mkdir, os.link)
_FOLLOW_SYMLINK_CALLS = (os.stat, os.link)


def redact(value, additional_keys):
    return shared_redaction.sanitize(value, additional_keys)


def assert_allowed(value):
    shared_redaction.sanitize(value, ())


def canonical_bytes(value):
    return shared_redaction.canonical_bytes(value, ())


def _fail(code):
    raise local_error(code)


def _canonical_path(value):
    try:
        raw = os.fspath(value)
        if type(raw) is not str or not raw or "\x00" in raw:
            _fail("unsafe_path")
        normalized = os.path.abspath(raw)
    except ControlError:
        raise
    except (OSError, TypeError, ValueError, NotImplementedError):
        _fail("unsafe_path")
    components = [item for item in normalized.split(os.sep) if item]
    return os.sep + os.sep.join(components)


def _secure_io_required():
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        _fail("durability_unavailable")
    if any(call not in os.supports_dir_fd for call in _DIR_FD_CALLS):
        _fail("durability_unavailable")
    if any(
            call not in os.supports_follow_symlinks
            for call in _FOLLOW_SYMLINK_CALLS):
        _fail("durability_unavailable")


def _directory_flags():
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    return flags


def _file_flags():
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    return flags


def _close(descriptor):
    if descriptor is not None:
        try:
            os.close(descriptor)
        except OSError:
            pass


def _identity(value):
    return value.st_dev, value.st_ino


def _descriptor_identity(descriptor):
    try:
        return _identity(os.fstat(descriptor))
    except NotImplementedError:
        _fail("durability_unavailable")
    except (OSError, TypeError, ValueError):
        _fail("journal_identity_changed")


def _stat_at(parent_fd, name, follow_symlinks=False):
    try:
        return os.stat(
            name, dir_fd=parent_fd, follow_symlinks=follow_symlinks
        )
    except FileNotFoundError:
        return None
    except (NotImplementedError, TypeError):
        _fail("durability_unavailable")
    except PermissionError:
        _fail("unsafe_permissions")
    except OSError as error:
        if error.errno in _UNAVAILABLE_ERRNOS:
            _fail("durability_unavailable")
        _fail("unsafe_path")


def _validate_directory(info, private=False):
    if not stat.S_ISDIR(info.st_mode):
        _fail("unsafe_path")
    mode = stat.S_IMODE(info.st_mode)
    owner = info.st_uid
    effective_user = os.geteuid()
    if private:
        if owner != effective_user or mode != 0o700:
            _fail("unsafe_permissions")
        return
    if owner not in (0, effective_user):
        _fail("unsafe_permissions")
    if mode & 0o022:
        if owner != 0 or not mode & stat.S_ISVTX:
            _fail("unsafe_permissions")


def _open_darwin_alias(parent_fd, name, logical_path, link_info):
    target = _DARWIN_ALIASES.get(logical_path)
    if sys.platform != "darwin" or target is None or link_info.st_uid != 0:
        _fail("unsafe_path")
    if os.readlink not in os.supports_dir_fd:
        _fail("durability_unavailable")
    try:
        actual_target = os.readlink(name, dir_fd=parent_fd)
    except (NotImplementedError, TypeError):
        _fail("durability_unavailable")
    except OSError:
        _fail("unsafe_path")
    if actual_target not in _DARWIN_LINK_TARGETS[logical_path]:
        _fail("unsafe_path")
    target_fd = _open_directory_path(
        target, create=False, final_private=False, allow_aliases=False
    )
    try:
        followed = _stat_at(parent_fd, name, follow_symlinks=True)
        if followed is None or _identity(followed) != _identity(os.fstat(target_fd)):
            _fail("journal_identity_changed")
    except ControlError:
        _close(target_fd)
        raise
    except OSError:
        _close(target_fd)
        _fail("journal_identity_changed")
    return target_fd


def _open_component(parent_fd, name, logical_path, create, private,
                    allow_aliases):
    before = _stat_at(parent_fd, name)
    created = False
    if before is None and create:
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
            created = True
            _fsync_directory(parent_fd)
        except FileExistsError:
            pass
        except (NotImplementedError, TypeError):
            _fail("durability_unavailable")
        except PermissionError:
            _fail("unsafe_permissions")
        except OSError as error:
            if error.errno in _UNAVAILABLE_ERRNOS:
                _fail("durability_unavailable")
            _fail("unsafe_path")
        before = _stat_at(parent_fd, name)
    if before is None:
        _fail("unsafe_path")
    if stat.S_ISLNK(before.st_mode):
        if not allow_aliases:
            _fail("unsafe_path")
        return _open_darwin_alias(parent_fd, name, logical_path, before)
    _validate_directory(before, private=private or created)
    try:
        descriptor = os.open(name, _directory_flags(), dir_fd=parent_fd)
    except (NotImplementedError, TypeError):
        _fail("durability_unavailable")
    except PermissionError:
        _fail("unsafe_permissions")
    except OSError as error:
        if error.errno in _UNAVAILABLE_ERRNOS:
            _fail("durability_unavailable")
        _fail("unsafe_path")
    try:
        after = os.fstat(descriptor)
        if _identity(before) != _identity(after):
            _fail("journal_identity_changed")
        _validate_directory(after, private=private or created)
    except ControlError:
        _close(descriptor)
        raise
    except OSError:
        _close(descriptor)
        _fail("journal_identity_changed")
    return descriptor


def _open_directory_path(path, create, final_private, allow_aliases=True):
    _secure_io_required()
    try:
        descriptor = os.open(os.sep, _directory_flags())
        root_info = os.fstat(descriptor)
    except (NotImplementedError, TypeError):
        _fail("durability_unavailable")
    except PermissionError:
        _fail("unsafe_permissions")
    except OSError as error:
        if error.errno in _UNAVAILABLE_ERRNOS:
            _fail("durability_unavailable")
        _fail("unsafe_path")
    try:
        components = [item for item in path.split(os.sep) if item]
        _validate_directory(root_info, private=final_private and not components)
        logical = ""
        for index, name in enumerate(components):
            logical += os.sep + name
            child = _open_component(
                descriptor,
                name,
                logical,
                create,
                final_private and index == len(components) - 1,
                allow_aliases,
            )
            _close(descriptor)
            descriptor = child
        return descriptor
    except BaseException:
        _close(descriptor)
        raise


def _revalidate(path, expected_identity, private=True):
    descriptor = _open_directory_path(
        path, create=False, final_private=private
    )
    try:
        if _identity(os.fstat(descriptor)) != expected_identity:
            _fail("journal_identity_changed")
    except ControlError:
        raise
    except OSError:
        _fail("journal_identity_changed")
    finally:
        _close(descriptor)


def _validate_manifest(value):
    if type(value) is not dict or MANIFEST_KEYS - set(value):
        _fail("forbidden_payload")
    if type(value["tier"]) is not int or value["tier"] not in (1, 2, 3):
        _fail("forbidden_payload")
    if value["outcome"] not in ("succeeded", "failed", "partial"):
        _fail("forbidden_payload")
    if value["protocolVersion"] != "1.0":
        _fail("forbidden_payload")
    for key in ("profile", "timestamps", "redaction", "omissions"):
        if type(value[key]) is not dict:
            _fail("forbidden_payload")
    if (value["redaction"].get("applied") is not True or
            type(value["redaction"].get("fields")) is not int or
            value["redaction"]["fields"] < 0):
        _fail("forbidden_payload")
    for key in ("items", "bytes"):
        item = value["omissions"].get(key)
        if type(item) is not int or item < 0:
            _fail("forbidden_payload")
    if (type(value["artifacts"]) is not list or any(
            type(item) is not dict for item in value["artifacts"])):
        _fail("forbidden_payload")


def _create_temporary(evidence_fd):
    for unused in range(128):
        name = ".jx-evidence-%s.tmp" % secrets.token_hex(16)
        try:
            descriptor = os.open(
                name, _file_flags(), 0o600, dir_fd=evidence_fd
            )
        except FileExistsError:
            continue
        except (NotImplementedError, TypeError):
            _fail("durability_unavailable")
        except PermissionError:
            _fail("unsafe_permissions")
        except OSError as error:
            if error.errno in _UNAVAILABLE_ERRNOS:
                _fail("durability_unavailable")
            _fail("unsafe_path")
        try:
            os.fchmod(descriptor, 0o600)
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                _fail("unsafe_path")
            if (info.st_uid != os.geteuid() or
                    stat.S_IMODE(info.st_mode) != 0o600):
                _fail("unsafe_permissions")
            return name, descriptor, _identity(info)
        except ControlError:
            _close(descriptor)
            raise
        except OSError:
            _close(descriptor)
            _fail("unsafe_permissions")
    _fail("unsafe_path")


def _write_all(descriptor, payload):
    offset = 0
    try:
        while offset < len(payload):
            written = os.write(descriptor, payload[offset:])
            if written <= 0:
                _fail("durability_unavailable")
            offset += written
        os.fsync(descriptor)
    except ControlError:
        raise
    except (NotImplementedError, TypeError):
        _fail("durability_unavailable")
    except OSError:
        _fail("durability_unavailable")


def _link_new(evidence_fd, temporary, output):
    try:
        os.link(
            temporary,
            output,
            src_dir_fd=evidence_fd,
            dst_dir_fd=evidence_fd,
            follow_symlinks=False,
        )
    except FileExistsError:
        _fail("unsafe_path")
    except (NotImplementedError, TypeError):
        _fail("durability_unavailable")
    except PermissionError:
        _fail("unsafe_permissions")
    except OSError as error:
        if error.errno in (errno.EEXIST, errno.ELOOP):
            _fail("unsafe_path")
        if error.errno in _UNAVAILABLE_ERRNOS:
            _fail("durability_unavailable")
        _fail("durability_unavailable")


def _fsync_directory(descriptor):
    try:
        os.fsync(descriptor)
    except (NotImplementedError, TypeError, OSError):
        _fail("durability_unavailable")


def _verify_output(parent_fd, name, expected_identity):
    info = _stat_at(parent_fd, name)
    if info is None or _identity(info) != expected_identity:
        _fail("journal_identity_changed")
    if not stat.S_ISREG(info.st_mode):
        _fail("unsafe_path")
    if (info.st_uid != os.geteuid() or
            stat.S_IMODE(info.st_mode) != 0o600):
        _fail("unsafe_permissions")


def write_manifest(state_dir, bundle_id, manifest, additional_keys):
    if type(bundle_id) is not str or SAFE_BUNDLE_ID.match(bundle_id) is None:
        _fail("forbidden_payload")
    safe = redact(manifest, additional_keys)
    profile = safe.get("profile") if type(safe) is dict else None
    if type(profile) is dict and "redactionKeys" in profile:
        shared_redaction.require_keys(
            profile["redactionKeys"], additional_keys
        )
    _validate_manifest(safe)
    payload = canonical_bytes(safe)
    state_path = _canonical_path(state_dir)
    evidence_path = state_path.rstrip(os.sep) + os.sep + "evidence"
    output_name = bundle_id + ".json"

    state_fd = _open_directory_path(
        state_path, create=True, final_private=True
    )
    try:
        state_identity = _descriptor_identity(state_fd)
        evidence_fd = _open_component(
            state_fd,
            "evidence",
            evidence_path,
            create=True,
            private=True,
            allow_aliases=True,
        )
    except BaseException:
        _close(state_fd)
        raise
    _close(state_fd)

    temporary = None
    temporary_fd = None
    temporary_identity = None
    try:
        evidence_identity = _descriptor_identity(evidence_fd)
        if _stat_at(evidence_fd, output_name) is not None:
            _fail("unsafe_path")
        temporary, temporary_fd, temporary_identity = _create_temporary(
            evidence_fd
        )
        _write_all(temporary_fd, payload)
        _close(temporary_fd)
        temporary_fd = None

        _revalidate(state_path, state_identity)
        _revalidate(evidence_path, evidence_identity)
        _link_new(evidence_fd, temporary, output_name)
        _verify_output(evidence_fd, output_name, temporary_identity)
        _revalidate(state_path, state_identity)
        _revalidate(evidence_path, evidence_identity)
        _fsync_directory(evidence_fd)
        _verify_output(evidence_fd, output_name, temporary_identity)
        _revalidate(state_path, state_identity)
        _revalidate(evidence_path, evidence_identity)
    except BaseException:
        _close(temporary_fd)
        try:
            os.fsync(evidence_fd)
        except (OSError, TypeError, NotImplementedError):
            pass
        _close(evidence_fd)
        raise
    _close(evidence_fd)
    return {
        "bundleId": bundle_id,
        "path": evidence_path + os.sep + output_name,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size": len(payload),
        "tier": safe["tier"],
    }
