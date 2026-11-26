"""Bounded pages of immutable, already projected and redacted read results."""
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import time

from . import evidence
from .errors import ControlError, EXIT_PRECONDITION, EXIT_USAGE, local_error, read_error
from .journal import default_state_dir
from .redaction import sanitize


DIRECTORY = "page-snapshots"
MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024
MAX_SNAPSHOT_ROWS = 10000
MAX_ENVELOPE_BYTES = 64 * 1024
MAX_PAGE_ROWS = 1000
SNAPSHOT_TTL = 3600
CURSOR = re.compile(r"pg1\.([0-9a-f]{64})\.([1-9][0-9]{0,4})\.([0-9a-f]{64})\Z")
PROFILE_KEYS = ("name", "version", "sourceSha", "implementationSha256", "dirty", "redactionKeys")


def _budget():
    from .observation import MAX_ENVELOPE_BYTES as shared
    return min(MAX_ENVELOPE_BYTES,shared)


def _bytes(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("ascii")


def _error(code):
    messages = {
        "invalid_cursor": "Pagination cursor is invalid or belongs to another query or profile",
        "cursor_expired": "Pagination snapshot expired; start a new query",
        "pagination_snapshot_limit": "Pagination snapshot exceeds the supported limit",
    }
    return ControlError(code, messages[code],
                        EXIT_USAGE if code == "invalid_cursor" else EXIT_PRECONDITION)


def _scope(query, profile):
    try:
        provenance = {key: profile[key] for key in PROFILE_KEYS}
        return hashlib.sha256(_bytes([query, provenance])).hexdigest()
    except (KeyError, TypeError, ValueError):
        raise _error("invalid_cursor")


def _limit(limit):
    if type(limit) is not int or not 1 <= limit <= MAX_PAGE_ROWS:
        raise read_error("invalid_read_limits")


def _private(info):
    if info is None or not stat.S_ISREG(info.st_mode):
        raise local_error("unsafe_path")
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
        raise local_error("unsafe_permissions")
    if info.st_nlink != 1 or not 0 < info.st_size <= MAX_SNAPSHOT_BYTES:
        raise _error("invalid_cursor")


def _directory(environ, create):
    root = evidence._canonical_path(default_state_dir(environ))
    root_fd = evidence._open_directory_path(root, create=create, final_private=True)
    try:
        path = root.rstrip(os.sep) + os.sep + DIRECTORY
        descriptor = evidence._open_component(root_fd, DIRECTORY, path, create,
                                               True, False)
        return descriptor, path, evidence._descriptor_identity(descriptor)
    finally:
        evidence._close(root_fd)


def _verify(directory, path, identity):
    if evidence._descriptor_identity(directory) != identity:
        raise local_error("journal_identity_changed")
    evidence._revalidate(path, identity)


def _write(snapshot, environ):
    payload = _bytes(snapshot)
    if len(payload) > MAX_SNAPSHOT_BYTES:
        raise _error("pagination_snapshot_limit")
    digest = hashlib.sha256(payload).hexdigest()
    directory, path, identity = _directory(environ, True)
    temporary, descriptor = None, None
    try:
        temporary, descriptor, file_identity = evidence._create_temporary(directory)
        evidence._write_all(descriptor, payload)
        evidence._close(descriptor)
        descriptor = None
        _verify(directory, path, identity)
        evidence._verify_output(directory, temporary, file_identity)
        evidence._link_new(directory, temporary, digest + ".json")
        os.unlink(temporary, dir_fd=directory)
        temporary = None
        evidence._verify_output(directory, digest + ".json", file_identity)
        evidence._fsync_directory(directory)
        _verify(directory, path, identity)
        return digest
    except ControlError:
        raise
    except (OSError, TypeError, NotImplementedError):
        raise local_error("durability_unavailable")
    finally:
        evidence._close(descriptor)
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=directory)
            except OSError:
                pass
        evidence._close(directory)


def _read(digest, environ):
    directory, path, identity = _directory(environ, False)
    descriptor = None
    try:
        name = digest + ".json"
        before = evidence._stat_at(directory, name)
        if before is None:
            raise _error("invalid_cursor")
        _private(before)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        descriptor = os.open(name, flags, dir_fd=directory)
        opened = os.fstat(descriptor)
        _private(opened)
        if evidence._identity(opened) != evidence._identity(before):
            raise local_error("journal_identity_changed")
        chunks, size = [], 0
        while size <= MAX_SNAPSHOT_BYTES:
            part = os.read(descriptor, min(65536, MAX_SNAPSHOT_BYTES + 1 - size))
            if not part:
                break
            chunks.append(part)
            size += len(part)
        payload = b"".join(chunks)
        if size > MAX_SNAPSHOT_BYTES or hashlib.sha256(payload).hexdigest() != digest:
            raise _error("invalid_cursor")
        _private(os.fstat(descriptor))
        after = evidence._stat_at(directory, name)
        _private(after)
        if evidence._identity(after) != evidence._identity(opened):
            raise local_error("journal_identity_changed")
        _verify(directory, path, identity)
        return json.loads(payload.decode("ascii"))
    except ControlError:
        raise
    except (ValueError, UnicodeError):
        raise _error("invalid_cursor")
    except (OSError, TypeError, NotImplementedError):
        raise local_error("unsafe_path")
    finally:
        evidence._close(descriptor)
        evidence._close(directory)


def _cursor(snapshot, digest, offset):
    message = (digest + "." + str(offset)).encode("ascii")
    signature = hmac.new(snapshot["nonce"].encode("ascii"), message, hashlib.sha256).hexdigest()
    return "pg1.%s.%d.%s" % (digest, offset, signature)


def _page(snapshot, digest, start, limit):
    value = copy.deepcopy(snapshot["value"])
    rows = value["data"]["items"]
    total = len(rows)
    base = dict(value["limits"])
    original_bytes = len(_bytes(rows))
    def candidate(end):
        page = rows[start:end]
        value["data"]["items"] = page
        value["limits"] = {
            "omittedItems": base["omittedItems"] + total - len(page),
            "omittedBytes": base["omittedBytes"] + original_bytes - len(_bytes(page)),
            "nextCursor": _cursor(snapshot, digest, end) if end < total else None,
        }
        value["data"]["complete"] = bool(
            snapshot["value"]["data"]["complete"] and not value["warnings"] and
            not value["limits"]["omittedItems"] and not value["limits"]["omittedBytes"])
        return len(_bytes(value)) + 1 <= _budget()

    end = min(total, start + limit)
    if candidate(end):
        return value
    low, high = start + 1, end - 1
    best = None
    while low <= high:
        middle = (low + high) // 2
        if candidate(middle):
            best = middle
            low = middle + 1
        else:
            high = middle - 1
    if best is None:
        raise read_error("backend_output_limit")
    candidate(best)
    return value


def paginate(value, query, profile, environ, limit, cursor=None):
    """Page ALL sanitized projected rows; continuations never inspect value."""
    if cursor is not None:
        return resume(cursor, query, profile, environ, limit)
    _limit(limit)
    scope = _scope(query, profile)
    safe = sanitize(value, profile["redactionKeys"])
    if (type(safe.get("data")) is not dict or
            type(safe["data"].get("items")) is not list or
            type(safe["data"].get("complete")) is not bool or
            safe.get("profile") is None or _scope(query, safe["profile"]) != scope):
        raise local_error("forbidden_payload")
    if len(safe["data"]["items"]) > MAX_SNAPSHOT_ROWS:
        raise _error("pagination_snapshot_limit")
    snapshot = {"version": 1, "scope": scope, "expiresAt": time.time() + SNAPSHOT_TTL,
                "nonce": secrets.token_hex(32), "value": safe}
    # No retained snapshot is needed when the entire result fits one page.
    if len(safe["data"]["items"]) <= limit and len(_bytes(safe)) + 1 <= _budget():
        return _page(snapshot, "", 0, limit)
    digest = _write(snapshot, environ)
    return _page(snapshot, digest, 0, limit)


def resume(cursor, query, profile, environ, limit):
    """Read a private immutable snapshot with no backend access."""
    _limit(limit)
    if type(cursor) is not str or len(cursor) > 150:
        raise _error("invalid_cursor")
    match = CURSOR.fullmatch(cursor)
    if match is None:
        raise _error("invalid_cursor")
    digest, offset = match.group(1), int(match.group(2))
    snapshot = _read(digest, environ)
    if (snapshot.get("version") != 1 or snapshot.get("scope") != _scope(query, profile) or
            not hmac.compare_digest(cursor, _cursor(snapshot, digest, offset)) or
            not 0 < offset < len(snapshot["value"]["data"]["items"])):
        raise _error("invalid_cursor")
    if snapshot["expiresAt"] <= time.time():
        raise _error("cursor_expired")
    return _page(snapshot, digest, offset, limit)
