import json
import math
import re

from .errors import local_error


REDACTED = "[REDACTED]"
CORE_REDACTION_KEYS = frozenset((
    "authorization", "cookie", "credential", "credentials", "password",
    "privatekey", "secret", "token",
))
FORBIDDEN_KEYS = frozenset((
    "approvalartifact", "approvalfile", "approvalpayload", "approvaltoken",
    "credentialxml", "credentialsxml", "delegationlease",
    "delegationleaseartifact", "delegationleasefile", "delegationleasetoken",
    "leaseartifact", "leasefile", "leasetoken", "rawcredentialxml",
    "rawcredentialsxml", "rawenvironment", "singleuseapproval",
    "unmaskedenvironment",
))
URL_CREDENTIALS = re.compile(r"(https?://)[^/@\s]+@", re.IGNORECASE)


def _normalized_key(value):
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _redaction_keys(additional_keys):
    if type(additional_keys) not in (list, tuple):
        raise local_error("forbidden_payload")
    normalized = set(CORE_REDACTION_KEYS)
    for key in additional_keys:
        if type(key) is not str or not key:
            raise local_error("forbidden_payload")
        normalized.add(_normalized_key(key))
    return frozenset(normalized)


def _validate(value):
    if value is None or type(value) in (bool, int, str):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise local_error("forbidden_payload")
        return
    if type(value) is list:
        for item in value:
            _validate(item)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise local_error("forbidden_payload")
            normalized = _normalized_key(key)
            if normalized in FORBIDDEN_KEYS:
                raise local_error("forbidden_payload")
            _validate(item)
        return
    raise local_error("forbidden_payload")


def _redact(value, sensitive):
    if type(value) is str:
        return URL_CREDENTIALS.sub(r"\1[REDACTED]@", value)
    if type(value) is list:
        return [_redact(item, sensitive) for item in value]
    if type(value) is dict:
        return {
            key: REDACTED if _normalized_key(key) in sensitive else _redact(
                item, sensitive
            )
            for key, item in value.items()
        }
    return value


def sanitize(value, additional_keys):
    """Return a recursively redacted strict-JSON copy of value."""
    sensitive = _redaction_keys(additional_keys)
    _validate(value)
    return _redact(value, sensitive)


def require_keys(required_keys, additional_keys):
    required = _redaction_keys(required_keys)
    supplied = _redaction_keys(additional_keys)
    if not required.issubset(supplied):
        raise local_error("forbidden_payload")


def canonical_bytes(value, additional_keys):
    safe = sanitize(value, additional_keys)
    rendered = json.dumps(
        safe, ensure_ascii=True, allow_nan=False, sort_keys=True,
        separators=(",", ":"),
    ) + "\n"
    return rendered.encode("utf-8")
