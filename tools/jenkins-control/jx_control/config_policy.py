"""Adapters to the existing four declared XML policies; no transport here."""
import hashlib
import pathlib
import re
import xml.etree.ElementTree as ET

import job_control as legacy
from .errors import ControlError, config_error

TYPES = ('parameter-default', 'bootstrap-sha-parameter',
         'pipeline-scm-adoption', 'timer-trigger-removal')
MAX_XML = 1024 * 1024
POLICY = 'alpha-beta-declared-config-v1'
_PREFIX = {'parameter-default': 'parameter_default',
           'bootstrap-sha-parameter': 'bootstrap',
           'pipeline-scm-adoption': 'pipeline_scm_adoption'}
_SENSITIVE = re.compile(r'credential|secret|password|token|private.?key', re.I)


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


def identity(profile):
    return {'repo': 'products/alpha/alpha_ci', 'resolvedSha': profile['sourceSha'],
            'entrypointSha256': digest(pathlib.Path(legacy.__file__).read_bytes())}


def implementation_digest():
    # Bind the adapter as well as the original authorizer; profile provenance
    # separately binds the complete installed control-plane implementation.
    return digest(pathlib.Path(__file__).read_bytes())


def changes(wanted):
    """Reviewable declared changes; never include original XML or inline code."""
    kind, job = wanted['type'], wanted['job']
    if kind == 'parameter-default':
        allowed = legacy.ALLOWED_PARAMETER_DEFAULTS[job]
        return ['Set %s default from %s to empty' % (wanted['parameter'], allowed['current'])]
    if kind == 'bootstrap-sha-parameter':
        return ['Add empty %s string parameter with trim=false' % wanted['parameter'],
                'Set pipeline SCM revision from develop to ' + wanted['sourceSha']]
    if kind == 'pipeline-scm-adoption':
        allowed = legacy.ALLOWED_PIPELINE_SCM_ADOPTIONS[job]
        return ['Replace inline pipeline with SCM ' + allowed['remote'],
                'Use ref %s, script %s, credentials ID %s' %
                (allowed['ref'], allowed['scriptPath'], allowed['credentialsId'])]
    return ['Remove TimerTrigger with spec ' + wanted['expectedTimer']]


def intent(kind, job, parameter=None, source_sha=None, expected_timer=None):
    try:
        if (kind not in TYPES or type(job) is not str or len(job) > 512 or
                any(char in job for char in '<>') or
                len(job.split('/')) < 2 or job.split('/')[0] not in ('ALPHA', 'BETA') or
                legacy.validate_physical_path(job) != job):
            raise ValueError()
        if kind in ('parameter-default', 'bootstrap-sha-parameter'):
            allowed = (legacy.ALLOWED_PARAMETER_DEFAULTS if kind == 'parameter-default'
                       else legacy.ALLOWED_BOOTSTRAP)
            if job not in allowed or parameter != allowed[job]['parameter']:
                raise ValueError()
        elif parameter is not None:
            raise ValueError()
        if kind == 'bootstrap-sha-parameter':
            if type(source_sha) is not str or re.fullmatch(r'[0-9a-f]{40}', source_sha) is None:
                raise ValueError()
        elif source_sha is not None:
            raise ValueError()
        if kind == 'pipeline-scm-adoption' and job not in legacy.ALLOWED_PIPELINE_SCM_ADOPTIONS:
            raise ValueError()
        if kind == 'timer-trigger-removal':
            if (type(expected_timer) is not str or not 0 < len(expected_timer) <= 256 or
                    expected_timer.strip() != expected_timer or
                    any(ord(c) < 32 or ord(c) == 127 for c in expected_timer)):
                raise ValueError()
        elif expected_timer is not None:
            raise ValueError()
    except (ValueError, TypeError):
        raise config_error('config_invalid_request') from None
    return {'type': kind, 'job': job, 'parameter': parameter,
            'sourceSha': source_sha, 'expectedTimer': expected_timer}


def xml(payload):
    try:
        if type(payload) is not bytes or not 0 < len(payload) <= MAX_XML:
            raise ValueError()
        value = payload.decode('utf-8')  # Preserve BOM and CRLF in rollback bytes.
        if '\x00' in value or re.search(r'<!\s*(DOCTYPE|ENTITY)', value, re.I):
            raise ValueError()
        root = ET.fromstring(value)
        pending = [(root, 0)]
        count = 0
        while pending:
            node, depth = pending.pop()
            count += 1
            if depth > 100 or count > 20000:
                raise ValueError()
            if _SENSITIVE.search(str(node.tag)):
                for item in node.iter():
                    text = (item.text or '').strip()
                    if text.lower() in ('[redacted]', '<redacted>', 'redacted') or (text and set(text) == {'*'}):
                        raise ValueError()
            pending.extend((child, depth + 1) for child in node)
        return value
    except (ValueError, ET.ParseError, RecursionError):
        raise config_error('config_invalid_request') from None


def _protected(payload):
    root = ET.fromstring(xml(payload))
    values = []

    def content(node):
        return (node.tag, sorted(node.attrib.items()), node.text or '',
                [(content(child), child.tail or '') for child in node])

    def visit(node, path):
        # Include named parameter/credential values, sensitive attributes and
        # their structural location, even under runtime metadata legacy masks.
        named = node.findtext('name') or node.attrib.get('name', '')
        if _SENSITIVE.search(str(node.tag)) or _SENSITIVE.search(named):
            values.append((path, content(node)))
        else:
            for key, value in sorted(node.attrib.items()):
                if _SENSITIVE.search(key):
                    values.append((path + '/@' + key, value))
            counts = {}
            for child in node:
                counts[child.tag] = counts.get(child.tag, 0) + 1
                visit(child, path + '/' + child.tag + '[%d]' % counts[child.tag])
    visit(root, root.tag)
    return values


def _bootstrap_contract(wanted, payload):
    if wanted['type'] != 'bootstrap-sha-parameter':
        return
    root = ET.fromstring(xml(payload))
    source = legacy._pipeline_source_node(root, wanted['job'])
    matches = [node for node in root.findall(
        './properties/hudson.model.ParametersDefinitionProperty/parameterDefinitions/*')
        if node.findtext('name') == wanted['parameter']]
    if (source.text != wanted['sourceSha'] or len(matches) != 1 or
            matches[0].tag != 'hudson.model.StringParameterDefinition' or
            len(matches[0].findall('defaultValue')) != 1 or
            matches[0].findtext('defaultValue') != '' or
            matches[0].findtext('trim') != 'false'):
        raise ValueError('bootstrap contract mismatch')


def plan(wanted, before, tool):
    current = xml(before)
    try:
        kind, job = wanted['type'], wanted['job']
        if kind == 'timer-trigger-removal':
            result = legacy.plan_timer_trigger_removal(current, job, wanted['expectedTimer'], tool)
        else:
            args = [current, job]
            if kind != 'pipeline-scm-adoption':
                args.append(wanted['parameter'])
            args += [tool['resolvedSha'], tool['entrypointSha256']]
            if kind == 'bootstrap-sha-parameter':
                args.append(wanted['sourceSha'])
            result = getattr(legacy, 'create_' + _PREFIX[kind] + '_plan')(*args)
        candidate = authorize(wanted, result, before, before, tool)
        xml(candidate)
        return result, candidate
    except (ValueError, KeyError, TypeError):
        raise config_error('config_invalid_request') from None


def authorize(wanted, plan_value, current, before, tool, rollback=False):
    current_text, saved = xml(current), xml(before)
    kind, job = wanted['type'], wanted['job']
    args = [plan_value, plan_value['planId'], current_text]
    if rollback:
        args.append(saved)
    try:
        if kind == 'timer-trigger-removal':
            fn = legacy.authorize_timer_trigger_restore if rollback else legacy.authorize_timer_trigger_removal
            result = fn(*(args + [job, tool, 'RESTORE' if rollback else 'APPLY']))
        else:
            fn = getattr(legacy, 'authorize_' + _PREFIX[kind] + ('_restore' if rollback else '_apply'))
            result = fn(*(args + [tool['resolvedSha'], tool['entrypointSha256']]))
        payload = result.encode('utf-8')
        if not rollback:
            _bootstrap_contract(wanted, payload)
        return payload
    except (ValueError, KeyError, TypeError):
        raise config_error('config_preimage_mismatch') from None


def verify(wanted, plan_value, observed, expected, before, tool, rollback=False):
    try:
        current_text, saved = xml(observed), xml(before)
        if _protected(observed) != _protected(expected):
            raise ValueError()
        if not rollback:
            _bootstrap_contract(wanted, observed)
        args = [plan_value, plan_value['planId'], current_text]
        kind = wanted['type']
        if kind == 'timer-trigger-removal':
            fn = legacy.verify_timer_trigger_restore if rollback else legacy.verify_timer_trigger_removal
            fn(*(args + [wanted['job'], tool]))
        else:
            if rollback:
                args.append(saved)
            fn = getattr(legacy, 'verify_' + _PREFIX[kind] + ('_restored' if rollback else '_applied'))
            fn(*(args + [tool['resolvedSha'], tool['entrypointSha256']]))
    except (ValueError, KeyError, TypeError, ControlError):
        raise config_error('config_readback_mismatch') from None
    return {'code': 'restored_verified' if rollback else 'applied_verified',
            'ok': True, 'observedSha256': digest(observed)}
