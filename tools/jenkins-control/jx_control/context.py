"""Bounded build context and evidence-based comparisons; no causal guesses."""
import hashlib
import json
import re
import time

from . import observation as obs
from .capabilities import execution_data
from .errors import ControlError, read_error
from .redaction import REDACTED

COMMANDS = ("context", "triage")
SCHEMA = "jx://schemas/v1/context-result"
SECTION_NAMES = ("status", "parameters", "commits", "stages", "tests", "log",
                 "sourceRevisions", "downstream", "artifacts", "comparison")
STATES = ("available", "partial", "missing", "not_requested")
REASONS = ("observed", "backend_warning", "backend_failed", "backend_no_data",
           "not_exposed", "checkout_unverified", "tail_only", "unverified_references",
           "control_unavailable", "comparison_incomplete", "not_requested")
FIELDS = {
    "build": obs.FIELDS["status"], "stage": obs.FIELDS["stages"],
    "test": obs.FIELDS["tests"],
    'artifact': obs.FIELDS['artifacts'],
    "parameter": {"name": "string", "value": "string"},
    "commit": {"hash": "string", "author": "string", "message": "string"},
    "source": {"name": "string", "hash": "string", "basis": "string"},
    "log": {"text": "string", "scope": "string"},
    "downstream": {"job": "string", "number": "positive", "url": "string", "relation": "string"},
    "stageChange": {"path": "string", "type": "string", "old": "string", "new": "string",
                    "oldPresent": "bool", "newPresent": "bool", "baselineEvidence": "string"},
    "testChange": {"suite": "string", "className": "string", "name": "string", "old": "string", "new": "string",
                   "oldPresent": "bool", "newPresent": "bool", "baselineEvidence": "string"},
    "parameterChange": {"name": "string", "old": "string", "new": "string",
                        "oldPresent": "bool", "newPresent": "bool", "baselineEvidence": "string"},
}
# Only descriptive text may be shortened. Identity and evidence rows are omitted whole.
FREE_TEXT = ("value", "message", "errorDetails", "text", "old", "new")
KEYS = {"stage": ("path", "type"), "test": ("suite", "className", "name"), "parameter": ("name",)}
FAILED_STAGES = ("FAILURE", "FAILED")
EVIDENCE_SUFFIXES = ("api/json", "testReport/", "pipeline-overview/", "console")


def _link(url, target, number, evidence=False):
    if type(url) is not str or REDACTED in url or REDACTED in target["job"]:
        obs._invalid()
    if evidence:
        suffix = next((part for part in EVIDENCE_SUFFIXES if url.endswith("/" + part)), None)
        if suffix is None:
            obs._invalid()
        url = url[:-len(suffix)]
    try:
        identity = obs.parse_target(url, [], target["jenkinsOrigin"])
    except ControlError:
        obs._invalid()
    if identity["job"] != target["job"] or identity["builds"] != [number]:
        obs._invalid()


def prepare(namespace, environ):
    target = obs.prepare(namespace, environ)
    baseline = getattr(namespace, "baseline", None)
    if baseline is not None:
        baseline = obs._build(baseline)
        if target["builds"] and baseline >= target["builds"][0]:
            raise read_error("invalid_read_target")
    namespace.baseline = baseline
    if namespace.command == 'triage' and not 1 <= namespace.baseline_limit <= obs.MAX_ITEMS:
        raise read_error('invalid_read_limits')
    return target


def _last_green(backend, target, number, limit):
    history_target = dict(target, builds=[])
    payload, warned = backend.read('status', history_target, limit=limit)
    if type(payload) is not list or len(payload) > limit:
        obs._invalid()
    rows = obs._status(payload, history_target)
    if warned:
        raise read_error('baseline_unavailable')
    candidates = [row['number'] for row in rows if row['number'] < number and
                  row['result'] == 'SUCCESS' and not row['building']]
    if not candidates:
        raise read_error('baseline_unavailable')
    return max(candidates)


def _json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def _section(sections, name, number, state, reason, count=0):
    sections.append({"name": name, "build": number, "state": state, "reason": reason, "count": count})


def _optional(read):
    try:
        return read()
    except ControlError as failure:
        if failure.code not in ("backend_failed", "backend_not_found", "backend_no_data"):
            raise
        return None, failure.code


def _metadata(payload):
    parameters, commits, sources = [], [], []
    for action in obs._rows(payload.get("actions")):
        obs._project(action, {"_class": "string"})
        if "ParametersAction" not in action["_class"]:
            continue
        for param in obs._rows(action.get("parameters")):
            obs._project(param, {"name": "string"})
            if "value" not in param:
                obs._invalid()
            value = param["value"] if type(param["value"]) is str else _json(param["value"])
            # JSON text preserves type: 1 and "1" must compare differently.
            parameters.append({"kind": "parameter", "name": param["name"], "value": _json(param["value"])})
            if (not obs._sensitive(param["name"]) and "SHA" in param["name"].upper() and
                    re.fullmatch(r"[0-9a-fA-F]{40}", value)):
                sources.append({"kind": "source", "name": param["name"], "hash": value.lower(),
                                "basis": "declared_parameter"})
    for change in obs._rows(payload.get("changeSets")):
        if type(change) is not dict:
            obs._invalid()
        for raw in obs._rows(change.get("items")):
            commit = obs._project(raw, {"commitId": "string", "msg": "string"})
            author = obs._project(raw.get("author"), {"fullName": "string"})
            commits.append({"kind": "commit", "hash": commit["commitId"], "message": commit["msg"],
                            "author": author["fullName"]})
            if re.fullmatch(r"[0-9a-fA-F]{40}", commit["commitId"]):
                sources.append({"kind": "source", "name": "changeSet", "hash": commit["commitId"].lower(),
                                "basis": "changeset_commit"})
    return parameters, commits, sources


def _collect(backend, target, number, sections, items, selected):
    fixed = dict(target, builds=[number])
    read = lambda: backend.read("status", fixed, [number])
    payload, warning = read() if selected else _optional(read)
    if payload is None:
        if selected:
            obs._invalid()
        for name in ("status", "parameters", "stages", "tests"):
            _section(sections, name, number, "missing", warning or "backend_no_data")
        return
    if type(payload) is not dict:
        obs._invalid()
    build = obs._status(payload, fixed)[0]
    url = build["url"].rstrip("/") + "/"
    build["url"] = url

    def add(name, rows, state="available", reason="observed", suffix="api/json"):
        _section(sections, name, number, state, reason, len(rows))
        items.extend(dict(row, build=number, evidence=url + suffix) for row in rows)

    state, reason = ("partial", "backend_warning") if warning else ("available", "observed")
    add("status", [dict(build, kind="build")], state, reason)
    parameters, commits, sources = _metadata(payload)
    add("parameters", parameters, state if parameters else "missing", reason if parameters else "not_exposed")
    if selected:
        add("commits", commits, state if commits else "missing", reason if commits else "not_exposed")
        add("sourceRevisions", sources, "partial" if sources else "missing", "checkout_unverified")
    for command, section, kind in (("stages", "stages", "stage"), ("test", "tests", "test")):
        payload, warning = _optional(lambda: backend.read(command, fixed, [number]))
        if payload is None or (command == "stages" and payload == []):
            add(section, [], "missing", warning if type(warning) is str else "backend_no_data")
            continue
        rows = ([obs._project(row, obs.FIELDS["stages"]) for row in obs._rows(payload)]
                if command == "stages" else obs._tests(payload)[0])
        add(section, [dict(row, kind=kind) for row in rows],
            "partial" if warning else "available", "backend_warning" if warning else "observed",
            "testReport/" if command == "test" else "pipeline-overview/")
    if not selected:
        return
    payload, warning = _optional(lambda: backend.read('artifacts', fixed, [number]))
    if payload is None:
        add('artifacts', [], 'missing', warning if type(warning) is str else 'backend_no_data')
    else:
        rows = obs._artifacts(payload, fixed, number, url)
        add('artifacts', [dict(row, kind='artifact') for row in rows],
            'partial' if warning else 'available', 'backend_warning' if warning else 'observed')
    log, warning = _optional(lambda: backend.log_tail(fixed, number))
    if log is None:
        add("log", [], "missing", warning)
        add("downstream", [], "missing", "not_exposed")
        return
    add("log", [{"kind": "log", "text": log, "scope": "tail_80_lines"}], "partial", "tail_only", "console")
    refs = []
    seen = set()
    for link in re.findall(r"https?://[^\s<>\"']+", log):
        try:
            identity = obs.parse_target(link.rstrip(".,;)"), [], target["jenkinsOrigin"])
        except ControlError:
            continue
        key = (identity["job"], tuple(identity["builds"]))
        if not identity["builds"] or key == (target["job"], (number,)) or key in seen:
            continue
        seen.add(key)
        refs.append({"kind": "downstream", "job": identity["job"], "number": identity["builds"][0],
                     "url": link.rstrip(".,;)"), "relation": "unverified_log_reference"})
    add("downstream", refs, "partial", "unverified_references", "console")


def _index(items, sections, number, kind):
    section_name = {"stage": "stages", "test": "tests", "parameter": "parameters"}[kind]
    if not any(row["name"] == section_name and row["build"] == number and row["state"] == "available" for row in sections):
        return None
    rows = [row for row in items if row["build"] == number and row["kind"] == kind]
    keys = [tuple(row[key] for key in KEYS[kind]) for row in rows]
    if len(set(keys)) != len(keys) or any(REDACTED in part for key in keys for part in key):
        return None
    return dict(zip(keys, rows))


def _triage(items, sections, summary):
    selected, baseline = summary["selectedBuild"], summary["baselineBuild"]
    stage = _index(items, sections, selected, "stage")
    tests = _index(items, sections, selected, "test")
    for name, rows, failures in (("failedStageCount", stage, FAILED_STAGES), ("failedTestCount", tests, obs.FAILURES)):
        summary[name] = None if rows is None else sum(row["status"] in failures for row in rows.values())
    if stage is not None and tests is not None:
        failures = [(kind,) + key + (row["status"],) for kind, rows, states in
                    (("stage", stage, FAILED_STAGES), ("test", tests, obs.FAILURES))
                    for key, row in rows.items() if row["status"] in states]
        if failures:
            summary["fingerprint"] = hashlib.sha256(_json(["jx-failure-identities-v1", sorted(failures)]).encode("utf-8")).hexdigest()
    if summary["baselineSelection"] == "none":
        _section(sections, "comparison", selected, "not_requested", "not_requested")
        return
    builds = {row["build"]: row for row in items if row["kind"] == "build"}
    control = builds.get(baseline)
    if control:
        summary["baselineResult"] = control["result"]
    ready = (control is not None and not control["building"] and not builds[selected]["building"] and
             all(any(row["name"] == "status" and row["build"] == number and row["state"] == "available" for row in sections)
                 for number in (selected, baseline)))
    if not ready:
        _section(sections, "comparison", selected, "missing", "control_unavailable")
        return
    comparisons = []
    complete = True
    for kind, value_key in (("stage", "status"), ("test", "status"), ("parameter", "value")):
        old = _index(items, sections, baseline, kind)
        new = _index(items, sections, selected, kind)
        if old is None or new is None:
            complete = False
            continue
        changes, new_failures = 0, 0
        for key in sorted(set(old) | set(new)):
            before, after = old.get(key), new.get(key)
            if kind == "parameter" and (obs._sensitive(key[0]) or
                    any(REDACTED in row["value"] for row in (before, after) if row)):
                complete = False
                continue
            if kind == "test" and after and after["status"] in obs.FAILURES and (before is None or before["status"] not in obs.FAILURES):
                new_failures += 1
            if before and after and before[value_key] == after[value_key]:
                continue
            changes += 1
            row = dict(zip(KEYS[kind], key))
            row.update({"kind": kind + "Change", "build": selected, "evidence": builds[selected]["evidence"],
                        "baselineEvidence": control["evidence"], "oldPresent": before is not None,
                        "newPresent": after is not None, "old": before[value_key] if before else "",
                        "new": after[value_key] if after else ""})
            comparisons.append(row)
        if kind == "stage":
            summary["changedStageCount"] = changes
        elif kind == "test":
            summary["newFailedTestCount"] = new_failures
    items.extend(comparisons)
    _section(sections, "comparison", selected, "available" if complete else "partial",
             "observed" if complete else "comparison_incomplete", len(comparisons))


def _bounded(items):
    result = []
    for row in items:
        if any(type(value) is str and len(value) > obs.MAX_TEXT_CHARS and
               key not in FREE_TEXT
               for key, value in row.items()):
            continue
        result.append({key: value[:obs.MAX_TEXT_CHARS] if type(value) is str and key in FREE_TEXT else value
                       for key, value in row.items()})
    return result


def _priority(row):
    kind = row['kind']
    if kind == 'stage' and row['status'] in FAILED_STAGES:
        return 2
    if kind == 'test' and row['status'] in obs.FAILURES:
        return 3
    return {'build': 0, 'log': 1, 'artifact': 4, 'source': 5, 'parameter': 6,
            'downstream': 7, 'stage': 8, 'test': 9, 'commit': 10}.get(kind, 4)


def observe(namespace, target, profile, options, environ, started=None):
    from .protocol import make_result, render_json
    remaining = namespace.timeout if started is None else started + namespace.timeout - time.monotonic()
    backend = obs.Jkit(environ, remaining)
    sections, items, warnings = [], [], []
    if not target["builds"]:
        recent, warning = backend.read("status", target, limit=1)
        if type(recent) is not list:
            obs._invalid()
        if not recent:
            raise read_error("backend_no_data")
        if len(recent) != 1:
            obs._invalid()
        candidate = obs._project(recent[0], {"number": "positive"})["number"]
        target["builds"] = [obs._build(str(candidate))]
        if warning:
            warnings.append("Backend warned while resolving the latest build; numeric detail was read separately.")
    number = target["builds"][0]
    if namespace.baseline is not None and namespace.baseline >= number:
        raise read_error("invalid_read_target")
    baseline = (namespace.baseline if namespace.baseline is not None else number - 1) if namespace.command == "triage" else None
    baseline = baseline or None
    last_green = getattr(namespace, 'last_green', False)
    if last_green:
        baseline = _last_green(backend, target, number, namespace.baseline_limit)
    _collect(backend, target, number, sections, items, True)
    if baseline is not None:
        _collect(backend, target, baseline, sections, items, False)
    if last_green and not any(row['kind'] == 'build' and row['number'] == baseline and
                              row['result'] == 'SUCCESS' and not row['building'] for row in items):
        raise read_error('baseline_unavailable')
    if last_green and not any(row['name'] == 'status' and row['build'] == baseline and
                              row['state'] == 'available' for row in sections):
        raise read_error('baseline_unavailable')
    items, unused_bytes = obs._safe_items(items, profile, environ, truncate=False)
    # Redaction must never silently relabel evidence with another job/build.
    # Failing here also keeps a sensitive target out of the result envelope.
    for row in items:
        _link(row["evidence"], target, row["build"], evidence=True)
        if row["kind"] == "build":
            _link(row["url"], target, row["build"])
        elif row["kind"] == "downstream":
            _link(row["url"], dict(target, job=row["job"]), row["number"])
        elif row['kind'] == 'artifact':
            if REDACTED in row['fileName']:
                obs._invalid()
            obs.validate_artifact_link(row, target, row['build'])
    summary = {"selectedBuild": number, "baselineBuild": baseline,
               "baselineSelection": "none" if namespace.command == "context" else ('last_successful' if last_green else ("explicit" if namespace.baseline else "preceding")),
               "baselineResult": None, "itemCount": 0, "failedStageCount": None,
               "failedTestCount": None, "newFailedTestCount": None, "changedStageCount": None, "fingerprint": None}
    _triage(items, sections, summary)
    summary["itemCount"] = len(items)
    original_bytes = len(_json(items).encode("utf-8"))
    if hasattr(namespace, 'page_query'):
        from .pagination import paginate
        bounded = _bounded(sorted(items,key=_priority))
        value=make_result(namespace.command,SCHEMA,profile,
            {'kind':namespace.command,'backend':{'name':'jkit','version':backend.version},'sections':sections,
             'items':bounded,'summary':summary,'execution':execution_data(options),'complete':False},
            target=target,warnings=warnings+['Reads are separate snapshots; source/downstream unverified and logs sampled.'],
            limits={'omittedItems':len(items)-len(bounded),'omittedBytes':original_bytes-len(_json(bounded).encode('utf-8')),'nextCursor':None},
            validate=False)
        return paginate(value,namespace.page_query,profile,environ,namespace.limit)
    bounded = _bounded(sorted(items, key=_priority))[:namespace.limit]
    data = {"kind": namespace.command, "backend": {"name": "jkit", "version": backend.version},
            "sections": sections, "items": bounded, "summary": summary, "execution": execution_data(options), "complete": False}
    warnings += ["Reads are separate snapshots. Source checkout and downstream relationships are unverified; logs are sampled.",
                 "Failure fingerprints describe redacted stage/test identities, not root causes or failure chronology."]
    def limits():
        return {"omittedItems": len(items) - len(bounded), "omittedBytes": original_bytes - len(_json(bounded).encode("utf-8")), "nextCursor": None}
    value = make_result(namespace.command, SCHEMA, profile, data, target=target, warnings=warnings,
                        risk={"level": "R0", "policy": "alpha-beta-observation", "decision": "allow"}, limits=limits())
    while len(render_json(value, profile["redactionKeys"]).encode("utf-8")) > obs.MAX_ENVELOPE_BYTES:
        if not bounded:
            raise read_error("backend_output_limit")
        bounded.pop()
        value["limits"] = limits()
    if value["limits"]["omittedItems"] or value["limits"]["omittedBytes"]:
        # Reserve room for the truncation warning by using the existing fixed warning.
        value["warnings"][0] = "Output truncated. Section counts precede limits; source checkout/downstream unverified; logs sampled."
        if len(render_json(value, profile["redactionKeys"]).encode("utf-8")) > obs.MAX_ENVELOPE_BYTES:
            raise read_error("backend_output_limit")
    return value


def validate(value):
    data, target = value["data"], value["target"]
    try:
        if (value["status"] != "succeeded" or value["command"] not in COMMANDS or type(data) is not dict or
                not {"kind", "backend", "sections", "items", "summary", "execution", "complete"}.issubset(data) or
                data["kind"] != value["command"] or data["complete"] is not False or
                data["backend"] not in [{"name": "jkit", "version": version} for version in obs.BACKEND_VERSIONS]):
            obs._invalid()
        if (type(target) is not dict or not {"jenkinsOrigin", "job", "builds"}.issubset(target) or
                type(target["builds"]) is not list or len(target["builds"]) != 1 or type(target["builds"][0]) is not int):
            obs._invalid()
        parsed = obs.parse_target(target["job"], [str(n) for n in target["builds"]], target["jenkinsOrigin"])
        if parsed != target or target["jenkinsOrigin"] != "https://jenkins.example.com":
            obs._invalid()
        summary = data["summary"]
        obs._project(summary, {"selectedBuild": "positive", "baselineBuild": "optional_build", "baselineSelection": "string", "itemCount": "count"})
        if summary["selectedBuild"] != target["builds"][0] or summary["baselineSelection"] not in ("none", "explicit", "preceding", 'last_successful'):
            obs._invalid()
        baseline = summary["baselineBuild"]
        if baseline is not None and baseline >= summary["selectedBuild"]:
            obs._invalid()
        if data["kind"] == "context" and (baseline is not None or summary["baselineSelection"] != "none"):
            obs._invalid()
        if data["kind"] == "triage" and (summary["baselineSelection"] == "none" or
                summary["baselineSelection"] == "explicit" and baseline is None or
                summary["baselineSelection"] == "preceding" and baseline != (summary["selectedBuild"] - 1 or None)):
            obs._invalid()
        for key in ("failedStageCount", "failedTestCount", "newFailedTestCount", "changedStageCount"):
            if key not in summary or summary[key] is not None and (type(summary[key]) is not int or summary[key] < 0):
                obs._invalid()
        if "baselineResult" not in summary or summary["baselineResult"] is not None and summary["baselineResult"] not in obs.BUILD_STATES:
            obs._invalid()
        if summary['baselineSelection'] == 'last_successful' and (baseline is None or summary['baselineResult'] != 'SUCCESS'):
            obs._invalid()
        if "fingerprint" not in summary or summary["fingerprint"] is not None and (type(summary["fingerprint"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", summary["fingerprint"])):
            obs._invalid()
        if type(data["sections"]) is not list or not 1 <= len(data["sections"]) <= 14:
            obs._invalid()
        seen = set()
        for row in data["sections"]:
            obs._project(row, {"name": "string", "build": "positive", "state": "string", "reason": "string", "count": "count"})
            key = (row["name"], row["build"])
            if (row["name"] not in SECTION_NAMES or row["build"] not in (summary["selectedBuild"], baseline) or
                    row["state"] not in STATES or row["reason"] not in REASONS or key in seen):
                obs._invalid()
            seen.add(key)
        expected = set((name, summary["selectedBuild"]) for name in SECTION_NAMES)
        if baseline is not None:
            expected.update((name, baseline) for name in ("status", "parameters", "stages", "tests"))
        if seen != expected:
            obs._invalid()
        if type(data["items"]) is not list or len(data["items"]) > obs.MAX_ITEMS:
            obs._invalid()
        for row in data["items"]:
            if type(row) is not dict or row.get("kind") not in FIELDS:
                obs._invalid()
            obs._project(row, dict(FIELDS[row["kind"]], kind="string", build="positive", evidence="string"))
            if row["build"] not in (summary["selectedBuild"], baseline) or any(type(v) is str and len(v) > obs.MAX_TEXT_CHARS for v in row.values()):
                obs._invalid()
            if row["kind"] == "build" and (row["number"] != row["build"] or row["result"] not in obs.BUILD_STATES):
                obs._invalid()
            if row["kind"] == "test" and row["status"] not in obs.TEST_STATES:
                obs._invalid()
            _link(row["evidence"], target, row["build"], evidence=True)
            if row["kind"] == "build":
                _link(row["url"], target, row["build"])
            if row["kind"] == "downstream":
                _link(row["url"], dict(target, job=row["job"]), row["number"])
                if row["relation"] != "unverified_log_reference":
                    obs._invalid()
            if row['kind'] == 'artifact':
                if REDACTED in row['fileName']:
                    obs._invalid()
                obs.validate_artifact_link(row, target, row['build'])
            if row["kind"] == "source" and row["basis"] not in ("declared_parameter", "changeset_commit"):
                obs._invalid()
            if row["kind"] == "log" and row["scope"] != "tail_80_lines":
                obs._invalid()
            if row["kind"].endswith("Change"):
                if baseline is None:
                    obs._invalid()
                _link(row["baselineEvidence"], target, baseline, evidence=True)
        if summary["itemCount"] != len(data["items"]) + value["limits"]["omittedItems"] or summary["itemCount"] != sum(row["count"] for row in data["sections"]):
            obs._invalid()
    except (ControlError, KeyError, TypeError):
        raise ValueError("invalid context result")
