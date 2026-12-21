"""Read-only Jenkins MCP server using jx and bounded jkit fallback reads."""

from __future__ import annotations

import functools
import json
import os
import re
import statistics
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
import urllib.parse
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

WORKSPACE = os.environ.get("JX_HINTS_DIR", os.getcwd())
JX = os.environ.get("JX_PATH", "jx")
JX_CWD = os.environ.get("JX_CHECKOUT", os.getcwd())
JKIT = os.environ.get("JKIT_PINNED", "jkit")
JENKINS = os.environ.get("JENKINS_URL", "https://jenkins.example.com").rstrip("/")
TIMEOUT = int(os.environ.get("JENKINS_RO_TIMEOUT", "120"))

JX_READ = {"diagnose", "log", "status", "stages", "tests", "context", "triage"}
# jkit is only a fallback: job definitions (params) and jobs outside ALPHA/ and BETA/, which jx refuses.
JKIT_READ = {"history", "params", "stages", "test", "diagnose", "log"}
MAX_CAUSAL = 40
MAX_OUT = 40_000

RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=True)
mcp = FastMCP("jenkins-ro")


def safe(fn):
    """Turn any unexpected failure into a compact ERROR line instead of a protocol error."""
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except Exception as e:  # noqa: BLE001
            return f"ERROR: {type(e).__name__}: {error_text(str(e))[:300]}"
    return wrapper


# ---------------------------------------------------------------- process

class JenkinsError(RuntimeError):
    pass


def _sub(argv: list[str]) -> str:
    return next((a for a in argv[1:] if not a.startswith("--")), "")


def _run(argv: list[str], timeout: int = TIMEOUT) -> str:
    tool, sub = os.path.basename(argv[0]), _sub(argv)
    allowed = JX_READ if argv[0] == JX else JKIT_READ if argv[0] == JKIT else set()
    if sub not in allowed:
        raise JenkinsError(f"refused non-read command: {tool} {sub}")
    if sub == "log" and not any(a.startswith(("--tail", "--head", "--grep")) for a in argv):
        raise JenkinsError("log without --tail/--head/--grep would follow; refused")
    try:
        p = subprocess.run(argv, cwd=JX_CWD, capture_output=True, text=True, errors="replace",
                           timeout=timeout, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise JenkinsError(f"{tool} {sub} timed out after {timeout}s")
    if p.returncode != 0:
        msg = (p.stderr or p.stdout).strip().splitlines()
        raise JenkinsError(f"{tool} {sub} rc={p.returncode}: {error_text(msg[-1] if msg else '')[:400]}")
    return p.stdout


def _json(argv: list[str]) -> Any:
    return json.loads(_run(argv + ["--json"]))


class JxError(JenkinsError):
    def __init__(self, code: str, message: str):
        super().__init__(f"jx {code}: {message}")
        self.code = code


def _jx_envelope(command: str, target: str, *extra: str) -> dict[str, Any]:
    """Read one validated jx JSON envelope."""
    if command not in JX_READ:
        raise JenkinsError(f"refused non-read command: jx {command}")
    argv = [JX, "--json", command, target, *extra]
    try:
        p = subprocess.run(argv, cwd=JX_CWD, capture_output=True, text=True, errors="replace",
                           timeout=TIMEOUT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise JenkinsError(f"jx {command} timed out after {TIMEOUT}s")
    try:
        env = json.loads(p.stdout.strip().splitlines()[-1]) if p.stdout.strip() else {}
    except ValueError:
        raise JenkinsError(f"jx {command}: non-JSON output")
    if not isinstance(env, dict):
        raise JenkinsError(f"jx {command}: invalid JSON envelope")
    if env.get("status") != "succeeded":
        err = env.get("error") or {}
        code = err.get("code", f"rc={p.returncode}")
        message = error_text(err.get("message", ""))[:200]
        if code == "backend_not_found":
            message += _not_found_hint(target)
        raise JxError(code, message)
    if p.returncode or env.get("error") or env.get("data") is None:
        raise JenkinsError(f"jx {command}: inconsistent success envelope (rc={p.returncode})")
    return env


def _jx(command: str, target: str, *extra: str) -> dict[str, Any]:
    return _jx_envelope(command, target, *extra).get("data") or {}


def _jx_or_jkit(command: str, target: str, jkit_argv: list[str], *extra: str) -> tuple[str, Any]:
    """jx first; jkit only when jx cannot address the job (outside ALPHA/ and BETA/)."""
    try:
        return "jx", _jx(command, target, *extra)
    except JxError as e:
        if e.code != "invalid_read_target":
            raise
    return "jkit", _json(jkit_argv)


# ---------------------------------------------------------------- parsing

_SECRET = re.compile(
    r"(?i)((?:password|passwd|token|secret|api[_-]?key|authorization)[\"']?\s*[:=]\s*[\"']?)([^\s\"',;]+)"
)


def redact(s: str) -> str:
    return _SECRET.sub(r"\1***", s)


def error_text(s: str) -> str:
    return redact(re.sub(r"https?://[^\s]+", "[URL]", s))


def sensitive_name(name: str) -> bool:
    return bool(re.search(r"(?i)password|passwd|token|secret|credential|authorization|api[_-]?key", name))


def parse_url(url_or_job: str, build: str | int | None = None) -> tuple[str, str, int | None]:
    """Return (job_path, job_url, build_number)."""
    s = url_or_job.strip()
    if s.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(s)
        origin = urllib.parse.urlsplit(JENKINS)
        if (parsed.scheme, parsed.netloc) != (origin.scheme, origin.netloc):
            raise JenkinsError("target is outside the configured Jenkins origin")
        path = parsed.path
        parts = [p for p in path.split("/") if p]
        segs, num, i = [], None, 0
        while i < len(parts):
            if parts[i] == "job" and i + 1 < len(parts):
                # Multibranch names keep their encoded slash: feature%2Fx is one job, not two.
                segs.append(urllib.parse.unquote(parts[i + 1]).replace("/", "%2F"))
                i += 2
            elif parts[i].isdigit() and num is None:
                num = int(parts[i])
                i += 1
            else:
                i += 1
        job = "/".join(segs)
    else:
        job, num = s.strip("/"), None
        m = re.match(r"^(.*)/(\d+)$", job)
        if m:
            job, num = m.group(1), int(m.group(2))
    if build not in (None, ""):
        num = int(build)
    if not job or any(urllib.parse.unquote(part) in ("", ".", "..") for part in job.split("/")):
        raise JenkinsError("cannot resolve job from target")
    job_url = JENKINS + "".join(f"/job/{urllib.parse.quote(p, safe='%')}" for p in job.split("/")) + "/"
    return job, job_url, num


_TS = re.compile(r"^\[\d{4}-\d\d-\d\dT[\d:.]+Z\]\s*")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_FRAME = re.compile(r"^\s*(at |\.\.\. \d+ more|Caused by: .*\bInterruptedException\b$)")
_NOISE = re.compile(
    r"\[withMaven\]|did not yet start|^\s*>\s*git |Terminated\s+sleep|WS-CLEANUP|"
    r"^\s*\[Pipeline\]|Retrying after|^\s*$"
)
_CAUSAL = re.compile(
    r"(ERROR[:\]]|\[ERROR\]|FATAL|fatal:|\bFAILED\b|BUILD FAILED|FAILURE:|"
    r"\b[\w$.]+(?:Exception|Error)\b(?::|$)|Caused by:|startup failed|"
    r"script returned exit code [1-9]|exit code [1-9]\d*|returned status code [1-9]|"
    r"Automatic merge failed|CONFLICT \(|No space left|OutOfMemory|Connection refused|"
    r"Connection reset|timed out|Timeout|Read timed out|Unknown host|Could not resolve|"
    r"HTTP[ /]?(?:4\d\d|5\d\d)\b|\b(?:401|403|404|500|502|503) (?:Unauthorized|Forbidden|Not Found|Internal|Bad Gateway|Service)|"
    r"[Qq]uota|No valid host|Permission denied|RejectedAccessException|"
    r"MissingPropertyException|NoSuchMethodError|Unsupported class file|"
    r"Tests run:.*Failures: [1-9]|Tests run:.*Errors: [1-9]|There (?:are|were) test failures|"
    r"COMPILATION ERROR|cannot find symbol|Could not find artifact|Failed to execute goal|"
    r"Unable to|Cannot |cannot |not found|denied|Aborted by|Interrupted|\b[Ff]ailed\b)"
)


def norm(line: str) -> str:
    s = _TS.sub("", re.sub(r"^\[sample line \d+\] ", "", line)).strip()
    s = re.sub(r"\b[0-9a-f]{12,}\b", "<sha>", s)
    s = re.sub(r"\d+", "<n>", s)
    return s


def causal_lines(text: str, limit: int = MAX_CAUSAL, offset: int = 0) -> list[tuple[int, str]]:
    out, seen = [], set()
    for i, raw in enumerate(text.splitlines(), 1):
        if _FRAME.search(re.sub(r"^\[sample line \d+\] ", "", raw)) or _NOISE.search(re.sub(r"^\[sample line \d+\] ", "", raw)) or not _CAUSAL.search(raw):
            continue
        sample = re.match(r"^\[sample line (\d+)\] (.*)$", raw)
        if sample:
            raw = sample.group(2)
        key = norm(raw)
        if key in seen:
            continue
        seen.add(key)
        out.append((int(sample.group(1)) if sample else i + offset, redact(_TS.sub("", raw).rstrip())[:300]))
        if len(out) >= limit:
            break
    return out


_RUNNING_ON = re.compile(r"Running on (\S+)")
_REV = re.compile(r"Checking out Revision ([0-9a-f]{7,40}) \(([^)]+)\)")
_LIB = re.compile(r"Loading library ([\w.-]+@[\w./-]+)")
_FOUND = re.compile(r"Found match: (\S+) revision ([0-9a-f]{7,40})")


def scm_facts(text: str) -> dict[str, list[str]]:
    agents, revs, libs = [], [], []
    for line in text.splitlines():
        if m := _RUNNING_ON.search(line):
            agents.append(m.group(1))
        if m := _REV.search(line):
            revs.append(f"{m.group(2)}@{m.group(1)[:12]}")
        if m := _LIB.search(line):
            libs.append(m.group(1))
        if (m := _FOUND.search(line)) and libs:
            libs[-1] = f"{libs[-1]}={m.group(2)[:12]}"
    dedup = lambda xs: list(dict.fromkeys(xs))  # noqa: E731
    return {"agents": dedup(agents), "revisions": dedup(revs), "libraries": dedup(libs)}


def fmt_dur(ms: int | float | None) -> str:
    if not ms:
        return "?"
    s = int(ms / 1000)
    return f"{s // 3600}h{s % 3600 // 60:02d}m" if s >= 3600 else f"{s // 60}m{s % 60:02d}s"


def cap(s: str) -> str:
    return s if len(s) <= MAX_OUT else s[:MAX_OUT] + f"\n… truncated ({len(s)} chars)"


# ---------------------------------------------------------------- collectors

def _console(target: str, stage: str | None = None, tail: int | None = None,
             head: int | None = None, grep: str | None = None) -> str:
    # Fetch an unfiltered bounded sample; apply the existing regex semantics locally.
    args = ["--head", str(min(head, 1000))] if head else ["--tail", str(min(tail or 200, 1000))]
    if stage:
        args += ["--stage", stage]
    pattern = re.compile(grep, re.IGNORECASE) if grep else None
    try:
        pages, cursor, rows = 0, None, []
        while pages < 10:
            env = _jx_envelope("log", target, *args, "--limit", "1000", *( ["--cursor", cursor] if cursor else []))
            rows.extend(env.get("data", {}).get("items") or [])
            pages += 1
            cursor = (env.get("limits") or {}).get("nextCursor")
            if not cursor:
                break
        rows.sort(key=lambda row: row.get("sampleLine", 0))
        lines = [f"[sample line {r['sampleLine']}] {r['text']}" for r in rows
                 if isinstance(r.get("sampleLine"), int) and isinstance(r.get("text"), str)
                 and (pattern is None or pattern.search(r["text"]))]
        limits = env.get("limits") or {}
        omitted = limits.get("omittedItems", 0) or limits.get("omittedBytes", 0)
        coverage = "page limit reached; captured sample incomplete" if cursor else ("captured sample has omitted items or bytes" if omitted else "captured sample pages complete")
        return "\n".join([f"[log coverage: {coverage}; sample is bounded]", *lines])
    except JxError as e:
        if e.code != "invalid_read_target":
            raise
    argv = [JKIT, "log", target]
    if stage:
        argv += ["--stage", stage]
    if head:
        argv += ["--head", str(min(head, 1000))]
    else:
        argv += ["--tail", str(min(tail or 200, 1000))]
    text = _ANSI.sub("", _run(argv))
    rows = [line for line in text.splitlines() if pattern is None or pattern.search(line)]
    return "\n".join(["[log coverage: bounded jkit sample]", *rows])


def _parameters(target: str) -> dict[str, Any] | None:
    """Read complete, non-secret parameter values from a bounded context snapshot."""
    try:
        cursor, rows, section = None, [], None
        for _ in range(10):
            env = _jx_envelope("context", target, "--limit", "1000", *(["--cursor", cursor] if cursor else []))
            data = env.get("data") or {}
            section = next((s for s in data.get("sections", []) if s.get("name") == "parameters"), section)
            rows.extend(r for r in data.get("items", []) if r.get("kind") == "parameter")
            cursor = (env.get("limits") or {}).get("nextCursor")
            expected = section.get("count") if section else None
            if section and section.get("state") == "available" and len(rows) == expected:
                result = {r["name"]: r.get("value") for r in rows if "name" in r and "value" in r}
                if len(result) != expected or any(sensitive_name(str(k)) or "redacted" in str(v).lower() for k, v in result.items()):
                    return None
                return result
            if not cursor:
                break
    except (JenkinsError, ValueError, KeyError):
        pass
    return None


def _real_stages(failed: list[dict]) -> list[dict]:
    return [s for s in failed or [] if s.get("name") and not s["name"].startswith("(")]


def _stage_map(job_url: str, num: int) -> dict[str, str]:
    try:
        src, data = _jx_or_jkit("stages", f"{job_url}{num}/", [JKIT, "stages", f"{job_url}{num}/"])
        rows = data.get("items", []) if src == "jx" else data
        return {x["path"]: x["status"] for x in rows if x.get("type") == "STAGE"}
    except (JenkinsError, ValueError, KeyError):
        return {}


def _tests(burl: str) -> dict[str, Any] | None:
    try:
        src, data = _jx_or_jkit("tests", burl, [JKIT, "test", burl, "--failed"], "--failed")
    except (JenkinsError, ValueError):
        return None
    if src == "jx":
        d = dict(data.get("summary") or {})
        cases = [c for c in data.get("items") or [] if c.get("status") not in ("PASSED", "SKIPPED", "FIXED")]
    else:
        d = data if isinstance(data, dict) else {}
        cases = [c for su in d.get("suites") or [] for c in su.get("cases") or []
                 if c.get("status") not in ("PASSED", "SKIPPED", "FIXED")]
    if not d or any(type(d.get(k)) is not int or d[k] < 0 for k in ("passCount", "failCount", "skipCount")):
        return None
    if d["failCount"] != len(cases) or data.get("complete") is False:
        return None
    by_err: dict[str, list[str]] = {}
    for c in cases:
        first = (c.get("errorDetails") or "").strip().splitlines()[:1]
        by_err.setdefault(norm(first[0])[:160] if first else "(no message)", []).append(
            f"{c.get('className', '').rsplit('.', 1)[-1]}.{c.get('name')}")
    top = sorted(by_err.items(), key=lambda kv: -len(kv[1]))[:8]
    return {"fail": d.get("failCount"), "pass": d.get("passCount"), "skip": d.get("skipCount"), "top": top}


def _diagnostic(target: str) -> dict[str, Any]:
    src, data = _jx_or_jkit("diagnose", target, [JKIT, "diagnose", target])
    if src == "jkit":
        return data
    summary = data.get("summary") or {}
    items = data.get("items") or []
    build = next((x for x in items if x.get("kind") == "build"), {})
    return {"result": summary.get("result", build.get("result")),
            "duration": build.get("duration"), "building": summary.get("building", build.get("building")),
            "suspectedMaskedFailure": summary.get("suspectedMaskedFailure"),
            "complete": data.get("complete"), "items": items,
            "failedStages": [{"name": x.get("path") or x.get("name")} for x in items
                             if x.get("kind") == "stage" and x.get("status") in ("FAILURE", "UNSTABLE", "ABORTED")]}


def _configured_job_hints(short_name: str) -> list[str]:
    """Find local ALPHA/BETA job paths explicitly named in checked-in CI config."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", short_name):
        return []
    paths = set()
    for project in ("alpha", "beta"):
        config = os.path.join(WORKSPACE, project + ".properties")
        try:
            with open(config, encoding="utf-8") as source:
                for line in source:
                    match = re.fullmatch(r"jobs\.[\w.-]+\s*=\s*((?:ALPHA|BETA)(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+)", line.strip())
                    if match and match[1].rsplit("/", 1)[-1] == short_name:
                        paths.add(match[1])
        except (OSError, UnicodeError):
            continue
    return sorted(paths)


def _not_found_hint(target: str) -> str:
    """A configured path proves neither existence nor access on Jenkins."""
    try:
        job = parse_url(target)[0]
    except JenkinsError:
        return ""
    paths = _configured_job_hints(job.rsplit("/", 1)[-1])
    if job in paths:
        return " The path is in the local CI config. Check access and whether the requested build still exists."
    if not paths:
        return " No matching ALPHA/BETA job in the local CI config. Jenkins may also deny access."
    label = "Possible job path" if len(paths) == 1 else "Multiple possible job paths"
    return f" {label} in local CI config: {', '.join(paths[:5])}. Jenkins may also deny access."


def collect(url: str, build: int | None = None) -> dict[str, Any]:
    job, job_url, num = parse_url(url, build)
    if num is None:
        latest = _history(job_url, 1)
        if not latest:
            raise JenkinsError(f"{job}: no builds found in requested history")
        num = latest[0]["number"]
    burl = f"{job_url}{num}/"
    with ThreadPoolExecutor(4) as ex:
        fd, fh = ex.submit(_diagnostic, burl), ex.submit(_console, burl, head=400)
        fs, ft = ex.submit(_stage_map, job_url, num), ex.submit(_tests, burl)
        d = fd.result()
        try:
            head = fh.result()
        except JenkinsError:
            head = ""
        stages, tests = fs.result(), ft.result()
    failed = _real_stages(d.get("failedStages"))
    if not failed:
        failed = [{"name": k} for k, v in stages.items() if v in ("FAILURE", "UNSTABLE", "ABORTED")][:1]
    where = f"stage '{failed[0]['name']}' tail 600" if failed else "console tail 1500"
    try:
        body = _console(burl, stage=failed[0]["name"], tail=600) if failed else _console(burl, tail=1500)
    except JenkinsError:
        body = ""
        where += " (unavailable)"
    causes = causal_lines(body)
    if not causes:
        for row in d.get("failedStages") or []:
            causes += [(0, redact(e)[:300]) for e in row.get("errors", []) if not _FRAME.search(e)]
    return {"job": job, "job_url": job_url, "build": num, "url": burl, "diag": d,
            "failed": failed, "head": head, "body": body, "where": where,
            "causes": causes[:MAX_CAUSAL], "stages": stages, "tests": tests, "facts": scm_facts(head + "\n" + body)}


# ---------------------------------------------------------------- tools

@mcp.tool(annotations=RO)
@safe
def diagnose(url: str) -> str:
    """Diagnose a failed Jenkins build from its URL (or JOB/BUILD).

    Returns job, build, result, failing stage(s), first causal error lines
    (max 40, stack frames and noise removed), cause, culprit commits,
    non-empty parameters, agent and SCM revisions. Read-only.
    """
    try:
        c = collect(url)
    except JenkinsError as e:
        return f"ERROR: {e}"
    d = c["diag"]
    out = [f"{c['job']} #{c['build']} {d.get('result')} ({d.get('duration')}) {c['url']}",
           f"cause: {re.sub(r'<[^>]+>', '', d.get('cause') or '?')}"]
    if d.get("building"):
        out.append("build is still running; result is provisional")
    stages = [s["name"] for s in c["failed"]] or [s.get("name") for s in d.get("failedStages") or []]
    out.append(f"failed stage: {', '.join(stages) or '(none reported)'}")
    if d.get("suspectedMaskedFailure"):
        out.append("suspicious SUCCESS: diagnostic lead only; verify context, not proof of failure")
    if "complete" in d:
        out.append(f"diagnostic sample complete: {d['complete']}")
    for item in d.get("items", []):
        if item.get("kind") in ("finding", "gap"):
            loc = f"{item.get('scope', '?')} sample line {item.get('sampleLine', '?')}"
            stage = item.get("stagePath") or item.get("stageId")
            out.append(f"{item['kind']} ({loc}{', stage ' + str(stage) if stage else ''}): {redact(str(item.get('text') or item.get('message') or item))[:500]} — {item.get('evidence') or c['url']}")
    f = c["facts"]
    out.append(f"agent: {', '.join(f['agents']) or '?'}")
    if f["revisions"]:
        out.append(f"scm: {'; '.join(f['revisions'])}")
    if f["libraries"]:
        out.append(f"libs: {'; '.join(f['libraries'])}")
    t = c["tests"]
    if not t or not (t["fail"] or t["pass"]):
        out.append("JUnit: no confirmed execution (empty, missing or incomplete report)")
    elif not t["fail"]:
        out.append(f"JUnit: {t['pass']} passed / {t['skip']} skipped. Verify individual CASE IDs before credit.")
    if t and t["fail"]:
        out.append(f"tests: {t['fail']} failed / {t['pass']} passed / {t['skip']} skipped; top error clusters:")
        out += [f"  {len(v)}x {k} (e.g. {v[0]})" for k, v in t["top"]]
    out.append(next((line for line in c["body"].splitlines() if line.startswith("[log coverage:")), "[log coverage: unavailable or unspecified]"))
    out.append(f"matched lines ({c['where']}, sample-relative line#; leads only):")
    causes = c["causes"]
    if d.get("result") == "SUCCESS" and len(causes) > 5:
        # A green build has no failure to explain; keep a short sample of warnings only.
        out.append(f"  (build succeeded; showing 5 of {len(causes)} warning-like lines)")
        causes = causes[:5]
    out += [f"  {n}: {t}" for n, t in causes] or ["  (none matched; use stage_log)"]
    commits = d.get("commits") or []
    out.append("commits: " + ("; ".join(f"{x.get('hash')} {x.get('author')}: {x.get('message', '')[:80]}"
                                         for x in commits[:10]) or "unknown or none reported"))
    params = {k: ("[REDACTED]" if sensitive_name(str(k)) else v) for k, v in (d.get("parameters") or {}).items() if v not in ("", None)}
    out.append("params: " + (", ".join(f"{k}={redact(str(v))[:80]}" for k, v in params.items()) or "unknown or none reported"))
    return cap("\n".join(out))


@mcp.tool(annotations=RO)
@safe
def stage_log(url: str, stage: str, tail: int = 200, grep: str | None = None) -> str:
    """Tail (max 1000 lines) of one pipeline stage log; optional case-insensitive grep regex. Read-only."""
    try:
        job, job_url, num = parse_url(url)
        if num is None:
            return "ERROR: build number required"
        text = _console(f"{job_url}{num}/", stage=stage, tail=1000 if grep else max(1, min(tail, 1000)),
                        grep=grep)
    except JenkinsError as e:
        return f"ERROR: {e}"
    lines = text.splitlines()
    if grep and lines:
        lines = lines[:1] + lines[1:][-max(1, min(tail, 1000)):]
    body = "\n".join(_TS.sub("", l) for l in lines)
    return cap(f"{job} #{num} stage '{stage}' ({len(lines)} lines)\n" + redact(body))


def _history(job_url: str, limit: int = 60) -> list[dict]:
    src, data = _jx_or_jkit("status", job_url, [JKIT, "history", job_url, "--limit", str(limit)], "--limit", str(limit))
    rows = data.get("items", []) if src == "jx" else data
    return sorted(rows, key=lambda b: -b["number"])


@mcp.tool(annotations=RO)
@safe
def compare_with_last_green(url: str) -> str:
    """Compare a failed build with the newest earlier SUCCESS build of the same job.

    Diff of parameters, SCM revisions/libraries, agent, duration, stage outcomes,
    commits, and the first causal error line absent from the green build. Read-only.
    """
    try:
        job, job_url, num = parse_url(url)
        hist = _history(job_url)
        if num is None:
            num = hist[0]["number"] if hist else None
        if num is None:
            return f"ERROR: {job}: no builds retained"
        greens = sorted((b for b in hist if b["number"] < num and b.get("result") == "SUCCESS" and not b.get("building")),
                        key=lambda b: -b["number"])[:5]
        if not greens:
            kept = f"{min(b['number'] for b in hist)}..{max(b['number'] for b in hist)}" if hist else "none"
            return f"{job} #{num}: no SUCCESS build before it in returned history window ({kept})"
        with ThreadPoolExecutor(7) as ex:
            f_bad = ex.submit(collect, url)
            f_cands = {b["number"]: ex.submit(_diagnostic, f"{job_url}{b['number']}/") for b in greens}
            bad = f_bad.result()
            cands = {}
            for n, f in f_cands.items():
                try:
                    cands[n] = f.result()
                except JenkinsError:
                    pass
            if not cands:
                return f"ERROR: could not read any of green builds {sorted(f_cands)}"
            def params_for(target, diag):
                p = diag.get("parameters")
                if isinstance(p, dict):
                    return None if any(sensitive_name(str(k)) for k in p) else p
                return _parameters(target)
            futures = {n: ex.submit(params_for, f"{job_url}{n}/", d) for n, d in cands.items()}
            fb = ex.submit(params_for, f"{job_url}{num}/", bad["diag"])
            bp0 = fb.result()
            params = {n: f.result() for n, f in futures.items()}
            comparable = {n: p for n, p in params.items() if p is not None}
            def ndiff(gp):
                return sum(gp.get(k, object()) != bp0.get(k, object()) for k in set(gp) | set(bp0))
            g = min(comparable, key=lambda n: (ndiff(comparable[n]), -n)) if bp0 is not None and comparable else max(cands)
            green = next(b for b in greens if b["number"] == g)
            gurl = f"{job_url}{g}/"
            gd = cands[g]
            f_gh = ex.submit(_console, gurl, head=400)
            f_gs = ex.submit(_stage_map, job_url, g)
            try:
                g_head = f_gh.result()
            except JenkinsError:
                g_head = "[log coverage: green head unavailable]"
            gs = f_gs.result()
            bs = bad["stages"]
        g_body = ""
        if bad["failed"]:
            try:
                g_body = _console(gurl, stage=bad["failed"][0]["name"], tail=600)
            except JenkinsError:
                pass
    except JenkinsError as e:
        return f"ERROR: {e}"
    me = next((b for b in hist if b["number"] == num), {})
    reds = [b["number"] for b in hist if g < b["number"] < num and not b.get("building") and b.get("result") in ("FAILURE", "UNSTABLE", "ABORTED")]
    running = [b["number"] for b in hist if g < b["number"] < num and (b.get("building") or b.get("result") is None)]
    newest = greens[0]["number"]
    pick = ("newest green (parameters unavailable)" if bp0 is None or not comparable else "newest comparable green") if g == newest else f"closest comparable green (newest green #{newest})"
    out = [f"{job}: #{num} {bad['diag'].get('result')} vs {pick} #{g} {gurl}",
           next((line for line in g_head.splitlines() if line.startswith("[log coverage:")), "[log coverage: green head unavailable or unspecified]"),
           f"finished non-success between: {len(reds)} {sorted(reds)[-10:]}",
           f"running or unknown between: {len(running)} {sorted(running)[-10:]}",
           f"parameter coverage: {len(comparable)}/{len(cands)} candidate builds; target {'available' if bp0 is not None else 'missing'}",
           (lambda nx: f"next build: #{nx['number']} {'RUNNING' if nx.get('building') else nx.get('result') or 'UNKNOWN'}" if nx else "next build: none yet")(
               min((b for b in hist if b["number"] > num), key=lambda b: b["number"], default=None)),
           f"duration: green {fmt_dur(green.get('duration'))} -> this {fmt_dur(me.get('duration'))}"]
    gf, bf = scm_facts(g_head + "\n" + g_body), bad["facts"]
    for key in ("agents", "revisions", "libraries"):
        a, b = gf[key], bf[key]
        incomplete = key == "libraries" and (any("=" not in x for x in a) or any("=" not in x for x in b))
        if not a or not b or incomplete:
            out.append(f"{key}: unknown; green [{', '.join(a) or 'missing'}] -> this [{', '.join(b) or 'missing'}]{' (library revision missing)' if incomplete else ''}")
        else:
            out.append(f"{key}: same [{', '.join(b)}]" if a == b
                       else f"{key}: green [{', '.join(a)}] -> this [{', '.join(b)}]")
    gp, bp = params.get(g), bp0
    pd = [k for k in sorted(set(gp) | set(bp)) if gp.get(k, object()) != bp.get(k, object())] if gp is not None and bp is not None else []
    out.append("param diffs: unknown (parameters unavailable on one or both builds)" if gp is None or bp is None else (f"param diffs ({len(pd)}):" if pd else "param diffs: none"))
    out += [f"  {k}: {redact(str(gp.get(k, '<missing>')))[:80]!r} -> {redact(str(bp.get(k, '<missing>')))[:80]!r}" for k in pd[:30]]
    sd = [f"{k}: {gs.get(k, '-')}->{bs.get(k, '-')}" for k in dict.fromkeys([*gs, *bs]) if gs.get(k) != bs.get(k)]
    out.append("stage diffs: " + ("; ".join(sd[:20]) or "none"))
    gc = {c.get("hash") for c in gd.get("commits") or []}
    nc = [c for c in bad["diag"].get("commits") or [] if c.get("hash") not in gc]
    out.append("new commits: " + ("; ".join(f"{c.get('hash')} {c.get('author')}: {c.get('message', '')[:80]}"
                                           for c in nc[:10]) or "unknown (changeSets unavailable or no new commits)"))
    green_norm = {norm(l) for l in (g_head + "\n" + g_body).splitlines()}
    first = next(((n, t) for n, t in bad["causes"] if norm(t) not in green_norm), None)
    out.append(f"first differing error: {first[0]}: {first[1]}" if first
               else "first differing error: not established from sampled lines")
    return cap("\n".join(out))


@mcp.tool(annotations=RO)
@safe
def job_info(job: str) -> str:
    """Job summary: parameters with defaults, last 20 build results, success rate, median duration. Read-only."""
    try:
        name, job_url, _ = parse_url(job)
        hist = _history(job_url, 20)
        try:
            params = _json([JKIT, "params", job_url])
        except JenkinsError as e:
            params = f"unavailable: {e}"
    except JenkinsError as e:
        return f"ERROR: {e}"
    out = [f"{name} {job_url}"]
    if hist:
        ok = sum(b.get("result") == "SUCCESS" for b in hist)
        durs = [b["duration"] for b in hist if b.get("duration")]
        last_green = next((b["number"] for b in hist if b.get("result") == "SUCCESS"), None)
        out.append(f"last {len(hist)}: {ok}/{len(hist)} green, median {fmt_dur(statistics.median(durs) if durs else 0)}, "
                   f"last green #{last_green}")
        out.append("builds: " + " ".join(f"{b['number']}:{(b.get('result') or 'RUNNING')[:4]}" for b in hist))
    if isinstance(params, list):
        out.append(f"params ({len(params)}):")
        for p in params[:60]:
            if "Separator" in p.get("type", ""):
                continue
            dv = (p.get("defaultParameterValue") or {}).get("value")
            t = p.get("type", "").replace("ParameterDefinition", "")
            out.append(f"  {p.get('name')} [{t}] = {redact(str(dv))[:80]!r}")
    else:
        out.append(f"params: {params}")
    return cap("\n".join(out))


if __name__ == "__main__":
    mcp.run()
