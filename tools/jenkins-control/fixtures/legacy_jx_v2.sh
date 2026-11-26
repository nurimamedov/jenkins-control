#!/usr/bin/env bash
# Enforced Jenkins command surface for ALPHA/BETA CI work.
#
# Usage:
#   ci/tools/jx auth-check
#   ci/tools/jx alpha-lib-test <branch>
#   ci/tools/jx beta-lib-test <branch>
#   ci/tools/jx verify-ci-change <branch>
#   ci/tools/jx --tool-root PATH --tool-sha SHA plan-bootstrap-sha-parameter JOB PARAMETER SOURCE_SHA PLAN
#   ci/tools/jx --tool-root PATH --tool-sha SHA plan-pipeline-scm-adoption JOB SAVED_XML PLAN
#   ci/tools/jx --tool-root PATH --tool-sha SHA inventory-jobs ALPHA --max-depth 8 --max-items 500 --out DIR
#   ci/tools/jx --tool-root PATH --tool-sha SHA plan-job-xml --catalog FILE --inventory FILE --candidate-dir DIR --out FILE
#   ci/tools/jx --tool-root PATH --tool-sha SHA verify-job-plan PLAN --inventory CURRENT_INVENTORY
#   ci/tools/jx --tool-root PATH --tool-sha SHA plan-timer-trigger-removal JOB EXPECTED_SPEC SAVED_XML PLAN
#   ci/tools/jx --tool-root PATH --tool-sha SHA apply-timer-trigger-removal JOB PLAN PLAN_SHA256
#   ci/tools/jx --tool-root PATH --tool-sha SHA restore-timer-trigger-removal JOB PLAN PLAN_SHA256 SAVED_XML
#   ci/tools/jx diagnose JENKINS_URL_OR_JOB [build]
#   ci/tools/jx copy-job SOURCE_JOB NEW_JOB --confirm CREATE

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
SECRETS_FILE="${WORKSPACE_ROOT}/ci/.secrets/ci-connections.env"

if [[ -f "${SECRETS_FILE}" ]]; then
  set -a
  # shellcheck source=/dev/null
  . "${SECRETS_FILE}"
  set +a
fi

JENKINS_URL="${JENKINS_URL:-https://jenkins.example.com}"
JENKINS_URL="${JENKINS_URL%/}"
JENKINS_USER_ID="${JENKINS_USER_ID:-${JENKINS_USER:-${JENKINS_USERNAME:-}}}"
JENKINS_API_TOKEN="${JENKINS_API_TOKEN:-${JENKINS_TOKEN:-}}"
JX_ENGINE="${JX_ENGINE:-jkit}" # jkit | cli
JX_CACHE_DIR="${JX_CACHE_DIR:-${HOME}/.cache/alpha-beta-jenkins}"
JENKINS_CLI_JAR="${JENKINS_CLI_JAR:-${JX_CACHE_DIR}/jenkins-cli.jar}"
JENKINS_CLI_FLAGS="${JENKINS_CLI_FLAGS:--http}"
ALPHA_LIB_TEST_JOB="${ALPHA_LIB_TEST_JOB:-ALPHA/ci-ops/lib_test}"
BETA_LIB_TEST_JOB="${BETA_LIB_TEST_JOB:-BETA/staging/ci-ops/lib_test}"

usage() {
  cat <<'USAGE'
Usage:
  ci/tools/jx auth-check
  ci/tools/jx build JOB_OR_URL [PARAM=VALUE...]
  ci/tools/jx abort JOB_OR_URL [build] [--wait]
  ci/tools/jx alpha-lib-test BRANCH
  ci/tools/jx beta-lib-test BRANCH
  ci/tools/jx verify-ci-change [branch]
  ci/tools/jx --tool-root PATH --tool-sha SHA plan-bootstrap-sha-parameter JOB PARAMETER SOURCE_SHA PLAN
  ci/tools/jx --tool-root PATH --tool-sha SHA apply-bootstrap-sha-parameter JOB PLAN PLAN_SHA256
  ci/tools/jx --tool-root PATH --tool-sha SHA restore-bootstrap-sha-parameter JOB PLAN PLAN_SHA256 SAVED_XML
  ci/tools/jx --tool-root PATH --tool-sha SHA plan-parameter-default JOB PARAMETER SAVED_XML PLAN
  ci/tools/jx --tool-root PATH --tool-sha SHA apply-parameter-default JOB PLAN PLAN_SHA256
  ci/tools/jx --tool-root PATH --tool-sha SHA restore-parameter-default JOB PLAN PLAN_SHA256 SAVED_XML
  ci/tools/jx --tool-root PATH --tool-sha SHA plan-pipeline-scm-adoption JOB SAVED_XML PLAN
  ci/tools/jx --tool-root PATH --tool-sha SHA apply-pipeline-scm-adoption JOB PLAN PLAN_SHA256
  ci/tools/jx --tool-root PATH --tool-sha SHA restore-pipeline-scm-adoption JOB PLAN PLAN_SHA256 SAVED_XML
  ci/tools/jx --tool-root PATH --tool-sha SHA inventory-jobs ROOT --max-depth N --max-items N --out DIR
  ci/tools/jx --tool-root PATH --tool-sha SHA seal-control-evidence --root DIR --owner OWNER --min-retention-days N --out FILE
  ci/tools/jx --tool-root PATH --tool-sha SHA plan-job-xml --catalog FILE --inventory FILE --candidate-dir DIR --out FILE
  ci/tools/jx --tool-root PATH --tool-sha SHA verify-job-plan PLAN --inventory CURRENT_INVENTORY
  ci/tools/jx --tool-root PATH --tool-sha SHA plan-timer-trigger-removal JOB EXPECTED_SPEC SAVED_XML PLAN
  ci/tools/jx --tool-root PATH --tool-sha SHA apply-timer-trigger-removal JOB PLAN PLAN_SHA256
  ci/tools/jx --tool-root PATH --tool-sha SHA restore-timer-trigger-removal JOB PLAN PLAN_SHA256 SAVED_XML
  ci/tools/jx log JOB_OR_URL [build] [JKIT_LOG_FLAGS...]
  ci/tools/jx diagnose JOB_OR_URL [build] [JKIT_DIAGNOSE_FLAGS...]
  ci/tools/jx open JOB_OR_URL [build]
  ci/tools/jx get-job JOB
  ci/tools/jx copy-job SOURCE_JOB NEW_JOB --confirm CREATE

Examples:
  ci/tools/jx auth-check
  ci/tools/jx log ALPHA/ci-ops/lib_test lastBuild
  ci/tools/jx diagnose https://jenkins.example.com/job/ALPHA/job/Compile_ALPHA_Develop_Multibranch/1510/
  ci/tools/jx log ALPHA/Compile_ALPHA_Develop_Multibranch 1510 --stage "Build_1.12.1"
  JX_ENGINE=cli ci/tools/jx auth-check

Environment:
  JENKINS_URL          default: https://jenkins.example.com
  JENKINS_USER_ID     Jenkins user, or JENKINS_USER/JENKINS_USERNAME
  JENKINS_API_TOKEN   Jenkins API token, or JENKINS_TOKEN
  JX_ENGINE           jkit (default) or cli
  JENKINS_CLI_FLAGS   default: -http
  ALPHA_LIB_TEST_JOB    default: ALPHA/ci-ops/lib_test
  BETA_LIB_TEST_JOB    default: BETA/staging/ci-ops/lib_test
  --tool-root PATH    explicit clean ALPHA tooling checkout
  --tool-sha SHA      exact commit loaded from --tool-root

Credentials may be exported by the shell or loaded from ci/.secrets/ci-connections.env.
Replace uppercase placeholders with real values. Do not type <failed-build-url>
literally in zsh; angle brackets are parsed by the shell before jx can run.
USAGE
}

die() {
  printf 'jx: %s\n' "$*" >&2
  exit 1
}

have() {
  command -v "$1" >/dev/null 2>&1
}

require_auth_env() {
  [[ -n "${JENKINS_USER_ID}" ]] || die "set JENKINS_USER_ID or JENKINS_USER"
  [[ -n "${JENKINS_API_TOKEN}" ]] || die "set JENKINS_API_TOKEN or JENKINS_TOKEN"
}

ensure_cli_jar() {
  require_auth_env
  have java || die "java is required for Jenkins CLI fallback"
  mkdir -p "${JX_CACHE_DIR}"
  if [[ ! -s "${JENKINS_CLI_JAR}" ]]; then
    have curl || die "curl is required to download jenkins-cli.jar"
    curl -fsSL "${JENKINS_URL}/jnlpJars/jenkins-cli.jar" -o "${JENKINS_CLI_JAR}"
  fi
}

cli() {
  ensure_cli_jar
  # shellcheck disable=SC2206
  local flags=( ${JENKINS_CLI_FLAGS} )
  local auth_file=""
  local rc=0

  if [[ " ${flags[*]} " == *" -http "* ]]; then
    auth_file="$(mktemp)"
    chmod 600 "${auth_file}"
    printf '%s:%s' "${JENKINS_USER_ID}" "${JENKINS_API_TOKEN}" > "${auth_file}"
    if java -jar "${JENKINS_CLI_JAR}" -s "${JENKINS_URL}" "${flags[@]}" -auth "@${auth_file}" "$@"; then
      rc=0
    else
      rc=$?
    fi
    rm -f "${auth_file}"
    return "${rc}"
  fi

  JENKINS_USER_ID="${JENKINS_USER_ID}" \
  JENKINS_API_TOKEN="${JENKINS_API_TOKEN}" \
    java -jar "${JENKINS_CLI_JAR}" -s "${JENKINS_URL}" "${flags[@]}" "$@"
}

jkit() {
  have jkit || die "jkit not found; install it or use JX_ENGINE=cli"
  command jkit "$@"
}

jkit_with_optional_build() {
  local cmd="$1"
  local target="$2"
  local build="${3:-}"
  shift 3 || true
  if [[ -n "${build}" && "${build}" != "lastBuild" ]]; then
    jkit "${cmd}" "${target}" "${build}" "$@"
  else
    jkit "${cmd}" "${target}" "$@"
  fi
}

job_url() {
  local job="$1"
  local build="${2:-}"
  python3 - "$JENKINS_URL" "$job" "$build" <<'PY'
import sys
from urllib.parse import quote
base, job, build = sys.argv[1], sys.argv[2], sys.argv[3]
path = ''.join('/job/' + quote(part, safe='') for part in job.strip('/').split('/') if part)
if build:
    print(base.rstrip('/') + path + '/' + quote(build, safe=''))
else:
    print(base.rstrip('/') + path)
PY
}

parse_target() {
  local target="$1"
  local build="${2:-}"
  python3 - "$JENKINS_URL" "$target" "$build" <<'PY'
import sys
from urllib.parse import urlparse, unquote, quote
default_base, target, explicit_build = sys.argv[1], sys.argv[2], sys.argv[3]

def from_job(job, build):
    parts = [p for p in job.strip('/').split('/') if p]
    path = ''.join('/job/' + quote(p, safe='') for p in parts)
    build_id = build or ''
    build_url = default_base.rstrip('/') + path + (('/' + quote(build_id, safe='')) if build_id else '')
    print(default_base.rstrip('/'))
    print('/'.join(parts))
    print(build_id)
    print(build_url.rstrip('/'))

if not target.startswith(('http://', 'https://')):
    from_job(target, explicit_build)
    raise SystemExit

u = urlparse(target)
base = f'{u.scheme}://{u.netloc}'
parts = [unquote(p) for p in u.path.strip('/').split('/') if p]
jobs = []
build = explicit_build or ''
i = 0
while i < len(parts):
    if parts[i] == 'job' and i + 1 < len(parts):
        jobs.append(parts[i + 1])
        i += 2
        continue
    if parts[i].isdigit() and not build:
        build = parts[i]
        break
    i += 1
path = ''.join('/job/' + quote(p, safe='') for p in jobs)
build_url = base + path + (('/' + quote(build, safe='')) if build else '')
print(base)
print('/'.join(jobs))
print(build)
print(build_url.rstrip('/'))
PY
}

PARSED_BASE=""
PARSED_JOB=""
PARSED_BUILD=""
PARSED_URL=""

parse_target_fields() {
  local target="$1"
  local build="${2:-}"
  local tmp
  tmp="$(mktemp)"
  if ! parse_target "${target}" "${build}" > "${tmp}"; then
    rm -f "${tmp}"
    return 1
  fi
  PARSED_BASE="$(sed -n '1p' "${tmp}")"
  PARSED_JOB="$(sed -n '2p' "${tmp}")"
  PARSED_BUILD="$(sed -n '3p' "${tmp}")"
  PARSED_URL="$(sed -n '4p' "${tmp}")"
  rm -f "${tmp}"
}

run_build_cli() {
  local job="$1"
  shift
  local args=(build "$job" -s -v)
  local param
  for param in "$@"; do
    [[ "${param}" == *=* ]] || die "parameter must be NAME=VALUE: ${param}"
    args+=(-p "${param}")
  done
  cli "${args[@]}"
}

run_build_jkit() {
  local job="$1"
  shift
  local args=(run "$job" --wait --log)
  local param
  for param in "$@"; do
    [[ "${param}" == *=* ]] || die "parameter must be NAME=VALUE: ${param}"
    args+=(--param "${param}")
  done
  jkit "${args[@]}"
}

run_build() {
  local target="$1"
  shift
  parse_target_fields "${target}"
  local job="${PARSED_JOB}"
  [[ -n "${job}" ]] || die "cannot resolve Jenkins job from: ${target}"
  if [[ "${JX_ENGINE}" == "jkit" ]]; then
    run_build_jkit "${job}" "$@"
  else
    run_build_cli "${job}" "$@"
  fi
}

run_log() {
  local target="$1"
  shift
  local build=""
  if [[ $# -gt 0 && "${1}" != --* ]]; then
    build="$1"
    shift
  fi
  if [[ "${JX_ENGINE}" == "jkit" ]]; then
    local follow_flag="-f"
    local arg
    for arg in "$@"; do
      case "${arg}" in
        --tail|--tail=*|--head|--head=*)
          follow_flag=""
          ;;
      esac
    done
    if [[ -n "${follow_flag}" ]]; then
      jkit_with_optional_build log "${target}" "${build}" "${follow_flag}" "$@"
    else
      jkit_with_optional_build log "${target}" "${build}" "$@"
    fi
    return
  fi

  [[ $# -eq 0 ]] || die "extra log flags require JX_ENGINE=jkit: $*"
  parse_target_fields "${target}" "${build}"
  local job="${PARSED_JOB}"
  local build_id="${PARSED_BUILD:-lastBuild}"
  [[ -n "${job}" ]] || die "cannot resolve Jenkins job from: ${target}"
  cli console "${job}" "${build_id}" -f
}

console_text_url() {
  local target="$1"
  local build="${2:-}"
  parse_target_fields "${target}" "${build}"
  local build_url="${PARSED_URL}"
  if [[ -z "${PARSED_BUILD}" ]]; then
    build_url="${build_url}/lastBuild"
  fi
  printf '%s/consoleText\n' "${build_url%/}"
}

run_diagnose() {
  local target="$1"
  shift
  local build=""
  if [[ $# -gt 0 && "${1}" != --* ]]; then
    build="$1"
    shift
  fi
  if [[ "${JX_ENGINE}" == "jkit" ]]; then
    jkit_with_optional_build diagnose "${target}" "${build}" "$@"
    return
  fi

  [[ $# -eq 0 ]] || die "extra diagnose flags require JX_ENGINE=jkit: $*"
  require_auth_env
  have curl || die "curl is required for diagnose"
  have python3 || die "python3 is required for diagnose"
  local url
  url="$(console_text_url "${target}" "${build}")"
  local tmp
  tmp="$(mktemp)"
  trap 'rm -f "$tmp"' RETURN
  curl -fsSL -u "${JENKINS_USER_ID}:${JENKINS_API_TOKEN}" "${url}" -o "${tmp}"
  python3 - "$tmp" "$url" <<'PY'
import re, sys
path, url = sys.argv[1], sys.argv[2]
lines = open(path, errors='replace').read().splitlines()
patterns = re.compile(
    r'(ERROR:|FAILURE:|Exception|BUILD FAILED|Finished: FAILURE|'
    r'script returned exit code|Unsupported class file|No such file|'
    r'Cannot find|RejectedAccessException|OutOfMemoryError|Timeout)',
    re.I,
)
hits = [(i + 1, line) for i, line in enumerate(lines) if patterns.search(line)]
print(f'Console: {url}')
print('')
if hits:
    print('Likely failure lines:')
    for n, line in hits[-30:]:
        print(f'{n}: {line[:500]}')
else:
    print('No obvious failure marker found.')
print('')
print('Tail:')
for line in lines[-100:]:
    print(line)
PY
}

run_open() {
  local target="$1"
  local build="${2:-}"
  local url
  if [[ "${target}" == http://* || "${target}" == https://* ]]; then
    url="${target}"
  else
    url="$(job_url "${target}" "${build}")"
  fi
  if have open; then
    open "${url}"
  else
    printf '%s\n' "${url}"
  fi
}

current_branch() {
  git rev-parse --abbrev-ref HEAD 2>/dev/null || true
}

require_versioned_tool() {
  [[ -n "${JX_TOOL_ROOT}" ]] || die "--tool-root is required"
  [[ -n "${JX_TOOL_SHA}" ]] || die "--tool-sha is required"
  [[ -f "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" ]] || \
    die "versioned Jenkins authorizer not found under --tool-root"
}

authorized_ci_build() {
  local branch="$1"
  local expected_job="${2:-}"
  require_versioned_tool
  local top
  top="$(git rev-parse --show-toplevel 2>/dev/null || true)"
  [[ -n "${top}" ]] || die "verify-ci-change must run inside alpha_ci or beta_ci"
  git diff --check

  local authorization
  authorization="$(mktemp)"
  local params_file
  params_file="$(mktemp)"
  trap "rm -f -- '${authorization}' '${params_file}'; trap - RETURN" RETURN
  python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" authorize-exact-build \
    --candidate-root "${top}" \
    --branch "${branch}" \
    --tool-root "${JX_TOOL_ROOT}" \
    --tool-sha "${JX_TOOL_SHA}" \
    --out "${authorization}"

  local job
  job="$(python3 - "${authorization}" "${params_file}" <<'PY'
import json, sys
authorization_path, params_path = sys.argv[1:]
data = json.load(open(authorization_path, encoding='utf-8'))
with open(params_path, 'w', encoding='utf-8') as stream:
    for name, value in data['parameters'].items():
        stream.write(f'{name}={value}\n')
print(
    f"jx: authorized {data['commit']} with tool {data['toolSha']} "
    f"({data['entrypointSha256']})",
    file=sys.stderr,
)
print(data['job'])
PY
)"
  if [[ -n "${expected_job}" && "${job}" != "${expected_job}" ]]; then
    die "current checkout authorizes ${job}, not ${expected_job}"
  fi
  local params=()
  local param
  while IFS= read -r param; do
    [[ -n "${param}" ]] && params+=("${param}")
  done < "${params_file}"
  run_build "${job}" "${params[@]}"
}

verify_ci_change() {
  local branch="${1:-$(current_branch)}"
  [[ -n "${branch}" ]] || die "branch required when not inside a git checkout"
  authorized_ci_build "${branch}"
}

JX_TOOL_ROOT=""
JX_TOOL_SHA=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tool-root)
      [[ $# -ge 2 ]] || die "--tool-root requires PATH"
      JX_TOOL_ROOT="$2"
      shift 2
      ;;
    --tool-sha)
      [[ $# -ge 2 ]] || die "--tool-sha requires SHA"
      JX_TOOL_SHA="$2"
      shift 2
      ;;
    *)
      break
      ;;
  esac
done

cmd="${1:-}"
shift || true

case "${cmd}" in
  auth-check)
    if [[ "${JX_ENGINE}" == "jkit" ]]; then
      jkit auth status
    else
      cli who-am-i
    fi
    ;;
  build)
    [[ $# -ge 1 ]] || die "build requires <job-or-url> [PARAM=VALUE...]"
    run_build "$@"
    ;;
  abort)
    [[ $# -ge 1 ]] || die "abort requires <job-or-url> [build] [--wait]"
    target="$1"
    shift
    build=""
    if [[ $# -gt 0 && "$1" != --* ]]; then
      build="$1"
      shift
    fi
    parse_target_fields "${target}" "${build}"
    [[ -n "${PARSED_JOB}" ]] || die "could not resolve Jenkins job from ${target}"
    if [[ "${JX_ENGINE}" == "jkit" ]]; then
      jkit_with_optional_build abort "${PARSED_JOB}" "${PARSED_BUILD}" "$@"
    else
      [[ -n "${PARSED_BUILD}" ]] || die "CLI abort requires an explicit build number"
      cli stop-build "${PARSED_JOB}" "${PARSED_BUILD}"
    fi
    ;;
  alpha-lib-test)
    [[ $# -eq 1 ]] || die "alpha-lib-test requires <branch>"
    authorized_ci_build "$1" "${ALPHA_LIB_TEST_JOB}"
    ;;
  beta-lib-test)
    [[ $# -eq 1 ]] || die "beta-lib-test requires <branch>"
    authorized_ci_build "$1" "${BETA_LIB_TEST_JOB}"
    ;;
  verify-ci-change)
    verify_ci_change "${1:-}"
    ;;
  log)
    [[ $# -ge 1 ]] || die "log requires <job-or-url> [build]"
    run_log "$@"
    ;;
  diagnose)
    [[ $# -ge 1 ]] || die "diagnose requires <job-or-url> [build]"
    run_diagnose "$@"
    ;;
  open)
    [[ $# -ge 1 ]] || die "open requires <job-or-url> [build]"
    run_open "$@"
    ;;
  get-job)
    [[ $# -eq 1 ]] || die "get-job requires <job>"
    cli get-job "$1"
    ;;
  copy-job)
    # Create NEW_JOB with the exact definition of SOURCE_JOB. Never overwrites: an existing
    # NEW_JOB is refused. A definition with triggers is refused so a copy cannot start
    # building on its own. The result is read back and compared with the source.
    [[ $# -eq 4 && "$3" == "--confirm" && "$4" == "CREATE" ]] \
      || die "copy-job requires SOURCE_JOB NEW_JOB --confirm CREATE"
    copy_src="${1#/}"; copy_src="${copy_src%/}"
    copy_dst="${2#/}"; copy_dst="${copy_dst%/}"
    for copy_name in "${copy_src}" "${copy_dst}"; do
      [[ "${copy_name}" =~ ^(ALPHA|BETA)(/[A-Za-z0-9._-]+)+$ ]] \
        || die "copy-job: job path must be ALPHA/... or BETA/... with plain segments: ${copy_name}"
      [[ "/${copy_name}/" != *"/./"* && "/${copy_name}/" != *"/../"* ]] \
        || die "copy-job: job path must be ALPHA/... or BETA/... with plain segments: ${copy_name}"
    done
    [[ "${copy_src}" != "${copy_dst}" ]] || die "copy-job: SOURCE_JOB and NEW_JOB are the same"
    [[ "${copy_src%/*}" == "${copy_dst%/*}" ]] \
      || die "copy-job: NEW_JOB must be in the same folder as SOURCE_JOB (${copy_src%/*})"
    copy_dir="$(mktemp -d)"
    trap 'rm -rf -- "${copy_dir}"' EXIT
    cli get-job "${copy_src}" > "${copy_dir}/source.xml" \
      || die "copy-job: cannot read ${copy_src}"
    [[ -s "${copy_dir}/source.xml" ]] || die "copy-job: empty definition for ${copy_src}"
    if grep -Eq '<(hudson\.triggers\.[A-Za-z]+|[A-Za-z.]*ParameterizedTimerTrigger|spec)>' "${copy_dir}/source.xml"; then
      die "copy-job: ${copy_src} has triggers; refusing to copy a self-starting job"
    fi
    if cli get-job "${copy_dst}" > "${copy_dir}/existing.xml" 2>/dev/null; then
      die "copy-job: ${copy_dst} already exists; refusing to overwrite"
    fi
    cli create-job "${copy_dst}" < "${copy_dir}/source.xml"
    cli get-job "${copy_dst}" > "${copy_dir}/readback.xml" \
      || die "copy-job: ${copy_dst} was submitted but cannot be read back"
    # Jenkins re-serializes on save (quotes, <a></a> vs <a/>), so compare canonical XML.
    if python3 -I - "${copy_dir}/source.xml" "${copy_dir}/readback.xml" <<'COPY_JOB_PY'
import re, sys
import xml.etree.ElementTree as ET

def canonical(path):
    text = open(path, encoding="utf-8").read()
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text, count=1)
    return ET.canonicalize(text, strip_text=True)

sys.exit(0 if canonical(sys.argv[1]) == canonical(sys.argv[2]) else 1)
COPY_JOB_PY
    then
      printf 'jx: created %s from %s; definition matches the source\n' "${copy_dst}" "${copy_src}"
    else
      printf 'jx: created %s from %s; readback differs from the source:\n' "${copy_dst}" "${copy_src}" >&2
      diff "${copy_dir}/source.xml" "${copy_dir}/readback.xml" >&2 || true
      exit 2
    fi
    ;;
  inventory-jobs)
    require_versioned_tool
    require_auth_env
    JENKINS_API_TOKEN="${JENKINS_API_TOKEN}" \
      python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" inventory-jobs "$@" \
        --jenkins-url "${JENKINS_URL}" --jenkins-user "${JENKINS_USER_ID}" \
        --jenkins-token-env JENKINS_API_TOKEN --tool-repo products/alpha/alpha_ci \
        --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  seal-control-evidence)
    require_versioned_tool
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" seal-control-evidence "$@" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  plan-job-xml)
    require_versioned_tool
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" plan-job-xml "$@" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  verify-job-plan)
    require_versioned_tool
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" verify-job-plan "$@" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  plan-timer-trigger-removal)
    [[ $# -eq 4 ]] || die "plan-timer-trigger-removal requires JOB EXPECTED_SPEC SAVED_XML PLAN"
    require_versioned_tool
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" plan-timer-trigger-removal \
      --job "$1" --expected-spec "$2" --current-xml "$3" --out "$4" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  apply-timer-trigger-removal)
    [[ $# -eq 3 ]] || die "apply-timer-trigger-removal requires JOB PLAN PLAN_SHA256"
    require_versioned_tool
    timer_apply_dir="$(mktemp -d)"
    timer_current_xml="${timer_apply_dir}/current.xml"
    timer_candidate_xml="${timer_apply_dir}/candidate.xml"
    timer_readback_xml="${timer_apply_dir}/readback.xml"
    trap 'rm -rf -- "${timer_apply_dir}"' EXIT
    cli get-job "$1" > "${timer_current_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" apply-timer-trigger-removal \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${timer_current_xml}" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}" \
      --candidate-xml "${timer_candidate_xml}" --confirm APPLY
    cli update-job "$1" < "${timer_candidate_xml}"
    cli get-job "$1" > "${timer_readback_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" verify-timer-trigger-removal \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${timer_readback_xml}" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  restore-timer-trigger-removal)
    [[ $# -eq 4 ]] || die "restore-timer-trigger-removal requires JOB PLAN PLAN_SHA256 SAVED_XML"
    require_versioned_tool
    timer_restore_dir="$(mktemp -d)"
    timer_current_xml="${timer_restore_dir}/current.xml"
    timer_restore_xml="${timer_restore_dir}/restore.xml"
    timer_readback_xml="${timer_restore_dir}/readback.xml"
    trap 'rm -rf -- "${timer_restore_dir}"' EXIT
    cli get-job "$1" > "${timer_current_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" restore-timer-trigger-removal \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${timer_current_xml}" \
      --saved-xml "$4" --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}" \
      --restore-xml "${timer_restore_xml}" --confirm RESTORE
    cli update-job "$1" < "${timer_restore_xml}"
    cli get-job "$1" > "${timer_readback_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" verify-timer-trigger-restore \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${timer_readback_xml}" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  plan-bootstrap-sha-parameter)
    [[ $# -eq 4 ]] || die "plan-bootstrap-sha-parameter requires JOB PARAMETER SOURCE_SHA PLAN"
    require_versioned_tool
    current_xml="$(mktemp)"
    trap 'rm -f "${current_xml}"' EXIT
    cli get-job "$1" > "${current_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" plan-bootstrap-sha-parameter \
      --current-xml "${current_xml}" --job "$1" --parameter "$2" \
      --pipeline-source-sha "$3" --tool-root "${JX_TOOL_ROOT}" \
      --tool-sha "${JX_TOOL_SHA}" --out "$4"
    ;;
  apply-bootstrap-sha-parameter)
    [[ $# -eq 3 ]] || die "apply-bootstrap-sha-parameter requires JOB PLAN PLAN_SHA256"
    require_versioned_tool
    current_xml="$(mktemp)"
    candidate_xml="$(mktemp)"
    readback_xml="$(mktemp)"
    trap 'rm -f "${current_xml}" "${candidate_xml}" "${readback_xml}"' EXIT
    cli get-job "$1" > "${current_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" apply-bootstrap-sha-parameter \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${current_xml}" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}" \
      --candidate-xml "${candidate_xml}" --confirm APPLY
    cli update-job "$1" < "${candidate_xml}"
    cli get-job "$1" > "${readback_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" verify-bootstrap-sha-parameter \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${readback_xml}" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  restore-bootstrap-sha-parameter)
    [[ $# -eq 4 ]] || die "restore-bootstrap-sha-parameter requires JOB PLAN PLAN_SHA256 SAVED_XML"
    require_versioned_tool
    current_xml="$(mktemp)"
    restore_xml="$(mktemp)"
    readback_xml="$(mktemp)"
    trap 'rm -f "${current_xml}" "${restore_xml}" "${readback_xml}"' EXIT
    cli get-job "$1" > "${current_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" restore-bootstrap-sha-parameter \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${current_xml}" \
      --saved-xml "$4" --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}" \
      --restore-xml "${restore_xml}" --confirm RESTORE
    cli update-job "$1" < "${restore_xml}"
    cli get-job "$1" > "${readback_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" verify-bootstrap-sha-restore \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${readback_xml}" \
      --saved-xml "$4" --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  plan-parameter-default)
    [[ $# -eq 4 ]] || die "plan-parameter-default requires JOB PARAMETER SAVED_XML PLAN"
    require_versioned_tool
    [[ "$3" != "$4" ]] || die "saved XML and plan paths must differ"
    : > "$3"
    chmod 600 "$3"
    cli get-job "$1" > "$3"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" plan-parameter-default \
      --current-xml "$3" --job "$1" --parameter "$2" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}" --out "$4"
    ;;
  apply-parameter-default)
    [[ $# -eq 3 ]] || die "apply-parameter-default requires JOB PLAN PLAN_SHA256"
    require_versioned_tool
    current_xml="$(mktemp)"
    candidate_xml="$(mktemp)"
    readback_xml="$(mktemp)"
    trap 'rm -f "${current_xml}" "${candidate_xml}" "${readback_xml}"' EXIT
    cli get-job "$1" > "${current_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" apply-parameter-default \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${current_xml}" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}" \
      --candidate-xml "${candidate_xml}" --confirm APPLY
    cli update-job "$1" < "${candidate_xml}"
    cli get-job "$1" > "${readback_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" verify-parameter-default \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${readback_xml}" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  restore-parameter-default)
    [[ $# -eq 4 ]] || die "restore-parameter-default requires JOB PLAN PLAN_SHA256 SAVED_XML"
    require_versioned_tool
    current_xml="$(mktemp)"
    restore_xml="$(mktemp)"
    readback_xml="$(mktemp)"
    trap 'rm -f "${current_xml}" "${restore_xml}" "${readback_xml}"' EXIT
    cli get-job "$1" > "${current_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" restore-parameter-default \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${current_xml}" \
      --saved-xml "$4" --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}" \
      --restore-xml "${restore_xml}" --confirm RESTORE
    cli update-job "$1" < "${restore_xml}"
    cli get-job "$1" > "${readback_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" verify-parameter-default-restore \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${readback_xml}" \
      --saved-xml "$4" --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  plan-pipeline-scm-adoption)
    [[ $# -eq 3 ]] || die "plan-pipeline-scm-adoption requires JOB SAVED_XML PLAN"
    require_versioned_tool
    [[ "$2" != "$3" ]] || die "saved XML and plan paths must differ"
    : > "$2"
    chmod 600 "$2"
    cli get-job "$1" > "$2"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" plan-pipeline-scm-adoption \
      --current-xml "$2" --job "$1" --tool-root "${JX_TOOL_ROOT}" \
      --tool-sha "${JX_TOOL_SHA}" --out "$3"
    ;;
  apply-pipeline-scm-adoption)
    [[ $# -eq 3 ]] || die "apply-pipeline-scm-adoption requires JOB PLAN PLAN_SHA256"
    require_versioned_tool
    current_xml="$(mktemp)"
    candidate_xml="$(mktemp)"
    readback_xml="$(mktemp)"
    trap 'rm -f "${current_xml}" "${candidate_xml}" "${readback_xml}"' EXIT
    cli get-job "$1" > "${current_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" apply-pipeline-scm-adoption \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${current_xml}" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}" \
      --candidate-xml "${candidate_xml}" --confirm APPLY
    cli update-job "$1" < "${candidate_xml}"
    cli get-job "$1" > "${readback_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" verify-pipeline-scm-adoption \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${readback_xml}" \
      --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  restore-pipeline-scm-adoption)
    [[ $# -eq 4 ]] || die "restore-pipeline-scm-adoption requires JOB PLAN PLAN_SHA256 SAVED_XML"
    require_versioned_tool
    current_xml="$(mktemp)"
    restore_xml="$(mktemp)"
    readback_xml="$(mktemp)"
    trap 'rm -f "${current_xml}" "${restore_xml}" "${readback_xml}"' EXIT
    cli get-job "$1" > "${current_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" restore-pipeline-scm-adoption \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${current_xml}" \
      --saved-xml "$4" --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}" \
      --restore-xml "${restore_xml}" --confirm RESTORE
    cli update-job "$1" < "${restore_xml}"
    cli get-job "$1" > "${readback_xml}"
    python3 "${JX_TOOL_ROOT}/tools/jenkins-control/job_control.py" verify-pipeline-scm-adoption-restore \
      --plan "$2" --job "$1" --plan-sha256 "$3" --current-xml "${readback_xml}" \
      --saved-xml "$4" --tool-root "${JX_TOOL_ROOT}" --tool-sha "${JX_TOOL_SHA}"
    ;;
  ""|-h|--help|help)
    usage
    ;;
  *)
    usage >&2
    die "unknown command: ${cmd}"
    ;;
esac
