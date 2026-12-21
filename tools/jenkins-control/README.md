# Jenkins control tooling

See [administration](ADMINISTRATION.md) and [read-only MCP](../jenkins-ro/README.md).

## Entrypoints

Use the workspace `ci/tools/jx` wrapper. On the maintained machine, `jx` on
`PATH` resolves to that wrapper. The JayeX binary was removed. The wrapper uses
`jkit 0.10.1-ext.5` as its Go backend.

**Codex and Claude Code:** start with [AGENT_GUIDE.md](AGENT_GUIDE.md) for the
command map, JSON/exit semantics, pagination, detached recovery and write policy.
Root `AGENTS.md` and `CLAUDE.md` point both agents to it. The workspace installs
this guide at `ci/tools/JX_AGENT_GUIDE.md` and its linked docs at `ci/tools/jx-docs/`.

Run inside a compatible `alpha_ci` or `beta_ci` Git checkout:

```sh
jx --help
jx --json capabilities
jx --json doctor
jx --text log --help
```

Global options precede the command. Help uses no machine flags; `--text` selects
the unified bounded log route. `jx help` retains legacy workspace help.
Capabilities and default doctor make no Jenkins calls. Doctor may initialize private
local state. Compatible context is still required, including with `--profile`.
A successful response identifies the selected profile. Source support in
capabilities does not by itself prove installation or Jenkins connectivity.

For development, run `python3 -m jx_control ...` from `tools/jenkins-control`
with the same arguments. To prepare and activate a pinned wrapper, see
[WRAPPER.md](WRAPPER.md).

## Daily workflows

Through the installed wrapper, use these bounded reads:

```sh
jx --text status ALPHA/ci-ops/lib_test --limit 5
jx --text triage ALPHA/ci-ops/lib_test 676 --last-green --baseline-limit 100
jx --json log ALPHA/ci-ops/lib_test 676 --stage Compile --tail 200 --contains ERROR
jx --json tests ALPHA/ci-ops/lib_test 676 --new-failures --baseline 670
jx --text operations --kind gate --state needs_reconciliation
jx --text operations --kind config --state applied
jx --text queue ALPHA/ci-ops/lib_test
jx --json queue ALPHA/ci-ops/lib_test --id 123
jx --text artifacts ALPHA/ci-ops/lib_test 676
jx config plan --help
```

These examples do not establish that the named build or stage exists.
`ci/tools/jx` accepts the same arguments.

Successful output stays JSON by default. Explicit `--text` renders redacted
results, summaries, warnings and omissions without a pager or color. Terminal
control characters are escaped. It conflicts with `--json`, `--jsonl` and
`--yes`; machine automation should select JSON explicitly. Help describes the
selected command or nested config action without querying Jenkins or local
state. Machine-mode help remains a structured usage error.

## Non-interactive mode

`-y` and `--yes` suppress all prompts, color, progress UI, browser, editor,
pager, follow mode, and other TTY interaction. They imply JSON output and an
async request unless `--wait` is explicit. Supported durable operations start a
detached worker when async is requested;
ordinary reads remain immediate. Responses report requested and actual execution
separately. See [detached execution](#detached-execution-and-saved-results).

`--yes` grants no authority and bypasses no policy, approval, delegation,
stale-plan, TLS, redaction, or uncertain-side-effect guard. Side-effect
commands fail with a structured policy error when authority is absent.

## Protocol and profile

Protocol 1.0 supports requested major `1`; unsupported majors fail before
profile selection. ALPHA/BETA auto-detection succeeds only from one strong,
compatible match. `--profile alpha-beta` is the explicit override, but target
signals are still validated. A structured response contains the selected
profile identity, or `null` only when selection has not succeeded.

Source targets CPython 3.6 using the standard library. CPython 3.6 runtime
compatibility is unverified locally; current-Python
grammar, compilation, or tests do not replace an actual CPython 3.6 run.

## Local state

`JX_STATE_DIR` overrides the state directory. Otherwise `XDG_STATE_HOME` is
used, then `~/.local/state/alpha-beta-jx`. State directories, the SQLite journal,
and evidence files use restrictive permissions and reject unsafe path
ownership, modes, or symlinks. SQLite records local operations and redacted
events. Jenkins remains the live source of truth.

## Observation commands

Observation supports `status`, `stages`, `tests`, `diff`, `log`, `queue`, and `artifacts`.
The diagnostic adapters add `diagnose` and the cross-build stage matrix `history`.
It accepts jkit 0.6.0-ext.2, 0.6.0-ext.3, 0.6.0-ext.4, 0.10.1-ext.1, 0.10.1-ext.2, 0.10.1-ext.3, 0.10.1-ext.4 and 0.10.1-ext.5 before a
remote read and uses their configured authentication. Earlier 0.6.0 and 0.6.0-ext.1 binaries are rejected because of
known security issues, including credential forwarding across redirect origins.
The backend is selected through PATH unless `JX_JKIT_BIN` names an explicit
absolute executable regular file. Invalid explicit values fail without fallback.
Use a trusted executable and environment.
The version check is a compatibility guard, not binary attestation.
`capabilities` and default `doctor` remain local. Use `doctor --remote` to read Jenkins health. The wrapper pins the backend; direct-module
execution selects it as described above.

From `tools/jenkins-control`, the Python interface accepts these invocations:

```sh
python3 -m jx_control --json --profile alpha-beta status ALPHA/ci-ops/lib_test --limit 5
python3 -m jx_control --json --profile alpha-beta stages ALPHA/ci-ops/lib_test 676
python3 -m jx_control --json --profile alpha-beta tests ALPHA/ci-ops/lib_test 676 --failed
python3 -m jx_control --json --profile alpha-beta tests ALPHA/ci-ops/lib_test 676 --new-failures
python3 -m jx_control --json --profile alpha-beta diff ALPHA/ci-ops/lib_test 675 676
```

These are usage examples, not evidence of a live validation run. The Python
module and activated workspace wrapper share the observation implementation.

Job paths and classic `/job/.../BUILD/` URLs must identify ALPHA or BETA jobs at
`https://jenkins.example.com`. A URL build and positional build must agree.
Encoded branch slashes are preserved. `status` without a build returns a
recent-build window. `tests` and `stages` resolve an omitted build once to a
numeric build. `diff` requires two distinct numeric builds and orders them
from older to newer. Results from another job/build are rejected.

`tests --failed` includes only `FAILED` and `REGRESSION`. `--new-failures`
compares against the preceding numeric build using suite, class, and test name;
new tests that fail are included. `--baseline NUMBER` selects another older
control with `--new-failures`. A missing or ambiguous baseline fails
explicitly. Report totals describe the full report; `matchedCount` describes
the selected cases before output truncation. Filtering remains in this adapter
so its public selection and count semantics are validated independently.

`log` resolves an omitted build once, verifies its numeric detail, then captures
an explicit tail (default 80; range 1–1000). `--stage` accepts a backend stage
name or qualified path; ambiguous stages fail. `--contains` is a case-sensitive (unless `--ignore-case`)
literal filter applied after redaction, within that captured tail. Known secret
values from sensitive build parameters also mask copies in logs. Values already
masked by Jenkins or the backend cannot be recovered for cross-redaction.
`summary.lineCount` describes the sample; `matchedCount` precedes output limits.
`sampleLine` is relative to the sample, never a full-console line number.
`--limit` and the envelope cap retain the latest matching lines; overlong lines
retain their final 4096 characters (head samples retain the first 4096). An empty match does not establish that the
whole build log contains no matching line. Log completeness is always false;
the command never follows a running build. Projected/redacted sampled lines may
be persisted in private pagination snapshots; raw backend capture is not retained.

`diff` reports the backend's parameter/stage/test changes and newer-build
commits. Its `complete` field is always false. The adapter preserves qualified stage
`path` and test `className` when supplied by the backend; older unqualified rows
remain accepted. Parameter values retain the backend's string representation.
Commit entries describe the newer build's change sets, not a proven commit range.
Empty changes therefore do not establish equality.
Consumers should inspect `warnings` and `complete`.

All reads use a versioned `observation-result` envelope. `data.items` contains
only projected fields; raw build actions and environment are excluded. Test
duration is in seconds; build duration/timestamp and stage duration are in
milliseconds. Sensitive parameter values, credential-bearing URLs, common
secret assignments, and credential values supplied in the process environment
are masked across returned text. Arbitrary unlabeled secrets in remote free
text cannot be reliably identified; this output is not a general secret scan.

Limits are adapter defaults, not Jenkins capacity claims: `--limit` defaults
to 100 items (range 1–1000); `--timeout` is a total command deadline, including
profile preparation, backend probing and baseline reads, defaulting to 30 seconds (range 1–120).
Combined backend stdout/stderr is capped at 8 MiB per invocation. Text fields
are capped at 4096 characters and the final escaped JSON envelope at 64 KiB.
`limits.omittedItems` counts omitted projected rows; `omittedBytes` measures
the reduction in the serialized, redacted items array after text/row limits.
`--limit` controls page size. `limits.nextCursor` continues an immutable, already
redacted local snapshot; pass it with `--cursor` and the same command, target and
filters. Continuations make no backend calls and expire after one hour. Status
captures at most 1000 recent builds; local operations capture at most 10000 rows.
Older backend history is outside that bounded snapshot. Snapshot files remain
private local state until cleaned up. Backend overflow fails instead of returning partial JSON.

Backend errors use safe structured messages; raw stderr is withheld. This
adapter does not retry a backend invocation; jkit may retry read-only HTTP
requests internally within the overall deadline. The gate interface below adds
two exact-SHA build jobs. Generic job controls and detached workers are described below.

## Queue and artifact metadata

`queue JOB` reads the Jenkins queue and filters by the exact task URL locally.
Backend substring filters are not used; unrelated jobs are excluded. `--id ID`
reads one receipt, verifies its ID and task identity, and binds an executable
build URL/number when present. Receipt reads require ext.3, ext.4 or ext.5; a ext.2
request fails before contacting Jenkins. States are `waiting`, `started`, or
`cancelled`; `reason` reports the redacted backend explanation. A missing receipt
fails explicitly. Neither this command nor an empty snapshot establishes that a
build was never submitted, and no cancel/run action is exposed.

`artifacts JOB [BUILD]` verifies the numeric build before listing metadata. Rows
contain `fileName`, raw `relativePath`, and an escaped URL bound to the verified
build URL. Encoded branch slashes and literal percent characters keep their
verified URL identity. Artifact path components cannot be empty, `.` or `..`,
and backslashes/control characters are rejected. With an explicit build,
`--download PATH --out DIR` selects one exact relative path and saves
`DIR/basename(PATH)`. The file is streamed with a 512 MiB cap, then replaces a
regular destination atomically. A redirect to the extended static artifact
host uses a fresh request without Jenkins credentials. Known
sensitive build parameter copies are redacted before identity checks; an
identity changed by redaction fails without publishing the value.

An empty list is available metadata with zero entries. A JSON-null listing is
unavailable metadata, not proof of no artifacts or no queue entries. Existing
item/byte/deadline caps and explicit omissions apply. Queue limits count only
rows for the selected job. All reads remain snapshots of a changing Jenkins.

## Context and triage

The second observation slice composes reads through the same secure backend:

```sh
python3 -m jx_control --json --profile alpha-beta context ALPHA/ci-ops/lib_test 676
python3 -m jx_control --json --profile alpha-beta triage ALPHA/ci-ops/lib_test 676 --baseline 675
```

Omitting the build resolves the latest number once, then validates its detail
identity. All subsequent reads use numeric builds. `triage --baseline` selects
an older build of the same job. `--last-green` instead searches a bounded recent
history window (default 100; `--baseline-limit` range 1–1000) and chooses its
highest older, completed `SUCCESS`. It rechecks that build before comparison.
An unavailable, warned or ambiguous history, no match in the window, or changed
control fails explicitly; it never substitutes a failed build. This is a window
search, not proof that no older success exists. The default remains the preceding numeric build;
a deleted or inaccessible build remains missing. The result reports the
control's actual result, including when it was unsuccessful.

Both commands return `jx://schemas/v1/context-result`, with `data.kind` binding
the command. `data.items` contains projected build, parameter, changeset,
stage, test, source-candidate, log-tail, and referenced-build rows. Each row
carries its build number and a Jenkins evidence link. `data.sections` reports
availability, safe reason codes, and counts before output limits. Optional
backend failures remain explicit; malformed data, timeout, overflow, or a
wrong build identity fail the workflow. Missing fields do not establish empty
parameters or SCM history. Reads are separate snapshots, especially for running
builds. `complete` remains false.

Parameter `value` and parameter-change `old`/`new` contain canonical JSON text
(or `[REDACTED]`), preserving distinctions such as number `1` versus string
`"1"`. SHA-valued parameters are declared source candidates; changeset hashes
identify commits in that build's changesets. Neither proves the executed
checkout SHA. Artifact metadata is read separately and linked to the selected numeric build;
unavailable artifact metadata is reported explicitly. Artifact content and
authoritative downstream relationships are not read or inferred. Jenkins build
URLs found in the selected log tail are unverified references; they are never
followed automatically.

Triage compares stage path/type, suite/class/test name, and unmasked parameter
values. Missing, duplicate, redacted, or warned identities disable their
comparison domain. A running selected/control build disables comparison.
`newFailedTestCount` includes failing tests absent from the control. Masked
parameters never prove equality. Changes carry both build evidence links.
`fingerprint` is SHA-256 of the sorted, fully redacted failing stage/test
identity tuples under `jx-failure-identities-v1`; it is null when those
identities are unavailable or ambiguous, or no failures were observed. It does
not identify a root cause or prove which parallel stage failed first.

The workflow uses one backend version probe and one shared backend deadline.
Its fixed `log --tail 80` prevents automatic follow mode, including for running
builds. Logs always describe a partial tail sample, even if empty. The backend
may read up to a 64 MiB tail window; the 8 MiB adapter limit applies to captured
stdout/stderr per invocation, not backend HTTP memory. Tail omissions before
capture cannot be counted by the adapter.

Output prioritizes build identities, the sampled log, failed stages and failed
tests before comparison rows, declared source candidates, parameters, successful
stages/tests and commit history. Ordering is stable within each priority. This
keeps failure evidence in a default window when a checkout reports many commits.

`--limit` applies across all rows, including comparison and control rows. The
4096-character text and 64 KiB escaped-envelope limits still apply. Oversized
identities or links are omitted whole; descriptive text may be shortened.
`limits` measures omitted projected rows and serialized bytes after redaction;
section counts and failure summaries precede truncation. Evidence links are
validated after redaction; changed target identity fails closed. Links point
to Jenkins, not a persisted evidence bundle (`evidence` and `operationId` are
null). No raw payloads are written to disk.

Redaction also masks known string leaves from structured sensitive parameters
across returned fields, before comparison, fingerprinting, and truncation.
The backend can mask parameters before the adapter receives them, so their
original values cannot be recovered to mask arbitrary copies in other reads.
Common secret assignments, credential URLs, and environment secrets are still
masked. Arbitrary unnamed secrets in free text remain outside that guarantee.

## Resumable exact-SHA gates

The gate interface accepts jkit **0.6.0-ext.3**, **0.6.0-ext.4**, and **0.10.1-ext.1** and **0.10.1-ext.2/ext.3/ext.4/ext.5**. It submits only
`ALPHA/ci-ops/lib_test` or `BETA/staging/ci-ops/lib_test`, with their branch and
commit parameters. `gate alpha` or `gate beta` creates a local plan, with no network
call. Supply a remote branch name, its exact 40-character lowercase SHA, and
an idempotency key. For example, after setting `BRANCH`, `SHA`, and `KEY`:

```sh
python3 -m jx_control --json gate alpha --branch "$BRANCH" --sha "$SHA" --idempotency-key "$KEY"
```

Inspect the returned request, then set `OPERATION_ID` and `REQUEST_HASH` from
that response. These commands read the plan and explicitly approve submission:

```sh
python3 -m jx_control --json op status "$OPERATION_ID"
python3 -m jx_control --json op resume "$OPERATION_ID" --approve "$REQUEST_HASH"
python3 -m jx_control --json op wait "$OPERATION_ID" --timeout 60
```

`--approve` must exactly match the normalized request hash. `--yes` grants no
approval. The request binds profile provenance, policy, Jenkins origin/job,
GitLab repository/project, branch/SHA, and both parameters. A fresh GitLab
branch read must still match before submission. GitLab reads require
`GITLAB_TOKEN` in the environment; the token is excluded from jkit subprocesses,
arguments, output, and the journal. The GitLab reader uses fixed HTTPS targets,
normal TLS validation, no redirects, and no ambient proxy.

The same key in the same journal always names the same operation. Changed
request/profile/policy conflicts on that identity. Different keys or state
directories are independent requests. Retain the journal and key through
interruption; creating a fresh key is a new submission, not recovery.

The journal commits `submitting` before issuing one build POST. The backend
never retries or follows redirects for this POST, including after HTTP 403.
It saves the validated queue receipt before polling. `op resume` on a planned
operation requires approval; later resumes perform reads only. Reopening a
crashed `submitting` operation without a receipt requires reconciliation and
never submits again. A receipt lost after POST cannot be reconstructed safely
from branch/SHA equality. There is no automatic manual-override or resubmit
command. A known expired queue can be recovered only through a unique match of
its queue ID and parameters among at most 20 recent build details.

`data.state` reports progress: `planned`, `submitting`, `queued`, `running`,
`verifying`, `succeeded`, `failed`, or `needs_reconciliation`. Top-level success
means the requested foreground operation completed; only `data.state=succeeded`
means the gate passed. `op status` reads local state even for a failed gate.
Submission uncertainty returns exit 7. Missing verification evidence returns a
nonzero result in `verifying`; queue/running progress from a single resume can
return zero. `op wait` and global `--wait` poll in the foreground for a bounded
deadline. `--async op resume ID` starts a detached, measured worker; `op result ID` reads
its persisted result. Foreground `op wait` remains bounded by `--timeout`.

Success requires matching build identity/queue/parameters, completed Jenkins
`SUCCESS`, and archived `ci-gate-evidence.json` whose expected, checkout, and
tested SHAs equal the requested SHA. Its build URL must match; its positive
canonical decimal test count must equal independently parsed JUnit counts.
JUnit requires at least one passed case, no failures, consistent totals, and
unique case identities. The artifact's authoritative checkout SHA takes
precedence over multi-SCM `checkoutReportedSha`. The latest matching GitLab
`lib-tests` status must say `success` for this SHA and exact Jenkins build URL.
Missing, inaccessible, ambiguous, or malformed evidence cannot pass. A source
gate proves neither merge nor deployment.

Each resume has a shared 1–120 second deadline, including backend checks,
journal contention, and remote verification. SQLite gate access and the private
`gate.lock` fail promptly on contention. One process holds the progression lock
across bounded remote work; no SQLite transaction spans an HTTP call. This
serializes foreground gate progression within one journal. Process death releases
the lock. On deadline/storage failure, the response identifies its last confirmed
snapshot and operation; use a later `op status` to read durable progress.
Snapshots are capped at 64 KiB, backend output at 8 MiB per invocation, the gate
artifact at 64 KiB, and GitLab at five pages of 100 statuses, 1 MiB per response.
These are implementation bounds, not server capacity limits.

## Declared configuration lifecycle

Configuration operations require jkit **0.6.0-ext.4** or **0.10.1-ext.1** and **0.10.1-ext.2/ext.3/ext.4/ext.5** and use the
`alpha-beta-declared-config-v1` R2 policy. The four supported intents retain the
existing job and field restrictions:

| Intent | Declared change |
| --- | --- |
| `parameter-default` | Clear the legacy `JDK_TOOL=jdk-17` default on the declared ALPHA/BETA compile jobs. |
| `bootstrap-sha-parameter` | Pin the declared ALPHA/BETA gate SCM SHA and add its empty commit parameter. |
| `pipeline-scm-adoption` | Adopt the declared SCM definition for `ALPHA/Build Develop ALPHA`. |
| `timer-trigger-removal` | Remove the exact expected timer from a named ALPHA/BETA job. |

The interface preserves the existing policy checks for retained configuration.
It does not accept arbitrary XML replacement or expand the allowlists.
From `tools/jenkins-control`, after setting a lowercase 40-character `SHA`
and a stable `CONFIG_KEY`, a bootstrap plan is created with:

```sh
python3 -m jx_control --json config plan bootstrap-sha-parameter ALPHA/ci-ops/lib_test --parameter ALPHA_CI_GIT_COMMIT --source-sha "$SHA" --idempotency-key "$CONFIG_KEY"
```

Planning reads the current bounded configuration unless `--from-xml FILE`
provides the original XML locally. Planning sends no update. Reusing the key
returns the existing plan before a remote read; changed intent or provenance
conflicts. `--source-sha` belongs only to bootstrap; `--parameter` belongs to
bootstrap and parameter-default; timer removal requires `--expected-timer`.
After reviewing the returned declared changes, intent, hashes, and provenance, set
`CONFIG_OPERATION_ID` and `CONFIG_REQUEST_HASH` from that response:

```sh
python3 -m jx_control --json config status "$CONFIG_OPERATION_ID"
python3 -m jx_control --json config apply "$CONFIG_OPERATION_ID" --approve "$CONFIG_REQUEST_HASH"
python3 -m jx_control --json config verify "$CONFIG_OPERATION_ID"
```

`config status` reads local state. Apply requires an exact request-hash
approval and a fresh live configuration whose bytes match the planned
preimage. The request hash binds intent, original/candidate hashes, the legacy
plan, and implementation provenance; `planId` identifies that legacy plan.
`--yes` supplies no approval. The journal durably records an apply claim before
one update POST. The backend follows no redirects and never retries an update,
including after crumb or HTTP errors. A receipt records acceptance only;
`applied` requires a fresh policy-verified readback and its observed digest.

A timed-out or interrupted update requires reconciliation. Repeating apply
never submits another POST after its durable claim. `config verify` performs a
read-only check: an uncertain claimed apply can become `applied` when its
candidate is verified. A merely planned operation stays planned even if that
candidate already exists remotely, so it cannot authorize rollback.

Rollback has a separate plan and approval:

```sh
python3 -m jx_control --json config rollback-plan "$CONFIG_OPERATION_ID"
python3 -m jx_control --json config rollback "$CONFIG_OPERATION_ID" --approve "$ROLLBACK_HASH"
```

Set `ROLLBACK_HASH` from the rollback-plan response. Creating it requires fresh
bytes matching the immutable digest of the first verified apply result. That
digest remains the baseline even if Jenkins later makes a benign rewrite.
The rollback hash binds this baseline and the original bytes; it is never
refreshed to accept drift. Rollback checks the baseline again, persists its own
claim, sends at most one POST, and verifies the original policy state. It
restores exact saved bytes, including BOM, line endings, and non-ASCII text.
Sensitive XML subtrees are compared without masking; changed ciphertext fails
closed. This also rejects legitimate re-encryption: the client cannot distinguish
it from a secret rotation. Known redaction placeholders are rejected, but a
complete live configuration export still depends on Jenkins permissions and
must be verified before deployment. There is no automatic rollback, repeated
POST, or forced drift override.

The response uses `jx://schemas/v1/config-result`. `data.state` is `planned`,
`applying`, `applied`, `rollback_planned`, `rolling_back`, `rolled_back`, or
`needs_reconciliation`. Top-level success describes the requested command;
only the lifecycle state and successful observed checks establish its config
outcome. `applyResult` preserves the first verified applied digest through
rollback. A fresh check appears in nullable `inspection`; verifying a terminal
`rolled_back` operation leaves its durable record unchanged. A later failed
inspection therefore does not erase the historical rollback result.

Raw XML is retained only as content-addressed rollback blobs in the private
state directory: files are 0600, directory 0700, and every bounded read checks
ownership, file identity, size, and SHA-256. Stored bytes remain unredacted so
rollback is exact. Public responses and exported evidence contain safe
metadata, hashes, claims, and checks. To write a new private JSON manifest:

```sh
python3 -m jx_control --json config export "$CONFIG_OPERATION_ID" --out "$EVIDENCE_FILE"
```

Export is new-file-only and omits raw XML, the idempotency key, approval
material, logs, and environment values. Preserve the state directory and key
through interruptions; a different directory or key defines an independent
operation.

Each command has one bounded 1–120 second deadline across local contention,
provenance, transport, and readback. XML is capped at 1 MiB and journal snapshots
at 64 KiB. Configuration progression shares the journal lock with gates; no
SQLite transaction spans HTTP. The lock coordinates local processes only.
Jenkins `config.xml` provides no proven server-side compare-and-swap: preflight
and readback detect drift but cannot exclude another writer racing the GET/POST
sequence. Foreground execution starts no scheduler or detached worker.

## Finding saved operations

`operations` returns private-journal metadata for the selected profile across
both gate and config lifecycles, newest `updatedAt` first, with operation ID as
a deterministic tie-breaker. `--kind gate|config` and `--state STATE` narrow
that local snapshot; `--limit` defaults to 100 (range 1–1000). Filters use bound
SQL parameters. Count and page share a SQLite read transaction; no Jenkins read,
build or config change occurs. An empty state directory may be initialized.

Rows expose only operation ID, command, state, request hash and timestamps.
Request payloads, raw XML, logs, branches, idempotency keys and approval material
are excluded. `summary.matchedCount` counts all matching operations;
`limits.omittedItems` counts those outside the returned page or envelope budget.
`omittedBytes` counts bytes dropped from the selected metadata page, not unseen
SQLite rows. No cursor is implemented; narrow filters when the window truncates.
The response uses `jx://schemas/v1/operations-result`. Its state is historical
local evidence, never proof of the current Jenkins state.

Use `op status OPERATION_ID` / `op resume OPERATION_ID` for a gate, or
`config status OPERATION_ID` / `config verify OPERATION_ID` for configuration.
Discovery grants no approval and does not automatically resume operations.
`--timeout` includes context discovery, profile preparation and journal access.

## Verification

The control tests use local fixtures and fake backends; they make no live
Jenkins calls. Tests that exercise the real jkit binary use a loopback server. Run from the repository root:

```sh
python3 -m unittest discover -s tools/jenkins-control -p 'test_*.py'
```

Committed legacy-fixture self-check proves the pinned fixture only. An external
workspace-wrapper match is proven only when `JX_LEGACY_WRAPPER` is explicitly
supplied, its identity is preverified, and the wrapper characterization is run
in that environment.

Source validation does not prove delivery or live state. Push, GitLab MR,
Jenkins validation, merge, workspace-wrapper routing, live Jenkins readback,
and any canary or rollout remain separately authorized later-stage actions.

The patched backend retains its distinct version in observation envelopes;
its explicit JSON-null test report maps to `backend_no_data`.
The adapter keeps `diff` incomplete because parameter values use backend string
representations and commit entries remain newer-build changesets. Qualified
stage paths and test classes are preserved when present.
Unknown versions are rejected. This does not activate shell-wrapper routing.

To verify an actual patched binary without a Jenkins connection:

```bash
JX_TEST_JKIT_BIN=/absolute/path/to/jkit python3 -m unittest test_jx_control_jkit_binary -v
```

These tests run the real binary against a loopback HTTP fixture. A test-only
transport seam rewrites the host; production origin restrictions remain intact.

Catalog normalization tests use byte-for-byte catalog and golden snapshots from
source commit `584886356fb11d32219456b23dfa3323439572a4`, stored under `fixtures/`.
They verify parser/identity contracts, not the current deployed Jenkins catalog.


## Unified job controls and extended reads

These commands use the same JSON/text envelope and fixed ALPHA/BETA profile as
observation commands. Global output/execution flags precede the command.

```sh
jx --json running ALPHA --limit 10
jx --text inspect ALPHA/ci-ops/lib_test
jx --json sources ALPHA/ci-ops/lib_test 42
jx --json wait ALPHA/ci-ops/lib_test 42 --timeout 120
jx --json build ALPHA/example BRANCH=main --idempotency-key my-build
jx --json abort ALPHA/example 42 --idempotency-key stop-build-42
jx --json copy-job ALPHA/folder/source ALPHA/folder/copy --confirm CREATE --idempotency-key copy-once
```

`inspect` returns narrow definition/SCM metadata, excluding raw XML, scripts,
default parameters and credential IDs. `sources` retains unresolved library
revisions explicitly. `running` is scoped to the requested ALPHA/BETA folder/job.
`wait` requires one numeric build and reports `summary.finished=false` when
still running at its deadline; a failed completed build remains a successful
read with its actual result.

`build`, `abort` and `copy-job` use the pinned extended backend. They create durable
`control` operations, returned by `operations --kind control`. `--plan` records
without submitting; `op resume ID` advances the saved request. Supplied
idempotency keys bind exactly one request; omitted keys create a new operation.
A copy requires distinct plain job paths in the same folder and `--confirm CREATE`;
existing targets, automatic triggers and managed branch jobs are refused. Copy
freezes the source bytes hash and verifies effective XML configuration because
Jenkins reserializes XML. Successful receipts include exact submitted/destination
hashes and the common normalized configuration hash. Lost copy responses remain
`needs_reconciliation` even when a later read shows equivalent configuration:
equality alone does not prove this operation created the job. Never repeat an
uncertain write using a fresh key merely to retry it.

For single-job SCM creation, see [the creation example](AGENT_GUIDE.md#writes-only-for-the-action-the-user-authorized).

A durable claim precedes each one-shot mutation. Build receipts bind the exact
queue and run; abort targets an explicit number and verifies that run stopped.
Secret-named parameters and values containing recognized environment credentials
or credential-bearing URLs are rejected before journaling. Job scans/indexing
are excluded from generic build controls.

## Detached execution and saved results

```sh
jx --async build ALPHA/example BRANCH=main --idempotency-key my-build
jx --async wait ALPHA/example 42 --idempotency-key watch-42
jx op status OPERATION_ID
jx op result OPERATION_ID
jx --async op resume OPERATION_ID --worker-timeout 3600
```

The launching client can exit. A private per-operation lock prevents duplicate
workers; each step uses measured source/schema and the frozen backend binary.
Workers store bounded redacted results, inherit credentials only in memory, and
never persist the environment. Default lifetime is 3600 seconds, maximum 86400;
`--worker-timeout` sets it independently of the per-step 1–120 second timeout.
`op status` shows durable operation and worker progress. `op result` returns the
saved envelope and fails on worker interruption, deadline or failure, retaining
the last durable state. `op resume` after interruption follows the operation's
recovery rules; it never repeats an uncertain POST.

Exact-SHA gates retain their hash approval: use `jx --async op resume ID --approve HASH`.
Declared config apply/rollback likewise retain their existing approvals and
can use `--async`; unified `op resume`/`op wait` for config performs read-only
verification/reconciliation, never an unapproved apply. Source or backend drift
stops a worker. Local retryable journal contention can retry within its lifetime;
arbitrary failed mutations cannot. There is no always-on scheduler.

Pagination applies to status/stages/tests/diff/log/queue/artifacts/context/triage,
extended reads and operations. Reuse the identical query with `--cursor TOKEN`;
changing target/filter/profile/source invalidates the cursor. Output pages stay
within the existing 64 KiB bound, and `complete=false` still preserves genuine
missing evidence. Log pages start from the newest tail and retain ascending
sample-line order within each page.


## Evidence-driven diagnosis and stage history

```sh
jx --json diagnose ALPHA/ci-ops/lib_test 768 --stage-limit 4 --tail 1000
jx --json history ALPHA/integration_tests/positive_tests --build-limit 5 --limit 100
jx --json log ALPHA/ci-ops/lib_test 772 --head 30
jx --json log ALPHA/ci-ops/lib_test 768 --stage-id 17 --tail 300 --any-of ERROR --any-of Exception --ignore-case
```

`diagnose` returns `jx://schemas/v1/diagnosis-result`: build/stage metadata,
sampled signature leads and explicit evidence gaps. It inspects SUCCESS builds
as well as failed builds. `suspectedMaskedFailure` signals suspicious evidence,
not a proven false green; category hints are not final product/test/infra cause
classification. Recognized passing negative-test descriptions do not count as
operational errors. The command does not trace downstream automatically. Console
tail plus at most four failed-stage tails are sampled under one deadline, with
at most 40 finding rows. Optional read failures preserve available mandatory
metadata as a partial result; invalid mandatory build identity remains fatal.

`history` returns `jx://schemas/v1/history-result`. Its build window is separate
from page size: `--build-limit` is 1–20 (default 5), `--limit` remains page rows.
Qualified path/type joins stage graphs despite changing node IDs. Absent cells
and unavailable/ambiguous graphs retain null status/duration. BUILDING remains
separate from result. Ordered graph hashes describe structure only; overlapping
stage durations are not summed. At most 2000 cells are retained, with explicit
omission counts; the retained window is never claimed complete.

For log selection, head/tail and stage/stage-id are mutually exclusive pairs.
Use one literal `--contains` or 1–16 repeated `--any-of` terms (OR), optionally
`--ignore-case`; filtering occurs after shared redaction. Head has a separate
`headLines`/`head_sample` result shape. Existing tail fields remain unchanged.
All selection flags bind cursors; head pages start at the beginning, tail pages
at the newest matching tail. Redacted sampled lines can reside in private
pagination snapshots, including after logical cursor expiry until local cleanup.

Shared masking covers recognized secret assignments/environment/parameters,
URL userinfo, common password/token/user CLI arguments (including shell quoting)
and API-key headers. It is not a universal detector of unlabeled secrets.
Recognized backend diagnostics map to safe not-found/auth/permission/unreachable
codes; raw stderr is never returned. `backend_not_found` does not by itself prove
retention deletion. The direct measured jkit backend remains unchanged.


Diagnostic matching examines at most the first 4096 characters of each sampled
line under the command deadline; overlong lines produce an explicit warning.
CR/progress separators can yield extra normalized lines, so the requested tail
bound is enforced with a sample_limit gap. These gaps do not imply a clean log.
