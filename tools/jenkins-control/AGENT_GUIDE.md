# jx / jkit for Codex and Claude Code

Read this before Jenkins work in ALPHA/BETA. `jx` is the workspace control and
observation tool; `jkit` is its Go transport backend. Their command names,
JSON shapes and exit codes differ. Neither name means Jenkins X / JayeX here.

## Start here

Run inside a compatible `alpha_ci` or `beta_ci` Git checkout:

```sh
command -v jx
command -v jkit
jx --help
jx --json capabilities
jx --json doctor
```

Use `ci/tools/jx` from the workspace root if PATH is unavailable. On the
maintained machine PATH `jx` launches that exact wrapper. Its pinned `jkit` is
`0.10.1-ext.5`. Check current capabilities rather than assuming this document
proves an installation. `doctor` checks local state, not Jenkins connectivity.
The wrapper pins its own backend; changing PATH `jkit` does not upgrade it.

`capabilities`/`doctor` require compatible local context. The workspace root or
bare `ci` directory may lack enough profile signals. On the maintained machine,
use `cd /workspace/ci/_real/alpha_ci` first.
`--profile alpha-beta`
does not bypass context validation. Targets must belong to ALPHA/BETA at
`https://jenkins.example.com`; use a natural job path or classic Jenkins URL.
Quote paths and URLs. Replace illustrative jobs/builds before running examples.

Global flags **precede** the command. Select `--json` explicitly for automation.
Use `jx COMMAND --help` without `--json`, `--jsonl` or `--yes`: machine-mode
help intentionally returns a usage error. `log` has a legacy route, so its
bounded help is `jx --text log --help`. `jx help` lists legacy workspace commands
such as `verify-ci-change`; legacy commands do not share the JSON protocol.
Plain `diagnose` now uses the unified interface; `log` retains its legacy route.

## Administration and streaming

See [administration](ADMINISTRATION.md) for input fields, recovery and examples.
Use `jx --json doctor --remote` for controller health and `jx --jsonl console JOB BUILD --follow`
for a bounded stream. Use `jx --json admin DOMAIN ACTION` with one JSON object of
strings on stdin. Job paths must be canonical. The archives domain also accepts
explicit numbered GAMMA builds for reads. Controller-wide changes can affect all projects.
Plan with `--idempotency-key KEY`, review the target and get explicit approval
before repeating the same input and key with `--approve HASH`. Never put a secret
in argv, evidence or chat. Inspect `jx --json admin local receipt --idempotency-key KEY`
after interruption. Do not resubmit an uncertain operation.

## Choose the smallest useful read

| Need | Command |
| --- | --- |
| Recent builds | `jx --json status ALPHA/example --limit 5` |
| One build | `jx --json status ALPHA/example 42` |
| Active builds in a scope | `jx --json running ALPHA --limit 10` |
| Job definition / SCM metadata | `jx --json inspect ALPHA/example` |
| Actual build SCM and library revisions | `jx --json sources ALPHA/example 42` |
| Stage outcomes | `jx --json stages ALPHA/example 42` |
| Failed tests | `jx --json tests ALPHA/example 42 --failed` |
| Newly failed tests | `jx --json tests ALPHA/example 42 --new-failures --baseline 41` |
| Two builds | `jx --json diff ALPHA/example 41 42` |
| Bounded log evidence | `jx --json log ALPHA/example 42 --tail 200 --contains ERROR` |
| Stage log sample | `jx --json log ALPHA/example 42 --stage Compile --tail 200` |
| Queue / specific receipt | `jx --json queue ALPHA/example` / add `--id 123` |
| Download one artifact | `jx --json artifacts ALPHA/example 42 --download vmprof.tgz --out DIR` |
| Artifact metadata | `jx --json artifacts ALPHA/example 42` |
| Combined evidence | `jx --json context ALPHA/example 42` |
| Diagnostic evidence, including suspicious SUCCESS | `jx --json diagnose ALPHA/example 42` |
| Compare with an older green baseline | `jx --json triage ALPHA/example 42 --last-green` |
| Recent builds and stage graphs | `jx --json history ALPHA/example --build-limit 5` |
| Bounded build completion check | `jx --json wait ALPHA/example 42 --timeout 120` |
| Local recoverable work | `jx --json operations --kind control --state needs_reconciliation` |

`inspect` excludes raw XML, scripts, defaults and credential IDs. `sources`
can report unresolved revisions: preserve that uncertainty. With an explicit build,
`artifacts --download PATH --out DIR` streams the exact archived relative path
to DIR/basename(PATH), with a 512 MiB limit and atomic file replacement after a
complete download. The HTTPS redirect to jenkins-static.example.com uses no Jenkins credentials. Logs are tail samples, never the whole console or a live stream;
`sampleLine` numbers refer to that sample. Literal `--contains` and `--any-of` filtering occurs
after redaction; `--ignore-case` opts into case-insensitive matching. An empty sample does not prove the full console is clean.

## Diagnostics, history and targeted logs

```sh
jx diagnose --help
jx --json diagnose ALPHA/example 42 --stage-limit 4 --tail 1000
jx --json history ALPHA/example --build-limit 5 --limit 100
jx --json log ALPHA/example 42 --head 60
jx --json log ALPHA/example 42 --stage-id 17 --tail 300 --any-of ERROR --any-of Exception --ignore-case
```

`diagnose` validates the selected build, samples its console and at most four
failed/aborted stages by exact node ID. Default tail is 1000 lines per sample;
`--stage-limit` accepts 1–4 and `--tail` accepts 1–1000. It emits up to 40
`finding` rows with signature, tentative category, text, sample-relative line,
console/stage scope and evidence URL. A category is a signature hint, not an
established cause or a defect classification. Passing negative-test descriptions
are excluded. Build/test failures can remain `unknown` until their cause is checked.

`data.summary.suspectedMaskedFailure=true` means a completed SUCCESS build has
suspicious text in the inspected samples. Check the evidence: this is not proof
of a false green, broken publication or deployment. Successful stages are not all
read individually. Optional read failures, empty/unavailable stage evidence and
sampling caps become `gap` rows; an optional deadline preserves already validated
metadata. Wrong mandatory build identity still fails the command. No match never
proves the whole log clean. `triage` separately compares stages/tests/parameters
with a baseline; it does not recursively diagnose downstream references.

`history` compares 1–20 recent builds (`--build-limit`, default 5), independently
of output page size (`--limit`). `build` rows retain `building` and `result`, graph
availability, structural hash and safe stage-read error code. Matrix `stage` rows
join qualified path/type across builds. `availability=absent` means a stage is
absent from an available graph; `unavailable` means its graph could not be trusted.
A partial graph keeps observed stages; missing cells are unavailable. See each
build row's `stageState` and `stageError`. Retention expiry requires independent
evidence. Follow `limits.nextCursor` for the rest of the matrix. `stages` returns
`startTimeMillis` as Unix milliseconds, or null if the provider has no start time. Graph hashes
ignore node IDs and status, preserving path/type order. Different hashes describe
structure changes, not the cause of a failure. Matrix output is capped at 2000
cells with explicit omissions. Stage durations overlap; do not sum them as CPU,
executor usage or critical-path time. `complete` remains false for this retained
window and its separate snapshots.

For `log`, `--head` and `--tail` are mutually exclusive; default stays tail 80.
`--stage` (unambiguous name/path) and `--stage-id` are mutually exclusive. Use one
`--contains TEXT`, or repeat `--any-of TEXT` up to 16 times for literal OR; these
filters are mutually exclusive. `--ignore-case` requires a filter. There is no
regex interpretation, so a term containing `|` matches a literal pipe. Head
responses use `headLines` / `head_sample`; existing tail responses retain
`tailLines` / `tail_sample`. Head pages run from the beginning; tail pages start
at the newest matching tail. Repeat the same options when using a cursor.

## Read the result correctly

Every unified command returns a protocol-v1 envelope. Inspect:

- `status` and `error.code` / `error.retryable`: command outcome.
- `operationId`: durable local identity; retain it for follow-up work.
- `data.items` and `data.summary`: projected read results; operation commands
  instead carry lifecycle fields such as `data.state` and `data.checks`.
- `data.execution.actual` and `data.execution.worker`: immediate vs detached
  execution and worker progress, when present.
- `warnings`, `data.complete`, `limits.omittedItems`, `limits.omittedBytes`
  and `limits.nextCursor`: evidence limits and continuation, when applicable.
- `profile.sourceSha` and `profile.implementationSha256`: source provenance;
  `nextActions` can guide recovery but do not grant authorization.

Exit 0 / `status=succeeded` means the requested read or step succeeded. It does
**not** mean a build is green, a write is verified, or a worker finished.
Check `building` before build `result`; Jenkins can expose `SUCCESS` while a
build still runs. Foreground `wait` reports `data.summary.finished=false` and
`state=running` at its deadline. A completed FAILURE is still a successful
read. For configuration, require the expected durable state and observed checks;
for background work, inspect worker state and retrieve the saved result.

| jx exit | Meaning |
| --- | --- |
| 0 | Request succeeded; inspect domain outcome |
| 2 | Invalid usage, protocol, target or profile |
| 3 | Authentication / permission error |
| 4 | Policy or approval denied |
| 5 | Missing prerequisite, drift or stale evidence |
| 6 | Remote/backend read failure |
| 7 | Uncertain side effect, interruption or worker deadline; reconcile |
| 8 | Internal failure |

Use the error code and saved state, not just the exit number, to choose recovery.
Recognized backend diagnostics become `backend_not_found`, `backend_auth`,
`backend_permission` or `backend_unreachable`; unknown failures stay
`backend_failed`. Raw backend stderr is withheld. Not-found can mean removal or
invisibility; absence from a recent-build list alone does not prove retention deletion.

For `backend_not_found`, the optional [read-only MCP server](../jenkins-ro/README.md)
can suggest configured jobs by name. Check the folder, permissions and build
number before a new read. Never retry a write based on a hint.

Only `jx --jsonl console` streams multiple envelopes. Other commands return one.
`--text` is for humans. `--yes` implies JSON and requests async unless `--wait`;
it grants no approval. Prefer explicit execution flags in agent recipes.

## Pages and deadlines

`--limit` is page size (1–1000), not total history depth. When
`limits.nextCursor` is non-null, repeat the **identical** command, target,
builds, filters, limit and profile, adding `--cursor "$CURSOR"`.
Continuation reads an immutable, already redacted local snapshot without
calling Jenkins. Cursors expire after one hour and bind source/profile/query;
on expiry start a new query and treat it as a new snapshot.

Status captures at most 1000 recent builds; operations at most 10000 local rows.
Pages are capped at 64 KiB; snapshot bounds and real omissions still apply.
Draining a cursor does not prove complete Jenkins history. Log pages start at
the newest tail, with ascending sample lines within each page.

`--timeout` bounds each command/worker step to 1–120 seconds (default 30).
`--worker-timeout` independently bounds a detached worker to 1–86400 seconds
(default 3600). No always-on scheduler is installed.

## Checking pipeline and library branches

The default `@Library('local-libs')` loads `develop`. For changes to `lib/vars`,
use a temporary pipeline branch with `@Library('local-libs@BRANCH') _` (or
pin that entry in the existing library list). Select the temporary script in the
test job and verify the library branch and commit with `jx --json sources JOB N`.
`ALPHA/cloud/create_VM_cloud` loads `cloud/create_VM_cloud.groovy` from its
configured SCM branch, currently `develop`. `ALPHA_CI_GIT_BRANCH` does not select
that script or override the library. Check `jx --json inspect ALPHA/cloud/create_VM_cloud`
for its definition before testing a branch.

## Detached observation and recovery

To observe an existing build across client exit, choose a stable key:

```sh
jx --async wait ALPHA/example 42 --idempotency-key watch-example-42
# Save the returned operationId in OPERATION_ID before these follow-ups.
jx --json op status "$OPERATION_ID"
jx --json op result "$OPERATION_ID"
# After inspecting an interrupted operation, resume that same identity:
jx --async op resume "$OPERATION_ID" --worker-timeout 3600
```

Launching a worker is not completion. `op result` reads its saved envelope and
fails on interruption, lifetime expiry or worker failure, retaining the last
durable snapshot. Workers freeze source/schema and backend identity/hash;
drift stops progression. Retain the old runtime and journal while recovering
outstanding operations. Read-only build recovery can inspect an earlier runtime’s receipt within the same profile. Submitting an older plan still requires its original runtime.

State defaults to `${XDG_STATE_HOME:-$HOME/.local/state}/alpha-beta-jx`, overridden
by `JX_STATE_DIR`. Redacted sampled log/signature text can be saved in private pagination snapshots.
Expiry invalidates the cursor; it does not delete those files. Keep state private
and stable; moving to a new directory loses
local deduplication/recovery. Credentials are inherited in memory, not saved in
worker manifests. Config rollback blobs contain exact unredacted XML: never
publish the private state directory or its files as ordinary diagnostics.

## Writes: only for the action the user authorized

Build, abort, copy, SCM job creation and config apply/rollback change Jenkins. A general diagnosis
request authorizes reads. Do not bypass wrapper policy using raw `jkit`, REST,
Groovy, or the browser. `--plan` records a request; it is not authorization to
execute it. Review the concrete target/parameters/changes before a write.

Examples below are templates for an **authorized** action:

```sh
jx --json build ALPHA/example BRANCH=main --plan --idempotency-key build-example-once
jx --async build ALPHA/example BRANCH=main --idempotency-key build-example-once
jx --json abort ALPHA/example 42 --idempotency-key stop-example-42
jx --json copy-job ALPHA/folder/source ALPHA/folder/copy --confirm CREATE --idempotency-key copy-example-once
```

To register a single Pipeline from SCM in an existing folder, preview its request:

```sh
jx --json create-scm-job ALPHA/tools/example --branch develop --script-path tools/example.groovy --confirm CREATE --idempotency-key create-tools-example --plan
```

After reviewing the plan and obtaining approval, repeat the command with the same
key and without `--plan`. The root selects the corresponding `alpha_ci` or `beta_ci`
repository and product CI credential. Creation sets the exact branch, script and
lightweight checkout, without scheduling a build. Success means the saved SCM
definition was read back. A lost acknowledgement requires inspecting the exact job
and operation; do not resubmit under a new key.

After `--async build`, save the returned operation ID and run
`jx --json op status ID`. A worker PID or a planned operation only confirms local
scheduling. The build is accepted once `data.receipt.queueId` is present.
`op status` and `op wait` resolve the queue item to a build, including an expired
queue item when its queue ID remains in recent build metadata. A polling warning
preserves the durable receipt. A disabled job fails before POST with `job_disabled`.
An HTTP 4xx refusal includes the status and a private redacted response sample.

For a build stuck in `submitting` or `needs_reconciliation`, run
`jx --json op reconcile ID`. It reads the queue and recent builds without sending
a POST. It records the matching queue ID/build, or `not_submitted` when a settled,
covered window contains neither a current queue entry nor a matching retained build.
An expired cancelled queue item has no permanent record. Ambiguous or incomplete
evidence retains the lock. Inspect `data.reconciliation` and `nextActions`.

Retain the key **and** operation ID. An omitted key creates a new operation.
After timeout, lost receipt or `needs_reconciliation`, inspect the same
operation and resume according to its checks. **Never retry an uncertain write
with a fresh key.** Resume/wait can advance a planned control and submit it;
they are not universally read-only. Copy refuses existing destinations,
automatic triggers and managed branch jobs. Matching destination XML after a
lost receipt does not prove this operation created the job.

For an exact-SHA gate, set BRANCH, its lowercase 40-character SHA and a stable
KEY, then create a local plan:

```sh
jx --json gate alpha --branch "$BRANCH" --sha "$SHA" --idempotency-key "$KEY"
```

After reviewing its request, `jx --json op resume "$OPERATION_ID" --approve
"$REQUEST_HASH"` approves the exact returned `data.requestHash`. Branch verification needs exported
`GITLAB_TOKEN`; never print or persist it. Use the same ID to wait/recover.

For declared configuration use `jx config plan --help` and the lifecycle in
[README.md](README.md#declared-configuration-lifecycle): plan → status →
apply with `data.requestHash` → verify. Rollback requires `rollback-plan`, then
rollback with its separate `data.rollbackHash`. Generic `op resume`/`op wait`
only verify/reconcile config; they never apply it. `config export OPERATION_ID --out FILE`
writes a new private redacted JSON manifest, excluding XML and secrets.

## When jkit is needed

Prefer `jx` in ALPHA/BETA. Use a direct backend only for a documented gap or transport
failure, explain why, and preserve the same authorization boundary. Read
`jkit COMMAND --help` before translating a command:

| jx | jkit |
| --- | --- |
| `build` | `run` |
| `tests` | `test` |
| `diagnose` / `triage` | `diagnose` (different scope/output; backend skips SUCCESS) |
| `history --build-limit 5` | `history --limit 5` (trend summary, not a stage matrix) |
| `wait --timeout 120` | `wait --max-wait 2m` (different exit codes) |
| JSON envelope, projected/redacted evidence | command-specific JSON or raw log text |

`jkit wait` and `run --wait` encode build outcomes in exit codes; see jkit
`docs/scripting.md`. Direct `jkit` writes do not provide the jx durable journal
or its approvals. Avoid raw config/log/environment dumps and credential flags
in transcripts. Do not replace the extended backend with `go install ...@latest`:
wrapper activation requires the measured extended binary and source package.

For source development and installation see [README.md](README.md) and
[WRAPPER.md](WRAPPER.md). Documentation links here are relative to the source;
the workspace installation keeps README.md, WRAPPER.md and the source copy
of this guide together in `ci/tools/jx-docs/`, and exposes the guide through
`ci/tools/JX_AGENT_GUIDE.md`.


Diagnostic matching examines at most the first 4096 characters of each sampled
line under the command deadline; overlong lines produce an explicit warning.
CR/progress separators can yield extra normalized lines, so the requested tail
bound is enforced with a sample_limit gap. These gaps do not imply a clean log.
