# Preparing the workspace wrapper

`prepare_jx_wrapper.py` produces a new executable candidate from the measured
legacy `ci/tools/jx`. It does not install, download, replace, or publish anything.
The active workspace entrypoint changes only when that candidate is installed
separately. Capability stage 5 and routing support describe this source release;
they do not establish that any workspace has activated it.

The measured routes include `admin`, `console` and remote doctor.
[Administration](ADMINISTRATION.md) uses the same profile resolution and
backend pin. Keep both the previous runtime and the private receipt directory
when rolling back the launcher.

## Inputs and preparation

Run the preparer from a reviewed, committed checkout with CPython 3.6 or newer.
The resolved interpreter must be a regular executable owned by the user or root,
without group/world write permission. Its absolute path is embedded. Python and
its system libraries are trusted; preparation refuses an unsafe interpreter
instead of silently selecting another one. CPython 3.6 runtime remains untested.

Preparation accepts two measured legacy inputs:

- Original v1: 28,069 bytes, SHA-256
  `dea6431f83fd29d041137ee51c846e634d5d73e9b166b9d462227cf5c378a32f`.
- Current v2, including `copy-job`: 31,039 bytes, SHA-256
  `ce1eeb775d179d6497b98162b79560b8c3021ac6e16d4013254bda0e93089713`.
  Exact input bytes are included in `fixtures/legacy_jx_v2.sh`.

The selected legacy body is appended unchanged. Unknown inputs remain refused.
Original v1 characterization remains separate from v2 copy-job guard checks.
The sample digest pins the macOS arm64 build of `0.10.1-ext.5` from the
[public jkit fork](https://github.com/nurimamedov/jkit/tree/d0cdc239fe696a2d1180bda522deaf31595520fe). Build with Go 1.26.0,
`CGO_ENABLED=0`, `-buildvcs=false -trimpath` and the release version in
`-ldflags` as described by the backend build guide. SHA-256 of that build is
`071ae19d4f42c9ec774c291b52ee79a6b58d9232992e6736906df21f75526f6b`.
Another platform requires a separately verified release digest in source.

After setting `TOOL_ROOT`, `LEGACY_WRAPPER`, `JKIT_BINARY`, and `CANDIDATE` to
absolute paths, create the candidate's parent directory with private permissions
and run:

```sh
python3 -I -S -B "$TOOL_ROOT/tools/jenkins-control/prepare_jx_wrapper.py" \
  --legacy-wrapper "$LEGACY_WRAPPER" --jkit-binary "$JKIT_BINARY" --out "$CANDIDATE"
```

The destination must be new, with an existing user-owned parent directory that
is not group/world writable. Use canonical paths; symlink parents and existing
destinations, including dangling symlinks, are rejected. Input wrappers and
binaries are measured without executing them. Dirty or uncommitted runtime
bytes are refused even when Git's index marks them assume-unchanged.

For offline review, use an isolated layout such as
`.local-verification/candidate/ci/tools/jx`. Legacy workspace paths derive from
the candidate's directory, so its legacy commands resolve against that isolated
workspace. Run its legacy checks only with the closed fixture environment.
A future candidate placed beside the real `ci/tools/jx` would resolve the real
workspace secrets and helpers. Merely generating an artifact elsewhere does not
prove that those legacy integrations work after installation.

## Routing and authentication

Only the first argument selects the new interface:

- Commands: `capabilities`, `doctor`, `admin`, `console`, `status`, `stages`, `tests`, `diff`,
  `context`, `triage`, `diagnose`, `history`, `gate`, `op`, `config`, `operations`, `queue`, `artifacts`,
  `build`, `abort`, `copy-job`, `create-scm-job`, `running`, `inspect`, `sources`, `wait`.
  Root `--help`/`-h` describes this interface; `help` retains the legacy help route.
- Global options: `--protocol`, `--profile` (including `=value`), `--json`,
  `--jsonl`, `--text`, `-y`, `--yes`, `--async`, `--wait`.

The original arguments pass unchanged to the Python parser. Global options go
before the command; command-specific options follow it. Once selected, the new
interface never falls back to legacy execution, including on parsing, startup,
backend, or policy errors. Values or targets named `config` or `status` cannot
change routing. All other first arguments retain the exact original shell body,
including legacy `help`, unknown commands, `--tool-root`, and `--tool-sha`.
For new-interface help use `candidate config --help` or
`candidate config plan --help`. Plain `candidate log` retains legacy routing;
use `candidate --json log` or `candidate --text log` for bounded structured
snapshots. Global `--text` selects readable output without changing JSON defaults.

New routes run before the shell sources `ci/.secrets/ci-connections.env`.
They use jkit's authentication configuration or explicitly exported environment.
`GITLAB_TOKEN`, when needed for gate verification, must be exported explicitly;
gate/config backends continue excluding it from jkit subprocesses. No credential
value is embedded in the candidate. `JX_ENGINE` and legacy tool-root/SHA options
retain their legacy meanings; new routes use the pinned jkit backend.

The direct Python interface also accepts `JX_JKIT_BIN`, an absolute executable
regular file. Invalid explicit values never fall back to PATH. Direct-module
reads retain ext.2/3/4 compatibility and gates ext.3/4 compatibility. The
generated wrapper overrides ambient `JX_JKIT_BIN` with its pinned `0.10.1-ext.5` path.

## Runtime checks and limits

Before importing the core, isolated Python verifies the launcher digest, pinned
Git HEAD, runtime Git status, and each committed source/schema digest. This
includes the shared `job_control.py` policy module. A source-only loader compiles
the measured bytes, ignoring Python caches, native modules and ambient import
paths. Extra package Python source is rejected even when ignored by Git.
Changing the checkout HEAD, runtime files, launcher, or backend invalidates the
candidate. Keep the pinned checkout and binary at their prepared locations.

Startup uses a five-second shared validation budget, bounded Git output, file
sizes and tree size. Gate/config receive the original bootstrap timestamp, so
validation time consumes their requested timeout; an expired budget cannot
authorize a later operation. Startup may itself consume up to five seconds even
when the requested operation timeout is shorter. Ordinary CLI exit codes and
human/machine diagnostics are preserved. Startup failures emit one safe JSON
error (`wrapper_unavailable`, exit 5), without private paths or raw stderr.

This is local integrity checking within a trusted owner-controlled checkout,
interpreter, candidate and binary directory. It is not a sandbox against root or
a hostile process running as the same user. In particular, hashing before
executing the backend does not eliminate concurrent same-user replacement.

Caller cwd is retained for relative XML/export paths and profile selection.
`capabilities` and `doctor` make no Jenkins calls; all pinned runtime inputs must
still be present. Doctor may initialize its private journal. `--yes` supplies no
approval. Existing request-hash approval, post-uncertainty reconciliation and
separate rollback approval remain unchanged. Wrapper restoration never rolls
back Jenkins changes or deletes the operation journal.

## Verification and later activation

Run from the repository root, using a preparation-compatible interpreter:

```sh
env JX_LEGACY_WRAPPER="$LEGACY_WRAPPER" JX_TEST_JKIT_BIN="$JKIT_BINARY" \
  python3 -m unittest discover -s tools/jenkins-control -p 'test_*.py'
bash -n "$CANDIDATE"
"$CANDIDATE" --json capabilities
```

Wrapper tests use private Git checkouts, fake backends and loopback Jenkins.
The compiled-backend test commits a transport-only host rewrite into its private
fixture source before preparation. Production has no host-override test hook.
The compiled artifact itself is measured against the production digest.

After publication is authorized, validate the pushed branch using the existing
workspace entrypoint:

```sh
ci/tools/jx verify-ci-change feature/jx-wrapper-integration
```

Retain its exact source SHA and Jenkins build URL. This gate is separate from
installation. After approval for activation, retain the measured legacy wrapper
as a private backup, install the reviewed candidate at the intended
`ci/tools/jx` path, and check local capabilities/doctor followed by an authorized
read-only Jenkins check. Do not infer authority for a build or configuration
update from installation. Restore the saved wrapper bytes to undo routing;
retain the pinned checkout/backend and journal for outstanding operations.


Detached workers freeze the same backend executable at launch and remeasure it
before every step; they do not use a new PATH-selected backend. They also freeze
all package Python/schema bytes plus the launcher and legacy control helper.
The retained legacy body is still byte-identical. Commands promoted to the unified
namespace now use its errors and protocol instead of legacy text/Java CLI calls.


## Agent discovery and the PATH launcher

The maintained installation exposes a small PATH `jx` shell launcher which
executes the real workspace `ci/tools/jx` path. Use an exec launcher, not a symlink:
legacy helpers derive workspace paths from the invoked wrapper location.
The unrelated Jenkins X / JayeX executable is not required.

Ship [AGENT_GUIDE.md](AGENT_GUIDE.md), README.md and this document together in
`ci/tools/jx-docs/`; expose the guide as `ci/tools/JX_AGENT_GUIDE.md` and link it
from workspace AGENTS.md and CLAUDE.md. Codex loads AGENTS.md; Claude imports it
through CLAUDE.md. A nested Markdown file alone is not automatic discovery.

Editing a development checkout does not update the pinned installed help.
Commit reviewed changes, retain outstanding workers' old runtime, create an
independent persistent checkout, prepare a new candidate, then atomically
replace the workspace wrapper after checking its current hash. Save previous
bytes/mode and candidate hashes for rollback. Check installed help and local
capabilities/doctor after activation. Docs-only jkit edits do not require a new
backend binary; keep the approved backend digest unchanged.


`diagnose` is now promoted to the unified namespace, including plain command and
nested help routing. It emits bounded JSON by default; use `--text` for humans.
`history` exposes the bounded cross-build stage matrix. Plain `log` remains
legacy; explicit `--json log` / `--text log` uses the redacted head/tail adapter.
Generated routing changes do not modify the retained legacy shell fixture.
