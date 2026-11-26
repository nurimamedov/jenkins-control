# jx — a safe Jenkins control plane for agents and scripts

`jx` gives AI coding agents and scripts one stable protocol for Jenkins: every command returns a versioned JSON envelope with explicit status, evidence limits and recovery steps, and every write is planned, approved and journaled. It wraps [jkit](https://github.com/nurimamedov/jkit) (a Go Jenkins CLI; this is the fork with the extensions jx needs).

It was built for a CI with 30+ pipelines where agents diagnosed failed builds and made controlled changes. Product, host and repository names are replaced with neutral ones (`ALPHA`, `BETA`, `example.com`); the code and its 612 tests are otherwise as they ran.

## Why it exists

Agents read Jenkins badly in predictable ways: they treat exit code 0 as a green build, read a still-running `SUCCESS`, dump whole consoles, retry an uncertain write and trigger a second build. jx closes each of those gaps:

- **One envelope.** `status`, `error.code`, `warnings`, `limits.omittedItems`, `nextActions` and `operationId` on every response. Exit codes separate usage (2), auth (3), policy (4), drift or stale evidence (5), backend read failure (6) and an uncertain side effect (7).
- **Bounded evidence.** Logs are head/tail samples with literal filters; pages are capped and continued by cursor over an immutable, redacted snapshot. An empty sample is reported as a gap, never as a clean log.
- **Diagnosis, not guesses.** `diagnose` samples the console and up to four failed stages by node ID and emits findings with a tentative category (product, test, fixture, stand, infra, CI-config). `triage` compares stages, tests and parameters with the last green build; `history` builds a stage matrix across builds. A suspicious `SUCCESS` is flagged.
- **Writes that cannot run twice.** `build`, `abort`, `copy-job`, `create-scm-job` and declared configuration go through a durable local journal with idempotency keys. `--plan` records a request; an exact request hash is approved before execution; a lost response is reconciled by reading the queue and recent builds, never by posting again.
- **Exact-SHA gates.** A gate runs a pipeline for one branch at one commit and proves which revision the build actually used.
- **Redaction everywhere.** Tokens, credential IDs and URL userinfo are removed before anything is printed or saved.

## Layout

```
tools/jenkins-control/
  jx_control/            the control plane (Python 3, standard library only)
  jx_control/profiles/   where jx may operate: Jenkins origin, repositories, job prefixes
  jx_control/schemas/v1/ JSON schemas of every result
  job_control.py         job catalog planning and verification
  prepare_jx_wrapper.py  builds a pinned wrapper that measures its own source before running
  AGENT_GUIDE.md         the guide agents read before using jx
  test_*.py              612 tests
```

To use it with your own Jenkins, edit [`profiles/alpha_beta.py`](tools/jenkins-control/jx_control/profiles/alpha_beta.py): the Jenkins origin, repository remotes and job folder prefixes. jx refuses to run outside a checkout whose `origin` matches a profile remote. The backend needs `JKIT_SCM_ROOTS` for `create-scm-job` and optionally `JKIT_ARTIFACT_STATIC_HOST` for redirected artifact downloads (see the jkit fork). The wrapper pins the exact jkit build by SHA-256 (`APPROVED_JKIT_SHA256` in `prepare_jx_wrapper.py`); replace it with the hash of your own build.

## Running

```sh
cd tools/jenkins-control
python3 -m jx_control --json capabilities
python3 -m jx_control --json diagnose ALPHA/example 42
```

See [AGENT_GUIDE.md](tools/jenkins-control/AGENT_GUIDE.md) for the command map and [README](tools/jenkins-control/README.md) for details.

## Tests

```sh
git remote set-url origin https://gitlab.example.com/products/alpha/alpha_ci.git   # the example profile's remote
cd tools/jenkins-control
python3 -m unittest discover -p 'test_*.py'
JX_TEST_JKIT_BIN=/path/to/jkit python3 -m unittest discover -p 'test_*.py'   # also against a real backend
```

Tested on Python 3.12. On Python 3.14, `argparse` checks the terminal for colored help, which trips four tests that forbid any terminal access.

## License

MIT
