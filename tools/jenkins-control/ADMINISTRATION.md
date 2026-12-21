# Jenkins administration with jx

Run in an alpha_ci or beta_ci checkout. The admin, console and remote doctor
commands need the pinned jkit 0.10.1-ext.5 build. Plain `jx --json doctor`
checks only the local environment.

## Inspect Jenkins

```sh
jx --json doctor --remote
printf '%s\n' '{"job":"ALPHA"}' | jx --json admin pipeline list
printf '%s\n' '{"job":"BETA","query":"smoke"}' | jx --json admin pipeline search
printf '%s\n' '{"job":"ALPHA/example"}' | jx --json admin pipeline params
printf '%s\n' '{"store":"folder","folder":"ALPHA"}' | jx --json admin credentials list
printf '%s\n' '{"store":"folder","folder":"ALPHA","id":"example"}' | jx --json admin credentials usage
printf '%s\n' '{}' | jx --json admin system queue
printf '%s\n' '{"job":"ALPHA/example","build":"42","stage":"Build","timeout":"60"}' |
  jx --json admin evidence wait-stage --timeout 90
jx --jsonl console ALPHA/example 42 --regex 'ERROR|Exception' --tail 100 --follow --timeout 60
```

Replace the sample jobs, IDs and build numbers. Each admin request takes one
JSON object on stdin, up to 1 MiB. Use strings even for build numbers.
The outer timeout accepts 1–120 seconds and defaults to 30. Allow extra
time for a stage wait beyond its inner timeout.

Inspect `data.state` for the request and `data.data` for the result. Check
`valid`, `complete`, `gaps`, `verified` and the inner `state` when present.
Console output ends with a `data.type=summary` envelope. A timeout, a limit
or a missing summary means the sample is incomplete. RE2 filters apply
after masking. The wrapper accepts up to 8 MiB of process output.

## Plan and approve a change

1. Choose a unique, nonsecret key. Pipe secrets directly from a trusted
   store. Keep them out of arguments, history and reports.
2. Supply `--idempotency-key KEY`. Review the target, input and preconditions
   in the plan. Confirm `data.state=planned` and obtain explicit approval.
3. Repeat the same input and key with `--approve HASH` using the original
   `data.requestHash`. Changed inputs or preconditions invalidate approval.
   The commands run in the foreground and reject `--yes` and `--async`.
4. If the response is lost or the exit code is 7, read the receipt using
   the same profile, configuration directory and key. Check Jenkins before
   taking further action. Never retry an uncertain write with a new key.

These commands preview a change and look up its receipt after a separately
approved submission.

```sh
printf '%s\n' '{"job":"ALPHA/example"}' |
  jx --json admin pipeline disable --idempotency-key change-42
jx --json admin local receipt --idempotency-key change-42
```

A plan creates no receipt. Before submission, jkit reserves the key in
the private local `admin-receipts` directory. Another machine cannot see
the reservation. Exit 4 means the approval did not match. Check Jenkins
after `accepted` or `submitted` to verify the effect. After rotation only
metadata is available. With `secretVerified=false` the replacement value
remains unverified. The client cannot retrieve the old secret. Reversing
a change requires a new plan. No server lock spans preflight and submission.

## Actions

| Domain | Actions |
|---|---|
| credentials | domains, list, metadata, usage, create, rotate, delete |
| jobs | create-folder, create-freestyle, create-multibranch, copy, move, rename, delete, patch, history, rollback, fingerprint, drift |
| pipeline | list, search, params, changes, lint, scan, index, enable, disable, cancel, input, approve, deny, rebuild, replay, restart |
| system | health, queue, nodes, node, node-offline, node-online, node-connect, quiet-down, cancel-quiet-down, permissions, roles, libraries, library-default-version, plugins, plugin-updates, plugin-install, script-approvals |
| evidence | downstream, wait-stage, export |
| archives | list, download |
| local | receipt |

Job operations cover ALPHA and BETA. Only archive listing and download
allow a specific GAMMA build. Controller changes, nodes, plugins and
system credentials can affect every project. Jenkins enforces permissions.
Credential usage, permissions and downstream graphs may be incomplete.
Downloads and HTML exports write private local files immediately.

For drift checks, run `jobs fingerprint` on the XML from the selected Git
commit. Map full job names to `configuration_sha256` values and supply the
map as a JSON string in `manifest` alongside `folder` to `jobs drift`.
Generate XML first for Job DSL. Rollback needs a Job Config History
revision and the current configuration fingerprint.

See the [jkit field reference](https://github.com/nurimamedov/jkit/blob/d0cdc239fe696a2d1180bda522deaf31595520fe/docs/administration.md).
Direct clients use `jkit admin DOMAIN ACTION --json` and `--apply HASH`.
The jkit response places state and hash at the top level.
