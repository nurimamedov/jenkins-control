# Read-only Jenkins MCP server

Install the optional Python dependency with `python3 -m pip install -r requirements.txt`.
Run `python3 -I server.py` over stdio. The server exposes `diagnose`,
`compare_with_last_green`, `stage_log` and `job_info`. It has no write tools.

Set `JX_PATH` to the measured jx wrapper, `JX_CHECKOUT` to a compatible
checkout, `JENKINS_URL` to the same controller as the profile and
`JKIT_PINNED` to the matching backend. The server uses jkit for parameter
definitions and reads outside the sample jx job prefixes. Keep these
executables and the checkout under your control.

For optional job hints set `JX_HINTS_DIR` to a trusted directory containing
`alpha.properties` or `beta.properties`. For example, `jobs.smoke=ALPHA/ci/smoke`
suggests a path when Jenkins reports a missing job named smoke. Hints come
only from these files. They establish neither presence nor access. The
server never retries the request with a different path.

The diagnostic tools report bounded samples. Treat missing stages, unavailable
parameters and partial logs as evidence gaps. Run the local tests from this
directory with `python3 -m unittest discover -s tests`.
