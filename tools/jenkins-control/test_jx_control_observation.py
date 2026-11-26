"""Exercise the CLI through a local fake jkit executable, never live Jenkins."""
import copy
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from jx_control import cli, observation, protocol


JOB = "ALPHA/ci-ops/lib_test"
ORIGIN = "https://jenkins.example.com"
URL = ORIGIN + "/job/ALPHA/job/ci-ops/job/lib_test/"


def build(number=42):
    return {"number": number, "result": "FAILURE", "building": False,
            "duration": 1234, "timestamp": 1750000000000,
            "url": URL + str(number) + "/",
            "actions": [{"parameters": [{"name": "PASSWORD", "value": "hidden-action-secret"}]}]}


def report(statuses):
    cases = [{"className": "Example", "name": name, "status": status,
              "duration": 0.25, "errorDetails": ""} for name, status in statuses]
    return {"passCount": sum(row["status"] in ("PASSED", "FIXED") for row in cases),
            "failCount": sum(row["status"] in ("FAILED", "REGRESSION") for row in cases),
            "skipCount": sum(row["status"] == "SKIPPED" for row in cases),
            "suites": [{"name": "suite", "cases": cases}]}


FAKE = r'''
import json, os, sys, time
with open(os.environ["JX_TEST_DATA"]) as stream:
    data = json.load(stream)
args = sys.argv[1:]
with open(os.environ["JX_TEST_CALLS"], "a") as stream:
    stream.write(json.dumps(args) + "\n")
if args == ["--version"]:
    print(data.get("version", "jkit version 0.6.0-ext.2"))
    sys.exit(0)
end = next((i for i, value in enumerate(args) if value.startswith("--")), len(args))
key = args[0] + ":" + ",".join(args[2:end])
response = data["responses"][key]
if response.get("mode") == "flood":
    while True:
        os.write(1, b"x" * 4096)
if response.get("mode") == "sleep":
    time.sleep(10)
if response.get("stderr"):
    print(response["stderr"], file=sys.stderr)
if "raw" in response:
    sys.stdout.write(response["raw"])
elif "value" in response:
    print(json.dumps(response["value"]))
sys.exit(response.get("exit", 0))
'''


class ObservationTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = pathlib.Path(self.directory.name)
        self.fixture = root / "fixture.json"
        self.calls = root / "calls.jsonl"
        executable = root / "jkit"
        executable.write_text("#!" + sys.executable + "\n" + FAKE)
        executable.chmod(0o700)
        self.environ = {"PATH": str(root), "JX_TEST_DATA": str(self.fixture),
                        "JX_TEST_CALLS": str(self.calls), "JX_STATE_DIR": str(root / "state")}
        self.data = {"responses": {
            "status:": {"value": [build()]},
            "status:42": {"value": build()},
            'artifacts:42': {'value': []},
            "test:42": {"value": report([("old", "FAILED"), ("new", "REGRESSION"),
                                         ("passed", "PASSED"), ("fixed", "FIXED"), ("skip", "SKIPPED")])},
            "test:41": {"value": report([("old", "FAILED"), ("new", "PASSED")])},
            "stages:42": {"value": [{"id": "17", "name": "Compile", "path": "Branch/Compile",
                                      "type": "STAGE", "status": "FAILED", "durationMillis": 12}]},
            "diff:41,42": {"value": {"job": JOB, "build1": 41, "build2": 42,
                                      "result1": "SUCCESS", "result2": "FAILURE",
                                      "paramDiffs": [{"name": "BRANCH", "old": "old", "new": "new"}]}}
        }}

    def invoke(self, args):
        self.fixture.write_text(json.dumps(self.data))
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["--json", "--profile", "alpha-beta"] + args,
                        environ=self.environ, stdout=out, stderr=err)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(len(out.getvalue().splitlines()), 1)
        value = json.loads(out.getvalue())
        protocol.validate_envelope(value)
        self.assertLessEqual(len(out.getvalue().encode("utf-8")), observation.MAX_ENVELOPE_BYTES)
        return code, value, out.getvalue()

    def recorded(self):
        return [json.loads(line) for line in self.calls.read_text().splitlines()] if self.calls.exists() else []

    def test_stage_start_times_include_null_for_unstarted_or_legacy_nodes(self):
        rows = self.data['responses']['stages:42']['value']
        rows.append(dict(rows[0], id='18', startTimeMillis=1750000000123))
        code, value, text = self.invoke(['stages', JOB, '42'])
        self.assertEqual(code, 0, text)
        self.assertEqual([s['startTimeMillis'] for s in value['data']['items']], [None, 1750000000123])
        rows[1]['startTimeMillis'] = True
        code, value, text = self.invoke(['stages', JOB, '42'])
        self.assertEqual(value['error']['code'], 'backend_invalid_response', text)

    def test_patched_backend_reports_its_actual_version(self):
        self.data["version"] = "jkit version 0.6.0-ext.2"
        for command, builds in (("status", ["42"]), ("stages", ["42"]),
                                ("tests", ["42"]), ("diff", ["41", "42"])):
            code, value, text = self.invoke([command, JOB] + builds)
            self.assertEqual(code, 0, text)
            self.assertEqual(value["data"]["backend"]["version"], "0.6.0-ext.2")
            if command == "diff":
                self.assertFalse(value["data"]["complete"])
                self.assertNotIn("suppresses stage/test fetch errors", text)

    def test_diff_preserves_parallel_stage_and_test_class_identities(self):
        payload = self.data['responses']['diff:41,42']['value']
        payload['stageDiffs'] = [
            {'name': 'Test', 'path': 'Linux/Test', 'old': 'SUCCESS', 'new': 'FAILURE'},
            {'name': 'Test', 'path': 'Windows/Test', 'old': 'FAILURE', 'new': 'SUCCESS'}]
        payload['testDiffs'] = [
            {'suite': 'suite', 'className': 'A', 'test': 'same', 'old': 'PASSED', 'new': 'FAILED'},
            {'suite': 'suite', 'className': 'B', 'test': 'same', 'old': 'FAILED', 'new': 'FIXED'}]
        code, value, text = self.invoke(['diff', JOB, '41', '42'])
        self.assertEqual(code, 0, text)
        self.assertEqual([row['path'] for row in value['data']['items'] if row['kind'] == 'stage'],
                         ['Linux/Test', 'Windows/Test'])
        self.assertEqual([row['className'] for row in value['data']['items'] if row['kind'] == 'test'], ['A', 'B'])
        self.fixture.write_text(json.dumps(self.data))
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(['--text', '--profile', 'alpha-beta', 'diff', JOB, '41', '42'],
                        environ=self.environ, stdout=out, stderr=err)
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn('Linux/Test', out.getvalue())
        self.assertIn('className=A', out.getvalue())

    def test_diff_rejects_malformed_qualified_identity(self):
        self.data['responses']['diff:41,42']['value']['stageDiffs'] = [
            {'name': 'Test', 'path': 12, 'old': 'SUCCESS', 'new': 'FAILURE'}]
        code, value, text = self.invoke(['diff', JOB, '41', '42'])
        self.assertEqual(code, 6, text)
        self.assertEqual(value['error']['code'], 'backend_invalid_response')

    def test_patch_version_does_not_allow_unverified_versions(self):
        for version in ("0.6.0", "0.6.0-ext.1", "0.6.0-ext.5", "0.6.0-ext.2-dirty", "0.6.1", "0.7.0"):
            self.calls.unlink() if self.calls.exists() else None
            self.data["version"] = "jkit version " + version
            code, value, text = self.invoke(["status", JOB, "42"])
            self.assertNotEqual(code, 0, text)
            self.assertEqual(value["error"]["code"], "backend_incompatible")
            self.assertEqual(self.recorded(), [["--version"]], "reject before a remote read")

    def test_patched_missing_report_is_no_data(self):
        self.data["version"] = "jkit version 0.6.0-ext.2"
        self.data["responses"]["test:42"] = {"value": None}
        code, value, text = self.invoke(["tests", JOB, "42"])
        self.assertNotEqual(code, 0, text)
        self.assertEqual(value["error"]["code"], "backend_no_data")

    def test_reads_use_explicit_host_and_numeric_builds(self):
        for command in ("status", "stages", "tests"):
            with self.subTest(command=command):
                self.calls.unlink() if self.calls.exists() else None
                code, value, text = self.invoke([command, URL + "42/"])
                self.assertEqual(code, 0, text)
                self.assertEqual(value["target"]["builds"], [42])
                self.assertEqual(value["data"]["backend"], {"name": "jkit", "version": "0.6.0-ext.2"})
                self.assertNotIn("hidden-action-secret", text)
                calls = self.recorded()
                self.assertEqual(calls[0], ["--version"])
                self.assertEqual(calls[1][:3], ["test" if command == "tests" else command, JOB, "42"])
                self.assertIn("--json", calls[1])
                self.assertEqual(calls[1][calls[1].index("--host") + 1], ORIGIN)

    def test_log_snapshot_resolves_and_verifies_latest_without_follow(self):
        self.data['responses']['log:42'] = {'raw': 'start\nERROR token=private-value\nfinish\n'}
        code, value, text = self.invoke(['log', JOB, '--tail', '20', '--stage', 'Build_1.12.1'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['target']['builds'], [42])
        self.assertEqual(value['data']['summary']['lineCount'], 3)
        self.assertEqual(value['data']['items'][1]['text'], 'ERROR token=[REDACTED]')
        self.assertFalse(value['data']['complete'])
        self.assertNotIn('private-value', text)
        calls = self.recorded()
        self.assertEqual([row[0] for row in calls], ['--version', 'status', 'status', 'log'])
        self.assertIn('--tail', calls[-1])
        self.assertEqual(calls[-1][calls[-1].index('--tail') + 1], '20')
        self.assertEqual(calls[-1][calls[-1].index('--stage') + 1], 'Build_1.12.1')
        self.assertNotIn('--follow', calls[-1])

    def test_log_filter_is_literal_and_applied_after_redaction(self):
        self.data['responses']['log:42'] = {'raw': 'ERROR [x]\npassword=hidden-secret\nerror other\n'}
        for contains, count in (('[x]', 1), ('hidden-secret', 0), ('ERROR', 1)):
            code, value, text = self.invoke(['log', JOB, '42', '--contains', contains])
            self.assertEqual(code, 0, text)
            self.assertEqual(value['data']['summary']['matchedCount'], count)
            self.assertEqual(len(value['data']['items']), count)
            self.assertNotIn('hidden-secret', text)

    def test_log_masks_copied_build_parameter_values_before_filtering(self):
        self.data['responses']['status:42']['value']['actions'][0]['parameters'].append(
            {'name': 'API_TOKEN', 'value': {'nested': ['structured-action-secret']}})
        self.data['responses']['log:42'] = {'raw': 'copied hidden-action-secret\nstructured-action-secret\n'}
        code, value, text = self.invoke(['log', JOB, '42'])
        self.assertEqual(code, 0, text)
        self.assertNotIn('hidden-action-secret', text)
        self.assertNotIn('structured-action-secret', text)
        code, value, text = self.invoke(['log', JOB, '42', '--contains', 'hidden-action-secret'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['items'], [])

    def test_log_long_line_retains_final_diagnostic(self):
        self.data['responses']['log:42'] = {'raw': 'x' * 6000 + ' FINAL FAILURE\n'}
        code, value, text = self.invoke(['log', JOB, '42'])
        self.assertEqual(code, 0, text)
        self.assertTrue(value['data']['items'][0]['text'].endswith(' FINAL FAILURE'))
        self.assertGreater(value['limits']['omittedBytes'], 0)

    def test_log_truncation_retains_tail_and_sample_line_numbers(self):
        self.data['responses']['log:42'] = {'raw': '\n'.join('line %d' % i for i in range(200))}
        code, value, text = self.invoke(['log', JOB, '42', '--tail', '200', '--limit', '2'])
        self.assertEqual(code, 0, text)
        self.assertEqual([row['text'] for row in value['data']['items']], ['line 198', 'line 199'])
        self.assertEqual([row['sampleLine'] for row in value['data']['items']], [199, 200])
        self.assertEqual(value['limits']['omittedItems'], 198)

    def test_log_rejects_invalid_options_before_backend(self):
        for args in (['--tail', '0'], ['--tail', '1001'], ['--stage', 'bad\nname'],
                     ['--contains', ''], ['--tail', 'not-a-number']):
            code, value, text = self.invoke(['log', JOB, '42'] + args)
            self.assertEqual(code, 2, text)
        self.assertEqual(self.recorded(), [])

    def test_log_wrong_build_identity_is_fatal_before_log_read(self):
        self.data['responses']['status:42'] = {'value': build(43)}
        code, value, text = self.invoke(['log', JOB, '42'])
        self.assertEqual(value['error']['code'], 'backend_invalid_response', text)
        self.assertFalse(any(row[0] == 'log' for row in self.recorded()))

    def test_new_failures_accepts_explicit_older_baseline(self):
        self.data['responses']['test:39'] = {'value': report([('old', 'FAILED')])}
        code, value, text = self.invoke(['tests', JOB, '42', '--new-failures', '--baseline', '39'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['summary']['baselineBuild'], 39)
        self.assertEqual([row['name'] for row in value['data']['items']], ['new'])
        self.assertFalse(any(row[:3] == ['test', JOB, '41'] for row in self.recorded()))

    def test_explicit_test_baseline_must_be_older_and_requested(self):
        for args in (['--baseline', '39'], ['--new-failures', '--baseline', '42'],
                     ['--new-failures', '--baseline', '43']):
            code, value, text = self.invoke(['tests', JOB, '42'] + args)
            self.assertEqual(code, 2, text)
        self.assertEqual(self.recorded(), [])

    def test_new_failures_rejects_ambiguous_selected_report(self):
        self.data['responses']['test:42'] = {'value': report([('same', 'FAILED'), ('same', 'PASSED')])}
        code, value, text = self.invoke(['tests', JOB, '42', '--new-failures'])
        self.assertEqual(code, 6, text)
        self.assertEqual(value['error']['code'], 'backend_invalid_response')

    def test_read_deadline_includes_preparation(self):
        self.fixture.write_text(json.dumps(self.data))
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(['--json', '--profile', 'alpha-beta', 'status', JOB, '42', '--timeout', '1'],
                        environ=self.environ, stdout=out, stderr=err, started=0)
        self.assertEqual(code, 6, out.getvalue())
        self.assertEqual(json.loads(out.getvalue())['error']['code'], 'backend_timeout')
        self.assertEqual(self.recorded(), [])

    def test_log_empty_sample_and_backend_warning_are_explicit(self):
        self.data['responses']['log:42'] = {'raw': '', 'stderr': 'token=stderr-secret'}
        code, value, text = self.invoke(['log', JOB, '42'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['summary']['matchedCount'], 0)
        self.assertFalse(value['data']['complete'])
        self.assertTrue(value['warnings'])
        self.assertNotIn('stderr-secret', text)

    def test_text_output_escapes_terminal_control_and_redacts(self):
        self.data['responses']['log:42'] = {'raw': '\x1b[2JERROR token=hidden-secret\n'}
        self.fixture.write_text(json.dumps(self.data))
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(['--text', '--profile', 'alpha-beta', 'log', JOB, '42'],
                        environ=self.environ, stdout=out, stderr=err)
        self.assertEqual(code, 0, err.getvalue())
        self.assertNotIn('\x1b', out.getvalue())
        self.assertNotIn('hidden-secret', out.getvalue())
        self.assertIn('ERROR', out.getvalue())

    def test_default_https_port_in_backend_url_is_the_same_origin(self):
        self.data["responses"]["status:42"] = {"value": dict(build(), url=ORIGIN + ":443/job/ALPHA/job/ci-ops/job/lib_test/42/")}
        code, value, text = self.invoke(["status", URL + "42/"])
        self.assertEqual(code, 0, text)
        self.assertEqual(value["data"]["items"][0]["url"], URL + "42/")
        code, value, text = self.invoke(["status", ORIGIN + ":443/job/ALPHA/job/ci-ops/job/lib_test/42/"])
        self.assertEqual(code, 0, text)
        self.assertEqual(value["target"]["builds"], [42])

    def test_non_default_port_is_still_another_origin(self):
        self.data["responses"]["status:42"] = {"value": dict(build(), url=ORIGIN + ":8443/job/ALPHA/job/ci-ops/job/lib_test/42/")}
        code, value, text = self.invoke(["status", URL + "42/"])
        self.assertNotEqual(code, 0, text)
        self.assertEqual(value["error"]["code"], "backend_invalid_response")

    def test_job_list_without_urls_derives_them_and_warns(self):
        rows = [dict(build(43), url=None), dict(build(42), url="")]
        self.data["responses"]["status:"] = {"value": rows}
        code, value, text = self.invoke(["status", JOB, "--limit", "2"])
        self.assertEqual(code, 0, text)
        self.assertEqual([row["url"] for row in value["data"]["items"]], [URL + "43/", URL + "42/"])
        self.assertIn(observation.URL_DERIVED_WARNING, value["warnings"])
        self.assertFalse(value["data"]["complete"])

    def test_single_build_without_url_is_still_rejected(self):
        self.data["responses"]["status:42"] = {"value": dict(build(), url=None)}
        code, value, text = self.invoke(["status", URL + "42/"])
        self.assertNotEqual(code, 0, text)
        self.assertEqual(value["error"]["code"], "backend_invalid_response")

    def test_latest_build_resolution_works_with_url_less_list(self):
        self.data["responses"]["status:"] = {"value": [dict(build(), url=None)]}
        code, value, text = self.invoke(["stages", JOB])
        self.assertEqual(code, 0, text)
        self.assertEqual(value["target"]["builds"], [42])

    def test_short_sensitive_named_env_flags_are_not_masked(self):
        self.environ["CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH"] = "1"
        self.environ["SOME_TOKEN_ENABLED"] = "true"
        code, value, text = self.invoke(["status", URL + "42/"])
        self.assertEqual(code, 0, text)
        self.assertEqual(value["data"]["items"][0]["url"], URL + "42/")
        self.assertNotIn("[REDACTED]", text)

    def test_long_sensitive_env_values_are_still_masked(self):
        self.environ["JENKINS_API_TOKEN"] = "lib_test-secret-value"
        self.data["responses"]["stages:42"] = {"value": [{"id": "17", "name": "uses lib_test-secret-value", "path": "x",
                                                          "type": "STAGE", "status": "FAILED", "durationMillis": 1}]}
        code, value, text = self.invoke(["stages", URL + "42/"])
        self.assertEqual(code, 0, text)
        self.assertNotIn("lib_test-secret-value", text)

    def test_latest_build_is_pinned_once(self):
        code, value, text = self.invoke(["tests", JOB, "--failed"])
        self.assertEqual(code, 0, text)
        self.assertEqual(value["target"]["builds"], [42])
        self.assertEqual([args[0] for args in self.recorded()], ["--version", "status", "test"])
        self.assertEqual(self.recorded()[-1][:3], ["test", JOB, "42"])
        self.assertEqual([row["name"] for row in value["data"]["items"]], ["old", "new"])
        self.assertEqual(value["data"]["summary"]["passCount"], 2)
        self.assertNotIn("--failed", self.recorded()[-1])

    def test_new_failures_exclude_existing_failures_and_non_failures(self):
        code, value, text = self.invoke(["tests", JOB, "42", "--new-failures"])
        self.assertEqual(code, 0, text)
        self.assertEqual([row["name"] for row in value["data"]["items"]], ["new"])
        self.assertEqual(value["data"]["summary"]["baselineBuild"], 41)
        self.assertEqual([args[:3] for args in self.recorded()[1:]], [["test", JOB, "42"], ["test", JOB, "41"]])

    def test_new_failure_identity_includes_class_and_suite(self):
        self.data["responses"]["test:41"]["value"]["suites"][0]["cases"][0]["className"] = "Other"
        code, value, text = self.invoke(["tests", JOB, "42", "--new-failures"])
        self.assertEqual(code, 0, text)
        self.assertEqual([row["name"] for row in value["data"]["items"]], ["old", "new"])

    def test_missing_baseline_does_not_fall_back_to_all_failures(self):
        self.data["responses"]["test:41"] = {"raw": "", "stderr": "No test results for build #41"}
        code, value, unused_text = self.invoke(["tests", JOB, "42", "--new-failures"])
        self.assertEqual(code, 5)
        self.assertEqual(value["error"]["code"], "baseline_unavailable")

    def test_missing_report_is_not_an_empty_success(self):
        self.data["responses"]["test:42"] = {"raw": "", "stderr": "No test results"}
        code, value, unused_text = self.invoke(["tests", JOB, "42"])
        self.assertEqual(code, 6)
        self.assertEqual(value["error"]["code"], "backend_no_data")

    def test_diff_sorts_builds_and_discloses_backend_limitations(self):
        code, value, text = self.invoke(["diff", JOB, "42", "41"])
        self.assertEqual(code, 0, text)
        self.assertEqual(value["target"]["builds"], [41, 42])
        self.assertFalse(value["data"]["complete"])
        self.assertIn("An empty diff does not prove complete build equality", " ".join(value["warnings"]))
        self.assertEqual(self.recorded()[-1][:4], ["diff", JOB, "41", "42"])

    def test_wrong_backend_identity_fails(self):
        for command, key, field, wrong in (("status", "status:42", "number", 99),
                                           ("diff", "diff:41,42", "job", "BETA/other")):
            with self.subTest(command=command):
                self.data["responses"][key]["value"][field] = wrong
                code, value, unused_text = self.invoke([command, JOB] + (["42"] if command == "status" else ["41", "42"]))
                self.assertEqual(code, 6)
                self.assertEqual(value["error"]["code"], "backend_invalid_response")

    def test_invalid_request_never_probes_backend(self):
        for args in (["tests", "https://other.invalid/job/ALPHA/job/foo/42/"],
                     ["tests", URL + "42/", "43"], ["status", "ALPHA/../secret"],
                     ["status", "ALPHA/%0afoo"], ["status", "ALPHA/%ZZ"],
                     ["status", "ALPHA/%2e%2e"], ["status", "--host", "other"],
                     ["tests", JOB, "-1"], ["tests", JOB, "01"],
                     ["tests", JOB, "42", "--limit", "0"],
                     ["tests", JOB, "42", "--timeout", "121"],
                     ["diff", JOB, "42"], ["diff", JOB, "42", "42"],
                     ["run", JOB]):
            with self.subTest(args=args):
                code, unused_value, unused_text = self.invoke(args)
                self.assertEqual(code, 2)
                self.assertEqual(self.recorded(), [])

    def test_beta_target_does_not_conflict_with_alpha_tool_checkout(self):
        self.data["responses"]["status:42"]["value"]["url"] = ORIGIN + "/job/BETA/job/Build_Full/42/"
        code, value, text = self.invoke(["status", "BETA/Build_Full", "42"])
        self.assertEqual(code, 0, text)
        self.assertEqual(value["profile"]["name"], "alpha-beta")

    def test_multibranch_encoded_slash_preserved(self):
        self.data["responses"]["status:42"]["value"]["url"] = ORIGIN + "/job/ALPHA/job/pipeline/job/feature%2Fbranch/42/"
        code, value, text = self.invoke(["status", ORIGIN + "/job/ALPHA/job/pipeline/job/feature%2Fbranch/42/"])
        self.assertEqual(code, 0, text)
        self.assertEqual(self.recorded()[-1][1], "ALPHA/pipeline/feature%2Fbranch")
        self.assertEqual(value["target"]["job"], "ALPHA/pipeline/feature%2Fbranch")

    def test_double_encoded_multibranch_url_is_preserved(self):
        url = ORIGIN + "/job/ALPHA/job/pipeline/job/feature%252Fbranch/42/"
        self.data["responses"]["status:42"]["value"]["url"] = url
        code, value, text = self.invoke(["status", url])
        self.assertEqual(code, 0, text)
        self.assertEqual(value["data"]["items"][0]["url"], url)
        self.assertEqual(self.recorded()[-1][1], "ALPHA/pipeline/feature%2Fbranch")

    def test_unknown_version_fails_before_remote_read(self):
        self.data["version"] = "jkit version 0.5.0"
        code, value, unused_text = self.invoke(["tests", JOB, "42"])
        self.assertEqual(code, 5)
        self.assertEqual(value["error"]["code"], "backend_incompatible")
        self.assertEqual(self.recorded(), [["--version"]])

    def test_strict_json_and_shapes_fail_safely(self):
        for raw in ('{"passCount":1,"passCount":2}', '{"duration":NaN}',
                    '[' * 40 + '0' + ']' * 40, '[]', '{', 'true'):
            with self.subTest(raw=raw):
                self.data["responses"]["test:42"] = {"raw": raw}
                code, value, unused_text = self.invoke(["tests", JOB, "42"])
                self.assertEqual(code, 6)
                self.assertEqual(value["error"]["code"], "backend_invalid_response")

    def test_backend_errors_hide_stderr_and_do_not_retry(self):
        self.data["responses"]["test:42"] = {"exit": 1, "stderr": "Authorization: Bearer never-show-this"}
        code, value, text = self.invoke(["tests", JOB, "42"])
        self.assertEqual(code, 6)
        self.assertEqual(value["error"]["code"], "backend_failed")
        self.assertNotIn("never-show-this", text)
        self.assertEqual(len(self.recorded()), 2)

    def test_free_text_and_parameter_values_are_redacted(self):
        self.environ["JENKINS_API_TOKEN"] = "environment-token-value"
        diff = self.data["responses"]["diff:41,42"]["value"]
        diff["paramDiffs"] = [{"name": "DEPLOY_PASSWORD", "old": "old-private-value", "new": "new-private-value"}]
        diff["newCommits"] = [{"hash": "abc1234", "author": "author", "message": "token=inline-value old-private-value environment-token-value https://user:pwd@example.invalid/path"}]
        code, value, text = self.invoke(["diff", JOB, "41", "42"])
        self.assertEqual(code, 0, text)
        for secret in ("old-private-value", "new-private-value", "inline-value", "environment-token-value", "user:pwd"):
            self.assertNotIn(secret, text)
        self.assertEqual(value["data"]["items"][0]["old"], "[REDACTED]")

    def test_test_diagnostics_redacted(self):
        self.data["responses"]["test:42"]["value"]["suites"][0]["cases"][0]["errorDetails"] = 'password="two secret words" Authorization: Bearer some-bearer-value'
        code, unused_value, text = self.invoke(["tests", JOB, "42"])
        self.assertEqual(code, 0, text)
        self.assertNotIn("two secret words", text)
        self.assertNotIn("some-bearer-value", text)

    def test_item_truncation_reports_exact_omitted_serialized_payload_bytes(self):
        code, full, text = self.invoke(["tests", JOB, "42"])
        self.assertEqual(code, 0, text)
        code, limited, text = self.invoke(["tests", JOB, "42", "--limit", "1"])
        self.assertEqual(code, 0, text)
        size = lambda items: len(json.dumps(items, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))
        self.assertEqual(limited["limits"]["omittedItems"], 4)
        self.assertEqual(limited["limits"]["omittedBytes"], size(full["data"]["items"]) - size(limited["data"]["items"]))
        self.assertFalse(limited["data"]["complete"])

    def test_final_byte_limit_accounts_for_json_escape_expansion(self):
        many = report([("test%d" % i, "FAILED") for i in range(15)])
        for case in many["suites"][0]["cases"]:
            case["errorDetails"] = "я\x01" * 3000
        self.data["responses"]["test:42"]["value"] = many
        code, value, text = self.invoke(["tests", JOB, "42"])
        self.assertEqual(code, 0, text[:1000])
        self.assertGreater(value["limits"]["omittedItems"], 0)
        self.assertGreater(value["limits"]["omittedBytes"], 0)

    def test_timeout_and_overflow_reap_process_and_close_pipes(self):
        real_popen = subprocess.Popen
        for mode, expected in (("sleep", "backend_timeout"), ("flood", "backend_output_limit")):
            processes = []
            def spawn(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                processes.append(process)
                return process
            self.data["responses"]["test:42"] = {"mode": mode}
            with self.subTest(mode=mode), mock.patch.object(observation.subprocess, "Popen", side_effect=spawn), mock.patch.object(observation, "MAX_BACKEND_BYTES", 4096):
                code, value, unused_text = self.invoke(["tests", JOB, "42", "--timeout", "1"])
                self.assertEqual(code, 6)
                self.assertEqual(value["error"]["code"], expected)
                self.assertTrue(all(process.poll() is not None for process in processes))
                self.assertTrue(all(process.stdout.closed and process.stderr.closed for process in processes))

    def test_summary_cannot_carry_secret_free_text(self):
        self.data["responses"]["diff:41,42"]["value"]["result1"] = "token=summary-secret"
        code, value, text = self.invoke(["diff", JOB, "41", "42"])
        self.assertEqual(code, 6)
        self.assertEqual(value["error"]["code"], "backend_invalid_response")
        self.assertNotIn("summary-secret", text)

    def test_v1_allows_extensions_without_exposing_unknown_backend_fields(self):
        self.data["responses"]["test:42"]["value"]["suites"][0]["cases"][0]["future"] = "backend-extra"
        code, value, text = self.invoke(["tests", JOB, "42"])
        self.assertEqual(code, 0, text)
        self.assertNotIn("backend-extra", text)
        value["data"]["future"] = {"version": 2}
        value["data"]["summary"]["future"] = True
        value["data"]["items"][0]["future"] = True
        protocol.validate_envelope(value)

    def test_public_result_rejects_wrong_item_types_and_summary(self):
        code, value, text = self.invoke(["tests", JOB, "42"])
        self.assertEqual(code, 0, text)
        for mutate in (lambda row: row["data"]["items"][0].update(duration=True),
                       lambda row: row["data"]["items"][0].pop("name"),
                       lambda row: row["data"]["summary"].update(matchedCount=0),
                       lambda row: row["data"].update(kind="diff"),
                       lambda row: row["data"]["execution"].update(actual="async")):
            broken = copy.deepcopy(value)
            mutate(broken)
            with self.assertRaises(ValueError):
                protocol.validate_envelope(broken)


if __name__ == "__main__":
    unittest.main()
