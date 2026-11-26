"""Context/triage regression checks through the bounded fake executable."""
import copy
import json
import unittest
from unittest import mock

from jx_control import protocol
import test_jx_control_observation as fixture


class ContextTest(unittest.TestCase):
    invoke = fixture.ObservationTest.invoke
    recorded = fixture.ObservationTest.recorded

    def setUp(self):
        fixture.ObservationTest.setUp(self)
        for number in (41, 42):
            detail = fixture.build(number)
            detail["result"] = "SUCCESS" if number == 41 else "FAILURE"
            detail["actions"] = [{"_class": "hudson.model.ParametersAction", "parameters": [
                {"name": "BETA_CORE_GIT_BRANCH", "value": "release"},
                {"name": "SOURCE_SHA", "value": "a" * 40},
                {"name": "BUILD_PASSWORD", "value": "private-value"}]}]
            detail["changeSets"] = [{"items": [{"commitId": "b" * 40, "msg": "change", "author": {"fullName": "author"}}]}]
            self.data["responses"]["status:%d" % number] = {"value": detail}
            self.data["responses"]["stages:%d" % number] = {"value": [
                {"id": "17", "name": "Compile", "path": "Branch/Compile", "type": "STAGE",
                 "status": "SUCCESS" if number == 41 else "FAILURE", "durationMillis": 12}]}
        self.data["responses"]["log:42"] = {"raw": "failure token=inline-secret\n" + fixture.ORIGIN + "/job/BETA/job/Build_Full/99/\n"}

    def run_workflow(self, kind="context", *args):
        code, value, text = self.invoke([kind, fixture.JOB] + list(args))
        self.assertEqual(code, 0, text)
        return value, text

    def section(self, value, name, number=42):
        return next(row for row in value["data"]["sections"] if row["name"] == name and row["build"] == number)

    def test_context_pins_latest_and_projects_linked_evidence(self):
        value, text = self.run_workflow()
        self.assertEqual(value["target"]["builds"], [42])
        self.assertEqual([row[0] for row in self.recorded()], ["--version", "status", "status", "stages", "test", 'artifacts', "log"])
        for call in self.recorded()[2:]:
            self.assertEqual(call[2], "42")
        log = self.recorded()[-1]
        self.assertEqual(log[log.index("--tail") + 1], "80")
        self.assertNotIn("--follow", log)
        self.assertNotIn("private-value", text)
        self.assertNotIn("inline-secret", text)
        self.assertFalse(value["data"]["complete"])
        self.assertEqual(self.section(value, "sourceRevisions")["reason"], "checkout_unverified")
        refs = [row for row in value["data"]["items"] if row["kind"] == "downstream"]
        self.assertEqual(refs[0]["relation"], "unverified_log_reference")
        self.assertEqual(refs[0]["number"], 99)
        self.assertTrue(all(row["evidence"].startswith(fixture.URL + "42/") for row in value["data"]["items"]))

    def test_context_exposes_artifact_metadata_without_reading_content(self):
        self.data['responses']['artifacts:42'] = {'value': [
            {'fileName': 'report.xml', 'relativePath': 'test reports/report.xml'}]}
        value, text = self.run_workflow('context', '42')
        rows = [row for row in value['data']['items'] if row['kind'] == 'artifact']
        self.assertEqual(len(rows), 1, text)
        self.assertEqual(rows[0]['url'], fixture.URL + '42/artifact/test%20reports/report.xml')
        self.assertEqual(self.section(value, 'artifacts')['state'], 'available')
        self.assertEqual(self.section(value, 'artifacts')['count'], 1)
        self.assertFalse(any('--download' in call for call in self.recorded()))

    def test_artifact_unavailability_is_distinct_from_empty_listing(self):
        self.data['responses']['artifacts:42'] = {'value': None}
        value, text = self.run_workflow('context', '42')
        self.assertEqual(self.section(value, 'artifacts')['state'], 'missing')
        self.assertEqual(self.section(value, 'artifacts')['reason'], 'backend_no_data')
        self.data['responses']['artifacts:42'] = {'value': []}
        value, text = self.run_workflow('context', '42')
        self.assertEqual(self.section(value, 'artifacts')['state'], 'available')
        self.assertEqual(self.section(value, 'artifacts')['count'], 0)

    def test_malformed_artifact_path_fails_whole_context(self):
        self.data['responses']['artifacts:42'] = {'value': [{'fileName': 'x', 'relativePath': '../escape'}]}
        code, value, text = self.invoke(['context', fixture.JOB, '42'])
        self.assertEqual(value['error']['code'], 'backend_invalid_response', text)

    def test_triage_compares_qualified_identities(self):
        value, text = self.run_workflow("triage", "42", "--baseline", "41")
        summary = value["data"]["summary"]
        self.assertEqual(summary["baselineBuild"], 41)
        self.assertEqual(summary["baselineSelection"], "explicit")
        self.assertEqual(summary["baselineResult"], "SUCCESS")
        self.assertEqual(summary["newFailedTestCount"], 1)
        self.assertEqual(summary["changedStageCount"], 1)
        self.assertEqual(len(summary["fingerprint"]), 64)
        self.assertNotIn("rootCause", text)
        self.assertEqual(sum(call == ["--version"] for call in self.recorded()), 1)
        self.assertTrue(all(call[0] in ("--version", "status", "stages", "test", 'artifacts', "log") for call in self.recorded()))

    def test_failure_evidence_survives_large_changeset_at_default_limit(self):
        self.data['responses']['status:42']['value']['changeSets'] = [{'items': [
            {'commitId': '%040x' % (index + 1), 'msg': 'historical change',
             'author': {'fullName': 'author'}} for index in range(300)]}]
        value, text = self.run_workflow('triage', '42')
        rows = value['data']['items']
        self.assertTrue(any(row['kind'] == 'log' for row in rows), text)
        self.assertTrue(any(row['kind'] == 'stage' and row['status'] == 'FAILURE' for row in rows))
        self.assertEqual(sum(row['kind'] == 'test' and row['build'] == 42 and row['status'] in ('FAILED', 'REGRESSION') for row in rows), 2)
        self.assertEqual(sum(row['kind'] == 'build' for row in rows), 2)
        self.assertGreater(value['limits']['omittedItems'], 0)

    def test_last_green_selects_highest_older_completed_success(self):
        self.data['responses']['status:']['value'] = [
            dict(fixture.build(44), result='SUCCESS'), fixture.build(42),
            dict(fixture.build(39), result='SUCCESS'),
            dict(fixture.build(40), result='SUCCESS', building=True),
            dict(fixture.build(41), result='SUCCESS')]
        code, value, text = self.invoke(['triage', fixture.JOB, '42', '--last-green', '--baseline-limit', '5'])
        self.assertEqual(code, 0, text)
        self.assertEqual(value['data']['summary']['baselineBuild'], 41)
        self.assertEqual(value['data']['summary']['baselineSelection'], 'last_successful')
        self.assertEqual(value['data']['summary']['baselineResult'], 'SUCCESS')
        history = next(row for row in self.recorded() if row[:2] == ['status', fixture.JOB] and row[2] == '--host')
        self.assertEqual(history[history.index('--limit') + 1], '5')

    def test_last_green_never_falls_back_when_search_is_missing_or_warned(self):
        for response in ({'value': [fixture.build(42), fixture.build(41)]},
                         {'value': [dict(fixture.build(41), result='SUCCESS')], 'stderr': 'private diagnostics'},
                         {'value': []}):
            self.data['responses']['status:'] = response
            code, value, text = self.invoke(['triage', fixture.JOB, '42', '--last-green'])
            self.assertEqual(code, 5, text)
            self.assertEqual(value['error']['code'], 'baseline_unavailable')
            self.assertNotIn('private diagnostics', text)

    def test_last_green_rechecks_selected_control(self):
        self.data['responses']['status:']['value'] = [dict(fixture.build(41), result='SUCCESS')]
        for changes in ({'result': 'FAILURE'}, {'building': True}):
            self.data['responses']['status:41']['value'].update(changes)
            code, value, text = self.invoke(['triage', fixture.JOB, '42', '--last-green'])
            self.assertEqual(code, 5, text)
            self.assertEqual(value['error']['code'], 'baseline_unavailable')

    def test_last_green_options_reject_ambiguous_or_unbounded_requests(self):
        for args in (['--last-green', '--baseline', '41'], ['--baseline-limit', '0'],
                     ['--last-green', '--baseline-limit', '1001']):
            code, value, text = self.invoke(['triage', fixture.JOB, '42'] + args)
            self.assertEqual(code, 2, text)
        self.assertEqual(self.recorded(), [])

    def test_last_green_rejects_duplicate_history_identity(self):
        self.data['responses']['status:']['value'] = [dict(fixture.build(41), result='SUCCESS')] * 2
        code, value, text = self.invoke(['triage', fixture.JOB, '42', '--last-green'])
        self.assertEqual(value['error']['code'], 'backend_invalid_response', text)

    def test_missing_optional_report_is_explicit(self):
        self.data["responses"]["test:42"] = {"value": None}
        value, unused_text = self.run_workflow("triage", "42")
        self.assertEqual(self.section(value, "tests")["state"], "missing")
        self.assertIsNone(value["data"]["summary"]["failedTestCount"])
        self.assertIsNone(value["data"]["summary"]["newFailedTestCount"])
        self.assertIsNone(value["data"]["summary"]["fingerprint"])

    def test_missing_control_keeps_context_without_inventing_baseline(self):
        self.data["responses"]["status:41"] = {"exit": 1, "stderr": "token=control-secret"}
        value, text = self.run_workflow("triage", "42")
        self.assertEqual(value["data"]["summary"]["baselineSelection"], "preceding")
        self.assertIsNone(value["data"]["summary"]["baselineResult"])
        self.assertIsNone(value["data"]["summary"]["newFailedTestCount"])
        self.assertNotIn("control-secret", text)
        self.assertFalse(any(call[:3] == ["test", fixture.JOB, "41"] for call in self.recorded()))

    def test_invalid_baseline_and_target_fail_before_backend(self):
        for args in (["triage", fixture.JOB, "42", "--baseline", "42"],
                     ["triage", fixture.JOB, "42", "--baseline", "43"],
                     ["triage", fixture.JOB, "42", "--baseline", "01"],
                     ["context", fixture.JOB, "42", "--baseline", "41"],
                     ["context", "https://evil.invalid/job/ALPHA/job/a/42/"]):
            code, value, text = self.invoke(args)
            self.assertEqual(code, 2, text)
            self.assertEqual(self.recorded(), [])

    def test_wrong_identity_and_malformed_optional_payload_are_fatal(self):
        for key, bad in (("status:42", fixture.build(99)), ("test:42", {"passCount": True}),
                         ("stages:42", [{"id": "1"}])):
            original = copy.deepcopy(self.data["responses"][key])
            self.data["responses"][key] = {"value": bad}
            code, value, text = self.invoke(["context", fixture.JOB, "42"])
            self.assertEqual(code, 6, text)
            self.assertEqual(value["error"]["code"], "backend_invalid_response")
            self.data["responses"][key] = original

    def test_duplicate_test_identity_never_claims_comparison(self):
        cases = self.data["responses"]["test:41"]["value"]["suites"][0]["cases"]
        cases[1]["name"] = cases[0]["name"]
        value, unused_text = self.run_workflow("triage", "42")
        self.assertIsNone(value["data"]["summary"]["newFailedTestCount"])
        self.assertEqual(self.section(value, "comparison")["state"], "partial")

    def test_running_control_cannot_establish_regression(self):
        self.data["responses"]["status:41"]["value"]["building"] = True
        value, unused_text = self.run_workflow("triage", "42")
        self.assertIsNone(value["data"]["summary"]["newFailedTestCount"])
        self.assertIsNone(value["data"]["summary"]["changedStageCount"])

    def test_masked_parameter_equality_is_not_evidence(self):
        value, unused_text = self.run_workflow("triage", "42")
        self.assertFalse(any(row["kind"] == "parameterChange" and row["name"] == "BUILD_PASSWORD"
                             for row in value["data"]["items"]))
        self.assertEqual(self.section(value, "comparison")["state"], "partial")

    def test_shared_limit_and_exact_omitted_bytes(self):
        full, unused_text = self.run_workflow("triage", "42")
        small, unused_text = self.run_workflow("triage", "42", "--limit", "2")
        size = lambda rows: len(json.dumps(rows, ensure_ascii=True, separators=(",", ":")).encode("utf-8"))
        self.assertEqual(len(small["data"]["items"]), 2)
        self.assertEqual(small["limits"]["omittedItems"], len(full["data"]["items"]) - 2)
        self.assertEqual(small["limits"]["omittedBytes"], size(full["data"]["items"]) - size(small["data"]["items"]))
        self.assertEqual(small["data"]["summary"]["fingerprint"], full["data"]["summary"]["fingerprint"])

    def test_cross_section_parameter_redaction_before_hash_or_truncation(self):
        self.data["responses"]["stages:42"]["value"][0]["path"] = "private-value"
        self.data["responses"]["log:42"] = {"raw": "private-value Authorization: Bearer bearer-secret"}
        value, text = self.run_workflow("triage", "42")
        self.assertNotIn("private-value", text)
        self.assertNotIn("bearer-secret", text)

    def test_structured_sensitive_parameter_leaves_are_masked(self):
        params = self.data["responses"]["status:42"]["value"]["actions"][0]["parameters"]
        params.append({"name": "SESSION_COOKIE", "value": {"session": ["dummy-leaf-842"]}})
        self.data["responses"]["log:42"] = {"raw": "copy dummy-leaf-842"}
        value, text = self.run_workflow("context", "42")
        self.assertNotIn("dummy-leaf-842", text)

    def test_parameter_json_types_remain_distinct(self):
        for number, value in ((41, 1), (42, "1")):
            self.data["responses"]["status:%s" % number]["value"]["actions"][0]["parameters"].append({"name": "TYPED", "value": value})
        value, unused_text = self.run_workflow("triage", "42")
        change = next(row for row in value["data"]["items"] if row["kind"] == "parameterChange" and row["name"] == "TYPED")
        self.assertNotEqual(change["old"], change["new"])

    def test_escaped_secret_copies_and_backend_masks_stay_private(self):
        secret = 'dummy"leaf\nя842'
        self.environ["AUTH"] = secret
        for number in (41, 42):
            params = self.data["responses"]["status:%d" % number]["value"]["actions"][0]["parameters"]
            params[:] = [{"name": "ACCESS_KEY", "value": "••••••"}, {"name": "NOTE", "value": secret}]
        value, text = self.run_workflow("triage", "42")
        self.assertNotIn(json.dumps(secret)[1:-1], json.dumps(value["data"]["items"], ensure_ascii=False))
        note = next(row for row in value["data"]["items"] if row["kind"] == "parameter" and row["name"] == "NOTE")
        self.assertNotEqual(json.loads(note["value"]), secret)
        self.assertEqual(self.section(value, "comparison")["state"], "partial")

    def test_redacted_identities_never_establish_comparison(self):
        self.data["responses"]["stages:42"]["value"][0]["path"] = "private-value"
        self.data["responses"]["stages:41"]["value"][0]["path"] = "[REDACTED]"
        value, unused_text = self.run_workflow("triage", "42")
        self.assertIsNone(value["data"]["summary"]["changedStageCount"])
        self.assertIsNone(value["data"]["summary"]["fingerprint"])

    def test_links_normalize_missing_slash_and_reject_redacted_identity(self):
        self.data["responses"]["status:42"]["value"]["url"] = fixture.URL + "42"
        value, unused_text = self.run_workflow("context", "42")
        self.assertTrue(all(row["evidence"].startswith(fixture.URL + "42/") for row in value["data"]["items"]))
        self.environ["PASSWORD"] = "lib_test"
        code, value, text = self.invoke(["context", fixture.JOB, "42"])
        self.assertEqual(code, 6, text)
        self.assertNotIn("lib_test", text)

    def test_redacted_downstream_identity_is_rejected(self):
        self.environ["PRIVATE_TOKEN"] = "Build_Full"
        code, value, text = self.invoke(["context", fixture.JOB, "42"])
        self.assertEqual(code, 6, text)
        self.assertEqual(value["error"]["code"], "backend_invalid_response")

    def test_oversize_identity_is_omitted_and_logs_obey_escaped_budget(self):
        self.data["responses"]["stages:42"]["value"][0]["path"] = "x" * 5000
        report = self.data["responses"]["test:42"]["value"]
        for case in report["suites"][0]["cases"]:
            case["errorDetails"] = "я\\x01" * 5000
        value, text = self.run_workflow("context", "42")
        self.assertFalse(any(row["kind"] == "stage" for row in value["data"]["items"]))
        self.assertGreater(value["limits"]["omittedBytes"], 0)
        self.assertGreater(value["limits"]["omittedItems"], 0)

    def test_tail_empty_and_warning_are_explicitly_partial(self):
        self.data["responses"]["log:42"] = {"raw": "", "stderr": "fixture warning"}
        value, unused_text = self.run_workflow("context", "42")
        self.assertEqual(self.section(value, "log")["state"], "partial")
        self.assertEqual(self.section(value, "log")["reason"], "tail_only")

    def test_first_build_has_no_invented_control(self):
        self.data["responses"]["status:1"] = {"value": fixture.build(1)}
        self.data["responses"]["status:1"]["value"]["actions"] = []
        self.data["responses"]["stages:1"] = self.data["responses"]["stages:42"]
        self.data["responses"]["test:1"] = self.data["responses"]["test:42"]
        self.data["responses"]["log:1"] = {"raw": ""}
        value, unused_text = self.run_workflow("triage", "1")
        self.assertIsNone(value["data"]["summary"]["baselineBuild"])
        self.assertIsNone(value["data"]["summary"]["newFailedTestCount"])

    def test_log_timeout_and_overflow_are_fatal_without_retry(self):
        for mode, expected in (("sleep", "backend_timeout"), ("flood", "backend_output_limit")):
            self.data["responses"]["log:42"] = {"mode": mode}
            if self.calls.exists():
                self.calls.unlink()
            with mock.patch.object(fixture.observation, "MAX_BACKEND_BYTES", 4096):
                code, value, text = self.invoke(["context", fixture.JOB, "42", "--timeout", "1"])
            self.assertEqual(code, 6, text)
            self.assertEqual(value["error"]["code"], expected)
            self.assertEqual([call[0] for call in self.recorded()], ["--version", "status", "stages", "test", 'artifacts', "log"])

    def test_public_contract_rejects_malformed_sections_counts_and_target(self):
        value, unused_text = self.run_workflow("triage", "42")
        for mutate in (lambda row: row["data"]["summary"].update(itemCount=0),
                       lambda row: row["data"]["sections"][0].update(state="success"),
                       lambda row: row["data"].update(complete=True),
                       lambda row: row["data"]["items"][0].update(evidence="https://evil.invalid/42/"),
                       lambda row: row["data"]["summary"].update(fingerprint="raw-failure"),
                       lambda row: row["target"].update(builds=[99])):
            broken = copy.deepcopy(value)
            mutate(broken)
            with self.assertRaises(ValueError):
                protocol.validate_envelope(broken)


if __name__ == "__main__":
    unittest.main()
