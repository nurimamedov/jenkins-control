import json
import os
import subprocess
import sys
import unittest
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import server  # noqa: E402

JOB_URL = "https://jenkins.example.com/job/ALPHA/job/smoke/job/compile/"


def envelope(data=None, error=None):
    status = "failed" if error else "succeeded"
    return json.dumps({"status": status, "data": data or {}, "error": error})


def completed(stdout, rc=0):
    return subprocess.CompletedProcess(args=[], returncode=rc, stdout=stdout, stderr="")


class ParseTest(unittest.TestCase):
    def test_parse_url_and_job_path(self):
        self.assertEqual(server.parse_url(JOB_URL + "1784/console")[2], 1784)
        job, url, num = server.parse_url("ALPHA/smoke/compile/12")
        self.assertEqual((job, num), ("ALPHA/smoke/compile", 12))
        self.assertEqual(url, JOB_URL)

    def test_branch_slash_is_encoded(self):
        _, url, _ = server.parse_url("https://jenkins.example.com/job/ALPHA/job/pipe/job/feature%2Fx/5/")
        self.assertIn("/job/feature%2Fx/", url)


class GuardTest(unittest.TestCase):
    def test_write_commands_are_refused(self):
        for argv in ([server.JX, "build", "ALPHA/x"], [server.JX, "abort", "ALPHA/x"], [server.JKIT, "run", "ALPHA/x"]):
            with self.assertRaises(server.JenkinsError):
                server._run(argv)

    def test_follow_log_is_refused(self):
        with self.assertRaises(server.JenkinsError):
            server._run([server.JX, "log", JOB_URL + "1/"])

    def test_json_routes_are_allowed_through_option_prefix(self):
        self.assertEqual(server._sub([server.JX, "--json", "status", "x"]), "status")


class JxRoutesTest(unittest.TestCase):
    def test_conflicting_success_is_unknown(self):
        for raw, rc in ((envelope({"items": []}), 1), ('{"status":"succeeded"}', 0),
                        ('{"status":"succeeded","data":{},"error":{"code":"failed"}}', 0), ('[]', 0)):
            with mock.patch.object(server.subprocess, "run", return_value=completed(raw, rc=rc)):
                with self.assertRaises(server.JenkinsError):
                    server._jx_envelope("status", JOB_URL)

    def test_history_uses_jx_status_and_sorts_newest_first(self):
        rows = [{"number": 1, "result": "SUCCESS", "duration": 5}, {"number": 3, "result": "FAILURE", "duration": 7}]
        with mock.patch.object(server.subprocess, "run", return_value=completed(envelope({"items": rows}))) as run:
            hist = server._history(JOB_URL, 2)
        self.assertEqual([b["number"] for b in hist], [3, 1])
        self.assertEqual(run.call_args[0][0][:3], [server.JX, "--json", "status"])

    def test_tests_maps_jx_items_and_summary(self):
        data = {"summary": {"passCount": 10, "failCount": 2, "skipCount": 0},
                "items": [{"className": "a.B", "name": "t1", "status": "FAILED", "errorDetails": "boom 1\nmore"},
                          {"className": "a.B", "name": "t2", "status": "REGRESSION", "errorDetails": "boom 1"}]}
        with mock.patch.object(server.subprocess, "run", return_value=completed(envelope(data))):
            t = server._tests(JOB_URL + "5/")
        self.assertEqual((t["fail"], t["pass"]), (2, 10))
        self.assertEqual(len(t["top"][0][1]), 2)

    def test_partial_report_is_not_a_clean_report(self):
        for flag in (True, False):
            data = {"complete": flag, "summary": {"passCount": 1, "failCount": 0, "skipCount": 0}, "items": []}
            with mock.patch.object(server, "_jx_or_jkit", return_value=("jx", data)):
                self.assertEqual(server._tests(JOB_URL+"5/") is not None, flag)
                data["summary"]["failCount"] = 1
                self.assertIsNone(server._tests(JOB_URL+"5/"))

    def test_no_junit_report_is_none(self):
        err = {"code": "backend_no_data", "message": "no data"}
        with mock.patch.object(server.subprocess, "run", return_value=completed(envelope(error=err), rc=4)):
            self.assertIsNone(server._tests(JOB_URL + "5/"))

    def test_jobs_outside_alpha_beta_fall_back_to_jkit(self):
        err = {"code": "invalid_read_target", "message": "bad target"}
        calls = []

        def fake(argv, **kw):
            calls.append(argv)
            if argv[0] == server.JX:
                return completed(envelope(error=err), rc=2)
            return completed(json.dumps([{"number": 9, "result": "SUCCESS"}]))

        with mock.patch.object(server.subprocess, "run", side_effect=fake):
            hist = server._history("https://jenkins.example.com/job/GAMMA/job/Deploy/", 1)
        self.assertEqual(hist[0]["number"], 9)
        self.assertEqual(calls[-1][:2], [server.JKIT, "history"])

    def test_other_jx_errors_are_not_masked_by_fallback(self):
        err = {"code": "backend_failed", "message": "x"}
        with mock.patch.object(server.subprocess, "run", return_value=completed(envelope(error=err), rc=4)):
            with self.assertRaises(server.JxError):
                server._history(JOB_URL, 1)


class TextTest(unittest.TestCase):
    def test_redact_masks_assignments(self):
        self.assertNotIn("abc123secret", server.redact("token=abc123secret"))

    def test_causal_lines_skip_frames(self):
        text = "ok\nERROR: script returned exit code 1\n\tat foo.Bar(Bar.java:1)\nBUILD FAILED"
        lines = [t for _, t in server.causal_lines(text)]
        self.assertTrue(any("exit code" in t for t in lines))
        self.assertFalse(any(t.strip().startswith("at ") for t in lines))



class DiagnosticAcceptanceTest(unittest.TestCase):
    def test_backend_not_found_uses_local_job_paths_without_retry(self):
        err = {"code": "backend_not_found", "message": "not found"}
        with tempfile.TemporaryDirectory() as root, mock.patch.object(server, "WORKSPACE", root), \
             mock.patch.object(server.subprocess, "run", return_value=completed(envelope(error=err), rc=6)) as call:
            config = Path(root, "alpha.properties")
            config.parent.mkdir(parents=True, exist_ok=True)
            config.write_text("jobs.regression.positive=ALPHA/integration/positive\n"
                              "private.key=ALPHA/unrelated/positive\n"
                              "jobs.bad=ALPHA/../positive\n")
            out = server.diagnose("ALPHA/positive")
            self.assertIn("ALPHA/integration/positive", out)
            self.assertNotIn("unrelated", out)
            self.assertNotIn("../", out)
            self.assertIn("may also deny access", out)
            self.assertEqual(call.call_count, 1)

    def test_backend_not_found_reports_ambiguity_for_build_url(self):
        err = {"code": "backend_not_found", "message": "not found"}
        with mock.patch.object(server, "_configured_job_hints", return_value=["ALPHA/a/job", "BETA/b/job"]) as hints, \
             mock.patch.object(server.subprocess, "run", return_value=completed(envelope(error=err), rc=6)):
            with self.assertRaisesRegex(server.JxError, "Multiple possible job paths.*ALPHA/a/job, BETA/b/job"):
                server._jx("status", "https://jenkins.example.com/job/ALPHA/job/job/5/")
            hints.assert_called_once_with("job")

    def test_unknown_job_and_already_correct_path(self):
        with mock.patch.object(server, "_configured_job_hints", return_value=[]):
            self.assertIn("No matching", server._not_found_hint("ALPHA/unknown"))
        with mock.patch.object(server, "_configured_job_hints", return_value=["ALPHA/f/job"]):
            self.assertIn("Check access", server._not_found_hint("ALPHA/f/job/5"))

    def test_saved_850_finding_is_a_lead_and_keeps_location(self):
        data = {"summary": {"result": "SUCCESS", "suspectedMaskedFailure": True}, "complete": False, "items": [{"kind": "finding", "scope": "console_tail", "sampleLine": 165, "text": "ERROR: sample", "evidence": JOB_URL + "850/console"}]}
        with mock.patch.object(server, '_jx', return_value=data), \
             mock.patch.object(server, '_console', return_value=''), \
             mock.patch.object(server, '_stage_map', return_value={}), \
             mock.patch.object(server, '_tests', return_value=None):
            out = server.diagnose(JOB_URL + '850/')
        self.assertIn('#850 SUCCESS', out)
        self.assertIn('suspicious SUCCESS: diagnostic lead only', out)
        self.assertIn('console_tail sample line 165', out)
        self.assertIn('/850/console', out)
        self.assertIn('diagnostic sample complete: False', out)

    def test_external_job_diagnose_retains_jkit_fallback(self):
        err = {"code": "invalid_read_target", "message": "outside profile"}
        calls = []
        def fake(argv, **kwargs):
            calls.append(argv)
            if argv[0] == server.JX:
                return completed(envelope(error=err), rc=2)
            return completed(json.dumps({"result": "FAILURE", "failedStages": [{"name": "Compile"}]}))
        with mock.patch.object(server.subprocess, "run", side_effect=fake):
            result = server._diagnostic("https://jenkins.example.com/job/GAMMA/job/Test/5/")
        self.assertEqual(result["result"], "FAILURE")
        self.assertEqual(calls[-1][:2], [server.JKIT, "diagnose"])
        self.assertEqual(calls[-1][-1], "--json")

    def test_not_found_does_not_claim_rotation(self):
        with mock.patch.object(server, '_diagnostic', side_effect=server.JxError('backend_not_found', 'not found')), \
             mock.patch.object(server, '_console', return_value=''), \
             mock.patch.object(server, '_stage_map', return_value={}), \
             mock.patch.object(server, '_tests', return_value=None):
            out = server.diagnose(JOB_URL + '5/')
        self.assertIn('not found', out)
        self.assertNotIn('retained', out)
        self.assertNotIn('rotation', out)

    def test_comparison_missing_and_known_facts(self):
        hist = [{'number': 2, 'result': 'FAILURE'}, {'number': 1, 'result': 'SUCCESS'}]
        base = {'diag': {'result': 'FAILURE'}, 'stages': {}, 'failed': [], 'causes': [],
                'facts': {'agents': [], 'revisions': ['main@abcdef123456'], 'libraries': ['lib@main']}}
        with mock.patch.object(server, '_history', return_value=hist), \
             mock.patch.object(server, 'collect', return_value=base), \
             mock.patch.object(server, '_diagnostic', return_value={'result': 'SUCCESS'}), \
             mock.patch.object(server, '_parameters', return_value=None), \
             mock.patch.object(server, '_console', return_value='Loading library lib@main\nChecking out Revision abcdef123456 (main)'), \
             mock.patch.object(server, '_stage_map', return_value={}):
            out = server.compare_with_last_green(JOB_URL + '2/')
        self.assertIn('agents: unknown; green [missing] -> this [missing]', out)
        self.assertIn('revisions: same [main@abcdef123456]', out)
        self.assertIn('libraries: unknown', out)
        self.assertIn('param diffs: unknown', out)
        base['facts']['revisions'] = []
        with mock.patch.object(server, '_history', return_value=hist), \
             mock.patch.object(server, 'collect', return_value=base), \
             mock.patch.object(server, '_diagnostic', return_value={'result': 'SUCCESS'}), \
             mock.patch.object(server, '_parameters', return_value=None), \
             mock.patch.object(server, '_console', return_value='Checking out Revision abcdef123456 (main)'), \
             mock.patch.object(server, '_stage_map', return_value={}):
            out = server.compare_with_last_green(JOB_URL + '2/')
        self.assertIn('revisions: unknown; green [main@abcdef123456] -> this [missing]', out)

class BoundedReadTest(unittest.TestCase):
    def test_log_pages_keep_sample_lines_and_regex(self):
        first = {'data': {'items': [{'sampleLine': 19, 'text': 'ERROR: one'}]}, 'limits': {'nextCursor': 'cursor'}}
        second = {'data': {'items': [{'sampleLine': 20, 'text': 'warning two'}]}, 'limits': {'nextCursor': None}}
        with mock.patch.object(server, '_jx_envelope', side_effect=[first, second]) as read:
            out = server._console(JOB_URL + '3/', tail=100, grep='error|warning')
        self.assertIn('captured sample pages complete', out)
        self.assertIn('[sample line 19] ERROR: one', out)
        self.assertIn('[sample line 20] warning two', out)
        self.assertEqual(server.causal_lines(out)[0][0], 19)
        self.assertEqual(read.call_args_list[0].args[:2], ('log', JOB_URL + '3/'))
        self.assertIn('--cursor', read.call_args_list[1].args)

    def test_parameters_wait_for_all_pages_and_distinguish_empty(self):
        section = {'name': 'parameters', 'state': 'available', 'count': 1}
        pages = [{'data': {'sections': [section], 'items': []}, 'limits': {'nextCursor': 'c'}},
                 {'data': {'sections': [section], 'items': [{'kind': 'parameter', 'name': 'branch', 'value': '"main"'}]}, 'limits': {}}]
        with mock.patch.object(server, '_jx_envelope', side_effect=pages):
            self.assertEqual(server._parameters(JOB_URL + '2/'), {'branch': '"main"'})
        empty = {'data': {'sections': [{'name': 'parameters', 'state': 'available', 'count': 0}], 'items': []}, 'limits': {}}
        with mock.patch.object(server, '_jx_envelope', return_value=empty):
            self.assertEqual(server._parameters(JOB_URL + '2/'), {})
        empty['data']['sections'][0]['state'] = 'missing'
        with mock.patch.object(server, '_jx_envelope', return_value=empty):
            self.assertIsNone(server._parameters(JOB_URL + '2/'))

    def test_green_choice_uses_available_parameters_and_handles_missing_green_log(self):
        history = [{'number': 4, 'result': 'FAILURE'}, {'number': 3, 'result': 'SUCCESS'},
                   {'number': 2, 'result': 'SUCCESS'}, {'number': 1, 'result': None, 'building': True}]
        bad = {'diag': {'result': 'FAILURE'}, 'stages': {}, 'failed': [], 'causes': [],
               'facts': {'agents': [], 'revisions': [], 'libraries': []}}
        def params(target):
            number = int(target.strip('/').split('/')[-1])
            return {4: {'branch': 'one'}, 3: {'branch': 'two'}, 2: {'branch': 'one'}}[number]
        with mock.patch.object(server, '_history', return_value=history), \
             mock.patch.object(server, 'collect', return_value=bad), \
             mock.patch.object(server, '_diagnostic', return_value={'result': 'SUCCESS'}), \
             mock.patch.object(server, '_parameters', side_effect=params), \
             mock.patch.object(server, '_console', side_effect=server.JenkinsError('unavailable')), \
             mock.patch.object(server, '_stage_map', return_value={}):
            out = server.compare_with_last_green(JOB_URL + '4/')
        self.assertIn('closest comparable green (newest green #3) #2', out)
        self.assertIn('green head unavailable', out)
        self.assertIn('param diffs: none', out)
        self.assertIn('finished non-success between: 0', out)

    def test_bad_target_error_does_not_reflect_query(self):
        out = server.diagnose('https://jenkins.example.com/?token=private-token')
        self.assertNotIn('private-token', out)
