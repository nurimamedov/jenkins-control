import contextlib
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock


MODULE_PATH = pathlib.Path(__file__).with_name("job_control.py")
SPEC = importlib.util.spec_from_file_location("job_control", MODULE_PATH)
job_control = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(job_control)

A = "a" * 40
B = "b" * 40


class ExactBuildAuthorizationTest(unittest.TestCase):
    def test_branch_move_cannot_replace_captured_commit(self):
        calls = []

        def git_runner(*args):
            calls.append(args)
            if "ls-remote" in args:
                return f"{A}\trefs/heads/bugfix/exact-sha-ci-gate\n"
            if args[-2:] == ("rev-parse", "HEAD"):
                return A + "\n"
            if args[-3:] == ("config", "--get", "remote.origin.url"):
                return "https://gitlab.example.com/products/alpha/alpha_ci.git\n"
            raise AssertionError(args)

        authorization = job_control.resolve_exact_build(
            "/candidate", "bugfix/exact-sha-ci-gate", git_runner, A, "c" * 64
        )
        moved_remote = f"{B}\trefs/heads/bugfix/exact-sha-ci-gate\n"

        self.assertEqual(authorization["commit"], A)
        self.assertEqual(authorization["parameters"], {
            "ALPHA_CI_GIT_BRANCH": "bugfix/exact-sha-ci-gate",
            "ALPHA_CI_GIT_COMMIT": A,
        })
        self.assertEqual(sum("ls-remote" in call for call in calls), 1)
        self.assertNotIn(B, str(authorization))
        self.assertIn(B, moved_remote)
        self.assertEqual(authorization["toolSha"], A)
        self.assertEqual(authorization["entrypointSha256"], "c" * 64)

    def test_beta_mapping_is_exact_and_has_no_branch_only_fallback(self):
        authorization = job_control.authorize_exact_build(
            "https://gitlab.example.com/products/beta/beta_ci.git",
            "bugfix/x",
            A,
            f"{A}\trefs/heads/bugfix/x\n",
        )

        self.assertEqual(authorization["job"], "BETA/staging/ci-ops/lib_test")
        self.assertEqual(set(authorization["parameters"]), {
            "BETA_CI_GIT_BRANCH", "BETA_CI_GIT_COMMIT"
        })

    def test_missing_duplicate_malformed_and_local_mismatch_fail_closed(self):
        cases = [
            "",
            f"short\trefs/heads/bugfix/x\n",
            f"{A}\trefs/heads/bugfix/x\n{B}\trefs/heads/bugfix/x\n",
            f"{A}\trefs/heads/bugfix/x\n{B}\trefs/heads/other\n",
        ]
        for remote_output in cases:
            with self.subTest(remote_output=remote_output):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.authorize_exact_build(
                        "https://gitlab.example.com/products/alpha/alpha_ci.git",
                        "bugfix/x",
                        A,
                        remote_output,
                    )
        with self.assertRaises(job_control.AuthorizationError):
            job_control.authorize_exact_build(
                "https://gitlab.example.com/products/alpha/alpha_ci.git",
                "bugfix/x",
                B,
                f"{A}\trefs/heads/bugfix/x\n",
            )


class BootstrapPlanTest(unittest.TestCase):
    def setUp(self):
        self.current = (
            "<flow-definition><actions><tracker>old</tracker></actions><properties>"
            "<com.sonyericsson.jenkins.plugins.bfa.model.ScannerJobProperty>"
            "<doNotScan>false</doNotScan>"
            "</com.sonyericsson.jenkins.plugins.bfa.model.ScannerJobProperty>"
            "<hudson.model.ParametersDefinitionProperty><parameterDefinitions>"
            "<hudson.model.StringParameterDefinition><name>ALPHA_CI_GIT_BRANCH</name>"
            "<description>branch</description><defaultValue>develop</defaultValue>"
            "<trim>false</trim></hudson.model.StringParameterDefinition>"
            "</parameterDefinitions></hudson.model.ParametersDefinitionProperty>"
            "<org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
            "<triggers><com.dabsquared.gitlabjenkins.GitLabPushTrigger>"
            "<secretToken>{encrypted-old}</secretToken>"
            "</com.dabsquared.gitlabjenkins.GitLabPushTrigger></triggers>"
            "</org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
            "</properties><definition class=\"org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition\">"
            "<scm><userRemoteConfigs><hudson.plugins.git.UserRemoteConfig>"
            "<url>https://gitlab.example.com/products/alpha/alpha_ci.git</url>"
            "</hudson.plugins.git.UserRemoteConfig></userRemoteConfigs><branches>"
            "<hudson.plugins.git.BranchSpec><name>develop</name>"
            "</hudson.plugins.git.BranchSpec></branches></scm>"
            "<scriptPath>util/ci_lib_test.groovy</scriptPath>"
            "</definition><triggers/></flow-definition>"
        )
        self.tool_digest = "c" * 64

    def test_plan_changes_only_allowed_empty_commit_parameter(self):
        plan = job_control.create_bootstrap_plan(
            self.current,
            "ALPHA/ci-ops/lib_test",
            "ALPHA_CI_GIT_COMMIT",
            A,
            self.tool_digest,
            A,
        )
        candidate = job_control.authorize_bootstrap_apply(
            plan, plan["planId"], self.current, A, self.tool_digest
        )

        self.assertIn("<name>ALPHA_CI_GIT_COMMIT</name>", candidate)
        self.assertIn("<defaultValue></defaultValue>", candidate)
        self.assertIn(
            "<description>Exact commit SHA to test; required for manual runs.</description>",
            candidate,
        )
        self.assertIn(f"<name>{A}</name>", candidate)
        self.assertNotIn("<name>develop</name>", candidate)
        self.assertEqual(plan["currentPipelineSource"], "develop")
        self.assertEqual(plan["candidatePipelineSource"], A)

    def test_pipeline_source_pin_rejects_non_sha_and_unexpected_current_source(self):
        with self.assertRaises(job_control.AuthorizationError):
            job_control.create_bootstrap_plan(
                self.current,
                "ALPHA/ci-ops/lib_test",
                "ALPHA_CI_GIT_COMMIT",
                A,
                self.tool_digest,
                "feature/ci-cd-hardening",
            )
        unexpected = self.current.replace(
            "<name>develop</name>", "<name>feature/ci-cd-hardening</name>"
        )
        with self.assertRaises(job_control.AuthorizationError):
            job_control.create_bootstrap_plan(
                unexpected,
                "ALPHA/ci-ops/lib_test",
                "ALPHA_CI_GIT_COMMIT",
                A,
                self.tool_digest,
                A,
            )

    def test_wrong_job_parameter_existing_parameter_and_protected_change_fail(self):
        with self.assertRaises(job_control.AuthorizationError):
            job_control.create_bootstrap_plan(
                self.current, "ALPHA/seedjob", "ALPHA_CI_GIT_COMMIT", A,
                self.tool_digest, A
            )
        with self.assertRaises(job_control.AuthorizationError):
            job_control.create_bootstrap_plan(
                self.current, "ALPHA/ci-ops/lib_test", "BETA_CI_GIT_COMMIT", A,
                self.tool_digest, A
            )
        existing = self.current.replace(
            "</parameterDefinitions>",
            "<hudson.model.StringParameterDefinition><name>ALPHA_CI_GIT_COMMIT</name>"
            "<defaultValue></defaultValue></hudson.model.StringParameterDefinition>"
            "</parameterDefinitions>",
        )
        with self.assertRaises(job_control.AuthorizationError):
            job_control.create_bootstrap_plan(
                existing, "ALPHA/ci-ops/lib_test", "ALPHA_CI_GIT_COMMIT", A,
                self.tool_digest, A
            )

    def test_stale_plan_tool_and_live_xml_are_rejected(self):
        plan = job_control.create_bootstrap_plan(
            self.current, "ALPHA/ci-ops/lib_test", "ALPHA_CI_GIT_COMMIT", A,
            self.tool_digest, A
        )
        stale = self.current.replace("</triggers>", "<timer/></triggers>")
        cases = [
            ("0" * 64, self.current, A, self.tool_digest),
            (plan["planId"], stale, A, self.tool_digest),
            (plan["planId"], self.current, B, self.tool_digest),
            (plan["planId"], self.current, A, "d" * 64),
        ]
        for plan_hash, current, tool_sha, digest in cases:
            with self.subTest(plan_hash=plan_hash, tool_sha=tool_sha, digest=digest):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.authorize_bootstrap_apply(
                        plan, plan_hash, current, tool_sha, digest
                    )

    def test_restore_requires_exact_candidate_and_saved_original(self):
        plan = job_control.create_bootstrap_plan(
            self.current, "ALPHA/ci-ops/lib_test", "ALPHA_CI_GIT_COMMIT", A,
            self.tool_digest, A
        )
        candidate = job_control.authorize_bootstrap_apply(
            plan, plan["planId"], self.current, A, self.tool_digest
        )
        restored = job_control.authorize_bootstrap_restore(
            plan, plan["planId"], candidate, self.current, A, self.tool_digest
        )
        self.assertEqual(restored, self.current)
        runtime_root = job_control.ET.fromstring(candidate)
        runtime_root.find("./actions/tracker").text = "updated-by-jenkins"
        properties = runtime_root.find("./properties")
        properties[:] = list(reversed(list(properties)))
        definitions = runtime_root.find(
            ".//hudson.model.ParametersDefinitionProperty/parameterDefinitions"
        )
        commit_parameter = next(
            node for node in list(definitions)
            if node.findtext("name") == "ALPHA_CI_GIT_COMMIT"
        )
        definitions.remove(commit_parameter)
        definitions.insert(0, commit_parameter)
        commit_parameter.remove(commit_parameter.find("defaultValue"))
        runtime_root.find(
            ".//com.dabsquared.gitlabjenkins.GitLabPushTrigger/secretToken"
        ).text = "{encrypted-rotated}"
        runtime_candidate = job_control.ET.tostring(
            runtime_root, encoding="unicode"
        )
        self.assertEqual(
            job_control.authorize_bootstrap_restore(
                plan,
                plan["planId"],
                runtime_candidate,
                self.current,
                A,
                self.tool_digest,
            ),
            self.current,
        )
        changed = candidate.replace("</triggers>", "<timer/></triggers>")
        with self.assertRaises(job_control.AuthorizationError):
            job_control.authorize_bootstrap_restore(
                plan, plan["planId"], changed, self.current, A, self.tool_digest
            )

    def test_readback_verifies_applied_and_restored_semantic_xml(self):
        plan = job_control.create_bootstrap_plan(
            self.current, "ALPHA/ci-ops/lib_test", "ALPHA_CI_GIT_COMMIT", A,
            self.tool_digest, A
        )
        candidate = job_control.authorize_bootstrap_apply(
            plan, plan["planId"], self.current, A, self.tool_digest
        )
        self.assertTrue(job_control.verify_bootstrap_applied(
            plan, plan["planId"], candidate + "\n", A, self.tool_digest
        ))
        self.assertTrue(job_control.verify_bootstrap_restored(
            plan, plan["planId"], self.current + "\n", self.current, A, self.tool_digest
        ))
        applied_runtime_root = job_control.ET.fromstring(candidate)
        applied_runtime_root.find("./actions/tracker").text = "runtime"
        applied_properties = applied_runtime_root.find("./properties")
        applied_properties[:] = list(reversed(list(applied_properties)))
        applied_runtime_root.find(
            ".//com.dabsquared.gitlabjenkins.GitLabPushTrigger/secretToken"
        ).text = "{encrypted-runtime}"
        self.assertTrue(job_control.verify_bootstrap_applied(
            plan,
            plan["planId"],
            job_control.ET.tostring(applied_runtime_root, encoding="unicode"),
            A,
            self.tool_digest,
        ))
        restored_runtime_root = job_control.ET.fromstring(self.current)
        restored_runtime_root.find("./actions/tracker").text = "runtime"
        restored_properties = restored_runtime_root.find("./properties")
        restored_properties[:] = list(reversed(list(restored_properties)))
        restored_runtime_root.find(
            ".//com.dabsquared.gitlabjenkins.GitLabPushTrigger/secretToken"
        ).text = "{encrypted-runtime}"
        self.assertTrue(job_control.verify_bootstrap_restored(
            plan,
            plan["planId"],
            job_control.ET.tostring(restored_runtime_root, encoding="unicode"),
            self.current,
            A,
            self.tool_digest,
        ))
        changed = candidate.replace("</triggers>", "<timer/></triggers>")
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_bootstrap_applied(
                plan, plan["planId"], changed, A, self.tool_digest
            )

    def test_xml_canonicalization_does_not_require_python_38_api(self):
        with mock.patch.object(
            job_control.ET, "canonicalize", side_effect=AssertionError("3.8-only"), create=True
        ):
            canonical = job_control.canonical_xml("<root>\n <item b='2' a='1'/>\n</root>")
        self.assertEqual(canonical, '<root><item a="1" b="2" /></root>')

    def test_entrypoint_avoids_python_37_only_subprocess_and_argparse_options(self):
        source = MODULE_PATH.read_text(encoding="utf-8")
        self.assertNotIn("text=True", source)
        self.assertNotIn('add_subparsers(dest="command", required=True)', source)


class ParameterDefaultAllowlistTargetsTest(unittest.TestCase):
    CURRENT = (
        "<flow-definition><actions><tracker>old</tracker></actions><properties>"
        "<hudson.model.ParametersDefinitionProperty><parameterDefinitions>"
        "<hudson.model.StringParameterDefinition><name>JDK_TOOL</name>"
        "<description>JDK</description><defaultValue>jdk-17</defaultValue>"
        "<trim>false</trim></hudson.model.StringParameterDefinition>"
        "<hudson.model.StringParameterDefinition><name>OTHER</name>"
        "<description>keep</description><defaultValue>jdk-17</defaultValue>"
        "<trim>false</trim></hudson.model.StringParameterDefinition>"
        "</parameterDefinitions></hudson.model.ParametersDefinitionProperty>"
        "<org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
        "<triggers><hudson.triggers.TimerTrigger><spec>H 8-20/2 * * 1-5</spec>"
        "</hudson.triggers.TimerTrigger></triggers>"
        "</org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
        "</properties><definition class=\"org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition\">"
        "<scriptPath>build_develop_release/compile_project_develop.groovy</scriptPath>"
        "</definition><disabled>false</disabled></flow-definition>"
    )

    def test_allowlist_names_the_jobs_that_actually_carry_the_parameter(self):
        self.assertEqual(
            set(job_control.ALLOWED_PARAMETER_DEFAULTS),
            {"ALPHA/Compile_ALPHA_Develop_Multibranch", "BETA/Compile_BETA_Develop_Multibranch"},
        )

    def test_plan_is_available_for_both_multibranch_compile_jobs(self):
        for job in ("ALPHA/Compile_ALPHA_Develop_Multibranch", "BETA/Compile_BETA_Develop_Multibranch"):
            with self.subTest(job=job):
                plan = job_control.create_parameter_default_plan(
                    self.CURRENT, job, "JDK_TOOL", A, "c" * 64
                )
                self.assertEqual(plan["jobPath"], job)
                self.assertEqual(plan["currentDefault"], "jdk-17")
                self.assertEqual(plan["candidateDefault"], "")

    def test_never_built_utils_stubs_are_rejected(self):
        for job in ("ALPHA/Utils/compile_project_develop", "BETA/Utils/compile_project_develop"):
            with self.subTest(job=job):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.create_parameter_default_plan(
                        self.CURRENT, job, "JDK_TOOL", A, "c" * 64
                    )


class ParameterDefaultPlanTest(unittest.TestCase):
    def setUp(self):
        self.current = (
            "<flow-definition><actions><tracker>old</tracker></actions><properties>"
            "<hudson.model.ParametersDefinitionProperty><parameterDefinitions>"
            "<hudson.model.StringParameterDefinition><name>JDK_TOOL</name>"
            "<description>JDK</description><defaultValue>jdk-17</defaultValue>"
            "<trim>false</trim></hudson.model.StringParameterDefinition>"
            "<hudson.model.StringParameterDefinition><name>OTHER</name>"
            "<description>keep</description><defaultValue>jdk-17</defaultValue>"
            "<trim>false</trim></hudson.model.StringParameterDefinition>"
            "</parameterDefinitions></hudson.model.ParametersDefinitionProperty>"
            "<org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
            "<triggers><hudson.triggers.TimerTrigger><spec>H 8 * * *</spec>"
            "</hudson.triggers.TimerTrigger></triggers>"
            "</org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
            "</properties><definition class=\"org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition\">"
            "<scriptPath>build_develop_release/compile_project_develop.groovy</scriptPath>"
            "</definition><disabled>false</disabled></flow-definition>"
        )
        self.tool_digest = "c" * 64

    def test_plan_changes_only_allowlisted_jdk_default_and_binds_digests(self):
        plan = job_control.create_parameter_default_plan(
            self.current,
            "ALPHA/Compile_ALPHA_Develop_Multibranch",
            "JDK_TOOL",
            A,
            self.tool_digest,
        )
        candidate = job_control.authorize_parameter_default_apply(
            plan, plan["planId"], self.current, A, self.tool_digest
        )

        expected = self.current.replace(
            "<name>JDK_TOOL</name><description>JDK</description>"
            "<defaultValue>jdk-17</defaultValue>",
            "<name>JDK_TOOL</name><description>JDK</description>"
            "<defaultValue></defaultValue>",
        )
        self.assertEqual(candidate, expected)
        self.assertIn("<name>OTHER</name><description>keep</description>"
                      "<defaultValue>jdk-17</defaultValue>", candidate)
        self.assertIn("<spec>H 8 * * *</spec>", candidate)
        self.assertEqual(plan["action"], "change-parameter-default")
        self.assertEqual(plan["currentDefault"], "jdk-17")
        self.assertEqual(plan["candidateDefault"], "")
        self.assertEqual(plan["currentXmlSha256"], job_control.sha256_text(self.current))
        self.assertEqual(plan["candidateXmlSha256"], job_control.sha256_text(candidate))
        self.assertRegex(plan["currentParameterCanonicalSha256"], r"^[0-9a-f]{64}$")
        self.assertRegex(plan["candidateParameterCanonicalSha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            plan["currentNonTargetCanonicalSha256"],
            plan["candidateNonTargetCanonicalSha256"],
        )
        self.assertEqual(
            plan["currentNonTargetXmlSha256"],
            plan["candidateNonTargetXmlSha256"],
        )
        self.assertRegex(plan["candidateRuntimeCanonicalSha256"], r"^[0-9a-f]{64}$")

        runtime_root = job_control.ET.fromstring(candidate)
        runtime_root.find("./actions/tracker").text = "updated-by-jenkins"
        properties = runtime_root.find("./properties")
        properties[:] = list(reversed(list(properties)))
        definitions = runtime_root.find(
            ".//hudson.model.ParametersDefinitionProperty/parameterDefinitions"
        )
        definitions[:] = list(reversed(list(definitions)))
        jdk_parameter = next(
            node for node in list(definitions)
            if node.findtext("name") == "JDK_TOOL"
        )
        jdk_parameter.remove(jdk_parameter.find("defaultValue"))
        runtime_candidate = job_control.ET.tostring(runtime_root, encoding="unicode")
        self.assertTrue(job_control.verify_parameter_default_applied(
            plan, plan["planId"], runtime_candidate, A, self.tool_digest
        ))
        changed = candidate.replace("<disabled>false</disabled>", "<disabled>true</disabled>")
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_parameter_default_applied(
                plan, plan["planId"], changed, A, self.tool_digest
            )

    def test_beta_job_uses_same_narrow_transition(self):
        plan = job_control.create_parameter_default_plan(
            self.current,
            "BETA/Compile_BETA_Develop_Multibranch",
            "JDK_TOOL",
            A,
            self.tool_digest,
        )
        candidate = job_control.authorize_parameter_default_apply(
            plan, plan["planId"], self.current, A, self.tool_digest
        )
        self.assertIn("<name>JDK_TOOL</name><description>JDK</description>"
                      "<defaultValue></defaultValue>", candidate)

    def test_wrong_scope_duplicate_or_unexpected_current_default_fails_closed(self):
        cases = [
            ("ALPHA/seedjob", "JDK_TOOL", self.current),
            ("ALPHA/Compile_ALPHA_Develop_Multibranch", "OTHER", self.current),
            (
                "ALPHA/Compile_ALPHA_Develop_Multibranch",
                "JDK_TOOL",
                self.current.replace(
                    "<name>JDK_TOOL</name><description>JDK</description>"
                    "<defaultValue>jdk-17</defaultValue>",
                    "<name>JDK_TOOL</name><description>JDK</description>"
                    "<defaultValue></defaultValue>",
                ),
            ),
            (
                "ALPHA/Compile_ALPHA_Develop_Multibranch",
                "JDK_TOOL",
                self.current.replace(
                    "</parameterDefinitions>",
                    "<hudson.model.StringParameterDefinition><name>JDK_TOOL</name>"
                    "<defaultValue>jdk-17</defaultValue>"
                    "</hudson.model.StringParameterDefinition></parameterDefinitions>",
                ),
            ),
        ]
        for job, parameter, current in cases:
            with self.subTest(job=job, parameter=parameter):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.create_parameter_default_plan(
                        current, job, parameter, A, self.tool_digest
                    )

    def test_stale_plan_live_xml_and_tool_identity_are_rejected(self):
        plan = job_control.create_parameter_default_plan(
            self.current,
            "ALPHA/Compile_ALPHA_Develop_Multibranch",
            "JDK_TOOL",
            A,
            self.tool_digest,
        )
        stale = self.current.replace("<disabled>false</disabled>", "<disabled>true</disabled>")
        cases = [
            ("0" * 64, self.current, A, self.tool_digest),
            (plan["planId"], stale, A, self.tool_digest),
            (plan["planId"], self.current, B, self.tool_digest),
            (plan["planId"], self.current, A, "d" * 64),
        ]
        for plan_hash, current, tool_sha, digest in cases:
            with self.subTest(plan_hash=plan_hash, tool_sha=tool_sha, digest=digest):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.authorize_parameter_default_apply(
                        plan, plan_hash, current, tool_sha, digest
                    )

        forged_runtime = dict(plan)
        forged_runtime["candidateRuntimeCanonicalSha256"] = "d" * 64
        forged_runtime["planId"] = job_control.plan_id(forged_runtime)
        with self.assertRaises(job_control.AuthorizationError):
            job_control.authorize_parameter_default_apply(
                forged_runtime,
                forged_runtime["planId"],
                self.current,
                A,
                self.tool_digest,
            )

    def test_restore_requires_planned_candidate_and_exact_saved_xml(self):
        plan = job_control.create_parameter_default_plan(
            self.current,
            "ALPHA/Compile_ALPHA_Develop_Multibranch",
            "JDK_TOOL",
            A,
            self.tool_digest,
        )
        candidate = job_control.authorize_parameter_default_apply(
            plan, plan["planId"], self.current, A, self.tool_digest
        )

        restored = job_control.authorize_parameter_default_restore(
            plan,
            plan["planId"],
            candidate,
            self.current,
            A,
            self.tool_digest,
        )
        self.assertEqual(restored, self.current)
        self.assertTrue(job_control.verify_parameter_default_restored(
            plan,
            plan["planId"],
            self.current,
            self.current,
            A,
            self.tool_digest,
        ))

        drifted_candidate = candidate.replace(
            "<disabled>false</disabled>", "<disabled>true</disabled>"
        )
        with self.assertRaises(job_control.AuthorizationError):
            job_control.authorize_parameter_default_restore(
                plan,
                plan["planId"],
                drifted_candidate,
                self.current,
                A,
                self.tool_digest,
            )
        with self.assertRaises(job_control.AuthorizationError):
            job_control.authorize_parameter_default_restore(
                plan,
                plan["planId"],
                candidate,
                self.current.replace("JDK", "changed", 1),
                A,
                self.tool_digest,
            )

    def test_cli_plans_and_authorizes_candidate_without_touching_jenkins(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            current = root / "current.xml"
            plan_path = root / "plan.json"
            candidate = root / "candidate.xml"
            restored = root / "restored.xml"
            current.write_text(self.current, encoding="utf-8")
            with mock.patch.object(
                job_control, "tool_identity", return_value=self.tool_digest
            ):
                job_control.main([
                    "plan-parameter-default",
                    "--current-xml", str(current),
                    "--job", "ALPHA/Compile_ALPHA_Develop_Multibranch",
                    "--parameter", "JDK_TOOL",
                    "--tool-root", "/tool",
                    "--tool-sha", A,
                    "--out", str(plan_path),
                ])
                plan = json.loads(plan_path.read_text(encoding="utf-8"))
                job_control.main([
                    "apply-parameter-default",
                    "--plan", str(plan_path),
                    "--job", "ALPHA/Compile_ALPHA_Develop_Multibranch",
                    "--plan-sha256", plan["planId"],
                    "--current-xml", str(current),
                    "--tool-root", "/tool",
                    "--tool-sha", A,
                    "--candidate-xml", str(candidate),
                    "--confirm", "APPLY",
                ])
                job_control.main([
                    "verify-parameter-default",
                    "--plan", str(plan_path),
                    "--job", "ALPHA/Compile_ALPHA_Develop_Multibranch",
                    "--plan-sha256", plan["planId"],
                    "--current-xml", str(candidate),
                    "--tool-root", "/tool",
                    "--tool-sha", A,
                ])
                job_control.main([
                    "restore-parameter-default",
                    "--plan", str(plan_path),
                    "--job", "ALPHA/Compile_ALPHA_Develop_Multibranch",
                    "--plan-sha256", plan["planId"],
                    "--current-xml", str(candidate),
                    "--saved-xml", str(current),
                    "--tool-root", "/tool",
                    "--tool-sha", A,
                    "--restore-xml", str(restored),
                    "--confirm", "RESTORE",
                ])
                job_control.main([
                    "verify-parameter-default-restore",
                    "--plan", str(plan_path),
                    "--job", "ALPHA/Compile_ALPHA_Develop_Multibranch",
                    "--plan-sha256", plan["planId"],
                    "--current-xml", str(restored),
                    "--saved-xml", str(current),
                    "--tool-root", "/tool",
                    "--tool-sha", A,
                ])
            self.assertIn(
                "<name>JDK_TOOL</name><description>JDK</description>"
                "<defaultValue></defaultValue>",
                candidate.read_text(encoding="utf-8"),
            )
            self.assertEqual(
                restored.read_text(encoding="utf-8"),
                self.current,
            )


class PipelineScmAdoptionPlanTest(unittest.TestCase):
    def setUp(self):
        self.current = (
            "<?xml version='1.1' encoding='UTF-8'?>\n"
            '<flow-definition plugin="workflow-job@1505">'
            '<actions><tracker>old</tracker></actions><description></description>'
            '<keepDependencies>false</keepDependencies><properties>'
            '<hudson.model.ParametersDefinitionProperty><parameterDefinitions>'
            '<hudson.model.StringParameterDefinition><name>branch</name>'
            '<defaultValue>develop/latest</defaultValue><trim>true</trim>'
            '</hudson.model.StringParameterDefinition></parameterDefinitions>'
            '</hudson.model.ParametersDefinitionProperty>'
            '<org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>'
            '<triggers><hudson.triggers.TimerTrigger><spec>0 * * * *</spec>'
            '</hudson.triggers.TimerTrigger></triggers>'
            '</org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>'
            '</properties>'
            '<definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition" '
            'plugin="workflow-cps@4043"><script>'
            'node(&apos;woi-rhel8-docker&apos;) {'
            'def branch = params.branch; '
            'checkout scmGit(userRemoteConfigs: [[credentialsId: '
            '&apos;alpha_tech_user_username_with_password&apos;, url: '
            '&apos;https://gitlab.example.com/products/alpha/alpha_core&apos;]]); '
            'withMaven(globalMavenSettingsConfig: &apos;alpha_global_mvn_settings&apos;, '
            'jdk: &apos;jdk-11&apos;, maven: &apos;maven-3.6.3&apos;, '
            'mavenOpts: &apos;-Xmx8128m&apos;) {'
            'sh &apos;mvn clean install -T 8&apos;; sh &apos;mvn deploy -T 8&apos;}'
            '}</script>'
            '<sandbox>true</sandbox></definition>'
            '<triggers/><disabled>false</disabled></flow-definition>'
        )
        self.tool_digest = "c" * 64

    @staticmethod
    def without_definition(xml_text):
        start = xml_text.index('<definition')
        end = xml_text.index('</definition>', start) + len('</definition>')
        return xml_text[:start] + '__DEFINITION__' + xml_text[end:]

    def test_plan_replaces_only_inline_definition_with_exact_alpha_ci_source(self):
        plan = job_control.create_pipeline_scm_adoption_plan(
            self.current, "ALPHA/Build Develop ALPHA", A, self.tool_digest
        )
        candidate = job_control.authorize_pipeline_scm_adoption_apply(
            plan, plan["planId"], self.current, A, self.tool_digest
        )

        self.assertEqual(
            self.without_definition(candidate), self.without_definition(self.current)
        )
        root = job_control.ET.fromstring(candidate)
        definition = root.find('./definition')
        self.assertEqual(
            definition.get('class'),
            'org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition',
        )
        self.assertEqual(
            definition.findtext('./scm/userRemoteConfigs/'
                                'hudson.plugins.git.UserRemoteConfig/url'),
            'https://gitlab.example.com/products/alpha/alpha_ci.git',
        )
        self.assertEqual(
            definition.findtext('./scm/userRemoteConfigs/'
                                'hudson.plugins.git.UserRemoteConfig/credentialsId'),
            'alpha_tech_user_username_with_password',
        )
        self.assertEqual(
            definition.findtext('./scm/branches/hudson.plugins.git.BranchSpec/name'),
            'develop',
        )
        self.assertEqual(
            definition.findtext('./scriptPath'),
            'build_develop_release/build_develop_alpha.groovy',
        )
        self.assertEqual(definition.findtext('./lightweight'), 'false')
        self.assertEqual(plan["action"], "adopt-pipeline-scm-definition")
        self.assertEqual(plan["jobPath"], "ALPHA/Build Develop ALPHA")
        self.assertEqual(plan["sourceRef"], "develop")
        self.assertEqual(
            plan["scriptPath"], "build_develop_release/build_develop_alpha.groovy"
        )
        self.assertEqual(plan["currentNonDefinitionXmlSha256"],
                         plan["candidateNonDefinitionXmlSha256"])

    def test_wrong_path_existing_scm_or_ambiguous_definition_fails_closed(self):
        cases = [
            ("ALPHA/nightly", self.current),
            (
                "ALPHA/Build Develop ALPHA",
                self.current.replace(
                    'org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition',
                    'org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition',
                ),
            ),
            (
                "ALPHA/Build Develop ALPHA",
                self.current.replace(
                    '<triggers/><disabled>',
                    '<definition class="duplicate"></definition><triggers/><disabled>',
                ),
            ),
        ]
        for job, current in cases:
            with self.subTest(job=job):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.create_pipeline_scm_adoption_plan(
                        current, job, A, self.tool_digest
                    )

    def test_forged_source_ref_script_plan_and_tool_are_rejected(self):
        plan = job_control.create_pipeline_scm_adoption_plan(
            self.current, "ALPHA/Build Develop ALPHA", A, self.tool_digest
        )
        forged_plans = []
        for key, value in (
            ("sourceRef", "feature/ci-cd-hardening"),
            ("scriptPath", "build_develop_release/nightly.groovy"),
            ("sourceRemote", "https://gitlab.example.com/products/beta/beta_ci.git"),
        ):
            forged = dict(plan)
            forged[key] = value
            forged["planId"] = job_control.plan_id(forged)
            forged_plans.append(forged)

        for forged in forged_plans:
            with self.subTest(forged=forged):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.authorize_pipeline_scm_adoption_apply(
                        forged, forged["planId"], self.current, A, self.tool_digest
                    )
        with self.assertRaises(job_control.AuthorizationError):
            job_control.authorize_pipeline_scm_adoption_apply(
                plan, plan["planId"], self.current, B, self.tool_digest
            )

    def test_stale_or_protected_live_xml_is_rejected(self):
        plan = job_control.create_pipeline_scm_adoption_plan(
            self.current, "ALPHA/Build Develop ALPHA", A, self.tool_digest
        )
        stale = self.current.replace('<spec>0 * * * *</spec>', '<spec>H * * * *</spec>')
        with self.assertRaises(job_control.AuthorizationError):
            job_control.authorize_pipeline_scm_adoption_apply(
                plan, plan["planId"], stale, A, self.tool_digest
            )

        candidate = job_control.authorize_pipeline_scm_adoption_apply(
            plan, plan["planId"], self.current, A, self.tool_digest
        )
        drifted = candidate.replace('<disabled>false</disabled>',
                                    '<disabled>true</disabled>')
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_pipeline_scm_adoption_applied(
                plan, plan["planId"], drifted, A, self.tool_digest
            )

    def test_readback_and_restore_allow_actions_only_and_return_exact_saved_xml(self):
        plan = job_control.create_pipeline_scm_adoption_plan(
            self.current, "ALPHA/Build Develop ALPHA", A, self.tool_digest
        )
        candidate = job_control.authorize_pipeline_scm_adoption_apply(
            plan, plan["planId"], self.current, A, self.tool_digest
        )
        runtime = candidate.replace(
            '<actions><tracker>old</tracker></actions>',
            '<actions><tracker>updated-by-jenkins</tracker></actions>',
        )
        self.assertTrue(job_control.verify_pipeline_scm_adoption_applied(
            plan, plan["planId"], runtime, A, self.tool_digest
        ))
        self.assertEqual(
            job_control.authorize_pipeline_scm_adoption_restore(
                plan, plan["planId"], runtime, self.current, A, self.tool_digest
            ),
            self.current,
        )
        restored_runtime = self.current.replace(
            '<actions><tracker>old</tracker></actions>', '<actions/>'
        )
        self.assertTrue(job_control.verify_pipeline_scm_adoption_restored(
            plan,
            plan["planId"],
            restored_runtime,
            self.current,
            A,
            self.tool_digest,
        ))

    def test_cli_plans_apply_verifies_and_restores_without_jenkins_access(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            current = root / "current.xml"
            plan_path = root / "plan.json"
            candidate = root / "candidate.xml"
            restored = root / "restored.xml"
            current.write_text(self.current, encoding="utf-8")
            with mock.patch.object(
                job_control, "tool_identity", return_value=self.tool_digest
            ):
                job_control.main([
                    "plan-pipeline-scm-adoption",
                    "--current-xml", str(current),
                    "--job", "ALPHA/Build Develop ALPHA",
                    "--tool-root", "/tool",
                    "--tool-sha", A,
                    "--out", str(plan_path),
                ])
                plan = json.loads(plan_path.read_text(encoding="utf-8"))
                job_control.main([
                    "apply-pipeline-scm-adoption",
                    "--plan", str(plan_path),
                    "--job", "ALPHA/Build Develop ALPHA",
                    "--plan-sha256", plan["planId"],
                    "--current-xml", str(current),
                    "--tool-root", "/tool",
                    "--tool-sha", A,
                    "--candidate-xml", str(candidate),
                    "--confirm", "APPLY",
                ])
                job_control.main([
                    "verify-pipeline-scm-adoption",
                    "--plan", str(plan_path),
                    "--job", "ALPHA/Build Develop ALPHA",
                    "--plan-sha256", plan["planId"],
                    "--current-xml", str(candidate),
                    "--tool-root", "/tool",
                    "--tool-sha", A,
                ])
                job_control.main([
                    "restore-pipeline-scm-adoption",
                    "--plan", str(plan_path),
                    "--job", "ALPHA/Build Develop ALPHA",
                    "--plan-sha256", plan["planId"],
                    "--current-xml", str(candidate),
                    "--saved-xml", str(current),
                    "--tool-root", "/tool",
                    "--tool-sha", A,
                    "--restore-xml", str(restored),
                    "--confirm", "RESTORE",
                ])
                job_control.main([
                    "verify-pipeline-scm-adoption-restore",
                    "--plan", str(plan_path),
                    "--job", "ALPHA/Build Develop ALPHA",
                    "--plan-sha256", plan["planId"],
                    "--current-xml", str(restored),
                    "--saved-xml", str(current),
                    "--tool-root", "/tool",
                    "--tool-sha", A,
                ])
            self.assertEqual(restored.read_text(encoding="utf-8"), self.current)
            self.assertIn(
                'org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition',
                candidate.read_text(encoding="utf-8"),
            )


class CatalogCadenceFindingsTest(unittest.TestCase):
    maxDiff = None

    def test_reports_all_three_catalog_timer_mismatch_kinds(self):
        catalog = {
            "rootFolder": "ALPHA",
            "jobs": [
                {"path": "scheduled", "monitoring": {
                    "policy": "daily", "expectedCadence": "PT24H",
                }},
                {"path": "no-timer", "monitoring": {
                    "policy": "daily", "expectedCadence": "PT24H",
                }},
                {"path": "manual", "monitoring": {"policy": "manual"}},
                {"path": "ghost", "monitoring": {
                    "policy": "weekly", "expectedCadence": "PT168H",
                }},
            ],
        }
        inventory = {
            "root": "ALPHA", "maxDepth": 2, "maxItems": 10, "complete": True,
            "items": [
                {"physicalPath": "ALPHA/scheduled", "scmRef": "develop"},
                {"physicalPath": "ALPHA/no-timer", "scmRef": "develop"},
                {"physicalPath": "ALPHA/manual", "scmRef": "develop"},
                {"physicalPath": "ALPHA/nondevelop", "scmRef": "feature/x"},
                {"physicalPath": "ALPHA/uncatalogued", "scmRef": "develop"},
            ],
        }
        timed_paths = {
            "ALPHA/scheduled", "ALPHA/manual", "ALPHA/nondevelop", "ALPHA/uncatalogued",
        }
        reconcile = getattr(job_control, "catalog_cadence_findings", None)

        self.assertIsNotNone(reconcile)
        self.assertEqual(reconcile(catalog, inventory, timed_paths), {
            "cadence_without_timer": ["ALPHA/no-timer"],
            "timer_without_cadence": ["ALPHA/manual", "ALPHA/uncatalogued"],
            "ghost_paths": ["ALPHA/ghost"],
        })

    def test_pinned_alpha_catalog_matches_bounded_inventory_fixture(self):
        fixtures = pathlib.Path(__file__).resolve().parent / "fixtures"
        catalog = json.loads(
            (fixtures / "alpha_catalog_v2_58488635.json").read_text(encoding="utf-8")
        )
        inventory_paths = {
            "ALPHA/Build Develop ALPHA",
            "ALPHA/Compile_ALPHA_Develop_Multibranch",
            "ALPHA/Environment/product_drift_refresh",
            "ALPHA/Environment/scheduled_mock_stands",
            "ALPHA/Environment/test_insights_backfill",
            "ALPHA/Inline_analyzers/sonar",
            "ALPHA/Smoke_Tests",
            "ALPHA/Utils/compile_project_develop",
            "ALPHA/cloud/capacity_snapshot",
            "ALPHA/cloud/golden_image_daily",
            "ALPHA/cloud/mockstand_registry_backup_restore_smoke",
            "ALPHA/cloud/mockstand_registry_contract_verify",
            "ALPHA/cloud/mockstand_registry_migration_trigger_check",
            "ALPHA/cloud/mockstand_registry_scheduler",
            "ALPHA/cloud/scheduled_mock_stands",
            "ALPHA/integration_tests/executeIntegrationTests",
            "ALPHA/publishToArtifactory/Build_Full",
        }
        inventory = {
            "root": "ALPHA", "maxDepth": 8, "maxItems": 500, "complete": True,
            "items": [
                {"physicalPath": path, "scmRef": "*/develop" if "Multibranch" in path else "develop"}
                for path in sorted(inventory_paths)
            ],
        }
        timed_paths = {
            "ALPHA/Build Develop ALPHA",
            "ALPHA/Compile_ALPHA_Develop_Multibranch",
            "ALPHA/Environment/product_drift_refresh",
            "ALPHA/Inline_analyzers/sonar",
            "ALPHA/Smoke_Tests",
            "ALPHA/cloud/capacity_snapshot",
            "ALPHA/cloud/golden_image_daily",
            "ALPHA/cloud/mockstand_registry_contract_verify",
            "ALPHA/cloud/mockstand_registry_migration_trigger_check",
            "ALPHA/cloud/mockstand_registry_scheduler",
            "ALPHA/cloud/scheduled_mock_stands",
            "ALPHA/publishToArtifactory/Build_Full",
        }

        self.assertEqual(job_control.catalog_cadence_findings(
            catalog, inventory, timed_paths
        ), {
            "cadence_without_timer": [],
            "timer_without_cadence": [],
            "ghost_paths": [],
        })


class ReadOnlyInventoryTest(unittest.TestCase):
    FOLDER_XML = "<com.cloudbees.hudson.plugins.folder.Folder><properties/></com.cloudbees.hudson.plugins.folder.Folder>"
    PIPELINE_XML = (
        '<flow-definition><disabled>false</disabled><properties/>'
        '<definition class="org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition">'
        '<scm><userRemoteConfigs><hudson.plugins.git.UserRemoteConfig>'
        '<url>https://gitlab.example.com/products/alpha/alpha_ci.git</url>'
        '</hudson.plugins.git.UserRemoteConfig></userRemoteConfigs><branches>'
        '<hudson.plugins.git.BranchSpec><name>feature/x</name>'
        '</hudson.plugins.git.BranchSpec></branches></scm>'
        '<scriptPath>util/x.groovy</scriptPath></definition></flow-definition>'
    )
    SEED_XML = (
        '<project><disabled>false</disabled><builders>'
        '<javaposse.jobdsl.plugin.ExecuteDslScripts>'
        '<removedJobAction>IGNORE</removedJobAction><additionalClasspath/>'
        '</javaposse.jobdsl.plugin.ExecuteDslScripts>'
        '</builders></project>'
    )

    @staticmethod
    def item(xml_text, children=None):
        return {
            "xml": xml_text,
            "fullName": None,
            "children": list(children or []),
            "runtime": {},
        }

    def test_physical_paths_are_rooted_once_and_url_identity_is_rejected(self):
        self.assertEqual(job_control.validate_physical_path("ALPHA/A B"), "ALPHA/A B")
        self.assertEqual(job_control.validate_physical_path("BETA/Юникод"), "BETA/Юникод")
        for value in (
            "", "/ALPHA/x", "ALPHA/x/", "ALPHA//x", "ALPHA/./x", "ALPHA/../x",
            "ALPHA\\x", "ALPHA/x\nnext", "ALPHA2/x", "https://jenkins/job/ALPHA/job/x",
        ):
            with self.subTest(value=value):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.validate_physical_path(value)

    def test_transport_urls_encode_each_logical_segment_once(self):
        urls = job_control.jenkins_read_urls(
            "https://jenkins.example/", "ALPHA/A B/literal%2F/Юникод"
        )

        self.assertEqual(
            urls["config"],
            "https://jenkins.example/job/ALPHA/job/A%20B/job/literal%252F/"
            "job/%D0%AE%D0%BD%D0%B8%D0%BA%D0%BE%D0%B4/config.xml",
        )
        self.assertIn("/api/json?", urls["api"])
        self.assertNotIn("literal%2F", urls["config"])

    def test_xml_classification_covers_folder_pipeline_seed_and_unsupported(self):
        self.assertEqual(job_control.classify_item_xml(self.FOLDER_XML), "folder")
        self.assertEqual(job_control.classify_item_xml(self.PIPELINE_XML), "pipeline")
        self.assertEqual(job_control.classify_item_xml(self.SEED_XML), "freestyle-seed")
        self.assertEqual(job_control.classify_item_xml("<matrix-project/>"), "unsupported-kind")
        self.assertEqual(job_control.classify_item_xml("<broken>"), "unsupported-kind")

    def test_bounded_bfs_is_deterministic_and_keeps_same_leaf_name_in_two_folders(self):
        fixtures = {
            "ALPHA": self.item(self.FOLDER_XML, ["left", "right", "literal%2F"]),
            "ALPHA/left": self.item(self.FOLDER_XML, ["same"]),
            "ALPHA/right": self.item(self.FOLDER_XML, ["same"]),
            "ALPHA/literal%2F": self.item(self.PIPELINE_XML),
            "ALPHA/left/same": self.item(self.PIPELINE_XML),
            "ALPHA/right/same": self.item(self.SEED_XML),
        }

        result = job_control.collect_inventory(
            "ALPHA", max_depth=3, max_items=10, reader=lambda path: fixtures[path]
        )

        self.assertTrue(result["complete"])
        self.assertEqual(
            {key: result[key] for key in ("root", "maxDepth", "maxItems")},
            {"root": "ALPHA", "maxDepth": 3, "maxItems": 10},
        )
        self.assertEqual(
            [row["physicalPath"] for row in result["items"]],
            [
                "ALPHA", "ALPHA/left", "ALPHA/literal%2F", "ALPHA/right",
                "ALPHA/left/same", "ALPHA/right/same",
            ],
        )
        self.assertEqual(result["findings"], [])
        self.assertRegex(result["inventoryDigest"], r"^[0-9a-f]{64}$")
        repeated = job_control.collect_inventory(
            "ALPHA", max_depth=3, max_items=10, reader=lambda path: fixtures[path]
        )
        self.assertEqual(repeated["inventoryDigest"], result["inventoryDigest"])

    def test_bounds_and_inconsistent_identity_fail_closed(self):
        root = self.item(self.FOLDER_XML, ["child"])
        child = self.item(self.FOLDER_XML, ["leaf"])
        leaf = self.item(self.PIPELINE_XML)
        fixtures = {"ALPHA": root, "ALPHA/child": child, "ALPHA/child/leaf": leaf}

        for kwargs in ({"max_depth": 1, "max_items": 10}, {"max_depth": 3, "max_items": 2}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.collect_inventory("ALPHA", reader=lambda path: fixtures[path], **kwargs)

        mismatched = dict(root)
        mismatched["fullName"] = "BETA"
        with self.assertRaises(job_control.AuthorizationError):
            job_control.collect_inventory(
                "ALPHA", max_depth=1, max_items=2, reader=lambda path: mismatched
            )

        wrong_child = self.item(self.FOLDER_XML, [{"name": "child", "fullName": "BETA/child"}])
        def wrong_child_reader(path):
            if path != "ALPHA":
                raise AssertionError("mismatched child must be rejected before traversal")
            return wrong_child
        with self.assertRaises(job_control.AuthorizationError):
            job_control.collect_inventory(
                "ALPHA", max_depth=1, max_items=2, reader=wrong_child_reader
            )

        leaf_with_children = self.item(self.PIPELINE_XML, ["child"])
        def leaf_reader(path):
            if path != "ALPHA":
                raise AssertionError("leaf children must be rejected before traversal")
            return leaf_with_children
        with self.assertRaises(job_control.AuthorizationError):
            job_control.collect_inventory(
                "ALPHA", max_depth=1, max_items=2, reader=leaf_reader
            )

    def test_unreadable_child_returns_incomplete_partial_inventory(self):
        root = self.item(self.FOLDER_XML, ["child"])

        def reader(path):
            if path == "ALPHA":
                return root
            raise OSError("unreadable")

        result = job_control.collect_inventory(
            "ALPHA", max_depth=1, max_items=2, reader=reader
        )

        self.assertFalse(result["complete"])
        self.assertEqual([row["physicalPath"] for row in result["items"]], ["ALPHA"])
        self.assertEqual(result["findings"], [{
            "severity": "blocking",
            "kind": "unreadable-item",
            "physicalPath": "ALPHA/child",
        }])

    def test_malformed_or_unknown_xml_is_archived_as_blocking_finding(self):
        for xml_text in ("<broken>", "<matrix-project/>"):
            with self.subTest(xml_text=xml_text):
                result = job_control.collect_inventory(
                    "ALPHA", max_depth=0, max_items=1,
                    reader=lambda path: self.item(xml_text),
                )
                self.assertFalse(result["complete"])
                self.assertEqual(result["items"][0]["itemKind"], "unsupported-kind")
                self.assertEqual(result["findings"][0]["physicalPath"], "ALPHA")

    def test_http_transport_uses_get_and_returns_exact_xml_runtime_and_children(self):
        requests = []

        class Response:
            def __init__(self, payload):
                self.payload = payload

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return self.payload

        def opener(request, timeout):
            requests.append((request, timeout))
            if request.full_url.endswith("/config.xml"):
                return Response(self.FOLDER_XML.encode("utf-8"))
            return Response(json.dumps({
                "fullName": "ALPHA",
                "jobs": [{"name": "A B", "fullName": "ALPHA/A B"}],
                "lastBuild": None,
                "nextBuildNumber": 1,
                "inQueue": False,
            }).encode("utf-8"))

        transport = job_control.JenkinsReadTransport(
            "https://jenkins.example", "reader", "test-token", opener=opener
        )
        item = transport.read("ALPHA")

        self.assertEqual(item["xml"], self.FOLDER_XML)
        self.assertEqual(item["fullName"], "ALPHA")
        self.assertEqual(item["children"], [{"name": "A B", "fullName": "ALPHA/A B"}])
        self.assertTrue(all(request.get_method() == "GET" for request, _ in requests))
        self.assertTrue(all(timeout == 20 for _, timeout in requests))
        self.assertTrue(all("test-token" not in request.full_url for request, _ in requests))

    def test_http_transport_rejects_insecure_url_and_partial_runtime_identity(self):
        with self.assertRaises(job_control.AuthorizationError):
            job_control.JenkinsReadTransport(
                "http://jenkins.example", "reader", "test-token"
            )

        class Response:
            def __init__(self, payload):
                self.payload = payload

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return self.payload

        responses = iter([
            Response(self.PIPELINE_XML.encode("utf-8")),
            Response(b'{"jobs":[],"lastBuild":null}'),
        ])
        transport = job_control.JenkinsReadTransport(
            "https://jenkins.example", "reader", "test-token",
            opener=lambda request, timeout: next(responses),
        )
        with self.assertRaises(job_control.AuthorizationError):
            transport.read("ALPHA")

    def test_pipeline_row_contains_frozen_semantic_and_runtime_fields(self):
        source = self.item(self.PIPELINE_XML)
        source["runtime"] = {
            "disabled": False,
            "lastBuild": {"number": 7, "timestamp": 1234, "result": "SUCCESS"},
            "nextBuildNumber": 8,
            "inQueue": True,
            "queueItem": {"id": 12, "why": "waiting"},
        }
        result = job_control.collect_inventory(
            "ALPHA", max_depth=0, max_items=1, reader=lambda path: source
        )
        row = result["items"][0]

        self.assertEqual(row["line"], "ALPHA")
        self.assertEqual(row["scriptPath"], "util/x.groovy")
        self.assertEqual(row["scmUrl"], "https://gitlab.example.com/products/alpha/alpha_ci.git")
        self.assertEqual(row["scmRef"], "feature/x")
        self.assertFalse(row["disabled"])
        self.assertEqual(row["lastBuildNumber"], 7)
        self.assertEqual(row["lastBuildTimestamp"], 1234)
        self.assertEqual(row["lastBuildResult"], "SUCCESS")
        self.assertEqual(row["nextBuildNumber"], 8)
        self.assertRegex(row["queueDigest"], r"^[0-9a-f]{64}$")

    def test_pipeline_log_rotation_digest_covers_declarative_build_discarder(self):
        xml_text = self.PIPELINE_XML.replace(
            "<properties/>",
            "<properties><jenkins.model.BuildDiscarderProperty><strategy>"
            "<numToKeepStr>10</numToKeepStr></strategy>"
            "</jenkins.model.BuildDiscarderProperty></properties>",
        )
        row = job_control.collect_inventory(
            "ALPHA", 0, 1, lambda path: self.item(xml_text)
        )["items"][0]

        self.assertNotEqual(row["logRotationDigest"], job_control.sha256_text("[]"))

    def test_semantic_hash_ignores_jenkins_runtime_noise_but_raw_hash_does_not(self):
        first = self.PIPELINE_XML.replace(
            "<properties/>",
            "<actions><tracker>one</tracker></actions><properties><zeta/>"
            "<com.dabsquared.gitlabjenkins.GitLabPushTrigger>"
            "<secretToken>{AQAAfirst==}</secretToken>"
            "</com.dabsquared.gitlabjenkins.GitLabPushTrigger><alpha/></properties>",
        )
        second = self.PIPELINE_XML.replace(
            "<properties/>",
            "<actions><tracker>two</tracker></actions><properties><alpha/>"
            "<com.dabsquared.gitlabjenkins.GitLabPushTrigger>"
            "<secretToken>{AQAAsecond==}</secretToken>"
            "</com.dabsquared.gitlabjenkins.GitLabPushTrigger><zeta/></properties>",
        )

        first_row = job_control.collect_inventory(
            "ALPHA", 0, 1, lambda path: self.item(first)
        )["items"][0]
        second_row = job_control.collect_inventory(
            "ALPHA", 0, 1, lambda path: self.item(second)
        )["items"][0]

        self.assertNotEqual(first_row["xmlSha256"], second_row["xmlSha256"])
        self.assertEqual(first_row["semanticSha256"], second_row["semanticSha256"])

    def test_inventory_writer_requires_empty_owner_only_directory_and_preserves_xml(self):
        result = job_control.collect_inventory(
            "ALPHA", max_depth=0, max_items=1,
            reader=lambda path: self.item(self.PIPELINE_XML),
        )
        with tempfile.TemporaryDirectory() as temp:
            parent = pathlib.Path(temp)
            out = parent / "inventory"
            job_control.write_inventory_bundle(
                result, out, "products/alpha/alpha_ci", A, "c" * 64
            )

            inventory = json.loads((out / "inventory.json").read_text(encoding="utf-8"))
            self.assertEqual(inventory["root"], "ALPHA")
            self.assertEqual(inventory["maxDepth"], 0)
            self.assertEqual(inventory["maxItems"], 1)
            xml_path = out / inventory["items"][0]["xmlFile"]
            self.assertEqual(xml_path.read_text(encoding="utf-8"), self.PIPELINE_XML)
            self.assertEqual(xml_path.name, "config.xml")
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
            self.assertTrue(
                (out / "inventory.tsv").read_text().startswith(
                    "line\titemKind\tphysicalPath\t"
                )
            )
            with self.assertRaises(job_control.AuthorizationError):
                job_control.write_inventory_bundle(
                    result, out, "products/alpha/alpha_ci", A, "c" * 64
                )

    def test_inventory_reader_rejects_in_bundle_xml_symlink(self):
        result = job_control.collect_inventory(
            "ALPHA", max_depth=0, max_items=1,
            reader=lambda path: self.item(self.PIPELINE_XML),
        )
        with tempfile.TemporaryDirectory() as temp:
            out = pathlib.Path(temp) / "inventory"
            job_control.write_inventory_bundle(
                result, out, "products/alpha/alpha_ci", A, "c" * 64
            )
            inventory_path = out / "inventory.json"
            inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
            xml_path = out / inventory["items"][0]["xmlFile"]
            target = out / "same-config.xml"
            target.write_bytes(xml_path.read_bytes())
            xml_path.unlink()
            xml_path.symlink_to(target)

            with self.assertRaises(job_control.AuthorizationError):
                job_control._read_inventory_snapshot(inventory_path)

    def test_inventory_reader_rejects_symlinked_parent_and_resolved_alias(self):
        result = job_control.collect_inventory(
            "ALPHA", max_depth=0, max_items=1,
            reader=lambda path: self.item(self.PIPELINE_XML),
        )
        with tempfile.TemporaryDirectory() as temp:
            out = pathlib.Path(temp) / "inventory"
            job_control.write_inventory_bundle(
                result, out, "products/alpha/alpha_ci", A, "c" * 64
            )
            inventory_path = out / "inventory.json"
            inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
            xml_path = out / inventory["items"][0]["xmlFile"]
            real_parent = out / "real-xml"
            xml_path.parent.rename(real_parent)
            xml_path.parent.symlink_to(real_parent, target_is_directory=True)

            with self.assertRaises(job_control.AuthorizationError):
                job_control._read_inventory_snapshot(inventory_path)

    def test_read_only_cli_writes_inventory_without_put_post_or_jenkins_mutation(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(
            job_control, "tool_identity", return_value="c" * 64
        ), mock.patch.object(job_control, "JenkinsReadTransport") as transport_class, mock.patch.dict(
            job_control.os.environ, {"TEST_JENKINS_TOKEN": "secret-value"}, clear=False
        ):
            transport_class.return_value.read.return_value = self.item(self.PIPELINE_XML)
            out = pathlib.Path(temp) / "inventory"

            job_control.main([
                "inventory-jobs", "ALPHA", "--max-depth", "0", "--max-items", "1",
                "--out", str(out), "--jenkins-url", "https://jenkins.example",
                "--jenkins-user", "reader", "--jenkins-token-env", "TEST_JENKINS_TOKEN",
                "--tool-repo", "products/alpha/alpha_ci", "--tool-root", "/tool",
                "--tool-sha", A,
            ])

            self.assertTrue((out / "inventory.json").is_file())
            transport_class.assert_called_once_with(
                "https://jenkins.example", "reader", "secret-value"
            )

    def test_seal_cli_requires_exact_tool_identity_and_writes_new_index(self):
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(
            job_control, "tool_identity", return_value="c" * 64
        ):
            root = pathlib.Path(temp) / "bundle"
            root.mkdir()
            (root / "inventory.json").write_text('{"complete":true}\n')
            out = root / "evidence-index.json"

            job_control.main([
                "seal-control-evidence", "--root", str(root), "--out", str(out),
                "--owner", "alpha-ci", "--min-retention-days", "180",
                "--tool-root", "/tool", "--tool-sha", A,
            ])

            self.assertTrue(out.is_file())

    def test_tool_identity_requires_canonical_alpha_remote(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            entrypoint = root / "tools" / "jenkins-control" / "job_control.py"
            entrypoint.parent.mkdir(parents=True)
            entrypoint.write_text("tool", encoding="utf-8")

            def git_runner(remote):
                def run_git(candidate_root, *args):
                    if args == ("rev-parse", "HEAD"):
                        return A + "\n"
                    if args == ("status", "--porcelain", "--untracked-files=all"):
                        return ""
                    if args == ("config", "--get", "remote.origin.url"):
                        return remote + "\n"
                    raise AssertionError(args)
                return run_git

            with mock.patch.object(job_control, "__file__", str(entrypoint)), mock.patch.object(
                job_control, "_run_git", side_effect=git_runner(
                    "https://gitlab.example.com/products/beta/beta_ci.git"
                )
            ):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.tool_identity(root, A)

            with mock.patch.object(job_control, "__file__", str(entrypoint)), mock.patch.object(
                job_control, "_run_git", side_effect=git_runner(
                    "https://gitlab.example.com/products/alpha/alpha_ci.git"
                )
            ):
                self.assertEqual(
                    job_control.tool_identity(root, A),
                    job_control.sha256_file(entrypoint),
                )


class ControlEvidenceSealingTest(unittest.TestCase):
    def test_seal_rejects_a_symlinked_bundle_root(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / "bundle"
            root.mkdir(mode=0o700)
            (root / "inventory.json").write_text('{"complete":true}\n')
            link = pathlib.Path(temp) / "bundle-link"
            link.symlink_to(root, target_is_directory=True)

            with self.assertRaises(job_control.AuthorizationError):
                job_control.seal_control_evidence(
                    link, link / "index.json", "alpha-ci", 180
                )

    def test_seal_is_deterministic_self_excluding_and_owner_only(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / "bundle"
            root.mkdir(mode=0o700)
            (root / "inventory.json").write_text('{"complete":true}\n', encoding="utf-8")
            xml_dir = root / "xml" / "ALPHA"
            xml_dir.mkdir(parents=True)
            (xml_dir / "config.xml").write_text(
                "<flow-definition><secretToken>{AQAAencrypted==}</secretToken></flow-definition>",
                encoding="utf-8",
            )
            out = root / "evidence-index.json"

            result = job_control.seal_control_evidence(
                root, out, "alpha-ci", 180,
                now=datetime(2026, 8, 12, tzinfo=timezone.utc),
            )

            index = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(result, index)
            self.assertNotIn("evidence-index.json", [row["path"] for row in index["payloadEntries"]])
            self.assertEqual(index["retainUntilUtc"], "2027-02-08T00:00:00Z")
            self.assertRegex(index["payloadDigest"], r"^[0-9a-f]{64}$")
            self.assertEqual(out.stat().st_mode & 0o777, 0o400)
            self.assertEqual((root / "inventory.json").stat().st_mode & 0o777, 0o400)
            with self.assertRaises(job_control.AuthorizationError):
                job_control.seal_control_evidence(root, out, "alpha-ci", 180)

    def test_seal_rejects_symlink_plaintext_secret_and_post_index_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / "bundle"
            root.mkdir(mode=0o700)
            payload = root / "config.xml"
            payload.write_text("<flow-definition/>", encoding="utf-8")
            link = root / "linked.xml"
            link.symlink_to(payload)
            with self.assertRaises(job_control.AuthorizationError):
                job_control.seal_control_evidence(root, root / "index.json", "alpha-ci", 180)
            link.unlink()

            payload.write_text(
                "<flow-definition><secretToken>plaintext</secretToken></flow-definition>",
                encoding="utf-8",
            )
            with self.assertRaises(job_control.AuthorizationError):
                job_control.seal_control_evidence(root, root / "index.json", "alpha-ci", 180)

            payload.write_text("<flow-definition/>", encoding="utf-8")
            with self.assertRaises(job_control.AuthorizationError):
                job_control.seal_control_evidence(
                    root, root / "index.json", "alpha-ci", 180,
                    after_index_write=lambda: (root / "late.txt").write_text("late"),
                )

    def test_credentials_id_is_identity_and_not_a_plaintext_secret(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp) / "bundle"
            root.mkdir(mode=0o700)
            (root / "config.xml").write_text(
                "<flow-definition><credentialsId>alpha_tech_user</credentialsId>"
                "<secretToken>{AQAAencrypted==}</secretToken></flow-definition>",
                encoding="utf-8",
            )

            job_control.seal_control_evidence(
                root, root / "index.json", "alpha-ci", 180
            )

            self.assertTrue((root / "index.json").is_file())


class JobCatalogReadOnlyPlanTest(unittest.TestCase):
    XML = """<flow-definition><description>old</description><disabled>false</disabled><definition class="org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition"><scriptPath>old.groovy</scriptPath><scm><userRemoteConfigs><hudson.plugins.git.UserRemoteConfig><url>https://old.example/ci.git</url><credentialsId>keep</credentialsId></hudson.plugins.git.UserRemoteConfig></userRemoteConfigs><branches><hudson.plugins.git.BranchSpec><name>old</name></hudson.plugins.git.BranchSpec></branches></scm></definition><properties><hudson.model.ParametersDefinitionProperty><parameterDefinitions><hudson.model.StringParameterDefinition><name>KEEP</name></hudson.model.StringParameterDefinition></parameterDefinitions></hudson.model.ParametersDefinitionProperty></properties></flow-definition>"""

    def catalog(self):
        return {
            "schemaVersion": 2, "line": "ALPHA", "rootFolder": "ALPHA",
            "source": {"repo": "products/alpha/alpha_ci", "requestedRef": "develop", "resolvedSha": A},
            "localLibrary": {"requestedRef": "develop", "resolvedSha": A},
            "tool": {"repo": "products/alpha/alpha_ci", "resolvedSha": A, "entrypointSha256": "b" * 64},
            "jobs": [{"id": "compile", "physicalPath": "ALPHA/Utils/compile", "scriptPath": "new.groovy", "scm": {"repo": "https://new.example/ci.git", "requestedRef": "develop"}, "enabled": True, "lifecycle": "canonical", "physicalAliases": []}],
        }

    def snapshot(self):
        return {"line": "ALPHA", "root": "ALPHA", "complete": True, "inventoryDigest": "c" * 64, "items": [{"line": "ALPHA", "physicalPath": "ALPHA/Utils/compile", "itemKind": "pipeline", "xml": self.XML, "xmlSha256": job_control.sha256_text(self.XML)}]}

    def schedule_catalog(self):
        catalog = self.catalog()
        catalog["jobs"][0]["monitoring"] = {"owner": "alpha-ci", "policy": "manual"}
        catalog["jobs"].append({
            "id": "legacy-build-full-schedule",
            "physicalPath": "ALPHA/publishToArtifactory/Build_Full",
            "scriptPath": "build_develop_release/build_full_schedule.groovy",
            "scm": {"repo": "https://new.example/ci.git", "requestedRef": "develop"},
            "enabled": True,
            "lifecycle": "legacy",
            "physicalAliases": [],
            "monitoring": {
                "owner": "alpha-ci", "policy": "daily",
                "expectedCadence": "PT24H", "grace": "PT2H",
                "scheduleSource": "jenkinsfile", "scheduleRole": "build-full",
                "sourceTimerSpec": "0 0 * * *",
            },
        })
        return catalog

    def schedule_snapshot(self, owner_specs=("0 0 * * *",), root_specs=()):
        def with_timers(xml, specs):
            timers = "".join(
                "<hudson.triggers.TimerTrigger><spec>" + spec + "</spec>"
                "</hudson.triggers.TimerTrigger>" for spec in specs
            )
            if not timers:
                return xml
            prop = (
                "<org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
                "<triggers>" + timers + "</triggers>"
                "</org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
            )
            return xml.replace("</properties>", prop + "</properties>")

        items = []
        for path, specs in (
            ("ALPHA/Utils/compile", root_specs),
            ("ALPHA/publishToArtifactory/Build_Full", owner_specs),
        ):
            xml = self.XML
            if path == "ALPHA/publishToArtifactory/Build_Full":
                xml = (xml
                    .replace("old.groovy", "build_develop_release/build_full_schedule.groovy")
                    .replace("https://old.example/ci.git", "https://new.example/ci.git")
                    .replace("<name>old</name>", "<name>develop</name>"))
            xml = with_timers(xml, specs)
            items.append({
                "line": "ALPHA", "physicalPath": path, "itemKind": "pipeline",
                "xml": xml, "xmlSha256": job_control.sha256_text(xml),
            })
        return {
            "line": "ALPHA", "root": "ALPHA", "complete": True,
            "inventoryDigest": "c" * 64, "items": items,
        }

    def test_plan_is_stable_read_only_and_preserves_protected_xml(self):
        source = self.snapshot()
        before = json.loads(json.dumps(source))

        plan = job_control.plan_job_xml(self.catalog(), source)

        self.assertEqual(plan["jobs"][0]["action"], "update")
        self.assertEqual(plan["jobs"][0]["savedPreXmlSha256"], job_control.sha256_text(before["items"][0]["xml"]))
        self.assertEqual(plan["jobs"][0]["changedFields"], ["catalogIdentity", "scmRef", "scmRepository", "scriptPath"])
        self.assertEqual(plan, job_control.plan_job_xml(self.catalog(), self.snapshot()))
        self.assertEqual(source, before)
        self.assertIn("<credentialsId>keep</credentialsId>", job_control._render_catalog_candidate(source["items"][0]["xml"], self.catalog()["jobs"][0]))
        self.assertEqual(job_control.verify_job_plan(plan, source)["status"], "ok")

    def test_plan_reports_exact_physical_schedule_parity_from_live_xml(self):
        snapshot = self.schedule_snapshot()

        plan = job_control.plan_job_xml(self.schedule_catalog(), snapshot)

        self.assertEqual(plan["scheduleReport"], {
            "status": "parity",
            "rows": [
                {
                    "physicalPath": "ALPHA/Utils/compile", "policy": "manual",
                    "expectedTimerSpecs": [], "liveTimerSpecs": [], "status": "parity",
                },
                {
                    "physicalPath": "ALPHA/publishToArtifactory/Build_Full", "policy": "daily",
                    "expectedTimerSpecs": ["0 0 * * *"],
                    "liveTimerSpecs": ["0 0 * * *"], "status": "parity",
                },
            ],
        })
        verified = job_control.verify_job_plan(plan, snapshot)
        self.assertEqual(verified["status"], "ok")
        self.assertEqual(verified["scheduleStatus"], "parity")

    def test_plan_reports_missing_duplicate_wrong_owner_and_wrong_spec_timers(self):
        cases = {
            "missing": self.schedule_snapshot(owner_specs=()),
            "duplicate": self.schedule_snapshot(owner_specs=("0 0 * * *", "0 0 * * *")),
            "wrong-spec": self.schedule_snapshot(owner_specs=("H 0 * * *",)),
            "wrong-owner": self.schedule_snapshot(owner_specs=(), root_specs=("0 0 * * *",)),
        }
        for label, snapshot in cases.items():
            with self.subTest(label=label):
                report = job_control.plan_job_xml(self.schedule_catalog(), snapshot)["scheduleReport"]
                self.assertEqual(report["status"], "drift")
                self.assertTrue(any(row["status"] == "drift" for row in report["rows"]))

    def test_plan_reports_timer_on_unmanaged_job_using_owner_jenkinsfile(self):
        snapshot = self.schedule_snapshot()
        duplicate = dict(snapshot["items"][1])
        duplicate["physicalPath"] = "ALPHA/test_environments/x/Build_Full"
        duplicate["xmlSha256"] = job_control.sha256_text(duplicate["xml"])
        snapshot["items"].append(duplicate)

        report = job_control.plan_job_xml(self.schedule_catalog(), snapshot)["scheduleReport"]

        self.assertEqual(report["status"], "drift")
        self.assertIn({
            "physicalPath": "ALPHA/test_environments/x/Build_Full",
            "policy": "manual", "expectedTimerSpecs": [],
            "liveTimerSpecs": ["0 0 * * *"], "status": "drift",
        }, report["rows"])

    def test_schedule_duplicate_scope_ignores_other_ref_and_disabled_job(self):
        snapshot = self.schedule_snapshot()
        unscheduled = dict(snapshot["items"][1])
        unscheduled["physicalPath"] = "ALPHA/Build_Full"
        unscheduled["xml"] = unscheduled["xml"].replace(
            "<org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
            "<triggers><hudson.triggers.TimerTrigger><spec>0 0 * * *</spec>"
            "</hudson.triggers.TimerTrigger></triggers>"
            "</org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>", ""
        )
        unscheduled["xmlSha256"] = job_control.sha256_text(unscheduled["xml"])
        other_ref = dict(snapshot["items"][1])
        other_ref["physicalPath"] = "ALPHA/1.10.x/publishToArtifactory/Build_Full"
        other_ref["xml"] = other_ref["xml"].replace(
            "<name>develop</name>", "<name>custom/1.10.x</name>"
        )
        other_ref["xmlSha256"] = job_control.sha256_text(other_ref["xml"])
        disabled = dict(snapshot["items"][1])
        disabled["physicalPath"] = "ALPHA/test_environments/x/Build_Full"
        disabled["xml"] = disabled["xml"].replace(
            "<disabled>false</disabled>", "<disabled>true</disabled>"
        )
        disabled["xmlSha256"] = job_control.sha256_text(disabled["xml"])
        snapshot["items"].extend([unscheduled, other_ref, disabled])

        report = job_control.plan_job_xml(self.schedule_catalog(), snapshot)["scheduleReport"]

        self.assertEqual(report["status"], "parity")
        self.assertIn(unscheduled["physicalPath"], [row["physicalPath"] for row in report["rows"]])
        self.assertNotIn(other_ref["physicalPath"], [row["physicalPath"] for row in report["rows"]])
        self.assertNotIn(disabled["physicalPath"], [row["physicalPath"] for row in report["rows"]])

    def test_verify_detects_timer_drift_on_legacy_schedule_owner(self):
        plan = job_control.plan_job_xml(self.schedule_catalog(), self.schedule_snapshot())
        changed = self.schedule_snapshot(owner_specs=("H 0 * * *",))

        verified = job_control.verify_job_plan(plan, changed)

        self.assertEqual(verified["status"], "drift")
        self.assertEqual(verified["scheduleStatus"], "drift")
        self.assertIn(
            {"physicalPath": "ALPHA/publishToArtifactory/Build_Full", "kind": "schedule-drift"},
            verified["findings"],
        )

    def test_normalizer_preserves_monitoring_and_binds_source_timer_spec(self):
        raw = {
            "schemaVersion": 2, "line": "ALPHA", "rootFolder": "ALPHA",
            "source": {"repo": "products/alpha/alpha_ci", "requestedRef": "develop"},
            "jobs": [{
                "id": "build-full-schedule", "path": "publishToArtifactory/Build_Full",
                "aliases": [], "scriptPath": "build_develop_release/build_full_schedule.groovy",
                "scm": {"repo": "products/alpha/alpha_ci", "requestedRef": "develop"},
                "enabled": True, "lifecycle": "legacy",
                "monitoring": {
                    "owner": "alpha-ci", "policy": "daily", "expectedCadence": "PT24H",
                    "grace": "PT2H", "scheduleSource": "jenkinsfile",
                    "scheduleRole": "build-full",
                },
            }],
        }

        normalized = job_control.normalize_catalog_for_plan(
            raw, A, A, A, "b" * 64,
            {"ALPHA/publishToArtifactory/Build_Full": "0 0 * * *"},
        )

        self.assertEqual(normalized["jobs"][0]["monitoring"], {
            "owner": "alpha-ci", "policy": "daily", "expectedCadence": "PT24H",
            "grace": "PT2H", "scheduleSource": "jenkinsfile", "scheduleRole": "build-full",
            "sourceTimerSpec": "0 0 * * *",
        })
        for forbidden in ("cron", "trigger", "sourceTimerSpec"):
            candidate = json.loads(json.dumps(raw))
            candidate["jobs"][0]["monitoring"][forbidden] = "0 0 * * *"
            with self.subTest(forbidden=forbidden), self.assertRaises(job_control.AuthorizationError):
                job_control.normalize_catalog_for_plan(
                    candidate, A, A, A, "b" * 64,
                    {"ALPHA/publishToArtifactory/Build_Full": "0 0 * * *"},
                )
        for field in ("expectedCadence", "grace"):
            for invalid in ("PT0S", "-PT1H", "garbage", "P1M"):
                candidate = json.loads(json.dumps(raw))
                candidate["jobs"][0]["monitoring"][field] = invalid
                with self.subTest(field=field, invalid=invalid), self.assertRaises(job_control.AuthorizationError):
                    job_control.normalize_catalog_for_plan(
                        candidate, A, A, A, "b" * 64,
                        {"ALPHA/publishToArtifactory/Build_Full": "0 0 * * *"},
                    )
        duplicate = json.loads(json.dumps(raw))
        second = json.loads(json.dumps(raw["jobs"][0]))
        second.update({"id": "other-owner", "path": "Other/Build_Full"})
        duplicate["jobs"].append(second)
        with self.assertRaises(job_control.AuthorizationError):
            job_control.normalize_catalog_for_plan(
                duplicate, A, A, A, "b" * 64,
                {
                    "ALPHA/publishToArtifactory/Build_Full": "0 0 * * *",
                    "ALPHA/Other/Build_Full": "0 0 * * *",
                },
            )

    def test_source_timer_resolver_requires_one_static_cron_per_exact_owner(self):
        self.assertTrue(hasattr(job_control, "resolve_source_timer_specs"))
        raw = {
            "line": "ALPHA", "jobs": [{
                "path": "publishToArtifactory/Build_Full",
                "scriptPath": "build_develop_release/build_full_schedule.groovy",
                "monitoring": {"policy": "daily", "scheduleSource": "jenkinsfile", "scheduleRole": "build-full"},
            }],
        }
        reads = []

        def reader(sha, path):
            reads.append((sha, path))
            return "pipeline { triggers { cron('0 0 * * *') } }"

        self.assertEqual(
            job_control.resolve_source_timer_specs(raw, A, reader),
            {"ALPHA/publishToArtifactory/Build_Full": "0 0 * * *"},
        )
        self.assertEqual(reads, [(A, "build_develop_release/build_full_schedule.groovy")])
        for source in (
            "pipeline { }",
            "pipeline { triggers { cron(dynamicCron) } }",
            "pipeline { triggers { cron('0 0 * * *'); cron('H 0 * * *') } }",
            "// cron('0 0 * * *')\npipeline { }",
            "/* cron('0 0 * * *') */ pipeline { }",
            "def text = \"cron('0 0 * * *')\"\npipeline { }",
            "def text = \"\"\"prefix \" cron('0 0 * * *')\"\"\"\npipeline { }",
            'def text = \'\'\'prefix \' cron("0 0 * * *")\'\'\'\npipeline { }',
            "def text = /cron('0 0 * * *')/\npipeline { }",
            "def text() { return /cron('0 0 * * *')/ }\npipeline { }",
            "def text = enabled ? /cron('0 0 * * *')/ : /none/\npipeline { }",
            "def ignored = true\n/cron('0 0 * * *')/\nprintln ignored",
            "def text = (\n/cron('0 0 * * *')/\n)",
            "def text = [\n/cron('0 0 * * *')/\n]",
            "def text = /value=${10 / 2} cron('0 0 * * *')/\npipeline { }",
            "def text = $/cron('0 0 * * *')/$\npipeline { }",
            "def text = $/prefix $/$$ cron('0 0 * * *')/$\npipeline { }",
        ):
            with self.subTest(source=source), self.assertRaises(job_control.AuthorizationError):
                job_control.resolve_source_timer_specs(raw, A, lambda _sha, _path: source)

        for executable in (
            "def cron = { value -> 2 }; def result = (10\n"
            "/cron('H 0 * * *')); assert result == 5",
            "def cron = { value -> 2 }; def result = 10\n"
            "/cron('H 0 * * *'); assert result == 5",
            "def cron = { value -> 2 }; def value = 9; "
            "def result = value++ /cron('H 0 * * *'); assert result == 4.5",
            "def cron = { value -> value }; cron/**/('H 0 * * *')",
        ):
            with self.subTest(executable=executable):
                self.assertEqual(
                    job_control.resolve_source_timer_specs(raw, A, lambda _sha, _path: executable),
                    {"ALPHA/publishToArtifactory/Build_Full": "H 0 * * *"},
                )

    def test_duration_contract_matches_strict_catalog_subset(self):
        for duration in ("P1D", "PT1H", "P1DT1S", "PT0.000000001S"):
            with self.subTest(duration=duration):
                self.assertTrue(job_control._positive_iso_duration(duration))
        for duration in ("pt1h", "PT1,5S", "P1DT", "P", "PT", "PT0S"):
            with self.subTest(duration=duration):
                self.assertFalse(job_control._positive_iso_duration(duration))

    def test_source_timer_resolver_reads_only_declared_schedule_owners(self):
        raw = {
            "line": "ALPHA", "jobs": [{
                "path": "Utils/compile", "scriptPath": "compile.groovy",
                "monitoring": {"owner": "alpha-ci", "policy": "business-hours",
                               "expectedCadence": "PT2H"},
            }],
        }

        reader = mock.Mock(side_effect=AssertionError("manual row must not be source-scanned"))

        self.assertEqual(job_control.resolve_source_timer_specs(raw, A, reader), {})
        reader.assert_not_called()

    def test_missing_live_job_requires_adoption_without_candidate(self):
        missing = {"line": "ALPHA", "root": "ALPHA", "complete": True, "inventoryDigest": "c" * 64, "items": []}
        plan = job_control.plan_job_xml(self.catalog(), missing)

        self.assertEqual(plan["jobs"][0]["action"], "adopt_required")
        self.assertNotIn("candidateXmlSha256", plan["jobs"][0])
        self.assertEqual(job_control.verify_job_plan(plan, missing)["status"], "ok")

    def test_inline_pipeline_requires_adoption_without_evidence_or_verify_drift(self):
        inline = self.snapshot()
        inline["items"][0]["xml"] = (
            '<flow-definition><definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition">'
            '<script>println "inline"</script></definition></flow-definition>'
        )
        inline["items"][0]["xmlSha256"] = job_control.sha256_text(inline["items"][0]["xml"])

        plan = job_control.plan_job_xml(self.catalog(), inline)

        self.assertEqual(plan["jobs"], [{
            "physicalPath": "ALPHA/Utils/compile", "action": "adopt_required", "changedFields": [],
            "adoptionBaseline": "non_scm", "currentXmlSha256": job_control.sha256_text(inline["items"][0]["xml"]),
            "savedPreXmlPath": job_control._plan_path("originals", "ALPHA/Utils/compile"),
            "savedPreXmlSha256": job_control.sha256_text(inline["items"][0]["xml"]),
        }])
        self.assertEqual(job_control.verify_job_plan(plan, inline)["status"], "ok")

    def test_adoption_baseline_transitions_are_drift(self):
        missing = {"line": "ALPHA", "root": "ALPHA", "complete": True, "inventoryDigest": "c" * 64, "items": []}
        plan = job_control.plan_job_xml(self.catalog(), missing)
        self.assertEqual(plan["jobs"][0]["adoptionBaseline"], "missing")
        self.assertEqual(job_control.verify_job_plan(plan, self.snapshot())["status"], "drift")
        inline = self.snapshot()
        inline["items"][0]["xml"] = '<flow-definition><definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition"><script>x</script></definition></flow-definition>'
        inline["items"][0]["xmlSha256"] = job_control.sha256_text(inline["items"][0]["xml"])
        plan = job_control.plan_job_xml(self.catalog(), inline)
        for current in (missing, self.snapshot()):
            self.assertEqual(job_control.verify_job_plan(plan, current)["status"], "drift")
        changed = json.loads(json.dumps(inline))
        changed["items"][0]["xml"] = changed["items"][0]["xml"].replace(">x<", ">y<")
        changed["items"][0]["xmlSha256"] = job_control.sha256_text(changed["items"][0]["xml"])
        self.assertEqual(job_control.verify_job_plan(plan, changed)["status"], "drift")

    def test_rejects_cross_line_and_duplicate_live_identity(self):
        bad = self.snapshot()
        bad["items"].append(dict(bad["items"][0]))
        with self.assertRaises(job_control.AuthorizationError):
            job_control.plan_job_xml(self.catalog(), bad)

    def test_normalizer_rejects_any_raw_line_prefix_before_rooting(self):
        raw = {
            "schemaVersion": 2, "line": "ALPHA", "rootFolder": "ALPHA",
            "source": {"repo": "products/alpha/alpha_ci", "requestedRef": "develop"},
            "jobs": [{"id": "bad", "path": "BETA/Utils/job", "aliases": [], "scriptPath": "x.groovy",
                      "scm": {"repo": "products/alpha/alpha_ci", "requestedRef": "develop"}, "enabled": True, "lifecycle": "canonical"}],
        }
        for key, value in (("path", "ALPHA"), ("path", "BETA"), ("path", "ALPHA/Utils/job"), ("path", "BETA/Utils/job"),
                           ("aliases", ["ALPHA"]), ("aliases", ["BETA"]), ("aliases", ["ALPHA/Utils/job"]), ("aliases", ["https://host/job"])):
            candidate = json.loads(json.dumps(raw))
            candidate["jobs"][0][key] = value
            with self.assertRaises(job_control.AuthorizationError):
                job_control.normalize_catalog_for_plan(candidate, A, A, A, "b" * 64)

    def test_owned_text_comparison_is_exact_but_disabled_is_boolean(self):
        current = self.XML.replace("old.groovy", " new.groovy ").replace("https://old.example/ci.git", " https://new.example/ci.git ").replace("<name>old</name>", "<name> develop </name>")
        candidate = job_control._render_catalog_candidate(current, self.catalog()["jobs"][0])
        self.assertEqual(job_control._changed_catalog_fields(current, candidate), ["catalogIdentity", "scmRef", "scmRepository", "scriptPath"])

    def test_verify_detects_current_xml_and_topology_drift(self):
        plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
        changed = self.snapshot()
        changed["items"][0]["xml"] = changed["items"][0]["xml"].replace("old.groovy", "other.groovy")
        changed["items"][0]["xmlSha256"] = job_control.sha256_text(changed["items"][0]["xml"])
        self.assertEqual(job_control.verify_job_plan(plan, changed)["status"], "drift")
        missing = self.snapshot()
        missing["items"] = []
        self.assertEqual(job_control.verify_job_plan(plan, missing)["status"], "drift")

    def test_adoption_row_rejects_evidence_fields(self):
        plan = job_control.plan_job_xml(self.catalog(), {"line": "ALPHA", "root": "ALPHA", "complete": True, "inventoryDigest": "c" * 64, "items": []})
        plan["jobs"][0]["currentXmlSha256"] = "a" * 64
        plan["planId"] = job_control.plan_id(plan)
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_job_plan(plan, {"line": "ALPHA", "root": "ALPHA", "complete": True, "inventoryDigest": "c" * 64, "items": []})

    def test_bundle_copies_raw_xml_before_rendering_candidate(self):
        raw = self.XML.replace("old</description>", "Привет</description>").replace("><", ">\r\n<").encode("utf-8")
        snapshot = self.snapshot()
        snapshot["items"][0]["xml"] = raw.decode("utf-8")
        snapshot["items"][0]["xmlBytes"] = raw
        snapshot["items"][0]["xmlSha256"] = job_control.hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            out, candidates = root / "bundle" / "plan.json", root / "bundle" / "candidates"
            original_render = job_control._render_catalog_candidate
            def render_after_copy(current, job):
                self.assertEqual((out.parent / job_control._plan_path("originals", "ALPHA/Utils/compile")).read_bytes(), raw)
                return original_render(current, job)
            job_control._render_catalog_candidate = render_after_copy
            try:
                plan = job_control._write_plan_bundle(self.catalog(), snapshot, out, candidates)
            finally:
                job_control._render_catalog_candidate = original_render
            self.assertEqual((out.parent / plan["jobs"][0]["savedPreXmlPath"]).read_bytes(), raw)

    def test_bundle_uses_requested_apply_candidate_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            out = root / "bundle" / "plan.json"
            candidates = root / "bundle" / "apply-candidates"

            plan = job_control._write_plan_bundle(
                self.catalog(), self.snapshot(), out, candidates
            )

            candidate_path = plan["jobs"][0]["candidateXmlPath"]
            self.assertTrue(candidate_path.startswith("apply-candidates/"))
            self.assertTrue((out.parent / candidate_path).is_file())

    def test_bundle_validates_snapshot_before_writing_originals(self):
        snapshot = self.snapshot()
        snapshot["items"][0]["xmlSha256"] = "a" * 64
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            with self.assertRaises(job_control.AuthorizationError):
                job_control._write_plan_bundle(self.catalog(), snapshot, root / "bundle" / "plan.json", root / "bundle" / "candidates")
            self.assertFalse((root / "bundle").exists())

    def test_protected_subtree_digests_name_every_retained_surface(self):
        xml = self.XML.replace("</properties>", "</properties><triggers><hudson.triggers.TimerTrigger><spec>H * * * *</spec></hudson.triggers.TimerTrigger></triggers><logRotator><daysToKeep>7</daysToKeep></logRotator><properties><hudson.security.AuthorizationMatrixProperty><permission>READ</permission></hudson.security.AuthorizationMatrixProperty></properties>")
        digests = job_control._protected_xml_digests(xml)
        self.assertEqual(set(digests), {"parameters", "triggers", "declarativeOptions", "logRotation", "permissions", "retainedScm"})
        self.assertEqual(digests, job_control._protected_xml_digests(xml.replace("><", ">\n  <")))
        changes = {
            "parameters": ("<name>KEEP</name>", "<name>OTHER</name>"),
            "triggers": ("H * * * *", "H/2 * * * *"),
            "declarativeOptions": ("<properties>", "<properties><org.jenkinsci.plugins.pipeline.modeldefinition.properties.OptionsJobProperty><options/></org.jenkinsci.plugins.pipeline.modeldefinition.properties.OptionsJobProperty>"),
            "logRotation": ("<daysToKeep>7</daysToKeep>", "<daysToKeep>8</daysToKeep>"),
            "permissions": ("<permission>READ</permission>", "<permission>WRITE</permission>"),
            "retainedScm": ("<credentialsId>keep</credentialsId>", "<credentialsId>other</credentialsId>"),
        }
        for name, (old, new) in changes.items():
            changed = xml.replace(old, new)
            self.assertNotEqual(digests[name], job_control._protected_xml_digests(changed)[name])
        spaced = xml.replace("<name>KEEP</name>", "<name>KEEP</name><defaultValue>   </defaultValue>")
        empty = spaced.replace("<defaultValue>   </defaultValue>", "<defaultValue></defaultValue>")
        self.assertNotEqual(job_control._protected_xml_digests(spaced)["parameters"], job_control._protected_xml_digests(empty)["parameters"])

    def test_protected_subtree_fallback_preserves_equality_decisions(self):
        xml = self.XML.replace(
            "<hudson.model.StringParameterDefinition>",
            '<hudson.model.StringParameterDefinition z="2" a="1">',
        ).replace(
            "</flow-definition>",
            '<triggers><hudson.triggers.TimerTrigger z="2" a="1">'
            "<spec>H * * * *</spec></hudson.triggers.TimerTrigger></triggers>"
            "</flow-definition>",
        )
        formatted = xml.replace('z="2" a="1"', 'a="1" z="2"').replace(
            "><", ">\n  <"
        )
        spaced = xml.replace(
            "<name>KEEP</name>",
            "<name>KEEP</name><defaultValue>   </defaultValue>",
        )
        cases = (
            ("formatting", "parameters", xml, formatted, True),
            ("leaf whitespace", "parameters", spaced, spaced.replace(
                "<defaultValue>   </defaultValue>", "<defaultValue></defaultValue>"
            ), False),
            ("parameter", "parameters", xml, xml.replace(
                "<name>KEEP</name>", "<name>OTHER</name>"
            ), False),
            ("trigger", "triggers", xml, xml.replace(
                "H * * * *", "H/2 * * * *"
            ), False),
            ("SCM-retained", "retainedScm", xml, xml.replace(
                "<credentialsId>keep</credentialsId>",
                "<credentialsId>other</credentialsId>",
            ), False),
        )

        def decisions():
            return {
                label: job_control._protected_xml_digests(before)[surface]
                == job_control._protected_xml_digests(after)[surface]
                for label, surface, before, after, _ in cases
            }

        expected = {case[0]: case[-1] for case in cases}
        canonicalize = getattr(job_control.ET, "canonicalize", None)
        supported = decisions() if callable(canonicalize) else expected
        if callable(canonicalize):
            delattr(job_control.ET, "canonicalize")
            self.addCleanup(setattr, job_control.ET, "canonicalize", canonicalize)
        fallback = decisions()

        self.assertEqual(expected, fallback)
        self.assertEqual(supported, fallback)

    def test_evidence_verifier_rejects_escape_missing_symlink_and_alias(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            out, candidates = root / "bundle" / "plan.json", root / "bundle" / "candidates"
            plan = job_control._write_plan_bundle(self.catalog(), self.snapshot(), out, candidates)
            row = plan["jobs"][0]
            cases = []
            escaped = json.loads(out.read_text(encoding="utf-8"))
            escaped["jobs"][0]["savedPreXmlPath"] = "../outside.xml"
            cases.append((escaped, "savedPreXmlPath escapes the evidence bundle"))
            aliased = json.loads(out.read_text(encoding="utf-8"))
            aliased["jobs"][0]["candidateXmlPath"] = aliased["jobs"][0]["savedPreXmlPath"]
            aliased["jobs"][0]["candidateXmlSha256"] = aliased["jobs"][0]["savedPreXmlSha256"]
            cases.append((aliased, "plan evidence paths alias"))
            for bad, error in cases:
                out.write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaisesRegex(job_control.AuthorizationError, error):
                    job_control._verify_plan_evidence(out)
            out.write_text(json.dumps(plan), encoding="utf-8")
            original = root / "bundle" / row["savedPreXmlPath"]
            original_bytes = original.read_bytes()
            original.unlink()
            with self.assertRaisesRegex(job_control.AuthorizationError, "saved original digest mismatch"):
                job_control._verify_plan_evidence(out)
            link_target = root / "bundle" / "linked-original.xml"
            link_target.write_bytes(original_bytes)
            original.symlink_to(link_target)
            with self.assertRaisesRegex(job_control.AuthorizationError, "saved original digest mismatch"):
                job_control._verify_plan_evidence(out)

    def test_verify_rejects_manifest_source_or_tool_identity_mismatch(self):
        plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
        plan["tool"]["repo"] = "products/beta/beta_ci"
        plan["planId"] = job_control.plan_id(plan)
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_job_plan(plan, self.snapshot())
        for requested_ref in (None, "../develop"):
            plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
            plan["source"]["requestedRef"] = requested_ref
            plan["localLibrary"]["requestedRef"] = requested_ref
            plan["planId"] = job_control.plan_id(plan)
            with self.assertRaises(job_control.AuthorizationError):
                job_control.verify_job_plan(plan, self.snapshot())
        plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
        plan["source"]["resolvedSha"] = B
        plan["planId"] = job_control.plan_id(plan)
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_job_plan(plan, self.snapshot())
        plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
        plan["localLibrary"]["requestedRef"] = "release/valid-but-different"
        plan["planId"] = job_control.plan_id(plan)
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_job_plan(plan, self.snapshot())

    def test_verify_cli_binds_current_clean_tool_identity(self):
        current_digest = "b" * 64
        for field, value in (("resolvedSha", B), ("entrypointSha256", "d" * 64)):
            with self.subTest(field=field):
                plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
                plan["tool"][field] = value
                plan["planId"] = job_control.plan_id(plan)
                with mock.patch.object(job_control, "tool_identity", return_value=current_digest), \
                        mock.patch.object(job_control, "_verify_plan_evidence", return_value=plan), \
                        mock.patch.object(job_control, "_read_inventory_snapshot", return_value=self.snapshot()), \
                        mock.patch.object(job_control, "_write_json"), \
                        contextlib.redirect_stderr(io.StringIO()), \
                        self.assertRaises(SystemExit):
                    job_control.main([
                        "verify-job-plan", "/plan.json", "--inventory", "/inventory.json",
                        "--tool-root", "/tool", "--tool-sha", A,
                    ])

    def test_plan_cli_uses_explicit_candidate_source_sha(self):
        raw = {
            "schemaVersion": 2, "line": "ALPHA", "rootFolder": "ALPHA",
            "source": {"repo": "products/alpha/alpha_ci", "requestedRef": "develop"},
            "jobs": [{
                "id": "compile", "path": "Utils/compile", "aliases": [],
                "scriptPath": "new.groovy",
                "scm": {"repo": "products/alpha/alpha_ci", "requestedRef": "develop"},
                "enabled": True, "lifecycle": "canonical",
            }],
        }
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            catalog_path = root / "catalog.json"
            catalog_path.write_text(json.dumps(raw), encoding="utf-8")
            out = root / "plan" / "plan.json"
            with mock.patch.object(job_control, "tool_identity", return_value="b" * 64), \
                    mock.patch.object(job_control, "_resolve_catalog_ref") as resolver, \
                    mock.patch.object(job_control, "_resolve_catalog_source_sha", return_value=B) as sha_resolver, \
                    mock.patch.object(job_control, "resolve_source_timer_specs", return_value={}), \
                    mock.patch.object(job_control, "_read_inventory_snapshot", return_value=self.snapshot()), \
                    mock.patch.object(job_control, "_write_plan_bundle") as writer:
                job_control.main([
                    "plan-job-xml", "--catalog", str(catalog_path),
                    "--inventory", "inventory.json", "--candidate-dir", str(root / "candidates"),
                    "--out", str(out), "--source-sha", B,
                    "--tool-root", "/tool", "--tool-sha", A,
                ])

            resolver.assert_not_called()
            sha_resolver.assert_called_once_with(str(catalog_path), B)
            normalized = writer.call_args[0][0]
            self.assertEqual(normalized["source"]["resolvedSha"], B)
            self.assertEqual(normalized["localLibrary"]["resolvedSha"], B)
            self.assertEqual(normalized["sourceResolution"], "candidate-override")

    def test_candidate_source_sha_must_resolve_to_the_exact_commit(self):
        with mock.patch.object(job_control, "_run_git", return_value=A + "\n"):
            self.assertEqual(job_control._resolve_catalog_source_sha("/repo/catalog.json", A), A)
        for candidate, resolved in (("short", A), (A, B), (A.upper(), A)):
            with self.subTest(candidate=candidate, resolved=resolved), \
                    mock.patch.object(job_control, "_run_git", return_value=resolved + "\n"), \
                    self.assertRaises(job_control.AuthorizationError):
                job_control._resolve_catalog_source_sha("/repo/catalog.json", candidate)

    def test_candidate_source_plan_is_read_only_and_cannot_authorize_apply(self):
        catalog = self.catalog()
        catalog["sourceResolution"] = "candidate-override"
        plan = job_control.plan_job_xml(catalog, self.snapshot())

        self.assertEqual(job_control.verify_job_plan(plan, self.snapshot())["status"], "ok")
        with self.assertRaises(job_control.AuthorizationError):
            job_control.authorize_apply(
                plan, plan["planId"], self.snapshot(), ["ALPHA/Utils/compile"], plan["tool"]
            )

    def test_current_inventory_requires_valid_historical_tool_provenance(self):
        payload = {"root": "ALPHA", "maxDepth": 0, "maxItems": 0, "items": [], "findings": []}
        document = {
            "schemaVersion": 1, "toolRepo": "products/alpha/alpha_ci", "toolSha": B,
            "entrypointSha256": "d" * 64, "root": "ALPHA", "maxDepth": 0, "maxItems": 0,
            "complete": True, "inventoryDigest": job_control.sha256_text(job_control.canonical_json(payload)),
            "findings": [], "items": [],
        }
        with tempfile.TemporaryDirectory() as temp:
            path = pathlib.Path(temp) / "inventory.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            self.assertEqual(job_control._read_inventory_snapshot(path)["items"], [])
            for key, value in (("toolSha", "x" * 40), ("entrypointSha256", "x" * 64),
                               ("toolSha", None), ("entrypointSha256", None)):
                with self.subTest(key=key):
                    bad = dict(document, **{key: value})
                    path.write_text(json.dumps(bad), encoding="utf-8")
                    with self.assertRaises(job_control.AuthorizationError):
                        job_control._read_inventory_snapshot(path)

    def test_python_projection_matches_pinned_golden_fixture_bytes(self):
        fixture = pathlib.Path(__file__).parent / "fixtures/catalog_identity_v2_58488635.json"
        golden = json.loads(fixture.read_text(encoding="utf-8"))
        for row in golden["rows"]:
            line = row["line"]
            repo = f"products/{line.lower()}/{line.lower()}_ci"
            catalog = {"schemaVersion": 2, "line": line, "rootFolder": line, "source": {"repo": repo, "requestedRef": "develop"}, "jobs": [{"id": "golden", "path": row["physicalPath"][len(line) + 1:], "aliases": [alias[len(line) + 1:] for alias in row["physicalAliases"]], "scriptPath": row["scriptPath"], "scm": {"repo": repo, "requestedRef": "develop"}, "enabled": True, "lifecycle": row["lifecycle"]}]}
            normalized = job_control.normalize_catalog_for_plan(catalog, A, A, A, "b" * 64)
            projected = {"line": normalized["line"], **{key: normalized["jobs"][0][key] for key in ("physicalPath", "physicalAliases", "scriptPath", "lifecycle")}}
            actual = job_control.canonical_json(projected).encode("utf-8")
            self.assertEqual(actual, row["canonicalJson"].encode("utf-8"))
            self.assertEqual(job_control.hashlib.sha256(actual).hexdigest(), row["canonicalSha256"])

    def test_beta_golden_canary_passes_alpha_guarded_authorizer(self):
        fixture = pathlib.Path(__file__).parent / "fixtures/catalog_identity_v2_58488635.json"
        golden = json.loads(fixture.read_text(encoding="utf-8"))
        self.assertIn("guardedApplyCanaries", golden)
        row = next(item for item in golden["guardedApplyCanaries"] if item["line"] == "BETA")
        raw_catalog = {
            "schemaVersion": 2, "line": "BETA", "rootFolder": "BETA",
            "source": {"repo": row["sourceRepo"], "requestedRef": row["requestedRef"]},
            "jobs": [{
                "id": "compile-develop",
                "path": row["physicalPath"][len("BETA/"):],
                "scriptPath": row["scriptPath"],
                "scm": {"repo": row["sourceRepo"], "requestedRef": row["requestedRef"]},
                "enabled": True, "lifecycle": row["lifecycle"],
                "aliases": [alias[len("BETA/"):] for alias in row["physicalAliases"]],
            }],
        }
        catalog = job_control.normalize_catalog_for_plan(raw_catalog, A, A, A, "b" * 64)
        current = self.XML.replace("</flow-definition>", "<keepDependencies>false</keepDependencies></flow-definition>")
        snapshot = {
            "line": "BETA", "root": "BETA", "complete": True,
            "inventoryDigest": "c" * 64,
            "items": [{
                "line": "BETA", "physicalPath": row["physicalPath"],
                "itemKind": "pipeline", "xml": current,
                "xmlSha256": job_control.sha256_text(current),
            }],
        }

        plan = job_control.plan_job_xml(catalog, snapshot)
        authorized = job_control.authorize_apply(
            plan, plan["planId"], snapshot, [row["physicalPath"]], plan["tool"]
        )
        candidate = job_control._render_catalog_candidate(current, catalog["jobs"][0])

        self.assertEqual(authorized["physicalPath"], "BETA/Utils/compile_project_develop")
        self.assertEqual(
            job_control._catalog_unowned_xml_digest(current),
            job_control._catalog_unowned_xml_digest(candidate),
        )
        for rejected in (
                "ALPHA/Utils/compile_project_develop", "Utils/compile_project_develop",
                row["physicalAliases"][0]):
            with self.subTest(rejected=rejected), self.assertRaises(job_control.AuthorizationError):
                job_control.authorize_apply(
                    plan, plan["planId"], snapshot, [rejected], plan["tool"]
                )

    def test_plan_reports_full_sorted_findings(self):
        catalog = self.catalog()
        catalog["jobs"].append({"id": "legacy", "physicalPath": "ALPHA/legacy", "scriptPath": "x.groovy", "scm": {"repo": "https://new.example/ci.git", "requestedRef": "develop"}, "enabled": True, "lifecycle": "legacy", "physicalAliases": []})
        catalog["jobs"][0]["physicalAliases"] = ["ALPHA/alias"]
        snapshot = self.snapshot()
        for path, kind in (("ALPHA/unmanaged", "pipeline"), ("ALPHA/alias", "pipeline"), ("ALPHA/folder", "folder"), ("ALPHA/legacy", "pipeline")):
            item = dict(snapshot["items"][0], physicalPath=path, itemKind=kind)
            snapshot["items"].append(item)
        plan = job_control.plan_job_xml(catalog, snapshot)
        self.assertEqual(plan["findings"], {"unmanaged": ["ALPHA/unmanaged"], "aliases": ["ALPHA/alias"], "legacy": ["ALPHA/legacy"], "folders": ["ALPHA/folder"]})

    def test_verify_rejects_unsorted_unknown_or_inconsistent_rows_and_findings(self):
        plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
        plan["jobs"][0]["unexpected"] = True
        plan["planId"] = job_control.plan_id(plan)
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_job_plan(plan, self.snapshot())
        plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
        plan["jobs"][0]["candidateXmlSha256"] = plan["jobs"][0]["currentXmlSha256"]
        plan["planId"] = job_control.plan_id(plan)
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_job_plan(plan, self.snapshot())
        plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
        plan["jobs"][0]["action"] = "unchanged"
        plan["planId"] = job_control.plan_id(plan)
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_job_plan(plan, self.snapshot())
        plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
        plan["findings"]["unmanaged"] = ["ALPHA/z", "ALPHA/a"]
        plan["planId"] = job_control.plan_id(plan)
        with self.assertRaises(job_control.AuthorizationError):
            job_control.verify_job_plan(plan, self.snapshot())

    def test_verify_detects_added_unmanaged_topology(self):
        plan = job_control.plan_job_xml(self.catalog(), self.snapshot())
        current = self.snapshot()
        extra = dict(current["items"][0], physicalPath="ALPHA/extra")
        current["items"].append(extra)
        self.assertIn("live-topology-drift", [row["kind"] for row in job_control.verify_job_plan(plan, current)["findings"]])
        bad = self.snapshot()
        bad["items"][0]["physicalPath"] = "BETA/Utils/compile"
        with self.assertRaises(job_control.AuthorizationError):
            job_control.plan_job_xml(self.catalog(), bad)

class JobCatalogGuardedApplyTest(unittest.TestCase):
    XML = JobCatalogReadOnlyPlanTest.XML

    def catalog(self, path="ALPHA/Utils/compile"):
        return {
            "schemaVersion": 2, "line": "ALPHA", "rootFolder": "ALPHA",
            "source": {"requestedRef": "develop", "resolvedSha": A},
            "localLibrary": {"requestedRef": "develop", "resolvedSha": A},
            "tool": {"repo": "products/alpha/alpha_ci", "resolvedSha": A,
                     "entrypointSha256": "b" * 64},
            "jobs": [{
                "id": "compile", "physicalPath": path, "physicalAliases": [],
                "scriptPath": "new.groovy",
                "scm": {"repo": "products/alpha/alpha_ci", "requestedRef": "develop"},
                "enabled": True, "lifecycle": "canonical",
            }],
        }

    def snapshot(self, path="ALPHA/Utils/compile"):
        return {
            "line": "ALPHA", "root": "ALPHA", "complete": True,
            "inventoryDigest": "c" * 64,
            "items": [{"line": "ALPHA", "physicalPath": path,
                       "itemKind": "pipeline", "xml": self.XML,
                       "xmlSha256": job_control.sha256_text(self.XML)}],
        }

    @staticmethod
    def tool():
        return {"repo": "products/alpha/alpha_ci", "resolvedSha": A,
                "entrypointSha256": "b" * 64}

    def plan(self, path="ALPHA/Utils/compile"):
        return job_control.plan_job_xml(self.catalog(path), self.snapshot(path))

    def test_authorize_apply_selects_one_exact_existing_update(self):
        plan = self.plan()
        authorized = job_control.authorize_apply(
            plan, plan["planId"], self.snapshot(), ["ALPHA/Utils/compile"], self.tool()
        )
        row = plan["jobs"][0]
        self.assertEqual(authorized, {
            "schemaVersion": 1, "operation": "apply_job_xml",
            "applyPlanId": plan["planId"], "physicalPath": row["physicalPath"],
            "currentXmlSha256": row["currentXmlSha256"],
            "savedPreXmlPath": row["savedPreXmlPath"],
            "savedPreXmlSha256": row["savedPreXmlSha256"],
            "candidateXmlPath": row["candidateXmlPath"],
            "candidateXmlSha256": row["candidateXmlSha256"],
            "changedFields": row["changedFields"], "tool": self.tool(),
        })

    def test_authorize_apply_rejects_baseline_schedule_drift(self):
        snapshot = self.snapshot()
        timer = (
            "<org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
            "<triggers><hudson.triggers.TimerTrigger><spec>H * * * *</spec>"
            "</hudson.triggers.TimerTrigger></triggers>"
            "</org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
        )
        snapshot["items"][0]["xml"] = snapshot["items"][0]["xml"].replace(
            "</properties>", timer + "</properties>"
        )
        snapshot["items"][0]["xmlSha256"] = job_control.sha256_text(
            snapshot["items"][0]["xml"]
        )
        catalog = self.catalog()
        catalog["jobs"][0]["monitoring"] = {"owner": "alpha-ci", "policy": "manual"}
        plan = job_control.plan_job_xml(catalog, snapshot)

        self.assertEqual(job_control.verify_job_plan(plan, snapshot)["scheduleStatus"], "drift")
        with self.assertRaises(job_control.AuthorizationError):
            job_control.authorize_apply(
                plan, plan["planId"], snapshot, ["ALPHA/Utils/compile"], self.tool()
            )

    def test_authorize_apply_rejects_scope_action_tool_and_inventory_drift(self):
        base = self.plan()
        cases = []
        for paths in ([], ["ALPHA/Utils/compile", "ALPHA/Other"],
                      ["Utils/compile"], ["ALPHA/ALPHA/Utils/compile"],
                      ["BETA/Utils/compile"], ["https://jenkins/job/ALPHA/job/Utils"]):
            cases.append((base, self.snapshot(), paths, self.tool()))
        unchanged = json.loads(json.dumps(base))
        unchanged["jobs"][0]["action"] = "unchanged"
        unchanged["jobs"][0]["changedFields"] = []
        unchanged["jobs"][0]["candidateXmlSha256"] = unchanged["jobs"][0]["currentXmlSha256"]
        unchanged["planId"] = job_control.plan_id(unchanged)
        cases.append((unchanged, self.snapshot(), ["ALPHA/Utils/compile"], self.tool()))
        inventory_drift = self.snapshot()
        inventory_drift["inventoryDigest"] = "d" * 64
        cases.append((base, inventory_drift, ["ALPHA/Utils/compile"], self.tool()))
        cases.append((base, self.snapshot(), ["ALPHA/Utils/compile"], dict(self.tool(), resolvedSha=B)))
        cases.append((base, None, ["ALPHA/Utils/compile"], self.tool()))
        broadened = json.loads(json.dumps(base))
        broadened["jobs"][0]["changedFields"].append("parameters")
        broadened["jobs"][0]["changedFields"].sort()
        broadened["planId"] = job_control.plan_id(broadened)
        cases.append((broadened, self.snapshot(), ["ALPHA/Utils/compile"], self.tool()))

        for plan, snapshot, paths, tool in cases:
            with self.subTest(paths=paths, tool=tool, action=plan["jobs"][0]["action"]):
                with self.assertRaises(job_control.AuthorizationError):
                    job_control.authorize_apply(plan, plan["planId"], snapshot, paths, tool)

    def test_authorize_apply_keeps_literal_percent_segment_without_decoding(self):
        path = "ALPHA/Utils/literal%2Fname"
        plan = self.plan(path)
        authorized = job_control.authorize_apply(
            plan, plan["planId"], self.snapshot(path), [path], self.tool()
        )
        self.assertEqual(authorized["physicalPath"], path)

    def test_restore_plan_binds_apply_candidate_and_exact_saved_bytes(self):
        plan = self.plan()
        authorized = job_control.authorize_apply(
            plan, plan["planId"], self.snapshot(), ["ALPHA/Utils/compile"], self.tool()
        )
        candidate = job_control._render_catalog_candidate(self.XML, self.catalog()["jobs"][0]).encode()
        restore = job_control.plan_restore_job_xml(
            authorized, self.XML.encode(), candidate, self.tool()
        )
        self.assertEqual(restore["operation"], "restore_job_xml")
        self.assertEqual(restore["applyPlanId"], plan["planId"])
        self.assertEqual(restore["physicalPath"], "ALPHA/Utils/compile")
        self.assertEqual(restore["savedPreXmlSha256"], job_control.sha256_text(self.XML))
        self.assertEqual(restore["expectedCurrentXmlSha256"], job_control.hashlib.sha256(candidate).hexdigest())
        self.assertEqual(restore["planId"], job_control.plan_id(restore))
        allowed = job_control.authorize_restore_job_xml(
            restore, restore["planId"], candidate, self.tool()
        )
        self.assertEqual(allowed["restoreXmlSha256"], job_control.sha256_text(self.XML))

    def test_restore_rejects_changed_saved_candidate_current_plan_or_tool(self):
        plan = self.plan()
        authorized = job_control.authorize_apply(
            plan, plan["planId"], self.snapshot(), ["ALPHA/Utils/compile"], self.tool()
        )
        candidate = job_control._render_catalog_candidate(self.XML, self.catalog()["jobs"][0]).encode()
        for saved, current, tool in (
                (self.XML.encode() + b"x", candidate, self.tool()),
                (self.XML.encode(), candidate + b"x", self.tool()),
                (self.XML.encode(), candidate, dict(self.tool(), resolvedSha=B))):
            with self.assertRaises(job_control.AuthorizationError):
                job_control.plan_restore_job_xml(authorized, saved, current, tool)
        restore = job_control.plan_restore_job_xml(
            authorized, self.XML.encode(), candidate, self.tool()
        )
        wrong_root = dict(restore, physicalPath="OTHER/Utils/compile")
        wrong_root["planId"] = job_control.plan_id(wrong_root)
        for supplied, current, tool in (
                ("0" * 64, candidate, self.tool()),
                (restore["planId"], candidate + b"x", self.tool()),
                (restore["planId"], candidate, dict(self.tool(), resolvedSha=B)),
                (wrong_root["planId"], candidate, self.tool())):
            tested_plan = wrong_root if supplied == wrong_root["planId"] else restore
            with self.assertRaises(job_control.AuthorizationError):
                job_control.authorize_restore_job_xml(tested_plan, supplied, current, tool)

        broadened = self.plan()
        broadened["jobs"].append({"physicalPath": "ALPHA/Other", "action": "delete",
                                   "changedFields": []})
        broadened["planId"] = job_control.plan_id(broadened)
        with self.assertRaises(job_control.AuthorizationError):
            job_control._apply_authorization(
                broadened, "ALPHA/Utils/compile", self.tool()
            )

    def test_restore_plan_accepts_only_semantically_equal_jenkins_readback(self):
        plan = self.plan()
        authorized = job_control.authorize_apply(
            plan, plan["planId"], self.snapshot(), ["ALPHA/Utils/compile"], self.tool()
        )
        candidate = job_control._render_catalog_candidate(
            self.XML, self.catalog()["jobs"][0]
        ).encode()
        readback = candidate.replace(
            b"<flow-definition>", b"<flow-definition><actions />\n  "
        ).replace(b"><", b">\n<")

        restore = job_control.plan_restore_job_xml(
            authorized, self.XML.encode(), readback, self.tool(),
            expected_candidate_xml=candidate,
        )

        self.assertEqual(
            restore["expectedCurrentXmlSha256"],
            job_control.hashlib.sha256(readback).hexdigest(),
        )
        changed = readback.replace(b"<name>develop</name>", b"<name>other</name>")
        with self.assertRaises(job_control.AuthorizationError):
            job_control.plan_restore_job_xml(
                authorized, self.XML.encode(), changed, self.tool(),
                expected_candidate_xml=candidate,
            )

    def test_plan_evidence_rejects_xml_outside_catalog_owned_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            plan_path = root / "bundle" / "plan.json"
            plan = job_control._write_plan_bundle(
                self.catalog(), self.snapshot(), plan_path,
                root / "bundle" / "candidates",
            )
            candidate_path = plan_path.parent / plan["jobs"][0]["candidateXmlPath"]
            candidate_path.write_text(
                candidate_path.read_text(encoding="utf-8").replace(
                    "</flow-definition>",
                    "<keepDependencies>true</keepDependencies></flow-definition>",
                ),
                encoding="utf-8",
            )
            plan["jobs"][0]["candidateXmlSha256"] = job_control.sha256_file(candidate_path)
            plan["planId"] = job_control.plan_id(plan)
            plan_path.write_text(json.dumps(plan), encoding="utf-8")

            with self.assertRaises(job_control.AuthorizationError):
                job_control._verify_plan_evidence(plan_path)

    def test_restore_plan_rejects_concurrent_gitlab_secret_rotation(self):
        secret_xml = self.XML.replace(
            "</properties>",
            "</properties><triggers><com.dabsquared.gitlabjenkins.GitLabPushTrigger>"
            "<secretToken>alpha</secretToken>"
            "</com.dabsquared.gitlabjenkins.GitLabPushTrigger></triggers>",
        )
        snapshot = self.snapshot()
        snapshot["items"][0]["xml"] = secret_xml
        snapshot["items"][0]["xmlSha256"] = job_control.sha256_text(secret_xml)
        plan = job_control.plan_job_xml(self.catalog(), snapshot)
        authorized = job_control.authorize_apply(
            plan, plan["planId"], snapshot, ["ALPHA/Utils/compile"], self.tool()
        )
        candidate = job_control._render_catalog_candidate(
            secret_xml, self.catalog()["jobs"][0]
        )
        rotated = candidate.replace(">alpha<", ">beta<")

        with self.assertRaises(job_control.AuthorizationError):
            job_control.plan_restore_job_xml(
                authorized, secret_xml.encode(), rotated.encode(), self.tool(),
                expected_candidate_xml=candidate.encode(),
            )

    def test_apply_candidate_replans_unchanged_and_restore_is_byte_exact(self):
        plan = self.plan()
        authorized = job_control.authorize_apply(
            plan, plan["planId"], self.snapshot(), ["ALPHA/Utils/compile"], self.tool()
        )
        candidate = job_control._render_catalog_candidate(
            self.XML, self.catalog()["jobs"][0]
        )
        applied = self.snapshot()
        applied["items"][0]["xml"] = candidate
        applied["items"][0]["xmlSha256"] = job_control.sha256_text(candidate)

        second = job_control.plan_job_xml(self.catalog(), applied)
        restore = job_control.plan_restore_job_xml(
            authorized, self.XML.encode(), candidate.encode(), self.tool()
        )

        self.assertEqual(second["jobs"][0]["action"], "unchanged")
        self.assertEqual(restore["restoreXmlSha256"], job_control.sha256_text(self.XML))

    def test_cli_authorizes_candidate_and_restore_files_without_jenkins_access(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            plan_path = root / "bundle" / "plan.json"
            candidates = root / "bundle" / "candidates"
            plan = job_control._write_plan_bundle(
                self.catalog(), self.snapshot(), plan_path, candidates
            )
            row = plan["jobs"][0]
            candidate_out = root / "authorized-candidate.xml"
            authorization_out = root / "apply-authorization.json"
            with mock.patch.object(job_control, "tool_identity", return_value="b" * 64), \
                    mock.patch.object(job_control, "_read_inventory_snapshot", return_value=self.snapshot()):
                job_control.main([
                    "authorize-job-xml", "--plan", str(plan_path),
                    "--plan-sha256", plan["planId"], "--inventory", "current.json",
                    "--allow-path", "ALPHA/Utils/compile", "--candidate-xml", str(candidate_out),
                    "--authorization-out", str(authorization_out), "--confirm", "APPLY",
                    "--tool-root", str(root), "--tool-sha", A,
                ])
            self.assertEqual(
                candidate_out.read_bytes(),
                (plan_path.parent / row["candidateXmlPath"]).read_bytes(),
            )
            authorization = json.loads(authorization_out.read_text(encoding="utf-8"))
            self.assertEqual(authorization["physicalPath"], "ALPHA/Utils/compile")
            self.assertEqual(authorization_out.stat().st_mode & 0o777, 0o600)

            restore_payload = root / "restore-bundle" / job_control._plan_path(
                "restore-payload", "ALPHA/Utils/compile"
            )
            restore_payload.parent.mkdir(parents=True)
            restore_payload.write_bytes((plan_path.parent / row["savedPreXmlPath"]).read_bytes())
            restore_plan_path = root / "restore-bundle" / "restore-plan.json"
            with mock.patch.object(job_control, "tool_identity", return_value="b" * 64):
                job_control.main([
                    "plan-restore-job-xml", "--apply-plan", str(plan_path),
                    "--apply-authorization", str(authorization_out),
                    "--path", "ALPHA/Utils/compile", "--saved-pre-xml", str(restore_payload),
                    "--current-post-apply-xml", str(candidate_out), "--out", str(restore_plan_path),
                    "--tool-root", str(root), "--tool-sha", A,
                ])
            restore_plan = json.loads(restore_plan_path.read_text(encoding="utf-8"))
            restore_out = root / "restore.xml"
            with mock.patch.object(job_control, "tool_identity", return_value="b" * 64):
                job_control.main([
                    "authorize-restore-job-xml", "--plan", str(restore_plan_path),
                    "--plan-sha256", restore_plan["planId"],
                    "--current-xml", str(candidate_out), "--restore-xml", str(restore_out),
                    "--confirm", "RESTORE", "--tool-root", str(root), "--tool-sha", A,
                ])
            self.assertEqual(restore_out.read_bytes(), self.XML.encode())

    def test_cli_refuses_to_overwrite_apply_authorization(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            plan_path = root / "bundle" / "plan.json"
            plan = job_control._write_plan_bundle(
                self.catalog(), self.snapshot(), plan_path,
                root / "bundle" / "apply-candidates",
            )
            authorization_out = root / "apply-authorization.json"
            authorization_out.write_text("do-not-overwrite", encoding="utf-8")
            with mock.patch.object(job_control, "tool_identity", return_value="b" * 64), \
                    mock.patch.object(job_control, "_read_inventory_snapshot", return_value=self.snapshot()), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                job_control.main([
                    "authorize-job-xml", "--plan", str(plan_path),
                    "--plan-sha256", plan["planId"], "--inventory", "current.json",
                    "--allow-path", "ALPHA/Utils/compile",
                    "--candidate-xml", str(root / "authorized-candidate.xml"),
                    "--authorization-out", str(authorization_out), "--confirm", "APPLY",
                    "--tool-root", str(root), "--tool-sha", A,
                ])

            self.assertEqual(
                authorization_out.read_text(encoding="utf-8"), "do-not-overwrite"
            )
            self.assertFalse((root / "authorized-candidate.xml").exists())

    def test_secure_output_exclusive_create_blocks_symlink_race(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            target = root / "authorization.json"
            victim = root / "victim.json"
            victim.write_text("keep", encoding="utf-8")
            real_open = job_control.os.open

            def race(path, flags, mode=0o777, **kwargs):
                target.symlink_to(victim)
                return real_open(path, flags, mode, **kwargs)

            with mock.patch.object(job_control.os, "open", side_effect=race), \
                    self.assertRaises(job_control.AuthorizationError):
                job_control._write_new_bytes(target, b"overwrite", "authorization")

            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_apply_output_pair_keeps_candidate_when_authorization_races(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            plan_path = root / "bundle" / "plan.json"
            plan = job_control._write_plan_bundle(
                self.catalog(), self.snapshot(), plan_path,
                root / "bundle" / "apply-candidates",
            )
            candidate_out = root / "candidate.xml"
            authorization_out = root / "authorization.json"
            victim = root / "victim.json"
            victim.write_text("keep", encoding="utf-8")
            real_open = job_control.os.open

            def race(path, flags, mode=0o777, **kwargs):
                if pathlib.Path(path) == authorization_out:
                    authorization_out.symlink_to(victim)
                return real_open(path, flags, mode, **kwargs)

            with mock.patch.object(job_control, "tool_identity", return_value="b" * 64), \
                    mock.patch.object(job_control, "_read_inventory_snapshot", return_value=self.snapshot()), \
                    mock.patch.object(job_control.os, "open", side_effect=race), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                job_control.main([
                    "authorize-job-xml", "--plan", str(plan_path),
                    "--plan-sha256", plan["planId"], "--inventory", "current.json",
                    "--allow-path", "ALPHA/Utils/compile", "--candidate-xml", str(candidate_out),
                    "--authorization-out", str(authorization_out), "--confirm", "APPLY",
                    "--tool-root", str(root), "--tool-sha", A,
                ])

            self.assertTrue(candidate_out.is_file())
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

    def test_apply_output_cleanup_preserves_replacement_candidate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            plan_path = root / "bundle" / "plan.json"
            plan = job_control._write_plan_bundle(
                self.catalog(), self.snapshot(), plan_path,
                root / "bundle" / "apply-candidates",
            )
            candidate_out = root / "candidate.xml"
            authorization_out = root / "authorization.json"
            replacement = root / "replacement.xml"
            replacement.write_text("do-not-delete", encoding="utf-8")
            real_write = job_control._write_new_json

            def race(path, value, label):
                candidate_out.unlink()
                replacement.rename(candidate_out)
                raise job_control.AuthorizationError("authorization race")

            with mock.patch.object(job_control, "tool_identity", return_value="b" * 64), \
                    mock.patch.object(job_control, "_read_inventory_snapshot", return_value=self.snapshot()), \
                    mock.patch.object(job_control, "_write_new_json", side_effect=race), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                job_control.main([
                    "authorize-job-xml", "--plan", str(plan_path),
                    "--plan-sha256", plan["planId"], "--inventory", "current.json",
                    "--allow-path", "ALPHA/Utils/compile", "--candidate-xml", str(candidate_out),
                    "--authorization-out", str(authorization_out), "--confirm", "APPLY",
                    "--tool-root", str(root), "--tool-sha", A,
                ])

            self.assertEqual(candidate_out.read_text(encoding="utf-8"), "do-not-delete")


class TimerTriggerRemovalTest(unittest.TestCase):
    JOB = "ALPHA/Environment/registry_maintenance"
    SPEC = "H * * * *"
    TOOL = {
        "repo": "products/alpha/alpha_ci", "resolvedSha": A,
        "entrypointSha256": "c" * 64,
    }
    XML = (
        "<flow-definition><actions/><description>keep</description><properties>"
        "<org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
        "<triggers><hudson.triggers.TimerTrigger><spec>H * * * *</spec>"
        "</hudson.triggers.TimerTrigger>"
        "<com.dabsquared.gitlabjenkins.GitLabPushTrigger><secretToken>{keep}</secretToken>"
        "</com.dabsquared.gitlabjenkins.GitLabPushTrigger></triggers>"
        "</org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
        "</properties>"
        "<definition class=\"org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition\">"
        "<scriptPath>cloud/mock_stand_registry_maintenance.groovy</scriptPath>"
        "</definition><triggers/>"
        "<disabled>false</disabled></flow-definition>"
    )

    def plan(self):
        return job_control.plan_timer_trigger_removal(
            self.XML, self.JOB, self.SPEC, self.TOOL
        )

    def test_plan_binds_exact_before_candidate_and_rollback_before_apply(self):
        plan = self.plan()
        candidate = job_control.authorize_timer_trigger_removal(
            plan, plan["planId"], self.XML, self.JOB, self.TOOL, "APPLY"
        )

        self.assertEqual(plan["physicalPath"], self.JOB)
        self.assertEqual(plan["expectedTimerSpec"], self.SPEC)
        self.assertEqual(plan["currentXmlSha256"], job_control.sha256_text(self.XML))
        self.assertEqual(plan["restoreXmlSha256"], job_control.sha256_text(self.XML))
        self.assertEqual(plan["candidateXmlSha256"], job_control.sha256_text(candidate))
        self.assertNotIn("hudson.triggers.TimerTrigger", candidate)
        self.assertIn("com.dabsquared.gitlabjenkins.GitLabPushTrigger", candidate)
        self.assertIn("<secretToken>{keep}</secretToken>", candidate)
        self.assertEqual(
            job_control.verify_timer_trigger_removal(
                plan, plan["planId"], candidate, self.JOB, self.TOOL
            )["status"],
            "ok",
        )

    def test_plan_refuses_missing_duplicate_wrong_and_cross_location_timer(self):
        missing = self.XML.replace(
            "<hudson.triggers.TimerTrigger><spec>H * * * *</spec>"
            "</hudson.triggers.TimerTrigger>", ""
        )
        duplicate = self.XML.replace(
            "</hudson.triggers.TimerTrigger>",
            "</hudson.triggers.TimerTrigger><hudson.triggers.TimerTrigger>"
            "<spec>H * * * *</spec></hudson.triggers.TimerTrigger>",
        )
        both_locations = self.XML.replace(
            "<triggers/>",
            "<triggers><hudson.triggers.TimerTrigger><spec>H * * * *</spec>"
            "</hudson.triggers.TimerTrigger></triggers>",
        )
        cases = ((missing, self.SPEC), (duplicate, self.SPEC), (both_locations, self.SPEC),
                 (self.XML, "0 * * * *"))
        for xml, expected in cases:
            with self.subTest(xml=xml, expected=expected), \
                    self.assertRaises(job_control.AuthorizationError):
                job_control.plan_timer_trigger_removal(
                    xml, self.JOB, expected, self.TOOL
                )

    def test_plan_accepts_single_root_timer_location(self):
        root_xml = self.XML.replace(
            "<org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>"
            "<triggers><hudson.triggers.TimerTrigger><spec>H * * * *</spec>"
            "</hudson.triggers.TimerTrigger>"
            "<com.dabsquared.gitlabjenkins.GitLabPushTrigger><secretToken>{keep}</secretToken>"
            "</com.dabsquared.gitlabjenkins.GitLabPushTrigger></triggers>"
            "</org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty>",
            "",
        ).replace(
            "<triggers/>",
            "<triggers><hudson.triggers.TimerTrigger><spec>H * * * *</spec>"
            "</hudson.triggers.TimerTrigger></triggers>",
        )

        plan = job_control.plan_timer_trigger_removal(
            root_xml, self.JOB, self.SPEC, self.TOOL
        )

        self.assertEqual(plan["expectedTimerSpec"], self.SPEC)

    def test_apply_refuses_stale_xml_wrong_identity_and_confirmation(self):
        plan = self.plan()
        cases = (
            (plan, plan["planId"], self.XML + "\n", self.JOB, self.TOOL, "APPLY"),
            (plan, plan["planId"], self.XML, "ALPHA/cloud/mockstand_registry_scheduler", self.TOOL, "APPLY"),
            (plan, plan["planId"], self.XML, self.JOB, dict(self.TOOL, resolvedSha=B), "APPLY"),
            (plan, plan["planId"], self.XML, self.JOB, self.TOOL, "yes"),
            (dict(plan, expectedTimerSpec="0 * * * *"), plan["planId"], self.XML, self.JOB, self.TOOL, "APPLY"),
        )
        for args in cases:
            with self.subTest(args=args[2:]), self.assertRaises(job_control.AuthorizationError):
                job_control.authorize_timer_trigger_removal(*args)

    def test_restore_requires_exact_post_apply_and_saved_before_xml(self):
        plan = self.plan()
        candidate = job_control.authorize_timer_trigger_removal(
            plan, plan["planId"], self.XML, self.JOB, self.TOOL, "APPLY"
        )
        restored = job_control.authorize_timer_trigger_restore(
            plan, plan["planId"], candidate, self.XML,
            self.JOB, self.TOOL, "RESTORE",
        )

        self.assertEqual(restored, self.XML)
        self.assertEqual(
            job_control.verify_timer_trigger_restore(
                plan, plan["planId"], restored, self.JOB, self.TOOL
            )["status"],
            "ok",
        )
        for current, saved, confirmation in (
            (candidate.replace("<disabled>false</disabled>",
                               "<disabled>true</disabled>"), self.XML, "RESTORE"),
            (candidate, self.XML + "\n", "RESTORE"),
            (candidate, self.XML, "yes"),
        ):
            with self.subTest(current=current, saved=saved, confirmation=confirmation), \
                    self.assertRaises(job_control.AuthorizationError):
                job_control.authorize_timer_trigger_restore(
                    plan, plan["planId"], current, saved,
                    self.JOB, self.TOOL, confirmation,
                )

    def test_cli_plan_writes_bound_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            current = root / "before.xml"
            plan_path = root / "plan.json"
            current.write_text(self.XML, encoding="utf-8")

            with mock.patch.object(job_control, "tool_identity", return_value="c" * 64), \
                    contextlib.redirect_stdout(io.StringIO()):
                job_control.main([
                    "plan-timer-trigger-removal", "--current-xml", str(current),
                    "--job", self.JOB, "--expected-spec", self.SPEC,
                    "--out", str(plan_path), "--tool-root", str(root),
                    "--tool-sha", A,
                ])

            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            self.assertEqual(plan["physicalPath"], self.JOB)
            self.assertEqual(plan["restoreXmlSha256"], job_control.sha256_text(self.XML))

    def test_cli_apply_verify_and_restore_use_exact_plan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = pathlib.Path(temp)
            before = root / "before.xml"
            plan_path = root / "plan.json"
            candidate = root / "candidate.xml"
            restored = root / "restored.xml"
            before.write_text(self.XML, encoding="utf-8")
            plan = self.plan()
            plan_path.write_text(json.dumps(plan), encoding="utf-8")
            common = ["--plan", str(plan_path), "--plan-sha256", plan["planId"],
                      "--job", self.JOB, "--tool-root", str(root), "--tool-sha", A]

            with mock.patch.object(job_control, "tool_identity", return_value="c" * 64), \
                    contextlib.redirect_stdout(io.StringIO()):
                job_control.main([
                    "apply-timer-trigger-removal", *common,
                    "--current-xml", str(before), "--candidate-xml", str(candidate),
                    "--confirm", "APPLY",
                ])
                job_control.main([
                    "verify-timer-trigger-removal", *common,
                    "--current-xml", str(candidate),
                ])
                job_control.main([
                    "restore-timer-trigger-removal", *common,
                    "--current-xml", str(candidate), "--saved-xml", str(before),
                    "--restore-xml", str(restored), "--confirm", "RESTORE",
                ])
                job_control.main([
                    "verify-timer-trigger-restore", *common,
                    "--current-xml", str(restored),
                ])

            self.assertNotIn("hudson.triggers.TimerTrigger", candidate.read_text(encoding="utf-8"))
            self.assertEqual(restored.read_text(encoding="utf-8"), self.XML)


if __name__ == "__main__":
    unittest.main()
