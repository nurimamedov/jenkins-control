#!/usr/bin/env python3
"""Narrow authorizer for exact-SHA CI gates and their one-time bootstrap."""

import argparse
import base64
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import OrderedDict, deque
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, urlopen
from xml.sax.saxutils import quoteattr


SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ALLOWED_REPOS = {
    "products/alpha/alpha_ci": (
        "ALPHA/ci-ops/lib_test", "ALPHA_CI_GIT_BRANCH", "ALPHA_CI_GIT_COMMIT"
    ),
    "products/beta/beta_ci": (
        "BETA/staging/ci-ops/lib_test", "BETA_CI_GIT_BRANCH", "BETA_CI_GIT_COMMIT"
    ),
}
ALLOWED_BOOTSTRAP = {
    "ALPHA/ci-ops/lib_test": {
        "parameter": "ALPHA_CI_GIT_COMMIT",
        "remote": "https://gitlab.example.com/products/alpha/alpha_ci.git",
    },
    "BETA/staging/ci-ops/lib_test": {
        "parameter": "BETA_CI_GIT_COMMIT",
        "remote": "https://gitlab.example.com/products/beta/beta_ci.git",
    },
}
ALLOWED_PARAMETER_DEFAULTS = {
    "ALPHA/Compile_ALPHA_Develop_Multibranch": {
        "parameter": "JDK_TOOL", "current": "jdk-17", "candidate": ""
    },
    "BETA/Compile_BETA_Develop_Multibranch": {
        "parameter": "JDK_TOOL", "current": "jdk-17", "candidate": ""
    },
}
ALLOWED_PIPELINE_SCM_ADOPTIONS = {
    "ALPHA/Build Develop ALPHA": {
        "remote": "https://gitlab.example.com/products/alpha/alpha_ci.git",
        "credentialsId": "alpha_tech_user_username_with_password",
        "ref": "develop",
        "scriptPath": "build_develop_release/build_develop_alpha.groovy",
    },
}


class AuthorizationError(ValueError):
    pass


def sha256_text(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_file(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def plan_id(plan):
    payload = dict(plan)
    payload.pop("planId", None)
    return sha256_text(canonical_json(payload))


def canonical_xml(xml_text):
    try:
        root = ET.fromstring(xml_text)
        for element in root.iter():
            element.attrib = OrderedDict(sorted(element.attrib.items()))
            if element.text is not None and not element.text.strip():
                element.text = None
            if element.tail is not None and not element.tail.strip():
                element.tail = None
        return ET.tostring(root, encoding="unicode", short_empty_elements=True)
    except (ET.ParseError, ValueError, TypeError) as exc:
        raise AuthorizationError(f"invalid Jenkins XML: {exc}") from exc


def canonical_xml_for_runtime_restore(xml_text):
    try:
        root = ET.fromstring(xml_text)
        for actions in root.findall("./actions"):
            root.remove(actions)
        definitions = root.findall(
            ".//hudson.model.ParametersDefinitionProperty/parameterDefinitions"
        )
        if len(definitions) != 1:
            raise AuthorizationError(
                "job must contain exactly one parameterDefinitions node"
            )
        parameters = list(definitions[0])
        parameter_names = [(node.findtext("name") or "").strip() for node in parameters]
        if any(not name for name in parameter_names) or len(set(parameter_names)) != len(
            parameter_names
        ):
            raise AuthorizationError("parameter names must be non-empty and unique")
        definitions[0][:] = sorted(
            parameters, key=lambda node: (node.findtext("name") or "").strip()
        )
        for parameter in parameters:
            if (
                parameter.tag == "hudson.model.StringParameterDefinition"
                and parameter.find("defaultValue") is None
            ):
                default_value = ET.Element("defaultValue")
                trim = parameter.find("trim")
                position = list(parameter).index(trim) if trim is not None else len(parameter)
                parameter.insert(position, default_value)
        properties = root.findall("./properties")
        if len(properties) != 1:
            raise AuthorizationError("job must contain exactly one properties node")
        property_nodes = list(properties[0])
        property_names = [node.tag for node in property_nodes]
        if len(set(property_names)) != len(property_names):
            raise AuthorizationError("job properties must have unique types")
        properties[0][:] = sorted(property_nodes, key=lambda node: node.tag)
        secrets = root.findall(
            ".//com.dabsquared.gitlabjenkins.GitLabPushTrigger/secretToken"
        )
        if len(secrets) != 1 or not (secrets[0].text or "").strip():
            raise AuthorizationError("job must contain one non-empty GitLab trigger secret")
        secrets[0].text = "__JENKINS_ENCRYPTED_SECRET__"
        return canonical_xml(ET.tostring(root, encoding="unicode"))
    except (ET.ParseError, ValueError, TypeError) as exc:
        raise AuthorizationError(f"invalid Jenkins XML: {exc}") from exc


def infer_repo(remote_url):
    normalized = remote_url.strip().replace("\\", "/")
    if normalized.endswith(".git"):
        normalized = normalized[:-4]
    normalized = normalized.replace(":", "/")
    for repo_path, config in ALLOWED_REPOS.items():
        if normalized.endswith("/" + repo_path):
            return config
    raise AuthorizationError("candidate remote is not ALPHA/BETA CI")


def authorize_exact_build(remote_url, branch, local_head, ls_remote_output):
    branch = branch.strip()
    if not branch or branch.startswith("-") or any(c.isspace() for c in branch):
        raise AuthorizationError("invalid branch")
    expected_ref = f"refs/heads/{branch}"
    lines = ls_remote_output.splitlines()
    if len(lines) != 1:
        raise AuthorizationError("remote branch must resolve to one ref")
    matches = []
    for line in lines:
        fields = line.split()
        if len(fields) != 2:
            raise AuthorizationError("malformed ls-remote output")
        if fields[1] != expected_ref:
            raise AuthorizationError("ls-remote returned an unexpected ref")
        matches.append(fields[0])
    if len(matches) != 1 or not SHA_RE.fullmatch(matches[0]):
        raise AuthorizationError("remote branch must resolve to one 40-hex commit")
    commit = matches[0]
    if local_head.strip().lower() != commit:
        raise AuthorizationError("local HEAD differs from resolved remote commit")
    job, branch_parameter, commit_parameter = infer_repo(remote_url)
    return {
        "job": job,
        "branch": branch,
        "commit": commit,
        "parameters": {branch_parameter: branch, commit_parameter: commit},
    }


def _run_git(candidate_root, *args):
    result = subprocess.run(
        ["git", "-C", candidate_root, *args],
        check=True,
        universal_newlines=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return result.stdout


def resolve_exact_build(
    candidate_root, branch, git_runner=_run_git, tool_sha=None, tool_digest=None
):
    remote_url = git_runner(candidate_root, "config", "--get", "remote.origin.url")
    remote_output = git_runner(
        candidate_root, "ls-remote", "--exit-code", "origin", f"refs/heads/{branch}"
    )
    local_head = git_runner(candidate_root, "rev-parse", "HEAD")
    authorization = authorize_exact_build(remote_url, branch, local_head, remote_output)
    if tool_sha is not None or tool_digest is not None:
        _validate_tool_values(tool_sha or "", tool_digest or "")
        authorization["toolSha"] = tool_sha
        authorization["entrypointSha256"] = tool_digest
    return authorization


def _parameter_names(xml_text):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise AuthorizationError(f"invalid Jenkins XML: {exc}") from exc
    definitions = root.findall(
        ".//hudson.model.ParametersDefinitionProperty/parameterDefinitions"
    )
    if len(definitions) != 1:
        raise AuthorizationError("job must contain exactly one parameterDefinitions node")
    return [(node.findtext("name") or "").strip() for node in list(definitions[0])]


def _parameter_xml(parameter):
    return (
        "<hudson.model.StringParameterDefinition>"
        f"<name>{parameter}</name>"
        "<description>Exact commit SHA to test; required for manual runs.</description>"
        "<defaultValue></defaultValue><trim>false</trim>"
        "</hudson.model.StringParameterDefinition>"
    )


def _pipeline_source_node(root, job):
    allowed = ALLOWED_BOOTSTRAP.get(job)
    if not allowed:
        raise AuthorizationError("job is outside bootstrap allowlist")
    definitions = root.findall("./definition")
    if len(definitions) != 1 or definitions[0].get("class") != (
        "org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition"
    ):
        raise AuthorizationError("job must use one CpsScmFlowDefinition")
    definition = definitions[0]
    if (definition.findtext("scriptPath") or "").strip() != "util/ci_lib_test.groovy":
        raise AuthorizationError("unexpected pipeline script path")
    remotes = definition.findall("./scm/userRemoteConfigs/hudson.plugins.git.UserRemoteConfig/url")
    if len(remotes) != 1 or (remotes[0].text or "").strip() != allowed["remote"]:
        raise AuthorizationError("unexpected pipeline SCM remote")
    sources = definition.findall("./scm/branches/hudson.plugins.git.BranchSpec/name")
    if len(sources) != 1:
        raise AuthorizationError("job must contain one pipeline SCM source")
    return sources[0]


def _render_bootstrap_candidate(current_xml, job, parameter, pipeline_source_sha):
    if not SHA_RE.fullmatch(pipeline_source_sha):
        raise AuthorizationError("pipeline source must be 40 lowercase hex characters")
    names = _parameter_names(current_xml)
    if parameter in names:
        raise AuthorizationError("bootstrap parameter already exists")
    try:
        root = ET.fromstring(current_xml)
    except ET.ParseError as exc:
        raise AuthorizationError(f"invalid Jenkins XML: {exc}") from exc
    source = _pipeline_source_node(root, job)
    if (source.text or "").strip() != "develop":
        raise AuthorizationError("pipeline SCM source must be develop before bootstrap")
    marker = "</parameterDefinitions>"
    if current_xml.count(marker) != 1:
        raise AuthorizationError("ambiguous parameterDefinitions closing tag")
    candidate = current_xml.replace(marker, _parameter_xml(parameter) + marker, 1)
    source_marker = f"<name>{source.text}</name>"
    if candidate.count(source_marker) != 1:
        raise AuthorizationError("ambiguous pipeline SCM source")
    return candidate.replace(source_marker, f"<name>{pipeline_source_sha}</name>", 1)


def _validate_tool_values(tool_sha, tool_digest):
    if not isinstance(tool_sha, str) or not SHA_RE.fullmatch(tool_sha):
        raise AuthorizationError("tool SHA must be 40 lowercase hex characters")
    if not isinstance(tool_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", tool_digest):
        raise AuthorizationError("entrypoint digest must be 64 lowercase hex characters")


def create_bootstrap_plan(
    current_xml, job, parameter, tool_sha, tool_digest, pipeline_source_sha
):
    _validate_tool_values(tool_sha, tool_digest)
    if ALLOWED_BOOTSTRAP.get(job, {}).get("parameter") != parameter:
        raise AuthorizationError("job/parameter pair is outside bootstrap allowlist")
    candidate = _render_bootstrap_candidate(
        current_xml, job, parameter, pipeline_source_sha
    )
    plan = {
        "schemaVersion": 1,
        "action": "bootstrap-exact-sha-gate",
        "jobPath": job,
        "parameter": parameter,
        "currentPipelineSource": "develop",
        "candidatePipelineSource": pipeline_source_sha,
        "toolSha": tool_sha,
        "entrypointSha256": tool_digest,
        "currentXmlSha256": sha256_text(current_xml),
        "currentCanonicalSha256": sha256_text(canonical_xml(current_xml)),
        "candidateXmlSha256": sha256_text(candidate),
        "candidateCanonicalSha256": sha256_text(canonical_xml(candidate)),
        "candidateRuntimeCanonicalSha256": sha256_text(
            canonical_xml_for_runtime_restore(candidate)
        ),
    }
    plan["planId"] = plan_id(plan)
    return plan


def _validate_plan(plan, supplied_plan_id, tool_sha, tool_digest):
    _validate_tool_values(tool_sha, tool_digest)
    if supplied_plan_id != plan.get("planId") or supplied_plan_id != plan_id(plan):
        raise AuthorizationError("plan digest mismatch")
    if plan.get("schemaVersion") != 1 or plan.get("action") != "bootstrap-exact-sha-gate":
        raise AuthorizationError("unsupported plan")
    if ALLOWED_BOOTSTRAP.get(plan.get("jobPath"), {}).get("parameter") != plan.get("parameter"):
        raise AuthorizationError("plan scope is outside bootstrap allowlist")
    if plan.get("currentPipelineSource") != "develop" or not SHA_RE.fullmatch(
        plan.get("candidatePipelineSource") or ""
    ):
        raise AuthorizationError("invalid pipeline source transition")
    if not re.fullmatch(
        r"[0-9a-f]{64}", plan.get("candidateRuntimeCanonicalSha256") or ""
    ):
        raise AuthorizationError("invalid runtime candidate digest")
    if plan.get("toolSha") != tool_sha or plan.get("entrypointSha256") != tool_digest:
        raise AuthorizationError("tool identity differs from plan")


def authorize_bootstrap_apply(plan, supplied_plan_id, current_xml, tool_sha, tool_digest):
    _validate_plan(plan, supplied_plan_id, tool_sha, tool_digest)
    if sha256_text(current_xml) != plan.get("currentXmlSha256"):
        raise AuthorizationError("live Jenkins XML changed after plan")
    candidate = _render_bootstrap_candidate(
        current_xml,
        plan["jobPath"],
        plan["parameter"],
        plan["candidatePipelineSource"],
    )
    if sha256_text(candidate) != plan.get("candidateXmlSha256"):
        raise AuthorizationError("candidate Jenkins XML differs from plan")
    return candidate


def authorize_bootstrap_restore(
    plan, supplied_plan_id, current_xml, saved_xml, tool_sha, tool_digest
):
    _validate_plan(plan, supplied_plan_id, tool_sha, tool_digest)
    if sha256_text(saved_xml) != plan.get("currentXmlSha256"):
        raise AuthorizationError("saved rollback XML differs from planned original")
    if sha256_text(canonical_xml_for_runtime_restore(current_xml)) != plan.get(
        "candidateRuntimeCanonicalSha256"
    ):
        raise AuthorizationError(
            "live Jenkins XML differs outside Jenkins-owned runtime metadata"
        )
    return saved_xml


def verify_bootstrap_applied(plan, supplied_plan_id, current_xml, tool_sha, tool_digest):
    _validate_plan(plan, supplied_plan_id, tool_sha, tool_digest)
    if sha256_text(canonical_xml_for_runtime_restore(current_xml)) != plan.get(
        "candidateRuntimeCanonicalSha256"
    ):
        raise AuthorizationError("Jenkins readback differs from planned candidate")
    return True


def verify_bootstrap_restored(
    plan, supplied_plan_id, current_xml, saved_xml, tool_sha, tool_digest
):
    _validate_plan(plan, supplied_plan_id, tool_sha, tool_digest)
    if sha256_text(saved_xml) != plan.get("currentXmlSha256"):
        raise AuthorizationError("saved rollback XML differs from planned original")
    if canonical_xml_for_runtime_restore(
        current_xml
    ) != canonical_xml_for_runtime_restore(saved_xml):
        raise AuthorizationError("Jenkins readback differs from planned original")
    return True


def _parameter_definition(root, parameter):
    definitions = root.findall(
        ".//hudson.model.ParametersDefinitionProperty/parameterDefinitions"
    )
    if len(definitions) != 1:
        raise AuthorizationError("job must contain exactly one parameterDefinitions node")
    names = [(node.findtext("name") or "").strip() for node in list(definitions[0])]
    if any(not name for name in names) or len(names) != len(set(names)):
        raise AuthorizationError("parameter names must be non-empty and unique")
    matches = [
        node for node in list(definitions[0])
        if (node.findtext("name") or "").strip() == parameter
    ]
    if len(matches) != 1 or matches[0].tag != "hudson.model.StringParameterDefinition":
        raise AuthorizationError("target must be one StringParameterDefinition")
    defaults = matches[0].findall("./defaultValue")
    if len(defaults) != 1:
        raise AuthorizationError("target parameter must contain one defaultValue")
    return matches[0], defaults[0]


def _parse_parameter_xml(xml_text, parameter):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise AuthorizationError(f"invalid Jenkins XML: {exc}") from exc
    node, default = _parameter_definition(root, parameter)
    return root, node, (default.text or "")


def _target_parameter_block(xml_text, parameter):
    blocks = []
    block_pattern = re.compile(
        r"<hudson\.model\.StringParameterDefinition(?:\s[^>]*)?>.*?"
        r"</hudson\.model\.StringParameterDefinition>",
        re.DOTALL,
    )
    for match in block_pattern.finditer(xml_text):
        try:
            node = ET.fromstring(match.group(0))
        except ET.ParseError as exc:
            raise AuthorizationError(f"invalid parameter XML: {exc}") from exc
        if (node.findtext("name") or "").strip() == parameter:
            blocks.append(match)
    if len(blocks) != 1:
        raise AuthorizationError("target parameter XML block must be unique")
    default_pattern = re.compile(
        r"(<defaultValue(?:\s[^>]*)?>)(.*?)(</defaultValue>)", re.DOTALL
    )
    defaults = list(default_pattern.finditer(blocks[0].group(0)))
    if len(defaults) != 1:
        raise AuthorizationError("target defaultValue XML must be unique")
    return blocks[0], default_pattern, defaults[0]


def _render_parameter_default_candidate(current_xml, job, parameter):
    allowed = ALLOWED_PARAMETER_DEFAULTS.get(job)
    if not allowed or allowed["parameter"] != parameter:
        raise AuthorizationError("job/parameter pair is outside parameter allowlist")
    _, _, current_default = _parse_parameter_xml(current_xml, parameter)
    if current_default != allowed["current"]:
        raise AuthorizationError("current parameter default differs from allowed transition")

    block_match, default_pattern, default_match = _target_parameter_block(
        current_xml, parameter
    )
    block = block_match.group(0)
    if default_match.group(2) != allowed["current"]:
        raise AuthorizationError("target defaultValue XML differs from allowed transition")
    candidate_block = default_pattern.sub(r"\1\3", block, count=1)
    candidate = (
        current_xml[:block_match.start()] + candidate_block
        + current_xml[block_match.end():]
    )
    _, _, candidate_default = _parse_parameter_xml(candidate, parameter)
    if candidate_default != allowed["candidate"]:
        raise AuthorizationError("candidate parameter default differs from allowed transition")
    return candidate


def _parameter_canonical_sha(xml_text, parameter):
    _, node, _ = _parse_parameter_xml(xml_text, parameter)
    return sha256_text(canonical_xml(ET.tostring(node, encoding="unicode")))


def _non_target_canonical_sha(xml_text, parameter):
    root, _, _ = _parse_parameter_xml(xml_text, parameter)
    _, default = _parameter_definition(root, parameter)
    default.text = "__TARGET_DEFAULT__"
    return sha256_text(canonical_xml(ET.tostring(root, encoding="unicode")))


def _non_target_xml_sha(xml_text, parameter):
    _parse_parameter_xml(xml_text, parameter)
    block_match, default_pattern, _ = _target_parameter_block(xml_text, parameter)
    block = block_match.group(0)
    masked_block = default_pattern.sub(
        lambda match: match.group(1) + "__TARGET_DEFAULT__" + match.group(3),
        block,
        count=1,
    )
    masked = (
        xml_text[:block_match.start()] + masked_block + xml_text[block_match.end():]
    )
    return sha256_text(masked)


def canonical_xml_for_parameter_readback(xml_text, parameter, expected_default=""):
    try:
        root = ET.fromstring(xml_text)
        for actions in root.findall("./actions"):
            root.remove(actions)
        definitions = root.findall(
            ".//hudson.model.ParametersDefinitionProperty/parameterDefinitions"
        )
        if len(definitions) != 1:
            raise AuthorizationError(
                "job must contain exactly one parameterDefinitions node"
            )
        parameters = list(definitions[0])
        names = [(node.findtext("name") or "").strip() for node in parameters]
        if any(not name for name in names) or len(names) != len(set(names)):
            raise AuthorizationError("parameter names must be non-empty and unique")
        definitions[0][:] = sorted(
            parameters, key=lambda node: (node.findtext("name") or "").strip()
        )
        for node in parameters:
            if (
                node.tag == "hudson.model.StringParameterDefinition"
                and node.find("defaultValue") is None
            ):
                default = ET.Element("defaultValue")
                trim = node.find("trim")
                position = list(node).index(trim) if trim is not None else len(node)
                node.insert(position, default)
        properties = root.findall("./properties")
        if len(properties) != 1:
            raise AuthorizationError("job must contain exactly one properties node")
        property_nodes = list(properties[0])
        property_names = [node.tag for node in property_nodes]
        if len(property_names) != len(set(property_names)):
            raise AuthorizationError("job properties must have unique types")
        properties[0][:] = sorted(property_nodes, key=lambda node: node.tag)
        for secret in root.findall(
            ".//com.dabsquared.gitlabjenkins.GitLabPushTrigger/secretToken"
        ):
            secret.text = "__JENKINS_ENCRYPTED_SECRET__"
        _, default = _parameter_definition(root, parameter)
        if (default.text or "") != expected_default:
            raise AuthorizationError("parameter default differs from expected state")
        return canonical_xml(ET.tostring(root, encoding="unicode"))
    except (ET.ParseError, ValueError, TypeError) as exc:
        raise AuthorizationError(f"invalid Jenkins XML: {exc}") from exc


def create_parameter_default_plan(current_xml, job, parameter, tool_sha, tool_digest):
    _validate_tool_values(tool_sha, tool_digest)
    allowed = ALLOWED_PARAMETER_DEFAULTS.get(job)
    if not allowed or allowed["parameter"] != parameter:
        raise AuthorizationError("job/parameter pair is outside parameter allowlist")
    candidate = _render_parameter_default_candidate(current_xml, job, parameter)
    current_non_target = _non_target_canonical_sha(current_xml, parameter)
    candidate_non_target = _non_target_canonical_sha(candidate, parameter)
    current_non_target_xml = _non_target_xml_sha(current_xml, parameter)
    candidate_non_target_xml = _non_target_xml_sha(candidate, parameter)
    if current_non_target != candidate_non_target:
        raise AuthorizationError("candidate changes XML outside target parameter default")
    if current_non_target_xml != candidate_non_target_xml:
        raise AuthorizationError("candidate changes XML bytes outside target parameter default")
    plan = {
        "schemaVersion": 1,
        "action": "change-parameter-default",
        "jobPath": job,
        "parameter": parameter,
        "currentDefault": allowed["current"],
        "candidateDefault": allowed["candidate"],
        "toolSha": tool_sha,
        "entrypointSha256": tool_digest,
        "currentXmlSha256": sha256_text(current_xml),
        "currentCanonicalSha256": sha256_text(canonical_xml(current_xml)),
        "candidateXmlSha256": sha256_text(candidate),
        "candidateCanonicalSha256": sha256_text(canonical_xml(candidate)),
        "currentParameterCanonicalSha256": _parameter_canonical_sha(
            current_xml, parameter
        ),
        "candidateParameterCanonicalSha256": _parameter_canonical_sha(
            candidate, parameter
        ),
        "currentNonTargetCanonicalSha256": current_non_target,
        "candidateNonTargetCanonicalSha256": candidate_non_target,
        "currentNonTargetXmlSha256": current_non_target_xml,
        "candidateNonTargetXmlSha256": candidate_non_target_xml,
        "candidateRuntimeCanonicalSha256": sha256_text(
            canonical_xml_for_parameter_readback(candidate, parameter)
        ),
    }
    plan["planId"] = plan_id(plan)
    return plan


def _validate_parameter_default_plan(
    plan, supplied_plan_id, tool_sha, tool_digest
):
    _validate_tool_values(tool_sha, tool_digest)
    if supplied_plan_id != plan.get("planId") or supplied_plan_id != plan_id(plan):
        raise AuthorizationError("plan digest mismatch")
    if plan.get("schemaVersion") != 1 or plan.get("action") != "change-parameter-default":
        raise AuthorizationError("unsupported plan")
    allowed = ALLOWED_PARAMETER_DEFAULTS.get(plan.get("jobPath"))
    if (
        not allowed
        or plan.get("parameter") != allowed["parameter"]
        or plan.get("currentDefault") != allowed["current"]
        or plan.get("candidateDefault") != allowed["candidate"]
    ):
        raise AuthorizationError("plan transition is outside parameter allowlist")
    if plan.get("toolSha") != tool_sha or plan.get("entrypointSha256") != tool_digest:
        raise AuthorizationError("tool identity differs from plan")
    for key in (
        "currentXmlSha256",
        "currentCanonicalSha256",
        "candidateXmlSha256",
        "candidateCanonicalSha256",
        "currentParameterCanonicalSha256",
        "candidateParameterCanonicalSha256",
        "currentNonTargetCanonicalSha256",
        "candidateNonTargetCanonicalSha256",
        "candidateRuntimeCanonicalSha256",
        "currentNonTargetXmlSha256",
        "candidateNonTargetXmlSha256",
    ):
        if not re.fullmatch(r"[0-9a-f]{64}", plan.get(key) or ""):
            raise AuthorizationError(f"invalid {key}")
    if plan["currentNonTargetCanonicalSha256"] != plan["candidateNonTargetCanonicalSha256"]:
        raise AuthorizationError("plan changes XML outside target parameter default")
    if plan["currentNonTargetXmlSha256"] != plan["candidateNonTargetXmlSha256"]:
        raise AuthorizationError("plan changes XML bytes outside target parameter default")


def authorize_parameter_default_apply(
    plan, supplied_plan_id, current_xml, tool_sha, tool_digest
):
    _validate_parameter_default_plan(
        plan, supplied_plan_id, tool_sha, tool_digest
    )
    if sha256_text(current_xml) != plan.get("currentXmlSha256"):
        raise AuthorizationError("live Jenkins XML changed after plan")
    candidate = _render_parameter_default_candidate(
        current_xml, plan["jobPath"], plan["parameter"]
    )
    checks = {
        "currentCanonicalSha256": sha256_text(canonical_xml(current_xml)),
        "candidateXmlSha256": sha256_text(candidate),
        "candidateCanonicalSha256": sha256_text(canonical_xml(candidate)),
        "currentParameterCanonicalSha256": _parameter_canonical_sha(
            current_xml, plan["parameter"]
        ),
        "candidateParameterCanonicalSha256": _parameter_canonical_sha(
            candidate, plan["parameter"]
        ),
        "currentNonTargetCanonicalSha256": _non_target_canonical_sha(
            current_xml, plan["parameter"]
        ),
        "candidateNonTargetCanonicalSha256": _non_target_canonical_sha(
            candidate, plan["parameter"]
        ),
        "currentNonTargetXmlSha256": _non_target_xml_sha(
            current_xml, plan["parameter"]
        ),
        "candidateNonTargetXmlSha256": _non_target_xml_sha(
            candidate, plan["parameter"]
        ),
        "candidateRuntimeCanonicalSha256": sha256_text(
            canonical_xml_for_parameter_readback(candidate, plan["parameter"])
        ),
    }
    if any(plan.get(key) != value for key, value in checks.items()):
        raise AuthorizationError("candidate Jenkins XML differs from plan")
    return candidate


def verify_parameter_default_applied(
    plan, supplied_plan_id, current_xml, tool_sha, tool_digest
):
    _validate_parameter_default_plan(
        plan, supplied_plan_id, tool_sha, tool_digest
    )
    actual = sha256_text(
        canonical_xml_for_parameter_readback(current_xml, plan["parameter"])
    )
    if actual != plan.get("candidateRuntimeCanonicalSha256"):
        raise AuthorizationError("Jenkins readback differs from planned candidate")
    return True


def authorize_parameter_default_restore(
    plan, supplied_plan_id, current_xml, saved_xml, tool_sha, tool_digest
):
    _validate_parameter_default_plan(
        plan, supplied_plan_id, tool_sha, tool_digest
    )
    if sha256_text(saved_xml) != plan.get("currentXmlSha256"):
        raise AuthorizationError("saved rollback XML differs from planned original")
    actual = sha256_text(
        canonical_xml_for_parameter_readback(current_xml, plan["parameter"])
    )
    if actual != plan.get("candidateRuntimeCanonicalSha256"):
        raise AuthorizationError("live Jenkins XML differs from planned candidate")
    return saved_xml


def verify_parameter_default_restored(
    plan, supplied_plan_id, current_xml, saved_xml, tool_sha, tool_digest
):
    _validate_parameter_default_plan(
        plan, supplied_plan_id, tool_sha, tool_digest
    )
    if sha256_text(saved_xml) != plan.get("currentXmlSha256"):
        raise AuthorizationError("saved rollback XML differs from planned original")
    expected_default = ALLOWED_PARAMETER_DEFAULTS[plan["jobPath"]]["current"]
    current = canonical_xml_for_parameter_readback(
        current_xml, plan["parameter"], expected_default
    )
    saved = canonical_xml_for_parameter_readback(
        saved_xml, plan["parameter"], expected_default
    )
    if current != saved:
        raise AuthorizationError("Jenkins readback differs from planned original")
    return True


def _definition_match(xml_text):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise AuthorizationError(f"invalid Jenkins XML: {exc}") from exc
    definitions = root.findall("./definition")
    matches = list(re.finditer(
        r"<definition(?=[\s>])[^>]*>.*?</definition>", xml_text, re.DOTALL
    ))
    if root.tag != "flow-definition" or len(definitions) != 1 or len(matches) != 1:
        raise AuthorizationError("job must contain exactly one pipeline definition")
    return root, definitions[0], matches[0]


def _validate_retained_build_develop_job(root, definition):
    if definition.get("class") != "org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition":
        raise AuthorizationError("current job must use one inline CpsFlowDefinition")
    if (definition.findtext("sandbox") or "").strip() != "true":
        raise AuthorizationError("current inline pipeline must use sandbox")
    if (root.findtext("./disabled") or "").strip() != "false":
        raise AuthorizationError("current job must remain enabled")

    parameter_definitions = root.findall(
        ".//hudson.model.ParametersDefinitionProperty/parameterDefinitions"
    )
    if len(parameter_definitions) != 1 or len(list(parameter_definitions[0])) != 1:
        raise AuthorizationError("current job must contain only the branch parameter")
    parameter = list(parameter_definitions[0])[0]
    if (
        parameter.tag != "hudson.model.StringParameterDefinition"
        or (parameter.findtext("name") or "").strip() != "branch"
        or (parameter.findtext("defaultValue") or "").strip() != "develop/latest"
        or (parameter.findtext("trim") or "").strip() != "true"
    ):
        raise AuthorizationError("current branch parameter differs from retained contract")

    timer_specs = root.findall(
        ".//org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty/"
        "triggers/hudson.triggers.TimerTrigger/spec"
    )
    if len(timer_specs) != 1 or (timer_specs[0].text or "").strip() != "0 * * * *":
        raise AuthorizationError("current timer differs from retained contract")

    script = definition.findtext("script") or ""
    markers = (
        "node('woi-rhel8-docker')",
        "def branch = params.branch",
        "https://gitlab.example.com/products/alpha/alpha_core",
        "credentialsId: 'alpha_tech_user_username_with_password'",
        "globalMavenSettingsConfig: 'alpha_global_mvn_settings'",
        "jdk: 'jdk-11'",
        "maven: 'maven-3.6.3'",
        "mavenOpts: '-Xmx8128m'",
        "mvn clean install -T 8",
        "mvn deploy -T 8",
    )
    if any(marker not in script for marker in markers):
        raise AuthorizationError("current inline pipeline differs from retained contract")


def _pipeline_scm_definition(plugin):
    allowed = ALLOWED_PIPELINE_SCM_ADOPTIONS["ALPHA/Build Develop ALPHA"]
    plugin_attribute = f" plugin={quoteattr(plugin)}" if plugin else ""
    return (
        '<definition class="org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition"'
        f'{plugin_attribute}>'
        f'<scriptPath>{allowed["scriptPath"]}</scriptPath>'
        '<lightweight>false</lightweight>'
        '<scm class="hudson.plugins.git.GitSCM">'
        '<userRemoteConfigs><hudson.plugins.git.UserRemoteConfig>'
        f'<url>{allowed["remote"]}</url>'
        f'<credentialsId>{allowed["credentialsId"]}</credentialsId>'
        '</hudson.plugins.git.UserRemoteConfig></userRemoteConfigs>'
        '<branches><hudson.plugins.git.BranchSpec>'
        f'<name>{allowed["ref"]}</name>'
        '</hudson.plugins.git.BranchSpec></branches>'
        '<configVersion>2</configVersion>'
        '<doGenerateSubmoduleConfigurations>false</doGenerateSubmoduleConfigurations>'
        '<gitTool>Default</gitTool>'
        '<extensions><hudson.plugins.git.extensions.impl.CleanBeforeCheckout />'
        '</extensions></scm></definition>'
    )


def _validate_pipeline_scm_definition(definition, allowed):
    if definition.get("class") != "org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition":
        raise AuthorizationError("candidate job must use CpsScmFlowDefinition")
    checks = {
        "source remote": (
            definition.findall(
                "./scm/userRemoteConfigs/hudson.plugins.git.UserRemoteConfig/url"
            ),
            allowed["remote"],
        ),
        "source credential": (
            definition.findall(
                "./scm/userRemoteConfigs/hudson.plugins.git.UserRemoteConfig/credentialsId"
            ),
            allowed["credentialsId"],
        ),
        "source ref": (
            definition.findall("./scm/branches/hudson.plugins.git.BranchSpec/name"),
            allowed["ref"],
        ),
        "script path": (definition.findall("./scriptPath"), allowed["scriptPath"]),
        "lightweight": (definition.findall("./lightweight"), "false"),
    }
    for label, (nodes, expected) in checks.items():
        if len(nodes) != 1 or (nodes[0].text or "").strip() != expected:
            raise AuthorizationError(f"unexpected pipeline SCM {label}")
    scm = definition.find("./scm")
    if scm is None or scm.get("class") != "hudson.plugins.git.GitSCM":
        raise AuthorizationError("unexpected pipeline SCM type")
    clean = definition.findall(
        "./scm/extensions/hudson.plugins.git.extensions.impl.CleanBeforeCheckout"
    )
    if len(clean) != 1:
        raise AuthorizationError("pipeline SCM must clean before checkout")


def _render_pipeline_scm_adoption_candidate(current_xml, job):
    if job not in ALLOWED_PIPELINE_SCM_ADOPTIONS:
        raise AuthorizationError("job is outside pipeline SCM adoption allowlist")
    root, definition, match = _definition_match(current_xml)
    _validate_retained_build_develop_job(root, definition)
    candidate_definition = _pipeline_scm_definition(definition.get("plugin") or "")
    candidate = current_xml[:match.start()] + candidate_definition + current_xml[match.end():]
    candidate_root, candidate_node, _ = _definition_match(candidate)
    _validate_pipeline_scm_definition(
        candidate_node, ALLOWED_PIPELINE_SCM_ADOPTIONS[job]
    )
    if (candidate_root.findtext("./disabled") or "").strip() != "false":
        raise AuthorizationError("candidate job must remain enabled")
    if _non_definition_xml(candidate) != _non_definition_xml(current_xml):
        raise AuthorizationError("candidate changes XML outside pipeline definition")
    return candidate


def _non_definition_xml(xml_text):
    _, _, match = _definition_match(xml_text)
    return xml_text[:match.start()] + "__PIPELINE_DEFINITION__" + xml_text[match.end():]


def canonical_xml_for_pipeline_scm_adoption_readback(xml_text, candidate=True):
    root, definition, _ = _definition_match(xml_text)
    for actions in root.findall("./actions"):
        root.remove(actions)
    if candidate:
        _validate_pipeline_scm_definition(
            definition,
            ALLOWED_PIPELINE_SCM_ADOPTIONS["ALPHA/Build Develop ALPHA"],
        )
    else:
        _validate_retained_build_develop_job(root, definition)
    return canonical_xml(ET.tostring(root, encoding="unicode"))


def create_pipeline_scm_adoption_plan(current_xml, job, tool_sha, tool_digest):
    _validate_tool_values(tool_sha, tool_digest)
    allowed = ALLOWED_PIPELINE_SCM_ADOPTIONS.get(job)
    if not allowed:
        raise AuthorizationError("job is outside pipeline SCM adoption allowlist")
    candidate = _render_pipeline_scm_adoption_candidate(current_xml, job)
    current_non_definition = sha256_text(_non_definition_xml(current_xml))
    candidate_non_definition = sha256_text(_non_definition_xml(candidate))
    if current_non_definition != candidate_non_definition:
        raise AuthorizationError("candidate changes XML outside pipeline definition")
    plan = {
        "schemaVersion": 1,
        "action": "adopt-pipeline-scm-definition",
        "jobPath": job,
        "sourceRemote": allowed["remote"],
        "sourceCredentialId": allowed["credentialsId"],
        "sourceRef": allowed["ref"],
        "scriptPath": allowed["scriptPath"],
        "toolSha": tool_sha,
        "entrypointSha256": tool_digest,
        "currentXmlSha256": sha256_text(current_xml),
        "currentCanonicalSha256": sha256_text(canonical_xml(current_xml)),
        "candidateXmlSha256": sha256_text(candidate),
        "candidateCanonicalSha256": sha256_text(canonical_xml(candidate)),
        "currentNonDefinitionXmlSha256": current_non_definition,
        "candidateNonDefinitionXmlSha256": candidate_non_definition,
        "currentRuntimeCanonicalSha256": sha256_text(
            canonical_xml_for_pipeline_scm_adoption_readback(
                current_xml, candidate=False
            )
        ),
        "candidateRuntimeCanonicalSha256": sha256_text(
            canonical_xml_for_pipeline_scm_adoption_readback(candidate)
        ),
    }
    plan["planId"] = plan_id(plan)
    return plan


def _validate_pipeline_scm_adoption_plan(
    plan, supplied_plan_id, tool_sha, tool_digest
):
    _validate_tool_values(tool_sha, tool_digest)
    if supplied_plan_id != plan.get("planId") or supplied_plan_id != plan_id(plan):
        raise AuthorizationError("plan digest mismatch")
    if plan.get("schemaVersion") != 1 or plan.get("action") != (
        "adopt-pipeline-scm-definition"
    ):
        raise AuthorizationError("unsupported plan")
    allowed = ALLOWED_PIPELINE_SCM_ADOPTIONS.get(plan.get("jobPath"))
    if not allowed or any(
        plan.get(key) != expected for key, expected in (
            ("sourceRemote", allowed["remote"]),
            ("sourceCredentialId", allowed["credentialsId"]),
            ("sourceRef", allowed["ref"]),
            ("scriptPath", allowed["scriptPath"]),
        )
    ):
        raise AuthorizationError("plan source is outside pipeline SCM adoption allowlist")
    if plan.get("toolSha") != tool_sha or plan.get("entrypointSha256") != tool_digest:
        raise AuthorizationError("tool identity differs from plan")
    digest_keys = (
        "currentXmlSha256",
        "currentCanonicalSha256",
        "candidateXmlSha256",
        "candidateCanonicalSha256",
        "currentNonDefinitionXmlSha256",
        "candidateNonDefinitionXmlSha256",
        "currentRuntimeCanonicalSha256",
        "candidateRuntimeCanonicalSha256",
    )
    if any(not re.fullmatch(r"[0-9a-f]{64}", plan.get(key) or "")
           for key in digest_keys):
        raise AuthorizationError("plan contains invalid XML digest")
    if plan["currentNonDefinitionXmlSha256"] != (
        plan["candidateNonDefinitionXmlSha256"]
    ):
        raise AuthorizationError("plan changes XML outside pipeline definition")


def authorize_pipeline_scm_adoption_apply(
    plan, supplied_plan_id, current_xml, tool_sha, tool_digest
):
    _validate_pipeline_scm_adoption_plan(
        plan, supplied_plan_id, tool_sha, tool_digest
    )
    if sha256_text(current_xml) != plan.get("currentXmlSha256"):
        raise AuthorizationError("live Jenkins XML changed after plan")
    candidate = _render_pipeline_scm_adoption_candidate(
        current_xml, plan["jobPath"]
    )
    checks = {
        "currentCanonicalSha256": sha256_text(canonical_xml(current_xml)),
        "candidateXmlSha256": sha256_text(candidate),
        "candidateCanonicalSha256": sha256_text(canonical_xml(candidate)),
        "currentNonDefinitionXmlSha256": sha256_text(
            _non_definition_xml(current_xml)
        ),
        "candidateNonDefinitionXmlSha256": sha256_text(
            _non_definition_xml(candidate)
        ),
        "currentRuntimeCanonicalSha256": sha256_text(
            canonical_xml_for_pipeline_scm_adoption_readback(
                current_xml, candidate=False
            )
        ),
        "candidateRuntimeCanonicalSha256": sha256_text(
            canonical_xml_for_pipeline_scm_adoption_readback(candidate)
        ),
    }
    if any(plan.get(key) != value for key, value in checks.items()):
        raise AuthorizationError("candidate Jenkins XML differs from plan")
    return candidate


def verify_pipeline_scm_adoption_applied(
    plan, supplied_plan_id, current_xml, tool_sha, tool_digest
):
    _validate_pipeline_scm_adoption_plan(
        plan, supplied_plan_id, tool_sha, tool_digest
    )
    actual = sha256_text(canonical_xml_for_pipeline_scm_adoption_readback(current_xml))
    if actual != plan.get("candidateRuntimeCanonicalSha256"):
        raise AuthorizationError("Jenkins readback differs from planned candidate")
    return True


def authorize_pipeline_scm_adoption_restore(
    plan, supplied_plan_id, current_xml, saved_xml, tool_sha, tool_digest
):
    _validate_pipeline_scm_adoption_plan(
        plan, supplied_plan_id, tool_sha, tool_digest
    )
    if sha256_text(saved_xml) != plan.get("currentXmlSha256"):
        raise AuthorizationError("saved rollback XML differs from planned original")
    verify_pipeline_scm_adoption_applied(
        plan, supplied_plan_id, current_xml, tool_sha, tool_digest
    )
    return saved_xml


def verify_pipeline_scm_adoption_restored(
    plan, supplied_plan_id, current_xml, saved_xml, tool_sha, tool_digest
):
    _validate_pipeline_scm_adoption_plan(
        plan, supplied_plan_id, tool_sha, tool_digest
    )
    if sha256_text(saved_xml) != plan.get("currentXmlSha256"):
        raise AuthorizationError("saved rollback XML differs from planned original")
    current = canonical_xml_for_pipeline_scm_adoption_readback(
        current_xml, candidate=False
    )
    saved = canonical_xml_for_pipeline_scm_adoption_readback(
        saved_xml, candidate=False
    )
    if current != saved:
        raise AuthorizationError("Jenkins readback differs from planned original")
    return True


def validate_physical_path(value):
    if not isinstance(value, str) or not value or value.startswith(("http://", "https://")):
        raise AuthorizationError("physicalPath must be a logical Jenkins full name")
    if value.startswith("/") or value.endswith("/") or "\\" in value:
        raise AuthorizationError("physicalPath is not normalized")
    parts = value.split("/")
    if parts[0] not in ("ALPHA", "BETA"):
        raise AuthorizationError("physicalPath must be rooted at ALPHA or BETA")
    if any(
        not part or part in (".", "..") or any(ord(char) < 32 or ord(char) == 127 for char in part)
        for part in parts
    ):
        raise AuthorizationError("physicalPath contains an invalid segment")
    return value


def jenkins_read_urls(base_url, physical_path):
    path = validate_physical_path(physical_path)
    encoded = "".join("/job/" + quote(part, safe="") for part in path.split("/"))
    base = base_url.rstrip("/")
    tree = (
        "fullName,name,_class,disabled,buildable,"
        "lastBuild[number,timestamp,result,url],nextBuildNumber,inQueue,"
        "queueItem[id,why],jobs[name,fullName,_class,url]"
    )
    return {
        "config": base + encoded + "/config.xml",
        "api": base + encoded + "/api/json?" + urlencode({"tree": tree}),
    }


def classify_item_xml(xml_text):
    try:
        root = ET.fromstring(xml_text)
    except (ET.ParseError, TypeError):
        return "unsupported-kind"
    if root.tag == "com.cloudbees.hudson.plugins.folder.Folder":
        return "folder"
    if root.tag == "flow-definition":
        return "pipeline"
    if root.tag == "project" and root.findall(
        ".//javaposse.jobdsl.plugin.ExecuteDslScripts"
    ):
        return "freestyle-seed"
    return "unsupported-kind"


class JenkinsReadTransport:
    def __init__(self, base_url, username, token, opener=urlopen, timeout=20):
        if not all(isinstance(value, str) and value for value in (base_url, username, token)):
            raise AuthorizationError("Jenkins URL and credentials are required")
        parsed = urlsplit(base_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in ("", "/")
        ):
            raise AuthorizationError("Jenkins URL must be an HTTPS origin")
        if any(
            ord(char) < 32 or ord(char) == 127
            for value in (username, token)
            for char in value
        ):
            raise AuthorizationError("Jenkins credentials contain control characters")
        self.base_url = base_url
        self.opener = opener
        self.timeout = timeout
        credentials = (username + ":" + token).encode("utf-8")
        self.authorization = "Basic " + base64.b64encode(credentials).decode("ascii")

    def _get(self, url):
        request = Request(url, headers={
            "Accept": "application/json, application/xml",
            "Authorization": self.authorization,
        }, method="GET")
        with self.opener(request, timeout=self.timeout) as response:
            return response.read()

    def read(self, physical_path):
        urls = jenkins_read_urls(self.base_url, physical_path)
        try:
            xml_text = self._get(urls["config"]).decode("utf-8")
            runtime = json.loads(self._get(urls["api"]).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthorizationError("Jenkins returned an invalid read response") from exc
        if not isinstance(runtime, dict):
            raise AuthorizationError("Jenkins runtime response must be an object")
        if runtime.get("fullName") != validate_physical_path(physical_path):
            raise AuthorizationError("Jenkins runtime response has no exact item identity")
        if not isinstance(runtime.get("jobs", []), list):
            raise AuthorizationError("Jenkins runtime children must be a list")
        if runtime.get("lastBuild") is not None and not isinstance(
            runtime.get("lastBuild"), dict
        ):
            raise AuthorizationError("Jenkins last build must be an object")
        if runtime.get("queueItem") is not None and not isinstance(
            runtime.get("queueItem"), dict
        ):
            raise AuthorizationError("Jenkins queue item must be an object")
        return {
            "xml": xml_text,
            "fullName": runtime.get("fullName"),
            "children": runtime.get("jobs") or [],
            "runtime": runtime,
        }


def _xml_nodes_digest(root, paths):
    nodes = []
    for path in paths:
        nodes.extend(canonical_xml(ET.tostring(node, encoding="unicode")) for node in root.findall(path))
    return sha256_text(canonical_json(nodes))


def _first_text(root, paths):
    for path in paths:
        node = root.find(path)
        if node is not None:
            value = (node.text or "").strip()
            if value:
                return value
    return None


def canonical_inventory_xml(xml_text):
    try:
        root = ET.fromstring(xml_text)
    except (ET.ParseError, TypeError) as exc:
        raise AuthorizationError(f"invalid Jenkins XML: {exc}") from exc
    for actions in root.findall("./actions"):
        root.remove(actions)
    for node in root.iter():
        name = node.tag.rsplit("}", 1)[-1].lower()
        value = (node.text or "").strip()
        if name in _SECRET_XML_NAMES and _ENCRYPTED_SECRET.fullmatch(value):
            node.text = "__JENKINS_ENCRYPTED_SECRET__"
    for path in (
        "./properties",
        ".//parameterDefinitions",
        ".//org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty/triggers",
        "./triggers",
    ):
        for container in root.findall(path):
            container[:] = sorted(
                list(container),
                key=lambda child: (
                    child.tag,
                    (child.findtext("name") or "").strip(),
                    canonical_xml(ET.tostring(child, encoding="unicode")),
                ),
            )
    return canonical_xml(ET.tostring(root, encoding="unicode"))


def _inventory_row(physical_path, source):
    xml_text = source.get("xml")
    if not isinstance(xml_text, str):
        raise AuthorizationError("inventory reader returned no XML")
    runtime = source.get("runtime") or {}
    expected = validate_physical_path(physical_path)
    reported = source.get("fullName") or runtime.get("fullName")
    if reported is not None and reported != expected:
        raise AuthorizationError("Jenkins item identity differs from traversal path")
    item_kind = classify_item_xml(xml_text)
    try:
        root = ET.fromstring(xml_text)
        semantic = sha256_text(canonical_inventory_xml(xml_text))
    except AuthorizationError:
        root = None
        semantic = sha256_text(xml_text)
    except ET.ParseError:
        root = None
        semantic = sha256_text(xml_text)
    last_build = runtime.get("lastBuild") or {}
    queue = {
        "inQueue": bool(runtime.get("inQueue", False)),
        "queueItem": runtime.get("queueItem"),
    }
    empty_digest = sha256_text("[]")
    script_path = scm_url = scm_ref = local_library_ref = None
    disabled = runtime.get("disabled")
    parameters_digest = triggers_digest = log_rotation_digest = empty_digest
    copy_permission_digest = additional_classpath_digest = empty_digest
    removed_job_action = "not_applicable"
    if root is not None:
        script_path = _first_text(root, [".//definition/scriptPath"])
        scm_url = _first_text(root, [".//userRemoteConfigs/*/url"])
        scm_ref = _first_text(root, [".//branches/*/name"])
        local_library_ref = _first_text(root, [
            ".//org.jenkinsci.plugins.workflow.libs.LibraryConfiguration/defaultVersion",
        ])
        xml_disabled = _first_text(root, ["./disabled"])
        if xml_disabled is not None:
            disabled = xml_disabled.lower() == "true"
        parameters_digest = _xml_nodes_digest(root, [
            ".//hudson.model.ParametersDefinitionProperty/parameterDefinitions",
        ])
        triggers_digest = _xml_nodes_digest(root, [
            ".//org.jenkinsci.plugins.workflow.job.properties.PipelineTriggersJobProperty/triggers",
            "./triggers",
        ])
        log_rotation_digest = _xml_nodes_digest(root, [
            "./logRotator",
            ".//jenkins.model.BuildDiscarderProperty",
        ])
        copy_permission_digest = _xml_nodes_digest(root, [
            ".//hudson.plugins.copyartifact.CopyArtifactPermissionProperty",
        ])
        dsl = root.find(".//javaposse.jobdsl.plugin.ExecuteDslScripts")
        if dsl is not None:
            removed_job_action = (dsl.findtext("removedJobAction") or "").strip() or "missing"
            additional_classpath_digest = _xml_nodes_digest(dsl, ["./additionalClasspath"])
    return {
        "line": expected.split("/", 1)[0],
        "itemKind": item_kind,
        "physicalPath": expected,
        "scriptPath": script_path,
        "scmUrl": scm_url,
        "scmRef": scm_ref,
        "localLibraryRef": local_library_ref,
        "disabled": disabled,
        "parametersDigest": parameters_digest,
        "triggersDigest": triggers_digest,
        "logRotationDigest": log_rotation_digest,
        "copyArtifactPermissionDigest": copy_permission_digest,
        "jobDslRemovedJobAction": removed_job_action,
        "jobDslAdditionalClasspathDigest": additional_classpath_digest,
        "lastBuildNumber": last_build.get("number"),
        "lastBuildTimestamp": last_build.get("timestamp"),
        "lastBuildResult": last_build.get("result"),
        "nextBuildNumber": runtime.get("nextBuildNumber"),
        "queueDigest": sha256_text(canonical_json(queue)),
        "xmlSha256": sha256_text(xml_text),
        "semanticSha256": semantic,
    }


def _child_names(source, physical_path, item_kind):
    names = []
    for child in source.get("children") or []:
        name = child.get("name") if isinstance(child, dict) else child
        if (
            not isinstance(name, str)
            or not name
            or name in (".", "..")
            or "/" in name
            or "\\" in name
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
        ):
            raise AuthorizationError("Jenkins child has an invalid logical name")
        if isinstance(child, dict):
            expected_full_name = physical_path + "/" + name
            if child.get("fullName") not in (None, expected_full_name):
                raise AuthorizationError("Jenkins child identity differs from its parent")
        names.append(name)
    if len(names) != len(set(names)):
        raise AuthorizationError("Jenkins folder returned duplicate children")
    if names and item_kind != "folder":
        raise AuthorizationError("only Jenkins folders may contain child items")
    return sorted(names)


def catalog_cadence_findings(catalog: dict, inventory: dict, timed_paths: set) -> dict:
    """Return mismatches between catalog cadence and live TimerTrigger paths."""
    if not isinstance(catalog, dict) or not isinstance(inventory, dict):
        raise AuthorizationError("catalog and inventory must be objects")
    root = catalog.get("rootFolder")
    if root not in ("ALPHA", "BETA") or inventory.get("root") != root:
        raise AuthorizationError("catalog and inventory roots differ")
    if not inventory.get("complete"):
        raise AuthorizationError("catalog cadence requires a complete inventory")
    if not isinstance(inventory.get("maxDepth"), int) or not isinstance(
        inventory.get("maxItems"), int
    ):
        raise AuthorizationError("catalog cadence requires a bounded inventory")

    items = inventory.get("items")
    if not isinstance(items, list) or not isinstance(timed_paths, set):
        raise AuthorizationError("inventory items and timed paths are invalid")
    by_path = {}
    for item in items:
        if not isinstance(item, dict):
            raise AuthorizationError("inventory item must be an object")
        physical_path = validate_physical_path(item.get("physicalPath"))
        if physical_path in by_path:
            raise AuthorizationError("inventory contains duplicate physical paths")
        by_path[physical_path] = item
    if any(path not in by_path for path in timed_paths):
        raise AuthorizationError("timed path is absent from inventory")

    scheduled = set()
    for job in catalog.get("jobs") or []:
        monitoring = job.get("monitoring") or {}
        if monitoring.get("expectedCadence") and monitoring.get("policy") != "manual":
            scheduled.add(validate_physical_path(f"{root}/{job.get('path')}"))

    ghost_paths = scheduled - by_path.keys()
    cadence_without_timer = scheduled - timed_paths - ghost_paths
    timer_without_cadence = {
        path for path in timed_paths
        if (by_path[path].get("scmRef") or "") in ("develop", "*/develop")
        and path not in scheduled
    }
    return {
        "cadence_without_timer": sorted(cadence_without_timer),
        "timer_without_cadence": sorted(timer_without_cadence),
        "ghost_paths": sorted(ghost_paths),
    }


def collect_inventory(root, max_depth, max_items, reader):
    root = validate_physical_path(root)
    if "/" in root:
        raise AuthorizationError("inventory root must be ALPHA or BETA")
    if not isinstance(max_depth, int) or max_depth < 0:
        raise AuthorizationError("max-depth must be a non-negative integer")
    if not isinstance(max_items, int) or max_items < 1:
        raise AuthorizationError("max-items must be a positive integer")

    pending = deque([(root, 0)])
    visited = set()
    rows = []
    findings = []
    xml_by_path = {}
    while pending:
        physical_path, depth = pending.popleft()
        if physical_path in visited:
            raise AuthorizationError("Jenkins inventory contains a duplicate or cycle")
        if len(visited) >= max_items:
            raise AuthorizationError("Jenkins inventory exceeded max-items")
        visited.add(physical_path)
        try:
            source = reader(physical_path)
        except (AuthorizationError, OSError):
            findings.append({
                "severity": "blocking",
                "kind": "unreadable-item",
                "physicalPath": physical_path,
            })
            continue
        if not isinstance(source, dict):
            raise AuthorizationError("inventory reader returned an invalid response")
        row = _inventory_row(physical_path, source)
        rows.append(row)
        xml_by_path[physical_path] = source["xml"]
        children = _child_names(source, physical_path, row["itemKind"])
        if children and depth >= max_depth:
            raise AuthorizationError("Jenkins inventory exceeded max-depth")
        for name in children:
            child_path = validate_physical_path(physical_path + "/" + name)
            if child_path in visited or any(item[0] == child_path for item in pending):
                raise AuthorizationError("Jenkins inventory contains a duplicate or cycle")
            pending.append((child_path, depth + 1))
        if row["itemKind"] == "unsupported-kind":
            findings.append({
                "severity": "blocking",
                "kind": "unsupported-kind",
                "physicalPath": physical_path,
            })

    payload = {
        "root": root,
        "maxDepth": max_depth,
        "maxItems": max_items,
        "items": rows,
        "findings": findings,
    }
    return {
        **payload,
        "complete": not findings,
        "inventoryDigest": sha256_text(canonical_json(payload)),
        "_xmlByPhysicalPath": xml_by_path,
    }


INVENTORY_COLUMNS = (
    "line", "itemKind", "physicalPath", "scriptPath", "scmUrl", "scmRef",
    "localLibraryRef", "disabled", "parametersDigest", "triggersDigest",
    "logRotationDigest", "copyArtifactPermissionDigest", "jobDslRemovedJobAction",
    "jobDslAdditionalClasspathDigest", "lastBuildNumber", "lastBuildTimestamp",
    "lastBuildResult", "nextBuildNumber", "queueDigest", "xmlSha256", "semanticSha256",
)


def _tsv_value(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value).lower()
    return str(value).replace("\\", "\\\\").replace("\t", "\\t").replace("\r", "\\r").replace("\n", "\\n")


def write_inventory_bundle(result, out, tool_repo, tool_sha, tool_digest):
    _validate_tool_values(tool_sha, tool_digest)
    if tool_repo != "products/alpha/alpha_ci":
        raise AuthorizationError("inventory requires the canonical ALPHA control tool")
    out = pathlib.Path(out)
    if out.is_symlink():
        raise AuthorizationError("inventory output must not be a symlink")
    if out.exists():
        if not out.is_dir() or any(out.iterdir()):
            raise AuthorizationError("inventory output must be absent or empty")
    else:
        out.mkdir(parents=True, mode=0o700)
    out.chmod(0o700)
    xml_dir = out / "xml"
    xml_dir.mkdir(mode=0o700)
    xml_by_path = result.get("_xmlByPhysicalPath") or {}
    items = []
    for row in result.get("items") or []:
        physical_path = row["physicalPath"]
        if physical_path not in xml_by_path:
            raise AuthorizationError("inventory result is missing exact XML")
        item_dir = xml_dir / sha256_text(physical_path)
        item_dir.mkdir(mode=0o700)
        xml_file = item_dir.relative_to(out).as_posix() + "/config.xml"
        (out / xml_file).write_text(xml_by_path[physical_path], encoding="utf-8")
        items.append(dict(row, xmlFile=xml_file))
    document = {
        "schemaVersion": 1,
        "toolRepo": tool_repo,
        "toolSha": tool_sha,
        "entrypointSha256": tool_digest,
        "root": result.get("root"),
        "maxDepth": result.get("maxDepth"),
        "maxItems": result.get("maxItems"),
        "complete": bool(result.get("complete")),
        "inventoryDigest": result.get("inventoryDigest"),
        "findings": result.get("findings") or [],
        "items": items,
    }
    _write_json(out / "inventory.json", document)
    lines = ["\t".join(INVENTORY_COLUMNS)]
    lines.extend("\t".join(_tsv_value(row.get(column)) for column in INVENTORY_COLUMNS) for row in items)
    (out / "inventory.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return document


_SECRET_XML_NAMES = {
    "password", "passwd", "secret", "secrettoken", "token", "apitoken",
    "privatekey", "passphrase",
}
_ENCRYPTED_SECRET = re.compile(r"^\{[A-Za-z0-9+/=_:-]+\}$")


def _check_secret_values(path):
    if path.suffix.lower() == ".xml":
        try:
            root = ET.fromstring(path.read_bytes())
        except ET.ParseError as exc:
            raise AuthorizationError(f"cannot inspect malformed XML for secrets: {path.name}") from exc
        for node in root.iter():
            name = node.tag.rsplit("}", 1)[-1].lower()
            if name in _SECRET_XML_NAMES:
                value = (node.text or "").strip()
                if value and not _ENCRYPTED_SECRET.fullmatch(value):
                    raise AuthorizationError(f"plaintext secret-like XML value in {path.name}")
    elif path.suffix.lower() == ".json":
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise AuthorizationError(f"cannot inspect malformed JSON for secrets: {path.name}") from exc

        def inspect(current):
            if isinstance(current, dict):
                for key, child in current.items():
                    normalized = re.sub(r"[^a-z]", "", str(key).lower())
                    if normalized in _SECRET_XML_NAMES:
                        text = "" if child is None else str(child).strip()
                        if text and not _ENCRYPTED_SECRET.fullmatch(text):
                            raise AuthorizationError(f"plaintext secret-like JSON value in {path.name}")
                    inspect(child)
            elif isinstance(current, list):
                for child in current:
                    inspect(child)

        inspect(value)


def _payload_entries(root, out):
    entries = []
    for path in sorted(root.rglob("*"), key=lambda value: value.as_posix()):
        if path.is_symlink():
            raise AuthorizationError("control evidence must not contain symlinks")
        if path.is_dir():
            continue
        if not path.is_file():
            raise AuthorizationError("control evidence contains a non-regular file")
        resolved = path.resolve()
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise AuthorizationError("control evidence path escapes its root") from exc
        if resolved == out:
            continue
        _check_secret_values(path)
        entries.append({
            "path": path.relative_to(root).as_posix(),
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
        })
    return entries


def _utc_timestamp(value):
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def seal_control_evidence(root, out, owner, min_retention_days, now=None, after_index_write=None):
    supplied_root = pathlib.Path(root)
    if supplied_root.is_symlink():
        raise AuthorizationError("control evidence root must not be a symlink")
    root = supplied_root.resolve()
    out = pathlib.Path(out).resolve()
    if not root.is_dir():
        raise AuthorizationError("control evidence root must be a directory")
    try:
        out.relative_to(root)
    except ValueError as exc:
        raise AuthorizationError("evidence index must be inside its root") from exc
    if out.exists() or out.parent != root:
        raise AuthorizationError("evidence index must be a new top-level file")
    if not isinstance(owner, str) or not owner.strip():
        raise AuthorizationError("evidence owner is required")
    if not isinstance(min_retention_days, int) or min_retention_days < 1:
        raise AuthorizationError("minimum retention days must be positive")
    observed_at = now or datetime.now(timezone.utc)
    if observed_at.tzinfo is None:
        raise AuthorizationError("evidence timestamp must include a timezone")
    entries = _payload_entries(root, out)
    index = {
        "schemaVersion": 1,
        "owner": owner.strip(),
        "createdAtUtc": _utc_timestamp(observed_at),
        "minRetentionDays": min_retention_days,
        "retainUntilUtc": _utc_timestamp(observed_at + timedelta(days=min_retention_days)),
        "payloadEntries": entries,
        "payloadDigest": sha256_text(canonical_json(entries)),
    }
    try:
        with out.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(index, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        if after_index_write:
            after_index_write()
        if _payload_entries(root, out) != entries:
            raise AuthorizationError("control evidence changed while it was being indexed")
    except Exception:
        if out.exists():
            out.unlink()
        raise
    for path in root.rglob("*"):
        if path.is_dir():
            path.chmod(0o700)
        else:
            path.chmod(0o400)
    root.chmod(0o700)
    return index


def tool_identity(tool_root, expected_sha):
    root = pathlib.Path(tool_root).resolve()
    entrypoint = (root / "tools/jenkins-control/job_control.py").resolve()
    if entrypoint != pathlib.Path(__file__).resolve():
        raise AuthorizationError("entrypoint is not loaded from explicit tool root")
    actual_sha = _run_git(str(root), "rev-parse", "HEAD").strip().lower()
    if actual_sha != expected_sha or not SHA_RE.fullmatch(expected_sha):
        raise AuthorizationError("tool checkout SHA mismatch")
    if _run_git(str(root), "status", "--porcelain", "--untracked-files=all").strip():
        raise AuthorizationError("tool checkout must be clean")
    remote = _run_git(str(root), "config", "--get", "remote.origin.url")
    if infer_repo(remote) != ALLOWED_REPOS["products/alpha/alpha_ci"]:
        raise AuthorizationError("control tool must come from the ALPHA CI repository")
    return sha256_file(entrypoint)


def _write_json(path, value):
    text = json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if path:
        pathlib.Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _read_text(path):
    return pathlib.Path(path).read_text(encoding="utf-8")


_PLAN_ACTIONS = ("unchanged", "update", "adopt_required")


def _sha256(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise AuthorizationError(f"{label} must be a SHA-256 digest")
    return value


def _catalog_scm_url(repo):
    if not isinstance(repo, str) or not repo:
        raise AuthorizationError("catalog SCM repository is required")
    if repo.startswith("https://"):
        return repo
    if re.fullmatch(r"products/(?:alpha|beta)/(?:alpha|beta)_ci", repo):
        return "https://gitlab.example.com/" + repo + ".git"
    raise AuthorizationError("catalog SCM repository is unsupported")


def _plan_path(prefix, physical_path):
    return prefix + "/" + sha256_text(physical_path) + ".xml"


def _plan_identity(catalog):
    if not isinstance(catalog, dict) or catalog.get("schemaVersion") != 2:
        raise AuthorizationError("catalog must use schemaVersion 2")
    line = catalog.get("line")
    root = catalog.get("rootFolder")
    if line not in ("ALPHA", "BETA") or root != line:
        raise AuthorizationError("catalog line and rootFolder must agree")
    source = catalog.get("source") if isinstance(catalog.get("source"), dict) else {}
    library = catalog.get("localLibrary") if isinstance(catalog.get("localLibrary"), dict) else source
    tool = catalog.get("tool") if isinstance(catalog.get("tool"), dict) else {}
    for value, label in ((source.get("resolvedSha"), "source resolved SHA"),
                         (library.get("resolvedSha"), "library resolved SHA"),
                         (tool.get("resolvedSha"), "tool resolved SHA"),
                         (tool.get("entrypointSha256"), "tool entrypoint SHA")):
        if label.endswith("resolved SHA"):
            if not isinstance(value, str) or not SHA_RE.fullmatch(value):
                raise AuthorizationError(label + " must be a 40-hex SHA")
        else:
            _sha256(value, label)
    if tool.get("repo") != "products/alpha/alpha_ci":
        raise AuthorizationError("catalog plan requires the ALPHA control tool")
    return line, root, source, library, tool


def _validate_plan_path(path, label):
    if not isinstance(path, str) or not path or path.startswith("/") or "\\" in path:
        raise AuthorizationError(label + " must be a relative evidence path")
    parts = path.split("/")
    if any(not part or part in (".", "..") for part in parts):
        raise AuthorizationError(label + " escapes the evidence bundle")
    return path


def _catalog_jobs(catalog, line):
    jobs = catalog.get("jobs")
    if not isinstance(jobs, list):
        raise AuthorizationError("catalog jobs must be a list")
    canonical, aliases, legacy = {}, set(), []
    for job in jobs:
        if not isinstance(job, dict):
            raise AuthorizationError("catalog job must be an object")
        path = validate_physical_path(job.get("physicalPath"))
        if path.split("/", 1)[0] != line:
            raise AuthorizationError("catalog job physicalPath crosses line")
        lifecycle = job.get("lifecycle")
        if lifecycle not in ("canonical", "legacy"):
            raise AuthorizationError("catalog lifecycle is unsupported")
        if path in canonical or path in aliases:
            raise AuthorizationError("catalog contains a duplicate physicalPath")
        raw_aliases = job.get("physicalAliases", [])
        if not isinstance(raw_aliases, list):
            raise AuthorizationError("catalog physicalAliases must be a list")
        normalized_aliases = []
        for alias in raw_aliases:
            alias = validate_physical_path(alias)
            if alias.split("/", 1)[0] != line or alias == path or alias in canonical or alias in aliases:
                raise AuthorizationError("catalog contains an ambiguous alias")
            aliases.add(alias)
            normalized_aliases.append(alias)
        job = dict(job, physicalPath=path, physicalAliases=sorted(normalized_aliases))
        if lifecycle == "legacy":
            legacy.append(path)
        else:
            canonical[path] = job
    return canonical, aliases, sorted(legacy)


def _snapshot_items(snapshot, line, root):
    if not isinstance(snapshot, dict) or snapshot.get("line") != line or snapshot.get("root") != root:
        raise AuthorizationError("live snapshot line/root differs from catalog")
    if snapshot.get("complete") is not True:
        raise AuthorizationError("live snapshot is incomplete")
    _sha256(snapshot.get("inventoryDigest"), "inventory digest")
    items = snapshot.get("items")
    if not isinstance(items, list):
        raise AuthorizationError("live snapshot items must be a list")
    result = {}
    for item in items:
        if not isinstance(item, dict):
            raise AuthorizationError("live snapshot item must be an object")
        path = validate_physical_path(item.get("physicalPath"))
        if path.split("/", 1)[0] != line or item.get("line") != line or path in result:
            raise AuthorizationError("live snapshot has an ambiguous identity")
        xml = item.get("xml")
        if not isinstance(xml, str) or sha256_text(xml) != _sha256(item.get("xmlSha256"), "live XML digest"):
            raise AuthorizationError("live snapshot XML differs from its digest")
        result[path] = item
    return result


def _live_pipeline_root(item):
    if item is None or item.get("itemKind") != "pipeline":
        return None
    try:
        return ET.fromstring(item["xml"])
    except ET.ParseError as exc:
        raise AuthorizationError("cannot inspect invalid Jenkins XML schedule") from exc


def _live_item_disabled(item):
    root = _live_pipeline_root(item)
    if root is None:
        return True
    disabled = item.get("disabled")
    if disabled is None:
        disabled = (root.findtext("./disabled") or "").strip().lower() == "true"
    return bool(disabled)


def _live_timer_specs(item):
    root = _live_pipeline_root(item)
    if root is None or _live_item_disabled(item):
        return []
    triggers = root.findall(
        "./properties/org.jenkinsci.plugins.workflow.job.properties."
        "PipelineTriggersJobProperty/triggers/hudson.triggers.TimerTrigger"
    ) + root.findall("./triggers/hudson.triggers.TimerTrigger")
    specs = []
    for trigger in triggers:
        nodes = trigger.findall("./spec")
        specs.append((nodes[0].text or "").strip() if len(nodes) == 1 else "")
    return specs


def _schedule_report_from_rows(rows, live):
    report_rows = []
    expected_paths = set()
    for row in rows:
        expected_paths.add(row["physicalPath"])
        expected = list(row["expectedTimerSpecs"])
        item = live.get(row["physicalPath"])
        actual = _live_timer_specs(item)
        status = "parity" if actual == expected else "drift"
        report_rows.append({
            "physicalPath": row["physicalPath"], "policy": row["policy"],
            "expectedTimerSpecs": expected, "liveTimerSpecs": actual, "status": status,
        })
    report_rows.sort(key=lambda row: row["physicalPath"])
    return {
        "status": "parity" if all(row["status"] == "parity" for row in report_rows) else "drift",
        "rows": report_rows,
    }


def _schedule_ref(value):
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    for prefix in ("refs/heads/", "origin/", "*/"):
        if normalized.startswith(prefix):
            normalized = normalized[len(prefix):]
    return normalized or None


def _same_schedule_behavior(item, owner):
    if item.get("itemKind") != "pipeline":
        return False
    try:
        root = ET.fromstring(item["xml"])
    except ET.ParseError as exc:
        raise AuthorizationError("cannot inspect invalid Jenkins XML schedule identity") from exc
    script = root.findtext("./definition/scriptPath")
    repo = root.findtext("./definition/scm/userRemoteConfigs/*/url")
    ref = root.findtext("./definition/scm/branches/*/name")
    scm = owner.get("scm") if isinstance(owner.get("scm"), dict) else {}
    return (
        script == owner.get("scriptPath")
        and repo == _catalog_scm_url(scm.get("repo"))
        and _schedule_ref(ref) == _schedule_ref(scm.get("requestedRef"))
    )


def _schedule_report(catalog, live):
    expected, behavior_owners = [], []
    for job in catalog.get("jobs", []):
        monitoring = job.get("monitoring") if isinstance(job, dict) else None
        if not isinstance(monitoring, dict):
            continue
        policy = monitoring.get("policy")
        if policy == "manual":
            specs = []
        elif monitoring.get("scheduleSource") == "jenkinsfile":
            spec = monitoring.get("sourceTimerSpec")
            if not isinstance(spec, str) or not spec:
                raise AuthorizationError("normalized schedule owner lacks source timer spec")
            specs = [spec]
        else:
            continue
        expected.append({
            "physicalPath": validate_physical_path(job.get("physicalPath")),
            "policy": policy, "expectedTimerSpecs": specs,
        })
        if specs:
            behavior_owners.append(job)
            for alias in job.get("physicalAliases", []):
                expected.append({
                    "physicalPath": validate_physical_path(alias),
                    "policy": "manual", "expectedTimerSpecs": [],
                })
    expected_paths = {row["physicalPath"] for row in expected}
    for path, item in sorted(live.items()):
        if path in expected_paths or _live_item_disabled(item):
            continue
        if any(_same_schedule_behavior(item, owner) for owner in behavior_owners):
            expected.append({
                "physicalPath": path, "policy": "manual", "expectedTimerSpecs": [],
            })
    expected.sort(key=lambda row: row["physicalPath"])
    return _schedule_report_from_rows(expected, live)


def _validate_schedule_report(report, live):
    if not isinstance(report, dict) or set(report) != {"status", "rows"}:
        raise AuthorizationError("plan schedule report is invalid")
    rows = report.get("rows")
    if not isinstance(rows, list) or rows != sorted(rows, key=lambda row: row.get("physicalPath", "") if isinstance(row, dict) else ""):
        raise AuthorizationError("plan schedule report rows are invalid")
    expected_rows, seen = [], set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {
                "physicalPath", "policy", "expectedTimerSpecs", "liveTimerSpecs", "status"}:
            raise AuthorizationError("plan schedule report row is invalid")
        path = validate_physical_path(row["physicalPath"])
        policy = row.get("policy")
        expected, actual = row.get("expectedTimerSpecs"), row.get("liveTimerSpecs")
        if (path in seen or policy not in ("manual", "continuous", "business-hours", "daily", "weekly")
                or not isinstance(expected, list) or not isinstance(actual, list)
                or any(not isinstance(spec, str) for spec in expected + actual)
                or (policy == "manual" and expected)
                or (policy != "manual" and len(expected) != 1)):
            raise AuthorizationError("plan schedule report row contract is invalid")
        seen.add(path)
        baseline_status = "parity" if actual == expected else "drift"
        if row["status"] != baseline_status:
            raise AuthorizationError("plan schedule report status is inconsistent")
        expected_rows.append({
            "physicalPath": path, "policy": policy,
            "expectedTimerSpecs": list(expected),
        })
    baseline_status = "parity" if all(row["status"] == "parity" for row in rows) else "drift"
    if report["status"] != baseline_status:
        raise AuthorizationError("plan schedule report status is inconsistent")
    return _schedule_report_from_rows(expected_rows, live)


def _positive_iso_duration(value):
    if not isinstance(value, str):
        return False
    match = re.fullmatch(
        r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)(?:\.(\d{1,9}))?S)?)?",
        value,
    )
    if not match or not any(part is not None for part in match.groups()):
        return False
    days, hours, minutes, seconds, fraction = match.groups()
    if "T" in value and not any(part is not None for part in (hours, minutes, seconds, fraction)):
        return False
    return any(int(part or 0) > 0 for part in (days, hours, minutes, seconds, fraction))


def _slashy_literal_start(source, index, delimiters=()):
    previous = index - 1
    while previous >= 0 and source[previous].isspace():
        previous -= 1
    expression_prefix = previous < 0 or source[previous] in "=([{,:;~!?+-*%&|^<>/"
    if previous > 0 and source[previous] in "+-" and source[previous - 1] == source[previous]:
        expression_prefix = False
    line_start = source.rfind("\n", 0, index) + 1
    if not source[line_start:index].strip():
        return expression_prefix or not delimiters or delimiters[-1] not in ("(", "[")
    if expression_prefix:
        return True
    if source[previous].isalnum() or source[previous] in "_$":
        start = previous
        while start >= 0 and (source[start].isalnum() or source[start] in "_$"):
            start -= 1
        return source[start + 1:previous + 1] in {
            "assert", "case", "do", "else", "in", "instanceof",
            "new", "return", "throw", "yield",
        }
    return False


def _skip_quoted_literal(source, index):
    quote = source[index]
    delimiter = quote * 3 if source.startswith(quote * 3, index) else quote
    cursor, size = index + len(delimiter), len(source)
    while cursor < size:
        if quote == '"' and source.startswith("${", cursor):
            cursor = _skip_braced_interpolation(source, cursor)
        elif source[cursor] == "\\":
            cursor += 2
        elif source.startswith(delimiter, cursor):
            return cursor + len(delimiter)
        else:
            cursor += 1
    return size


def _skip_slashy_literal(source, index):
    cursor, size = index + 1, len(source)
    while cursor < size:
        if source.startswith("${", cursor):
            cursor = _skip_braced_interpolation(source, cursor)
        elif source[cursor] == "\\":
            cursor += 2
        elif source[cursor] == "/":
            return cursor + 1
        else:
            cursor += 1
    return None


def _skip_dollar_slashy_literal(source, index):
    cursor, size = index + 2, len(source)
    while cursor < size:
        if source.startswith("${", cursor):
            cursor = _skip_braced_interpolation(source, cursor)
        elif source[cursor] == "$" and cursor + 1 < size and source[cursor + 1] in "$/":
            cursor += 2
        elif source.startswith("/$", cursor):
            return cursor + 2
        else:
            cursor += 1
    return size


def _skip_braced_interpolation(source, index):
    cursor, size, depth = index + 2, len(source), 1
    while cursor < size and depth:
        if source.startswith("$/", cursor):
            cursor = _skip_dollar_slashy_literal(source, cursor)
        elif source.startswith("//", cursor):
            end = source.find("\n", cursor + 2)
            cursor = size if end < 0 else end + 1
        elif source.startswith("/*", cursor):
            end = source.find("*/", cursor + 2)
            cursor = size if end < 0 else end + 2
        elif source[cursor] in ("'", '"'):
            cursor = _skip_quoted_literal(source, cursor)
        elif source[cursor] == "/" and _slashy_literal_start(source, cursor):
            end = _skip_slashy_literal(source, cursor)
            cursor = end if end is not None else cursor + 1
        elif source[cursor] == "{":
            depth += 1
            cursor += 1
        elif source[cursor] == "}":
            depth -= 1
            cursor += 1
        else:
            cursor += 1
    return cursor


def _skip_space_and_comments(source, index):
    cursor, size = index, len(source)
    while cursor < size:
        while cursor < size and source[cursor].isspace():
            cursor += 1
        if source.startswith("//", cursor):
            end = source.find("\n", cursor + 2)
            cursor = size if end < 0 else end + 1
        elif source.startswith("/*", cursor):
            end = source.find("*/", cursor + 2)
            cursor = size if end < 0 else end + 2
        else:
            break
    return cursor


def _source_cron_calls(source):
    calls = []
    delimiters = []
    index, size = 0, len(source)
    while index < size:
        if source.startswith("$/", index):
            index = _skip_dollar_slashy_literal(source, index)
            continue
        if source.startswith("//", index):
            end = source.find("\n", index + 2)
            index = size if end < 0 else end + 1
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            index = size if end < 0 else end + 2
            continue
        if source[index] == "/":
            if _slashy_literal_start(source, index, delimiters):
                end = _skip_slashy_literal(source, index)
                if end is not None:
                    index = end
                    continue
        if source[index] in ("'", '"'):
            index = _skip_quoted_literal(source, index)
            continue
        if source[index].isalpha() or source[index] in "_$":
            end = index + 1
            while end < size and (source[end].isalnum() or source[end] in "_$"):
                end += 1
            token = source[index:end]
            cursor = _skip_space_and_comments(source, end)
            if token != "cron" or cursor >= size or source[cursor] != "(":
                index = end
                continue
            cursor = _skip_space_and_comments(source, cursor + 1)
            literal = None
            if cursor < size and source[cursor] in ("'", '"'):
                quote, cursor = source[cursor], cursor + 1
                value = []
                while cursor < size and source[cursor] != quote:
                    if source[cursor] == "\\" and cursor + 1 < size:
                        cursor += 1
                    value.append(source[cursor])
                    cursor += 1
                if cursor < size:
                    cursor = _skip_space_and_comments(source, cursor + 1)
                    candidate = "".join(value).strip()
                    if cursor < size and source[cursor] == ")" and candidate and not (quote == '"' and "$" in candidate):
                        literal = candidate
            calls.append(literal)
            index = max(end, cursor)
            continue
        if source[index] in "([{":
            delimiters.append(source[index])
        elif source[index] in ")]}" and delimiters:
            expected = {")": "(", "]": "[", "}": "{"}[source[index]]
            if delimiters[-1] == expected:
                delimiters.pop()
        index += 1
    return calls


def _canonical_subtree_bytes(node):
    canonicalize = getattr(ET, "canonicalize", None)
    if callable(canonicalize):
        return canonicalize(ET.tostring(node, encoding="unicode")).encode("utf-8")
    for element in node.iter():
        element.attrib = OrderedDict(sorted(element.attrib.items()))
    return ET.tostring(node, encoding="utf-8", short_empty_elements=True)


def _canonical_subtree_digest(nodes):
    canonical = []
    for node in nodes:
        clone = ET.fromstring(ET.tostring(node, encoding="unicode"))
        for element in clone.iter():
            if len(element) and element.text is not None and not element.text.strip():
                element.text = None
            if element.tail is not None and not element.tail.strip():
                element.tail = None
        canonical.append(_canonical_subtree_bytes(clone).decode("utf-8"))
    return sha256_text(canonical_json(canonical))


def _protected_xml_digests(xml_text):
    root = ET.fromstring(xml_text)
    definition = root.find("./definition")
    retained_scm = []
    if definition is not None:
        clone = ET.fromstring(ET.tostring(definition, encoding="unicode"))
        if clone.get("class") == "org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition":
            for path in ("./scriptPath", "./scm/userRemoteConfigs/*/url", "./scm/branches/*/name"):
                for node in clone.findall(path):
                    node.text = "__CATALOG_OWNED__"
        retained_scm = [clone]
    return {
        "parameters": _canonical_subtree_digest(root.findall(".//hudson.model.ParametersDefinitionProperty")),
        "triggers": _canonical_subtree_digest(root.findall("./triggers")),
        "declarativeOptions": _canonical_subtree_digest(root.findall(".//org.jenkinsci.plugins.pipeline.modeldefinition.properties.OptionsJobProperty")),
        "logRotation": _canonical_subtree_digest(root.findall("./logRotator")),
        "permissions": _canonical_subtree_digest(root.findall(".//hudson.security.AuthorizationMatrixProperty")),
        "retainedScm": _canonical_subtree_digest(retained_scm),
    }


def _catalog_unowned_xml_digest(xml_text):
    try:
        root = ET.fromstring(xml_text)
        owned = (
            ("./definition/scm/userRemoteConfigs/*/url", "scmRepository"),
            ("./definition/scm/branches/*/name", "scmRef"),
            ("./definition/scriptPath", "scriptPath"),
        )
        for xpath, name in owned:
            nodes = root.findall(xpath)
            if len(nodes) != 1:
                raise AuthorizationError(f"catalog-owned {name} is ambiguous")
            nodes[0].text = "__CATALOG_OWNED__"
        for xpath, name in (("./disabled", "disabled"), ("./description", "catalogIdentity")):
            nodes = root.findall(xpath)
            if len(nodes) > 1:
                raise AuthorizationError(f"catalog-owned {name} is ambiguous")
            node = nodes[0] if nodes else ET.SubElement(root, xpath[2:])
            node.text = "__CATALOG_OWNED__"
        return sha256_text(canonical_xml(ET.tostring(root, encoding="unicode")))
    except ET.ParseError as exc:
        raise AuthorizationError("cannot inspect invalid Jenkins XML") from exc


def _render_catalog_candidate(current_xml, job):
    try:
        root = ET.fromstring(current_xml)
    except ET.ParseError as exc:
        raise AuthorizationError("cannot render candidate from invalid Jenkins XML") from exc
    if root.tag != "flow-definition":
        raise AuthorizationError("catalog job is not a pipeline")
    definition = root.find("./definition")
    if definition is None:
        raise AuthorizationError("catalog job has no mutable pipeline SCM definition")
    if definition.get("class") == "org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition":
        remotes = definition.findall("./scm/userRemoteConfigs/*/url")
        branches = definition.findall("./scm/branches/*/name")
        scripts = definition.findall("./scriptPath")
        if len(remotes) != 1 or len(branches) != 1 or len(scripts) != 1:
            raise AuthorizationError("catalog job SCM definition is ambiguous")
        remotes[0].text = _catalog_scm_url(job.get("scm", {}).get("repo"))
        branches[0].text = job.get("scm", {}).get("requestedRef")
        scripts[0].text = job.get("scriptPath")
    else:
        position = list(root).index(definition)
        root.remove(definition)
        definition = ET.Element("definition", {"class": "org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition"})
        scm = ET.SubElement(definition, "scm", {"class": "hudson.plugins.git.GitSCM"})
        remotes = ET.SubElement(scm, "userRemoteConfigs")
        remote = ET.SubElement(remotes, "hudson.plugins.git.UserRemoteConfig")
        ET.SubElement(remote, "url").text = _catalog_scm_url(job.get("scm", {}).get("repo"))
        branches = ET.SubElement(scm, "branches")
        branch = ET.SubElement(branches, "hudson.plugins.git.BranchSpec")
        ET.SubElement(branch, "name").text = job.get("scm", {}).get("requestedRef")
        ET.SubElement(definition, "scriptPath").text = job.get("scriptPath")
        ET.SubElement(definition, "lightweight").text = "false"
        root.insert(position, definition)
    disabled = root.find("./disabled")
    if disabled is None:
        disabled = ET.SubElement(root, "disabled")
    disabled.text = "false" if job.get("enabled") else "true"
    description = root.find("./description")
    if description is None:
        description = ET.SubElement(root, "description")
    description.text = "Catalog v2: " + job["physicalPath"]
    candidate = ET.tostring(root, encoding="unicode", short_empty_elements=True)
    if _catalog_unowned_xml_digest(current_xml) != _catalog_unowned_xml_digest(candidate):
        raise AuthorizationError("candidate changes XML outside catalog-owned fields")
    return candidate


def _changed_catalog_fields(current_xml, candidate_xml):
    before, after = ET.fromstring(current_xml), ET.fromstring(candidate_xml)
    fields = []
    comparisons = (
        ("scmRepository", ".//definition/scm/userRemoteConfigs/*/url"),
        ("scmRef", ".//definition/scm/branches/*/name"),
        ("scriptPath", "./definition/scriptPath"),
        ("disabled", "./disabled"),
        ("catalogIdentity", "./description"),
    )
    for name, xpath in comparisons:
        values = lambda root: [
            ("true" if (node.text or "").strip().lower() == "true" else "false")
            if name == "disabled" else (node.text or "")
            for node in root.findall(xpath)
        ]
        if values(before) != values(after):
            fields.append(name)
    return sorted(fields)


def _is_scm_pipeline_definition(xml_text):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise AuthorizationError("cannot inspect invalid Jenkins XML") from exc
    definition = root.find("./definition")
    return definition is not None and definition.get("class") == (
        "org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition"
    )


def resolve_source_timer_specs(catalog, source_sha, source_reader):
    """Read one static cron literal from each exact Jenkinsfile schedule owner."""
    if not SHA_RE.fullmatch(source_sha or "") or not callable(source_reader):
        raise AuthorizationError("schedule source identity is invalid")
    line = catalog.get("line") if isinstance(catalog, dict) else None
    jobs = catalog.get("jobs") if isinstance(catalog, dict) else None
    if line not in ("ALPHA", "BETA") or not isinstance(jobs, list):
        raise AuthorizationError("schedule source catalog is invalid")
    resolved, roles = {}, set()
    for job in jobs:
        monitoring = job.get("monitoring") if isinstance(job, dict) else None
        if not isinstance(monitoring, dict) or monitoring.get("scheduleSource") != "jenkinsfile":
            continue
        path, script_path = job.get("path"), job.get("scriptPath")
        role = monitoring.get("scheduleRole")
        if (not isinstance(path, str) or not path or path.startswith(("/", "ALPHA/", "BETA/"))
                or ".." in path.split("/") or "\\" in path
                or not isinstance(script_path, str) or not script_path
                or script_path.startswith("/") or ".." in script_path.split("/") or "\\" in script_path
                or not isinstance(role, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", role)):
            raise AuthorizationError("Jenkinsfile schedule owner path is invalid")
        if role in roles:
            raise AuthorizationError("duplicate Jenkinsfile schedule role")
        roles.add(role)
        source = source_reader(source_sha, script_path)
        if not isinstance(source, str):
            raise AuthorizationError("Jenkinsfile schedule owner source is unavailable")
        calls = _source_cron_calls(source)
        literals = [value for value in calls if value]
        if len(calls) != 1 or len(literals) != 1:
            raise AuthorizationError("Jenkinsfile schedule owner must contain one static cron")
        physical = validate_physical_path(line + "/" + path)
        if physical in resolved:
            raise AuthorizationError("duplicate Jenkinsfile schedule owner")
        resolved[physical] = literals[0]
    return resolved


def normalize_catalog_for_plan(catalog, source_sha, library_sha, tool_sha, entrypoint_sha,
                               source_timer_specs=None):
    """Normalize a Catalog v2 document for the pure planner; no I/O occurs here."""
    if not isinstance(catalog, dict) or catalog.get("schemaVersion") != 2:
        raise AuthorizationError("catalog must use schemaVersion 2")
    line, root = catalog.get("line"), catalog.get("rootFolder")
    if line not in ("ALPHA", "BETA") or root != line:
        raise AuthorizationError("catalog line and rootFolder must agree")
    source = catalog.get("source") if isinstance(catalog.get("source"), dict) else {}
    if source.get("repo") not in ("products/alpha/alpha_ci", "products/beta/beta_ci") or not isinstance(source.get("requestedRef"), str):
        raise AuthorizationError("catalog source is invalid")
    if not SHA_RE.fullmatch(source_sha or "") or not SHA_RE.fullmatch(library_sha or ""):
        raise AuthorizationError("catalog refs must resolve to 40-hex SHAs")
    raw_jobs = catalog.get("jobs")
    if not isinstance(raw_jobs, list):
        raise AuthorizationError("catalog jobs must be a list")
    jobs, identities = [], set()
    source_timer_specs = {} if source_timer_specs is None else source_timer_specs
    if not isinstance(source_timer_specs, dict):
        raise AuthorizationError("source timer specs must be a map")
    schedule_owners, schedule_roles = set(), set()
    for raw in raw_jobs:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not raw["id"]:
            raise AuthorizationError("catalog job id is invalid")
        path = raw.get("path")
        if (not isinstance(path, str) or not path or path in ("ALPHA", "BETA") or path.startswith(("/", "http://", "https://"))
                or path.endswith("/") or "\\" in path or path.startswith(("ALPHA/", "BETA/"))):
            raise AuthorizationError("catalog path is not a relative logical path")
        physical = validate_physical_path(line + "/" + path)
        if physical in identities:
            raise AuthorizationError("catalog contains a duplicate physicalPath")
        identities.add(physical)
        scm = raw.get("scm") if isinstance(raw.get("scm"), dict) else {}
        if (not isinstance(raw.get("scriptPath"), str) or not raw["scriptPath"]
                or not isinstance(raw.get("enabled"), bool) or raw.get("lifecycle") not in ("canonical", "legacy")
                or not isinstance(scm.get("repo"), str) or not isinstance(scm.get("requestedRef"), str)):
            raise AuthorizationError("catalog job contract is invalid")
        aliases = []
        if not isinstance(raw.get("aliases"), list):
            raise AuthorizationError("catalog aliases must be a list")
        for alias in raw["aliases"]:
            if (not isinstance(alias, str) or not alias or alias in ("ALPHA", "BETA") or alias.startswith(("/", "http://", "https://"))
                    or alias.endswith("/") or "\\" in alias or alias.startswith(("ALPHA/", "BETA/"))):
                raise AuthorizationError("catalog alias is not a relative logical path")
            full_alias = validate_physical_path(line + "/" + alias)
            if full_alias in identities:
                raise AuthorizationError("catalog contains an ambiguous alias")
            identities.add(full_alias)
            aliases.append(full_alias)
        monitoring = raw.get("monitoring")
        normalized_monitoring = None
        if monitoring is not None:
            if not isinstance(monitoring, dict) or not set(monitoring).issubset({
                    "owner", "policy", "expectedCadence", "grace", "scheduleSource", "scheduleRole"}):
                raise AuthorizationError("catalog monitoring contract is invalid")
            owner, policy = monitoring.get("owner"), monitoring.get("policy")
            if (not isinstance(owner, str) or not owner.strip()
                    or policy not in ("manual", "continuous", "business-hours", "daily", "weekly")):
                raise AuthorizationError("catalog monitoring contract is invalid")
            cadence, grace = monitoring.get("expectedCadence"), monitoring.get("grace")
            if policy != "manual" and (not isinstance(cadence, str) or not cadence.strip()):
                raise AuthorizationError("scheduled monitoring requires expectedCadence")
            if cadence is not None and not _positive_iso_duration(cadence):
                raise AuthorizationError("monitoring expectedCadence is invalid")
            if grace is not None and not _positive_iso_duration(grace):
                raise AuthorizationError("monitoring grace is invalid")
            schedule_source = monitoring.get("scheduleSource")
            schedule_role = monitoring.get("scheduleRole")
            if schedule_source is not None and (schedule_source != "jenkinsfile" or policy == "manual"):
                raise AuthorizationError("catalog scheduleSource is invalid")
            if schedule_source is not None and (not isinstance(schedule_role, str)
                    or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", schedule_role)
                    or schedule_role in schedule_roles):
                raise AuthorizationError("catalog scheduleRole is invalid or duplicated")
            if schedule_source is None and schedule_role is not None:
                raise AuthorizationError("catalog scheduleRole requires scheduleSource")
            normalized_monitoring = {"owner": owner, "policy": policy}
            if cadence is not None:
                normalized_monitoring["expectedCadence"] = cadence
            if grace is not None:
                normalized_monitoring["grace"] = grace
            if schedule_source is not None:
                timer_spec = source_timer_specs.get(physical)
                if not isinstance(timer_spec, str) or not timer_spec.strip():
                    raise AuthorizationError("Jenkinsfile schedule owner lacks a source timer spec")
                normalized_monitoring.update({
                    "scheduleSource": schedule_source,
                    "scheduleRole": schedule_role,
                    "sourceTimerSpec": timer_spec,
                })
                schedule_owners.add(physical)
                schedule_roles.add(schedule_role)
        normalized_job = {
            "id": raw["id"], "physicalPath": physical, "physicalAliases": sorted(aliases),
            "scriptPath": raw["scriptPath"], "scm": {"repo": scm["repo"], "requestedRef": scm["requestedRef"]},
            "enabled": raw["enabled"], "lifecycle": raw["lifecycle"],
        }
        if normalized_monitoring is not None:
            normalized_job["monitoring"] = normalized_monitoring
        jobs.append(normalized_job)
    if set(source_timer_specs) != schedule_owners:
        raise AuthorizationError("source timer specs differ from catalog owners")
    return {
        "schemaVersion": 2, "line": line, "rootFolder": root,
        "source": {"repo": source["repo"], "requestedRef": source["requestedRef"], "resolvedSha": source_sha},
        "localLibrary": {"requestedRef": source["requestedRef"], "resolvedSha": library_sha},
        "tool": {"repo": "products/alpha/alpha_ci", "resolvedSha": tool_sha, "entrypointSha256": entrypoint_sha},
        "jobs": sorted(jobs, key=lambda row: row["physicalPath"]),
    }


def plan_job_xml(normalized_catalog, normalized_live_snapshot):
    """Return a deterministic, read-only PlanManifestV1 from injected inputs."""
    line, root, source, library, tool = _plan_identity(normalized_catalog)
    catalog_jobs, aliases, legacy = _catalog_jobs(normalized_catalog, line)
    live = _snapshot_items(normalized_live_snapshot, line, root)
    rows = []
    for path, job in sorted(catalog_jobs.items()):
        item = live.get(path)
        if item is None:
            rows.append({"physicalPath": path, "action": "adopt_required", "changedFields": [], "adoptionBaseline": "missing"})
            continue
        if item.get("itemKind") != "pipeline":
            raise AuthorizationError("catalog job has a non-pipeline live item")
        current = item["xml"]
        if not _is_scm_pipeline_definition(current):
            current_digest = sha256_text(current)
            rows.append({
                "physicalPath": path, "action": "adopt_required", "changedFields": [],
                "adoptionBaseline": "non_scm", "currentXmlSha256": current_digest,
                "savedPreXmlPath": _plan_path("originals", path), "savedPreXmlSha256": current_digest,
            })
            continue
        candidate = _render_catalog_candidate(current, job)
        changed = _changed_catalog_fields(current, candidate)
        if not changed:
            candidate = current
        current_digest, candidate_digest = sha256_text(current), sha256_text(candidate)
        rows.append({
            "physicalPath": path,
            "currentXmlSha256": current_digest,
            "savedPreXmlPath": _plan_path("originals", path),
            "savedPreXmlSha256": current_digest,
            "candidateXmlPath": _plan_path("candidates", path),
            "candidateXmlSha256": candidate_digest,
            "action": "update" if changed else "unchanged",
            "changedFields": changed,
        })
    findings = {"unmanaged": [], "aliases": [], "legacy": legacy, "folders": []}
    for path, item in sorted(live.items()):
        if path in catalog_jobs or path in legacy:
            continue
        if path in aliases:
            findings["aliases"].append(path)
        elif item.get("itemKind") == "folder":
            findings["folders"].append(path)
        else:
            findings["unmanaged"].append(path)
    plan = {
        "schemaVersion": 1,
        "catalogSha256": sha256_text(canonical_json(normalized_catalog)),
        "line": line,
        "rootFolder": root,
        "source": {"requestedRef": source.get("requestedRef"), "resolvedSha": source.get("resolvedSha")},
        "localLibrary": {"requestedRef": library.get("requestedRef"), "resolvedSha": library.get("resolvedSha")},
        "tool": {"repo": tool.get("repo"), "resolvedSha": tool.get("resolvedSha"), "entrypointSha256": tool.get("entrypointSha256")},
        "inventoryDigest": normalized_live_snapshot.get("inventoryDigest"),
        "sourceResolution": normalized_catalog.get("sourceResolution", "requested-ref"),
        "jobs": rows,
        "scheduleReport": _schedule_report(normalized_catalog, live),
        "findings": findings,
    }
    plan["planId"] = plan_id(plan)
    return plan


def verify_job_plan(plan, normalized_live_snapshot):
    if not isinstance(plan, dict) or plan.get("schemaVersion") != 1 or plan.get("planId") != plan_id(plan):
        raise AuthorizationError("plan digest mismatch")
    line, root = plan.get("line"), plan.get("rootFolder")
    if line not in ("ALPHA", "BETA") or root != line:
        raise AuthorizationError("plan line/root is invalid")
    if plan.get("sourceResolution") not in ("requested-ref", "candidate-override"):
        raise AuthorizationError("plan source resolution is invalid")
    for identity, required in ((plan.get("source"), {"requestedRef", "resolvedSha"}),
                               (plan.get("localLibrary"), {"requestedRef", "resolvedSha"}),
                               (plan.get("tool"), {"repo", "resolvedSha", "entrypointSha256"})):
        if not isinstance(identity, dict) or set(identity) != required:
            raise AuthorizationError("plan identity is invalid")
    if plan["source"] != plan["localLibrary"]:
        raise AuthorizationError("plan source and local library identities differ")
    _validate_catalog_ref(plan["source"]["requestedRef"])
    if (not SHA_RE.fullmatch(plan["source"]["resolvedSha"] or "")
            or not SHA_RE.fullmatch(plan["localLibrary"]["resolvedSha"] or "")
            or plan["tool"]["repo"] != "products/alpha/alpha_ci"
            or not SHA_RE.fullmatch(plan["tool"]["resolvedSha"] or "")):
        raise AuthorizationError("plan ref/tool identity is invalid")
    _sha256(plan["tool"]["entrypointSha256"], "plan tool entrypoint SHA")
    live = _snapshot_items(normalized_live_snapshot, line, root)
    current_schedule_report = _validate_schedule_report(plan.get("scheduleReport"), live)
    for row in current_schedule_report["rows"]:
        if row["physicalPath"].split("/", 1)[0] != line:
            raise AuthorizationError("plan schedule report crosses line")
    rows = plan.get("jobs")
    if not isinstance(rows, list) or len({row.get("physicalPath") for row in rows if isinstance(row, dict)}) != len(rows):
        raise AuthorizationError("plan jobs are ambiguous")
    if rows != sorted(rows, key=lambda row: row.get("physicalPath", "")):
        raise AuthorizationError("plan jobs are not sorted")
    findings = plan.get("findings")
    if not isinstance(findings, dict) or set(findings) != {"unmanaged", "aliases", "legacy", "folders"}:
        raise AuthorizationError("plan findings are invalid")
    for kind, paths in findings.items():
        if not isinstance(paths, list) or paths != sorted(set(paths)):
            raise AuthorizationError("plan findings are not sorted unique")
        for path in paths:
            if validate_physical_path(path).split("/", 1)[0] != line:
                raise AuthorizationError("plan finding crosses line")
    drift = []
    counts = {action: 0 for action in _PLAN_ACTIONS}
    seen_paths = set()
    for row in rows:
        if not isinstance(row, dict) or row.get("action") not in _PLAN_ACTIONS:
            raise AuthorizationError("plan contains an unsupported action")
        path = validate_physical_path(row.get("physicalPath"))
        if path.split("/", 1)[0] != line or path in seen_paths:
            raise AuthorizationError("plan contains an invalid physicalPath")
        seen_paths.add(path)
        if row.get("changedFields") != sorted(set(row.get("changedFields", []))):
            raise AuthorizationError("plan changedFields are invalid")
        counts[row["action"]] += 1
        current = live.get(path)
        if row["action"] == "adopt_required":
            baseline = row.get("adoptionBaseline")
            missing_keys = {"physicalPath", "action", "changedFields", "adoptionBaseline"}
            non_scm_keys = missing_keys | {"currentXmlSha256", "savedPreXmlPath", "savedPreXmlSha256"}
            if baseline == "missing" and set(row) != missing_keys:
                raise AuthorizationError("adopt_required row must not contain evidence")
            if baseline == "non_scm":
                if set(row) != non_scm_keys or row["savedPreXmlSha256"] != row["currentXmlSha256"]:
                    raise AuthorizationError("non-SCM adoption evidence is invalid")
                _sha256(row.get("currentXmlSha256"), "currentXmlSha256")
                _validate_plan_path(row.get("savedPreXmlPath"), "savedPreXmlPath")
            if baseline not in ("missing", "non_scm") or row["changedFields"]:
                raise AuthorizationError("adopt_required baseline is invalid")
            if baseline == "missing" and current is not None:
                drift.append({"physicalPath": path, "kind": "adoption-baseline-drift"})
            if baseline == "non_scm" and (current is None or current.get("itemKind") != "pipeline" or _is_scm_pipeline_definition(current["xml"]) or sha256_text(current["xml"]) != row["currentXmlSha256"]):
                drift.append({"physicalPath": path, "kind": "adoption-baseline-drift"})
            continue
        allowed = {
            "physicalPath", "action", "changedFields", "currentXmlSha256", "savedPreXmlPath",
            "savedPreXmlSha256", "candidateXmlPath", "candidateXmlSha256",
        }
        if set(row) != allowed:
            raise AuthorizationError("plan row has invalid evidence keys")
        for key in ("currentXmlSha256", "savedPreXmlSha256", "candidateXmlSha256"):
            _sha256(row.get(key), key)
        if row["savedPreXmlSha256"] != row["currentXmlSha256"]:
            raise AuthorizationError("saved original digest differs from current digest")
        _validate_plan_path(row.get("savedPreXmlPath"), "savedPreXmlPath")
        _validate_plan_path(row.get("candidateXmlPath"), "candidateXmlPath")
        if row["savedPreXmlPath"] == row["candidateXmlPath"]:
            raise AuthorizationError("plan evidence paths alias")
        if current is None or sha256_text(current["xml"]) != row["currentXmlSha256"]:
            drift.append({"physicalPath": path, "kind": "live-xml-drift"})
        if row["action"] == "unchanged" and row["changedFields"]:
            raise AuthorizationError("unchanged row has changed fields")
        if row["action"] == "unchanged" and row["candidateXmlSha256"] != row["currentXmlSha256"]:
            raise AuthorizationError("unchanged row changes XML digest")
        if row["action"] == "update" and not row["changedFields"]:
            raise AuthorizationError("update row lacks changed fields")
        if row["action"] == "update" and row["candidateXmlSha256"] == row["currentXmlSha256"]:
            raise AuthorizationError("update row has unchanged XML digest")
    expected_findings = {"unmanaged": [], "aliases": [], "legacy": findings["legacy"], "folders": []}
    catalog_paths = set(seen_paths) | set(findings["legacy"])
    for path, item in sorted(live.items()):
        if path in catalog_paths:
            continue
        if path in findings["aliases"]:
            expected_findings["aliases"].append(path)
        elif item.get("itemKind") == "folder":
            expected_findings["folders"].append(path)
        else:
            expected_findings["unmanaged"].append(path)
    if expected_findings != findings:
        drift.append({"physicalPath": line, "kind": "live-topology-drift"})
    planned_schedule_rows = {row["physicalPath"]: row for row in plan["scheduleReport"]["rows"]}
    for row in current_schedule_report["rows"]:
        planned = planned_schedule_rows[row["physicalPath"]]
        if row["liveTimerSpecs"] != planned["liveTimerSpecs"] or row["status"] != planned["status"]:
            drift.append({"physicalPath": row["physicalPath"], "kind": "schedule-drift"})
    return {
        "status": "drift" if drift else "ok", "scheduleStatus": current_schedule_report["status"],
        "planId": plan["planId"], "counts": counts, "findings": drift,
    }


_CATALOG_MUTABLE_FIELDS = {
    "scmRepository", "scmRef", "scriptPath", "disabled", "catalogIdentity"
}


def _validate_current_tool(tool):
    required = {"repo", "resolvedSha", "entrypointSha256"}
    if (not isinstance(tool, dict) or set(tool) != required
            or tool.get("repo") != "products/alpha/alpha_ci"
            or not SHA_RE.fullmatch(tool.get("resolvedSha") or "")):
        raise AuthorizationError("current tool identity is invalid")
    _sha256(tool.get("entrypointSha256"), "current tool entrypoint SHA")
    return dict(tool)


def _apply_authorization(plan, path, tool):
    tool = _validate_current_tool(tool)
    if (not isinstance(plan, dict) or plan.get("planId") != plan_id(plan)
            or plan.get("tool") != tool or plan.get("schemaVersion") != 1
            or plan.get("line") not in ("ALPHA", "BETA")
            or plan.get("rootFolder") != plan.get("line")):
        raise AuthorizationError("plan digest or tool identity is invalid")
    rows = plan.get("jobs")
    if (not isinstance(rows, list)
            or rows != sorted(rows, key=lambda row: row.get("physicalPath", "") if isinstance(row, dict) else "")
            or any(not isinstance(row, dict) or row.get("action") not in _PLAN_ACTIONS for row in rows)
            or len({row.get("physicalPath") for row in rows}) != len(rows)):
        raise AuthorizationError("apply plan jobs are invalid")
    findings = plan.get("findings")
    if not isinstance(findings, dict) or set(findings) != {"unmanaged", "aliases", "legacy", "folders"}:
        raise AuthorizationError("apply plan findings are invalid")
    for finding_paths in findings.values():
        if (not isinstance(finding_paths, list)
                or finding_paths != sorted(set(finding_paths))):
            raise AuthorizationError("apply plan findings are invalid")
        for finding_path in finding_paths:
            if validate_physical_path(finding_path).split("/", 1)[0] != plan["line"]:
                raise AuthorizationError("apply plan finding crosses line")
    path = validate_physical_path(path)
    if path.split("/", 1)[0] != plan.get("rootFolder"):
        raise AuthorizationError("allowed path crosses plan root")
    selected = [row for row in rows if row.get("physicalPath") == path]
    if len(selected) != 1 or selected[0].get("action") != "update":
        raise AuthorizationError("allowed path is not one existing catalog update")
    row = selected[0]
    changed = row.get("changedFields")
    if (not changed or changed != sorted(set(changed))
            or not set(changed).issubset(_CATALOG_MUTABLE_FIELDS)):
        raise AuthorizationError("update broadens the catalog-owned field set")
    for finding_paths in findings.values():
        if path in finding_paths:
            raise AuthorizationError("allowed path is not catalog-managed")
    return {
        "schemaVersion": 1, "operation": "apply_job_xml",
        "applyPlanId": plan["planId"], "physicalPath": path,
        "currentXmlSha256": row["currentXmlSha256"],
        "savedPreXmlPath": row["savedPreXmlPath"],
        "savedPreXmlSha256": row["savedPreXmlSha256"],
        "candidateXmlPath": row["candidateXmlPath"],
        "candidateXmlSha256": row["candidateXmlSha256"],
        "changedFields": list(changed), "tool": tool,
    }


def authorize_apply(plan, supplied_plan_sha256, current_live_snapshot,
                    allowed_paths, tool_identity_value):
    """Authorize metadata for one exact existing catalog update; no I/O occurs."""
    if (not isinstance(plan, dict) or supplied_plan_sha256 != plan.get("planId")
            or plan.get("planId") != plan_id(plan)):
        raise AuthorizationError("plan digest mismatch")
    if plan.get("sourceResolution") != "requested-ref":
        raise AuthorizationError("candidate source plan is read-only")
    tool = _validate_current_tool(tool_identity_value)
    if plan.get("tool") != tool:
        raise AuthorizationError("plan tool identity differs from current clean tool")
    if not isinstance(allowed_paths, list) or len(allowed_paths) != 1:
        raise AuthorizationError("first-train apply requires exactly one allowed path")
    path = validate_physical_path(allowed_paths[0])
    if not isinstance(current_live_snapshot, dict):
        raise AuthorizationError("current live snapshot is invalid")
    if plan.get("inventoryDigest") != current_live_snapshot.get("inventoryDigest"):
        raise AuthorizationError("live inventory digest differs from plan")
    verification = verify_job_plan(plan, current_live_snapshot)
    if verification["status"] != "ok" or verification["scheduleStatus"] != "parity":
        raise AuthorizationError("live state differs from plan")
    return _apply_authorization(plan, path, tool)


def _exact_bytes(value, label):
    if isinstance(value, str):
        return value.encode("utf-8")
    if not isinstance(value, bytes):
        raise AuthorizationError(label + " must be exact bytes")
    return value


def canonical_xml_for_catalog_readback(xml_text):
    """Normalize only Jenkins runtime rewrites while retaining job semantics."""
    try:
        root = ET.fromstring(xml_text)
        for actions in root.findall("./actions"):
            root.remove(actions)
        for definitions in root.findall(
                ".//hudson.model.ParametersDefinitionProperty/parameterDefinitions"):
            parameters = list(definitions)
            names = [(node.findtext("name") or "").strip() for node in parameters]
            if any(not name for name in names) or len(names) != len(set(names)):
                raise AuthorizationError("parameter names must be non-empty and unique")
            definitions[:] = sorted(parameters, key=lambda node: (node.findtext("name") or "").strip())
            for parameter in parameters:
                if (parameter.tag == "hudson.model.StringParameterDefinition"
                        and parameter.find("defaultValue") is None):
                    default = ET.Element("defaultValue")
                    trim = parameter.find("trim")
                    position = list(parameter).index(trim) if trim is not None else len(parameter)
                    parameter.insert(position, default)
        for properties in root.findall("./properties"):
            values = list(properties)
            names = [node.tag for node in values]
            if len(names) != len(set(names)):
                raise AuthorizationError("job properties must have unique types")
            properties[:] = sorted(values, key=lambda node: node.tag)
        return canonical_xml(ET.tostring(root, encoding="unicode"))
    except (ET.ParseError, ValueError, TypeError) as exc:
        raise AuthorizationError(f"invalid Jenkins XML: {exc}") from exc


def plan_restore_job_xml(apply_authorization, saved_pre_xml,
                         current_post_apply_xml, tool_identity_value,
                         expected_candidate_xml=None):
    """Bind one restore manifest to exact pre/post XML and apply authorization."""
    required = {
        "schemaVersion", "operation", "applyPlanId", "physicalPath",
        "currentXmlSha256", "savedPreXmlPath", "savedPreXmlSha256",
        "candidateXmlPath", "candidateXmlSha256", "changedFields", "tool",
    }
    if (not isinstance(apply_authorization, dict)
            or set(apply_authorization) != required
            or apply_authorization.get("schemaVersion") != 1
            or apply_authorization.get("operation") != "apply_job_xml"):
        raise AuthorizationError("apply authorization is invalid")
    tool = _validate_current_tool(tool_identity_value)
    if apply_authorization.get("tool") != tool:
        raise AuthorizationError("apply authorization tool identity differs")
    _sha256(apply_authorization.get("applyPlanId"), "apply plan ID")
    path = validate_physical_path(apply_authorization.get("physicalPath"))
    saved = _exact_bytes(saved_pre_xml, "saved pre-XML")
    current = _exact_bytes(current_post_apply_xml, "current post-APPLY XML")
    expected = current if expected_candidate_xml is None else _exact_bytes(
        expected_candidate_xml, "expected candidate XML"
    )
    saved_digest = hashlib.sha256(saved).hexdigest()
    current_digest = hashlib.sha256(current).hexdigest()
    if (saved_digest != apply_authorization.get("savedPreXmlSha256")
            or saved_digest != apply_authorization.get("currentXmlSha256")):
        raise AuthorizationError("saved pre-XML differs from apply authorization")
    if hashlib.sha256(expected).hexdigest() != apply_authorization.get("candidateXmlSha256"):
        raise AuthorizationError("expected candidate XML differs from apply authorization")
    try:
        saved_text = saved.decode("utf-8")
        current_text = current.decode("utf-8")
        expected_text = expected.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AuthorizationError("restore XML must be UTF-8") from exc
    if (canonical_xml_for_catalog_readback(current_text)
            != canonical_xml_for_catalog_readback(expected_text)):
        raise AuthorizationError("current post-APPLY XML differs from apply candidate")
    if (_catalog_unowned_xml_digest(saved_text) != _catalog_unowned_xml_digest(expected_text)
            or _changed_catalog_fields(saved_text, expected_text)
            != apply_authorization.get("changedFields")):
        raise AuthorizationError("post-APPLY XML broadens the authorized change")
    restore = {
        "schemaVersion": 1, "operation": "restore_job_xml",
        "applyPlanId": apply_authorization["applyPlanId"],
        "physicalPath": path,
        "savedPreXmlPath": _plan_path("restore-payload", path),
        "savedPreXmlSha256": saved_digest,
        "expectedCurrentXmlSha256": current_digest,
        "restoreXmlSha256": saved_digest,
        "tool": tool,
    }
    restore["planId"] = plan_id(restore)
    return restore


def authorize_restore_job_xml(restore_plan, supplied_plan_sha256,
                              current_live_xml, tool_identity_value):
    """Authorize one exact restore while current XML still equals post-APPLY XML."""
    required = {
        "schemaVersion", "operation", "applyPlanId", "physicalPath",
        "savedPreXmlPath", "savedPreXmlSha256", "expectedCurrentXmlSha256",
        "restoreXmlSha256", "tool", "planId",
    }
    if (not isinstance(restore_plan, dict) or set(restore_plan) != required
            or restore_plan.get("schemaVersion") != 1
            or restore_plan.get("operation") != "restore_job_xml"
            or supplied_plan_sha256 != restore_plan.get("planId")
            or restore_plan.get("planId") != plan_id(restore_plan)):
        raise AuthorizationError("restore plan digest or schema is invalid")
    tool = _validate_current_tool(tool_identity_value)
    if restore_plan.get("tool") != tool:
        raise AuthorizationError("restore plan tool identity differs")
    _sha256(restore_plan.get("applyPlanId"), "apply plan ID")
    path = validate_physical_path(restore_plan.get("physicalPath"))
    if path.split("/", 1)[0] not in ("ALPHA", "BETA"):
        raise AuthorizationError("restore path has an unsupported root")
    _validate_plan_path(restore_plan.get("savedPreXmlPath"), "savedPreXmlPath")
    for field in ("savedPreXmlSha256", "expectedCurrentXmlSha256", "restoreXmlSha256"):
        _sha256(restore_plan.get(field), field)
    if restore_plan["savedPreXmlSha256"] != restore_plan["restoreXmlSha256"]:
        raise AuthorizationError("restore digest differs from saved pre-XML")
    current = _exact_bytes(current_live_xml, "current live XML")
    if hashlib.sha256(current).hexdigest() != restore_plan["expectedCurrentXmlSha256"]:
        raise AuthorizationError("current live XML differs from restore baseline")
    return {
        "schemaVersion": 1, "operation": "restore_job_xml",
        "restorePlanId": restore_plan["planId"], "physicalPath": path,
        "savedPreXmlPath": restore_plan["savedPreXmlPath"],
        "restoreXmlSha256": restore_plan["restoreXmlSha256"], "tool": tool,
    }


_TIMER_REMOVAL_PLAN_KEYS = {
    "schemaVersion", "operation", "physicalPath", "expectedTimerSpec",
    "currentXmlSha256", "candidateXmlSha256", "candidateCanonicalSha256",
    "restoreXmlSha256", "restoreCanonicalSha256", "tool", "planId",
}


def _timer_trigger_removal_candidate(xml_text, expected_spec):
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise AuthorizationError("cannot inspect invalid Jenkins XML") from exc
    if root.tag != "flow-definition":
        raise AuthorizationError("timer trigger target is not a pipeline job")
    root_containers = root.findall("./triggers")
    if len(root_containers) != 1:
        raise AuthorizationError("root triggers container is ambiguous")
    declarative_containers = root.findall(
        "./properties/org.jenkinsci.plugins.workflow.job.properties."
        "PipelineTriggersJobProperty/triggers"
    )
    if len(declarative_containers) > 1:
        raise AuthorizationError("declarative triggers container is ambiguous")
    containers = root_containers + declarative_containers
    timers = [
        (container, timer)
        for container in containers
        for timer in container.findall("./hudson.triggers.TimerTrigger")
    ]
    if len(timers) != 1:
        raise AuthorizationError("exactly one TimerTrigger is required")
    container, timer = timers[0]
    specs = timer.findall("./spec")
    if len(specs) != 1 or (specs[0].text or "").strip() != expected_spec:
        raise AuthorizationError("TimerTrigger spec differs from expected")
    container.remove(timer)
    return ET.tostring(root, encoding="unicode", short_empty_elements=True)


def _canonical_readback_digest(xml_text):
    return sha256_text(canonical_xml_for_catalog_readback(xml_text))


def plan_timer_trigger_removal(current_xml, job, expected_spec, tool_identity_value):
    path = validate_physical_path(job)
    if path.split("/", 1)[0] not in ("ALPHA", "BETA"):
        raise AuthorizationError("timer trigger target has an unsupported root")
    if (not isinstance(expected_spec, str) or not expected_spec.strip()
            or expected_spec != expected_spec.strip()
            or "\n" in expected_spec or "\r" in expected_spec):
        raise AuthorizationError("expected TimerTrigger spec is invalid")
    tool = _validate_current_tool(tool_identity_value)
    candidate = _timer_trigger_removal_candidate(current_xml, expected_spec)
    plan = {
        "schemaVersion": 1,
        "operation": "remove_timer_trigger",
        "physicalPath": path,
        "expectedTimerSpec": expected_spec,
        "currentXmlSha256": sha256_text(current_xml),
        "candidateXmlSha256": sha256_text(candidate),
        "candidateCanonicalSha256": _canonical_readback_digest(candidate),
        "restoreXmlSha256": sha256_text(current_xml),
        "restoreCanonicalSha256": _canonical_readback_digest(current_xml),
        "tool": tool,
    }
    plan["planId"] = plan_id(plan)
    return plan


def _validate_timer_trigger_removal_plan(plan, supplied_plan_sha256,
                                         job, tool_identity_value):
    if (not isinstance(plan, dict) or set(plan) != _TIMER_REMOVAL_PLAN_KEYS
            or plan.get("schemaVersion") != 1
            or plan.get("operation") != "remove_timer_trigger"
            or supplied_plan_sha256 != plan.get("planId")
            or plan.get("planId") != plan_id(plan)):
        raise AuthorizationError("timer trigger removal plan digest or schema is invalid")
    tool = _validate_current_tool(tool_identity_value)
    if plan.get("tool") != tool:
        raise AuthorizationError("timer trigger removal tool identity differs")
    path = validate_physical_path(job)
    if plan.get("physicalPath") != path:
        raise AuthorizationError("timer trigger removal job differs from plan")
    if (not isinstance(plan.get("expectedTimerSpec"), str)
            or not plan["expectedTimerSpec"].strip()
            or plan["expectedTimerSpec"] != plan["expectedTimerSpec"].strip()):
        raise AuthorizationError("timer trigger removal spec is invalid")
    for field in (
            "currentXmlSha256", "candidateXmlSha256", "candidateCanonicalSha256",
            "restoreXmlSha256", "restoreCanonicalSha256"):
        _sha256(plan.get(field), field)
    if plan["restoreXmlSha256"] != plan["currentXmlSha256"]:
        raise AuthorizationError("restore XML digest differs from plan baseline")
    return plan


def authorize_timer_trigger_removal(plan, supplied_plan_sha256, current_xml,
                                    job, tool_identity_value, confirmation):
    if confirmation != "APPLY":
        raise AuthorizationError("confirmation must be APPLY")
    plan = _validate_timer_trigger_removal_plan(
        plan, supplied_plan_sha256, job, tool_identity_value
    )
    if sha256_text(current_xml) != plan["currentXmlSha256"]:
        raise AuthorizationError("current Jenkins XML differs from timer removal plan")
    candidate = _timer_trigger_removal_candidate(
        current_xml, plan["expectedTimerSpec"]
    )
    if (sha256_text(candidate) != plan["candidateXmlSha256"]
            or _canonical_readback_digest(candidate)
            != plan["candidateCanonicalSha256"]):
        raise AuthorizationError("timer removal candidate differs from plan")
    return candidate


def verify_timer_trigger_removal(plan, supplied_plan_sha256, current_xml,
                                 job, tool_identity_value):
    plan = _validate_timer_trigger_removal_plan(
        plan, supplied_plan_sha256, job, tool_identity_value
    )
    if _canonical_readback_digest(current_xml) != plan["candidateCanonicalSha256"]:
        raise AuthorizationError("timer removal readback differs from candidate")
    try:
        root = ET.fromstring(current_xml)
    except ET.ParseError as exc:
        raise AuthorizationError("cannot inspect invalid Jenkins XML") from exc
    timers = root.findall("./triggers/hudson.triggers.TimerTrigger") + root.findall(
        "./properties/org.jenkinsci.plugins.workflow.job.properties."
        "PipelineTriggersJobProperty/triggers/hudson.triggers.TimerTrigger"
    )
    if timers:
        raise AuthorizationError("TimerTrigger remains after apply")
    return {"status": "ok", "operation": plan["operation"],
            "physicalPath": plan["physicalPath"], "planId": plan["planId"]}


def authorize_timer_trigger_restore(plan, supplied_plan_sha256, current_xml,
                                    saved_xml, job, tool_identity_value, confirmation):
    if confirmation != "RESTORE":
        raise AuthorizationError("confirmation must be RESTORE")
    plan = _validate_timer_trigger_removal_plan(
        plan, supplied_plan_sha256, job, tool_identity_value
    )
    verify_timer_trigger_removal(
        plan, supplied_plan_sha256, current_xml, job, tool_identity_value
    )
    if (sha256_text(saved_xml) != plan["restoreXmlSha256"]
            or _canonical_readback_digest(saved_xml)
            != plan["restoreCanonicalSha256"]):
        raise AuthorizationError("saved restore XML differs from timer removal plan")
    candidate = _timer_trigger_removal_candidate(
        saved_xml, plan["expectedTimerSpec"]
    )
    if _canonical_readback_digest(candidate) != plan["candidateCanonicalSha256"]:
        raise AuthorizationError("saved restore XML does not reproduce apply candidate")
    return saved_xml


def verify_timer_trigger_restore(plan, supplied_plan_sha256, current_xml,
                                 job, tool_identity_value):
    plan = _validate_timer_trigger_removal_plan(
        plan, supplied_plan_sha256, job, tool_identity_value
    )
    if _canonical_readback_digest(current_xml) != plan["restoreCanonicalSha256"]:
        raise AuthorizationError("timer trigger restore readback differs from baseline")
    _timer_trigger_removal_candidate(current_xml, plan["expectedTimerSpec"])
    return {"status": "ok", "operation": "restore_timer_trigger",
            "physicalPath": plan["physicalPath"], "planId": plan["planId"]}


def _validate_catalog_ref(requested_ref):
    if (not isinstance(requested_ref, str) or not re.fullmatch(r"[A-Za-z0-9._/-]+", requested_ref)
            or requested_ref.startswith("-") or ".." in requested_ref):
        raise AuthorizationError("catalog requestedRef is invalid")
    return requested_ref


def _resolve_catalog_ref(catalog_path, requested_ref):
    _validate_catalog_ref(requested_ref)
    value = _run_git(str(pathlib.Path(catalog_path).parent), "rev-parse", requested_ref + "^{commit}").strip()
    if not SHA_RE.fullmatch(value):
        raise AuthorizationError("catalog requestedRef did not resolve to one commit")
    return value


def _resolve_catalog_source_sha(catalog_path, source_sha):
    if not SHA_RE.fullmatch(source_sha or ""):
        raise AuthorizationError("catalog source SHA must be 40 lowercase hex characters")
    value = _run_git(
        str(pathlib.Path(catalog_path).parent), "rev-parse", source_sha + "^{commit}"
    ).strip()
    if value != source_sha:
        raise AuthorizationError("catalog source SHA does not resolve to the exact commit")
    return value


def _read_catalog_source(catalog_path, source_sha, script_path):
    try:
        return _run_git(
            str(pathlib.Path(catalog_path).parent), "show",
            source_sha + ":" + script_path,
        )
    except subprocess.CalledProcessError as exc:
        raise AuthorizationError("cannot read Jenkinsfile schedule owner at resolved source SHA") from exc


def _regular_file_bytes(path, label, bundle=None):
    target = pathlib.Path(path).absolute()
    root = pathlib.Path(bundle).absolute() if bundle is not None else target.parent
    try:
        relative = target.relative_to(root)
    except ValueError as exc:
        raise AuthorizationError(label + " escapes evidence bundle") from exc
    if not relative.parts or root.is_symlink() or not root.is_dir():
        raise AuthorizationError(label + " evidence root is invalid")
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    descriptors = []
    try:
        current = os.open(root, directory_flags | nofollow)
        descriptors.append(current)
        for part in relative.parts[:-1]:
            current = os.open(
                part, directory_flags | nofollow, dir_fd=current
            )
            descriptors.append(current)
        file_descriptor = os.open(
            relative.parts[-1], os.O_RDONLY | nofollow, dir_fd=current
        )
        if not stat.S_ISREG(os.fstat(file_descriptor).st_mode):
            os.close(file_descriptor)
            raise AuthorizationError(label + " must be a regular non-symlink file")
        with os.fdopen(file_descriptor, "rb") as stream:
            return stream.read()
    except OSError as exc:
        raise AuthorizationError(label + " must be a regular non-symlink file") from exc
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def _read_inventory_snapshot(inventory_path):
    path = pathlib.Path(inventory_path)
    document = json.loads(_regular_file_bytes(
        path, "inventory", path.parent
    ).decode("utf-8"))
    if not isinstance(document, dict) or document.get("schemaVersion") != 1 or document.get("complete") is not True:
        raise AuthorizationError("inventory must be a complete schema v1 bundle")
    root = document.get("root")
    if root not in ("ALPHA", "BETA") or document.get("toolRepo") != "products/alpha/alpha_ci":
        raise AuthorizationError("inventory root/tool authority is invalid")
    _validate_tool_values(document.get("toolSha"), document.get("entrypointSha256"))
    items = document.get("items")
    if not isinstance(items, list):
        raise AuthorizationError("inventory items must be a list")
    digest_payload = {key: document.get(key) for key in ("root", "maxDepth", "maxItems", "items", "findings")}
    digest_payload["items"] = [{key: value for key, value in row.items() if key != "xmlFile"} for row in items]
    if document.get("inventoryDigest") != sha256_text(canonical_json(digest_payload)):
        raise AuthorizationError("inventory digest mismatch")
    bundle = path.parent.absolute()
    snapshot_items = []
    seen_xml_paths = set()
    for row in items:
        if not isinstance(row, dict):
            raise AuthorizationError("inventory item is invalid")
        xml_file = _validate_plan_path(row.get("xmlFile"), "inventory xmlFile")
        xml_path = bundle / xml_file
        xml_bytes = _regular_file_bytes(xml_path, "inventory XML", bundle)
        resolved_xml_path = xml_path.resolve()
        if resolved_xml_path in seen_xml_paths:
            raise AuthorizationError("inventory XML paths alias")
        seen_xml_paths.add(resolved_xml_path)
        if hashlib.sha256(xml_bytes).hexdigest() != row.get("xmlSha256"):
            raise AuthorizationError("inventory XML digest mismatch")
        try:
            xml = xml_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AuthorizationError("inventory XML must be UTF-8") from exc
        snapshot_items.append(dict(row, xml=xml, xmlBytes=xml_bytes))
    return {"line": root, "root": root, "complete": True, "inventoryDigest": document["inventoryDigest"], "items": snapshot_items}


def _write_plan_bundle(catalog, snapshot, out, candidate_dir):
    line, root, _, _, _ = _plan_identity(catalog)
    _catalog_jobs(catalog, line)
    _snapshot_items(snapshot, line, root)
    out = pathlib.Path(out)
    if out.exists() or out.is_symlink():
        raise AuthorizationError("plan output must be new")
    bundle = out.parent.resolve()
    bundle.mkdir(parents=True, mode=0o700, exist_ok=True)
    bundle.chmod(0o700)
    candidates = pathlib.Path(candidate_dir)
    if candidates.exists() or candidates.is_symlink():
        raise AuthorizationError("candidate directory must be new")
    if candidates.parent.resolve() != bundle or candidates.name == "originals":
        raise AuthorizationError("candidate directory must be a direct bundle child")
    candidates.mkdir(parents=True, mode=0o700)
    originals = bundle / "originals"
    originals.mkdir(mode=0o700)
    for item in sorted(snapshot["items"], key=lambda row: row["physicalPath"]):
        original_path = bundle / _plan_path("originals", item["physicalPath"])
        original_path.parent.mkdir(parents=True, exist_ok=True)
        raw = item.get("xmlBytes", item["xml"].encode("utf-8"))
        original_path.write_bytes(raw)
        original_path.chmod(0o600)
        if hashlib.sha256(original_path.read_bytes()).hexdigest() != item["xmlSha256"]:
            raise AuthorizationError("written original XML digest mismatch")
    plan = plan_job_xml(catalog, snapshot)
    for row in plan["jobs"]:
        if "candidateXmlPath" in row:
            row["candidateXmlPath"] = _plan_path(candidates.name, row["physicalPath"])
    plan["planId"] = plan_id(plan)
    live = {item["physicalPath"]: item for item in snapshot["items"]}
    jobs = {job["physicalPath"]: job for job in catalog["jobs"]}
    for row in plan["jobs"]:
        if row["action"] == "adopt_required":
            continue
        current = live[row["physicalPath"]]["xml"]
        candidate = _render_catalog_candidate(current, jobs[row["physicalPath"]])
        if not _changed_catalog_fields(current, candidate):
            candidate = current
        original_path = bundle / _validate_plan_path(row["savedPreXmlPath"], "savedPreXmlPath")
        candidate_path = bundle / _validate_plan_path(row["candidateXmlPath"], "candidateXmlPath")
        if candidate_path.parent != candidates.resolve() or original_path.parent != originals.resolve():
            raise AuthorizationError("plan evidence path is outside its assigned directory")
        candidate_path.write_text(candidate, encoding="utf-8")
        candidate_path.chmod(0o600)
        if sha256_file(original_path) != row["savedPreXmlSha256"] or sha256_file(candidate_path) != row["candidateXmlSha256"]:
            raise AuthorizationError("written plan evidence digest mismatch")
    _write_json(out, plan)
    out.chmod(0o600)
    return plan


def _verify_plan_evidence(plan_path):
    path = pathlib.Path(plan_path)
    bundle = path.parent.absolute()
    plan = json.loads(_regular_file_bytes(path, "plan", bundle).decode("utf-8"))
    seen_evidence = set()
    for row in plan.get("jobs", []):
        action = row.get("action")
        if action == "adopt_required" and row.get("adoptionBaseline") == "missing":
            continue
        original = bundle / _validate_plan_path(row.get("savedPreXmlPath"), "savedPreXmlPath")
        evidence_rows = [(original, row.get("savedPreXmlSha256"), "saved original")]
        if action != "adopt_required":
            candidate = bundle / _validate_plan_path(row.get("candidateXmlPath"), "candidateXmlPath")
            evidence_rows.append((candidate, row.get("candidateXmlSha256"), "candidate"))
        material = {}
        for evidence, digest, label in evidence_rows:
            try:
                value = _regular_file_bytes(evidence, label, bundle)
            except AuthorizationError as exc:
                raise AuthorizationError(label + " digest mismatch") from exc
            resolved = evidence.resolve()
            if hashlib.sha256(value).hexdigest() != digest:
                raise AuthorizationError(label + " digest mismatch")
            if resolved in seen_evidence:
                raise AuthorizationError("plan evidence paths alias")
            seen_evidence.add(resolved)
            try:
                material[label] = value.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise AuthorizationError(label + " must be UTF-8") from exc
        if row.get("savedPreXmlSha256") != row.get("currentXmlSha256"):
            raise AuthorizationError("saved original digest differs from current digest")
        if action == "adopt_required":
            if row.get("adoptionBaseline") != "non_scm" or _is_scm_pipeline_definition(material["saved original"]):
                raise AuthorizationError("non-SCM adoption evidence is invalid")
            continue
        current, candidate = material["saved original"], material["candidate"]
        if _catalog_unowned_xml_digest(current) != _catalog_unowned_xml_digest(candidate):
            raise AuthorizationError("candidate changes XML outside catalog-owned fields")
        changed = _changed_catalog_fields(current, candidate)
        if changed != row.get("changedFields"):
            raise AuthorizationError("candidate changedFields differ from evidence")
        if (action == "update") != bool(changed):
            raise AuthorizationError("candidate action differs from evidence")
    return plan


def _evidence_bytes(bundle, relative_path, expected_digest, label):
    relative = _validate_plan_path(relative_path, label + " path")
    resolved_bundle = pathlib.Path(bundle).resolve()
    value = _regular_file_bytes(resolved_bundle / relative, label, resolved_bundle)
    if hashlib.sha256(value).hexdigest() != expected_digest:
        raise AuthorizationError(label + " digest mismatch")
    return value


def _write_new_bytes(path, value, label):
    target = pathlib.Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(target, flags, 0o600)
    except OSError as exc:
        raise AuthorizationError(label + " output must be new") from exc
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(value)


def _write_new_json(path, value, label):
    payload = (json.dumps(
        value, indent=2, sort_keys=True, ensure_ascii=False
    ) + "\n").encode("utf-8")
    _write_new_bytes(path, payload, label)


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command")
    sub.required = True

    exact = sub.add_parser("authorize-exact-build")
    exact.add_argument("--candidate-root", required=True)
    exact.add_argument("--branch", required=True)
    exact.add_argument("--tool-root", required=True)
    exact.add_argument("--tool-sha", required=True)
    exact.add_argument("--out")

    plan = sub.add_parser("plan-bootstrap-sha-parameter")
    plan.add_argument("--current-xml", required=True)
    plan.add_argument("--job", required=True)
    plan.add_argument("--parameter", required=True)
    plan.add_argument("--pipeline-source-sha", required=True)
    plan.add_argument("--tool-root", required=True)
    plan.add_argument("--tool-sha", required=True)
    plan.add_argument("--out", required=True)

    parameter_plan = sub.add_parser("plan-parameter-default")
    parameter_plan.add_argument("--current-xml", required=True)
    parameter_plan.add_argument("--job", required=True)
    parameter_plan.add_argument("--parameter", required=True)
    parameter_plan.add_argument("--tool-root", required=True)
    parameter_plan.add_argument("--tool-sha", required=True)
    parameter_plan.add_argument("--out", required=True)

    scm_plan = sub.add_parser("plan-pipeline-scm-adoption")
    scm_plan.add_argument("--current-xml", required=True)
    scm_plan.add_argument("--job", required=True)
    scm_plan.add_argument("--tool-root", required=True)
    scm_plan.add_argument("--tool-sha", required=True)
    scm_plan.add_argument("--out", required=True)

    apply = sub.add_parser("apply-bootstrap-sha-parameter")
    apply.add_argument("--plan", required=True)
    apply.add_argument("--job", required=True)
    apply.add_argument("--plan-sha256", required=True)
    apply.add_argument("--current-xml", required=True)
    apply.add_argument("--tool-root", required=True)
    apply.add_argument("--tool-sha", required=True)
    apply.add_argument("--candidate-xml", required=True)
    apply.add_argument("--confirm", required=True)

    parameter_apply = sub.add_parser("apply-parameter-default")
    parameter_apply.add_argument("--plan", required=True)
    parameter_apply.add_argument("--job", required=True)
    parameter_apply.add_argument("--plan-sha256", required=True)
    parameter_apply.add_argument("--current-xml", required=True)
    parameter_apply.add_argument("--tool-root", required=True)
    parameter_apply.add_argument("--tool-sha", required=True)
    parameter_apply.add_argument("--candidate-xml", required=True)
    parameter_apply.add_argument("--confirm", required=True)

    scm_apply = sub.add_parser("apply-pipeline-scm-adoption")
    scm_apply.add_argument("--plan", required=True)
    scm_apply.add_argument("--job", required=True)
    scm_apply.add_argument("--plan-sha256", required=True)
    scm_apply.add_argument("--current-xml", required=True)
    scm_apply.add_argument("--tool-root", required=True)
    scm_apply.add_argument("--tool-sha", required=True)
    scm_apply.add_argument("--candidate-xml", required=True)
    scm_apply.add_argument("--confirm", required=True)

    parameter_restore = sub.add_parser("restore-parameter-default")
    parameter_restore.add_argument("--plan", required=True)
    parameter_restore.add_argument("--job", required=True)
    parameter_restore.add_argument("--plan-sha256", required=True)
    parameter_restore.add_argument("--current-xml", required=True)
    parameter_restore.add_argument("--saved-xml", required=True)
    parameter_restore.add_argument("--tool-root", required=True)
    parameter_restore.add_argument("--tool-sha", required=True)
    parameter_restore.add_argument("--restore-xml", required=True)
    parameter_restore.add_argument("--confirm", required=True)

    scm_restore = sub.add_parser("restore-pipeline-scm-adoption")
    scm_restore.add_argument("--plan", required=True)
    scm_restore.add_argument("--job", required=True)
    scm_restore.add_argument("--plan-sha256", required=True)
    scm_restore.add_argument("--current-xml", required=True)
    scm_restore.add_argument("--saved-xml", required=True)
    scm_restore.add_argument("--tool-root", required=True)
    scm_restore.add_argument("--tool-sha", required=True)
    scm_restore.add_argument("--restore-xml", required=True)
    scm_restore.add_argument("--confirm", required=True)

    restore = sub.add_parser("restore-bootstrap-sha-parameter")
    restore.add_argument("--plan", required=True)
    restore.add_argument("--job", required=True)
    restore.add_argument("--plan-sha256", required=True)
    restore.add_argument("--current-xml", required=True)
    restore.add_argument("--saved-xml", required=True)
    restore.add_argument("--tool-root", required=True)
    restore.add_argument("--tool-sha", required=True)
    restore.add_argument("--restore-xml", required=True)
    restore.add_argument("--confirm", required=True)

    verify = sub.add_parser("verify-bootstrap-sha-parameter")
    verify.add_argument("--plan", required=True)
    verify.add_argument("--job", required=True)
    verify.add_argument("--plan-sha256", required=True)
    verify.add_argument("--current-xml", required=True)
    verify.add_argument("--tool-root", required=True)
    verify.add_argument("--tool-sha", required=True)

    parameter_verify = sub.add_parser("verify-parameter-default")
    parameter_verify.add_argument("--plan", required=True)
    parameter_verify.add_argument("--job", required=True)
    parameter_verify.add_argument("--plan-sha256", required=True)
    parameter_verify.add_argument("--current-xml", required=True)
    parameter_verify.add_argument("--tool-root", required=True)
    parameter_verify.add_argument("--tool-sha", required=True)

    scm_verify = sub.add_parser("verify-pipeline-scm-adoption")
    scm_verify.add_argument("--plan", required=True)
    scm_verify.add_argument("--job", required=True)
    scm_verify.add_argument("--plan-sha256", required=True)
    scm_verify.add_argument("--current-xml", required=True)
    scm_verify.add_argument("--tool-root", required=True)
    scm_verify.add_argument("--tool-sha", required=True)

    parameter_verify_restore = sub.add_parser("verify-parameter-default-restore")
    parameter_verify_restore.add_argument("--plan", required=True)
    parameter_verify_restore.add_argument("--job", required=True)
    parameter_verify_restore.add_argument("--plan-sha256", required=True)
    parameter_verify_restore.add_argument("--current-xml", required=True)
    parameter_verify_restore.add_argument("--saved-xml", required=True)
    parameter_verify_restore.add_argument("--tool-root", required=True)
    parameter_verify_restore.add_argument("--tool-sha", required=True)

    scm_verify_restore = sub.add_parser("verify-pipeline-scm-adoption-restore")
    scm_verify_restore.add_argument("--plan", required=True)
    scm_verify_restore.add_argument("--job", required=True)
    scm_verify_restore.add_argument("--plan-sha256", required=True)
    scm_verify_restore.add_argument("--current-xml", required=True)
    scm_verify_restore.add_argument("--saved-xml", required=True)
    scm_verify_restore.add_argument("--tool-root", required=True)
    scm_verify_restore.add_argument("--tool-sha", required=True)

    verify_restore = sub.add_parser("verify-bootstrap-sha-restore")
    verify_restore.add_argument("--plan", required=True)
    verify_restore.add_argument("--job", required=True)
    verify_restore.add_argument("--plan-sha256", required=True)
    verify_restore.add_argument("--current-xml", required=True)
    verify_restore.add_argument("--saved-xml", required=True)
    verify_restore.add_argument("--tool-root", required=True)
    verify_restore.add_argument("--tool-sha", required=True)

    inventory = sub.add_parser("inventory-jobs")
    inventory.add_argument("root", choices=("ALPHA", "BETA"))
    inventory.add_argument("--max-depth", required=True, type=int)
    inventory.add_argument("--max-items", required=True, type=int)
    inventory.add_argument("--out", required=True)
    inventory.add_argument("--jenkins-url", required=True)
    inventory.add_argument("--jenkins-user", required=True)
    inventory.add_argument("--jenkins-token-env", default="JENKINS_API_TOKEN")
    inventory.add_argument("--tool-repo", default="products/alpha/alpha_ci")
    inventory.add_argument("--tool-root", required=True)
    inventory.add_argument("--tool-sha", required=True)

    seal = sub.add_parser("seal-control-evidence")
    seal.add_argument("--root", required=True)
    seal.add_argument("--out", required=True)
    seal.add_argument("--owner", required=True)
    seal.add_argument("--min-retention-days", required=True, type=int)
    seal.add_argument("--tool-root", required=True)
    seal.add_argument("--tool-sha", required=True)

    catalog_plan = sub.add_parser("plan-job-xml")
    catalog_plan.add_argument("--catalog", required=True)
    catalog_plan.add_argument("--inventory", required=True)
    catalog_plan.add_argument("--candidate-dir", required=True)
    catalog_plan.add_argument("--out", required=True)
    catalog_plan.add_argument("--source-sha")
    catalog_plan.add_argument("--tool-root", required=True)
    catalog_plan.add_argument("--tool-sha", required=True)

    catalog_verify = sub.add_parser("verify-job-plan")
    catalog_verify.add_argument("plan")
    catalog_verify.add_argument("--inventory", required=True)
    catalog_verify.add_argument("--tool-root", required=True)
    catalog_verify.add_argument("--tool-sha", required=True)

    catalog_apply = sub.add_parser("authorize-job-xml")
    catalog_apply.add_argument("--plan", required=True)
    catalog_apply.add_argument("--plan-sha256", required=True)
    catalog_apply.add_argument("--inventory", required=True)
    catalog_apply.add_argument("--allow-path", action="append", required=True)
    catalog_apply.add_argument("--candidate-xml", required=True)
    catalog_apply.add_argument("--authorization-out", required=True)
    catalog_apply.add_argument("--confirm", required=True)
    catalog_apply.add_argument("--tool-root", required=True)
    catalog_apply.add_argument("--tool-sha", required=True)

    catalog_restore_plan = sub.add_parser("plan-restore-job-xml")
    catalog_restore_plan.add_argument("--apply-plan", required=True)
    catalog_restore_plan.add_argument("--apply-authorization", required=True)
    catalog_restore_plan.add_argument("--path", required=True)
    catalog_restore_plan.add_argument("--saved-pre-xml", required=True)
    catalog_restore_plan.add_argument("--current-post-apply-xml", required=True)
    catalog_restore_plan.add_argument("--out", required=True)
    catalog_restore_plan.add_argument("--tool-root", required=True)
    catalog_restore_plan.add_argument("--tool-sha", required=True)

    catalog_restore_apply = sub.add_parser("authorize-restore-job-xml")
    catalog_restore_apply.add_argument("--plan", required=True)
    catalog_restore_apply.add_argument("--plan-sha256", required=True)
    catalog_restore_apply.add_argument("--current-xml", required=True)
    catalog_restore_apply.add_argument("--restore-xml", required=True)
    catalog_restore_apply.add_argument("--confirm", required=True)
    catalog_restore_apply.add_argument("--tool-root", required=True)
    catalog_restore_apply.add_argument("--tool-sha", required=True)

    timer_plan = sub.add_parser("plan-timer-trigger-removal")
    timer_plan.add_argument("--current-xml", required=True)
    timer_plan.add_argument("--job", required=True)
    timer_plan.add_argument("--expected-spec", required=True)
    timer_plan.add_argument("--out", required=True)
    timer_plan.add_argument("--tool-root", required=True)
    timer_plan.add_argument("--tool-sha", required=True)

    for command in ("apply-timer-trigger-removal", "verify-timer-trigger-removal",
                    "restore-timer-trigger-removal", "verify-timer-trigger-restore"):
        timer = sub.add_parser(command)
        timer.add_argument("--plan", required=True)
        timer.add_argument("--plan-sha256", required=True)
        timer.add_argument("--current-xml", required=True)
        timer.add_argument("--job", required=True)
        timer.add_argument("--tool-root", required=True)
        timer.add_argument("--tool-sha", required=True)
        if command == "apply-timer-trigger-removal":
            timer.add_argument("--candidate-xml", required=True)
            timer.add_argument("--confirm", required=True)
        elif command == "restore-timer-trigger-removal":
            timer.add_argument("--saved-xml", required=True)
            timer.add_argument("--restore-xml", required=True)
            timer.add_argument("--confirm", required=True)

    args = parser.parse_args(argv)
    try:
        digest = tool_identity(args.tool_root, args.tool_sha)
        if args.command == "authorize-exact-build":
            _write_json(
                args.out,
                resolve_exact_build(
                    args.candidate_root, args.branch, _run_git, args.tool_sha, digest
                ),
            )
        elif args.command == "inventory-jobs":
            token = os.environ.get(args.jenkins_token_env, "")
            if not token:
                raise AuthorizationError(
                    f"Jenkins token environment variable is empty: {args.jenkins_token_env}"
                )
            transport = JenkinsReadTransport(
                args.jenkins_url, args.jenkins_user, token
            )
            result = collect_inventory(
                args.root, args.max_depth, args.max_items, transport.read
            )
            write_inventory_bundle(
                result, args.out, args.tool_repo, args.tool_sha, digest
            )
            if not result["complete"]:
                raise AuthorizationError("Jenkins inventory is incomplete")
        elif args.command == "seal-control-evidence":
            seal_control_evidence(
                args.root, args.out, args.owner, args.min_retention_days
            )
        elif args.command == "plan-timer-trigger-removal":
            tool = {"repo": "products/alpha/alpha_ci", "resolvedSha": args.tool_sha,
                    "entrypointSha256": digest}
            plan = plan_timer_trigger_removal(
                _read_text(args.current_xml), args.job, args.expected_spec, tool
            )
            _write_new_json(args.out, plan, "timer trigger removal plan")
        elif args.command in {
                "apply-timer-trigger-removal", "verify-timer-trigger-removal",
                "restore-timer-trigger-removal", "verify-timer-trigger-restore"}:
            plan = json.loads(_read_text(args.plan))
            tool = {"repo": "products/alpha/alpha_ci", "resolvedSha": args.tool_sha,
                    "entrypointSha256": digest}
            current = _read_text(args.current_xml)
            if args.command == "apply-timer-trigger-removal":
                candidate = authorize_timer_trigger_removal(
                    plan, args.plan_sha256, current, args.job, tool, args.confirm
                )
                _write_new_bytes(
                    args.candidate_xml, candidate.encode("utf-8"), "timer removal candidate XML"
                )
            elif args.command == "verify-timer-trigger-removal":
                _write_json(None, verify_timer_trigger_removal(
                    plan, args.plan_sha256, current, args.job, tool
                ))
            elif args.command == "restore-timer-trigger-removal":
                restored = authorize_timer_trigger_restore(
                    plan, args.plan_sha256, current, _read_text(args.saved_xml),
                    args.job, tool, args.confirm,
                )
                _write_new_bytes(
                    args.restore_xml, restored.encode("utf-8"), "timer restore XML"
                )
            else:
                _write_json(None, verify_timer_trigger_restore(
                    plan, args.plan_sha256, current, args.job, tool
                ))
        elif args.command == "plan-job-xml":
            raw_catalog = json.loads(_read_text(args.catalog))
            source = raw_catalog.get("source") if isinstance(raw_catalog, dict) else {}
            if args.source_sha:
                source_sha = _resolve_catalog_source_sha(args.catalog, args.source_sha)
                source_resolution = "candidate-override"
            else:
                source_sha = _resolve_catalog_ref(args.catalog, source.get("requestedRef"))
                source_resolution = "requested-ref"
            source_timer_specs = resolve_source_timer_specs(
                raw_catalog, source_sha,
                lambda sha, path: _read_catalog_source(args.catalog, sha, path),
            )
            catalog = normalize_catalog_for_plan(
                raw_catalog, source_sha, source_sha, args.tool_sha, digest,
                source_timer_specs,
            )
            catalog["sourceResolution"] = source_resolution
            snapshot = _read_inventory_snapshot(args.inventory)
            _write_plan_bundle(catalog, snapshot, args.out, args.candidate_dir)
        elif args.command == "verify-job-plan":
            plan = _verify_plan_evidence(args.plan)
            if plan.get("tool") != {
                "repo": "products/alpha/alpha_ci", "resolvedSha": args.tool_sha,
                "entrypointSha256": digest,
            }:
                raise AuthorizationError("plan tool identity differs from current clean tool")
            _write_json(None, verify_job_plan(plan, _read_inventory_snapshot(args.inventory)))
        elif args.command == "authorize-job-xml":
            if args.confirm != "APPLY":
                raise AuthorizationError("confirmation must be APPLY")
            plan = _verify_plan_evidence(args.plan)
            tool = {"repo": "products/alpha/alpha_ci", "resolvedSha": args.tool_sha,
                    "entrypointSha256": digest}
            authorized = authorize_apply(
                plan, args.plan_sha256, _read_inventory_snapshot(args.inventory),
                args.allow_path, tool,
            )
            candidate = _evidence_bytes(
                pathlib.Path(args.plan).parent, authorized["candidateXmlPath"],
                authorized["candidateXmlSha256"], "candidate XML",
            )
            for output, label in ((args.candidate_xml, "candidate XML"),
                                  (args.authorization_out, "apply authorization")):
                if pathlib.Path(output).exists() or pathlib.Path(output).is_symlink():
                    raise AuthorizationError(label + " output must be new")
            _write_new_bytes(args.candidate_xml, candidate, "candidate XML")
            _write_new_json(args.authorization_out, authorized, "apply authorization")
        elif args.command == "plan-restore-job-xml":
            plan = _verify_plan_evidence(args.apply_plan)
            tool = {"repo": "products/alpha/alpha_ci", "resolvedSha": args.tool_sha,
                    "entrypointSha256": digest}
            authorized = _apply_authorization(plan, args.path, tool)
            authorization_path = pathlib.Path(args.apply_authorization)
            authorization_bytes = _regular_file_bytes(
                authorization_path, "apply authorization", authorization_path.parent
            )
            if json.loads(authorization_bytes.decode("utf-8")) != authorized:
                raise AuthorizationError("apply authorization differs from apply plan")
            candidate = _evidence_bytes(
                pathlib.Path(args.apply_plan).parent, authorized["candidateXmlPath"],
                authorized["candidateXmlSha256"], "candidate XML",
            )
            out = pathlib.Path(args.out)
            saved = _regular_file_bytes(
                args.saved_pre_xml, "saved pre-XML", out.parent
            )
            current = _regular_file_bytes(
                args.current_post_apply_xml, "current post-APPLY XML",
                pathlib.Path(args.current_post_apply_xml).parent,
            )
            restore = plan_restore_job_xml(
                authorized, saved, current, tool,
                expected_candidate_xml=candidate,
            )
            expected_saved = out.parent / restore["savedPreXmlPath"]
            if (pathlib.Path(args.saved_pre_xml).resolve() != expected_saved.resolve()
                    or pathlib.Path(args.saved_pre_xml).is_symlink()):
                raise AuthorizationError("saved pre-XML is outside restore payload path")
            _write_new_json(out, restore, "restore plan")
        elif args.command == "authorize-restore-job-xml":
            if args.confirm != "RESTORE":
                raise AuthorizationError("confirmation must be RESTORE")
            plan_path = pathlib.Path(args.plan)
            restore = json.loads(_regular_file_bytes(
                plan_path, "restore plan", plan_path.parent
            ).decode("utf-8"))
            tool = {"repo": "products/alpha/alpha_ci", "resolvedSha": args.tool_sha,
                    "entrypointSha256": digest}
            current = _regular_file_bytes(
                args.current_xml, "current XML", pathlib.Path(args.current_xml).parent
            )
            allowed = authorize_restore_job_xml(
                restore, args.plan_sha256, current, tool,
            )
            saved = _evidence_bytes(
                plan_path.parent, allowed["savedPreXmlPath"],
                allowed["restoreXmlSha256"], "restore XML",
            )
            _write_new_bytes(args.restore_xml, saved, "restore XML")
        elif args.command == "plan-bootstrap-sha-parameter":
            result = create_bootstrap_plan(
                _read_text(args.current_xml), args.job, args.parameter, args.tool_sha,
                digest, args.pipeline_source_sha
            )
            _write_json(args.out, result)
        elif args.command == "plan-parameter-default":
            result = create_parameter_default_plan(
                _read_text(args.current_xml), args.job, args.parameter,
                args.tool_sha, digest
            )
            _write_json(args.out, result)
        elif args.command == "plan-pipeline-scm-adoption":
            result = create_pipeline_scm_adoption_plan(
                _read_text(args.current_xml), args.job, args.tool_sha, digest
            )
            _write_json(args.out, result)
        elif args.command == "apply-bootstrap-sha-parameter":
            if args.confirm != "APPLY":
                raise AuthorizationError("confirmation must be APPLY")
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            candidate = authorize_bootstrap_apply(
                plan_data,
                args.plan_sha256,
                _read_text(args.current_xml),
                args.tool_sha,
                digest,
            )
            pathlib.Path(args.candidate_xml).write_text(candidate, encoding="utf-8")
        elif args.command == "apply-parameter-default":
            if args.confirm != "APPLY":
                raise AuthorizationError("confirmation must be APPLY")
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            candidate = authorize_parameter_default_apply(
                plan_data,
                args.plan_sha256,
                _read_text(args.current_xml),
                args.tool_sha,
                digest,
            )
            pathlib.Path(args.candidate_xml).write_text(candidate, encoding="utf-8")
        elif args.command == "apply-pipeline-scm-adoption":
            if args.confirm != "APPLY":
                raise AuthorizationError("confirmation must be APPLY")
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            candidate = authorize_pipeline_scm_adoption_apply(
                plan_data,
                args.plan_sha256,
                _read_text(args.current_xml),
                args.tool_sha,
                digest,
            )
            pathlib.Path(args.candidate_xml).write_text(candidate, encoding="utf-8")
        elif args.command == "restore-parameter-default":
            if args.confirm != "RESTORE":
                raise AuthorizationError("confirmation must be RESTORE")
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            restored = authorize_parameter_default_restore(
                plan_data,
                args.plan_sha256,
                _read_text(args.current_xml),
                _read_text(args.saved_xml),
                args.tool_sha,
                digest,
            )
            pathlib.Path(args.restore_xml).write_text(restored, encoding="utf-8")
        elif args.command == "restore-pipeline-scm-adoption":
            if args.confirm != "RESTORE":
                raise AuthorizationError("confirmation must be RESTORE")
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            restored = authorize_pipeline_scm_adoption_restore(
                plan_data,
                args.plan_sha256,
                _read_text(args.current_xml),
                _read_text(args.saved_xml),
                args.tool_sha,
                digest,
            )
            pathlib.Path(args.restore_xml).write_text(restored, encoding="utf-8")
        elif args.command == "restore-bootstrap-sha-parameter":
            if args.confirm != "RESTORE":
                raise AuthorizationError("confirmation must be RESTORE")
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            restored = authorize_bootstrap_restore(
                plan_data,
                args.plan_sha256,
                _read_text(args.current_xml),
                _read_text(args.saved_xml),
                args.tool_sha,
                digest,
            )
            pathlib.Path(args.restore_xml).write_text(restored, encoding="utf-8")
        elif args.command == "verify-parameter-default":
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            verify_parameter_default_applied(
                plan_data,
                args.plan_sha256,
                _read_text(args.current_xml),
                args.tool_sha,
                digest,
            )
        elif args.command == "verify-pipeline-scm-adoption":
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            verify_pipeline_scm_adoption_applied(
                plan_data,
                args.plan_sha256,
                _read_text(args.current_xml),
                args.tool_sha,
                digest,
            )
        elif args.command == "verify-parameter-default-restore":
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            verify_parameter_default_restored(
                plan_data,
                args.plan_sha256,
                _read_text(args.current_xml),
                _read_text(args.saved_xml),
                args.tool_sha,
                digest,
            )
        elif args.command == "verify-pipeline-scm-adoption-restore":
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            verify_pipeline_scm_adoption_restored(
                plan_data,
                args.plan_sha256,
                _read_text(args.current_xml),
                _read_text(args.saved_xml),
                args.tool_sha,
                digest,
            )
        else:
            plan_data = json.loads(_read_text(args.plan))
            if args.job != plan_data.get("jobPath"):
                raise AuthorizationError("requested Jenkins job differs from plan")
            if args.command == "verify-bootstrap-sha-parameter":
                verify_bootstrap_applied(
                    plan_data,
                    args.plan_sha256,
                    _read_text(args.current_xml),
                    args.tool_sha,
                    digest,
                )
            else:
                verify_bootstrap_restored(
                    plan_data,
                    args.plan_sha256,
                    _read_text(args.current_xml),
                    _read_text(args.saved_xml),
                    args.tool_sha,
                    digest,
                )
    except (AuthorizationError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
