from .profiles import registered_profiles
from .protocol import FEATURES, SUPPORTED_PROTOCOL_MAJORS


def execution_data(options):
    requested = "async" if options["async"] else (
        "wait" if options["wait"] else "immediate"
    )
    return {"requested": requested, "actual": "immediate"}


def capability_data(profile, options):
    del profile
    return {
        "supportedProtocolMajors": list(SUPPORTED_PROTOCOL_MAJORS),
        "schemas": [
            "jx://schemas/v1/envelope",
            "jx://schemas/v1/error",
            "jx://schemas/v1/capabilities-result",
            "jx://schemas/v1/doctor-result",
            "jx://schemas/v1/observation-result",
            "jx://schemas/v1/context-result",
            "jx://schemas/v1/diagnosis-result",
            "jx://schemas/v1/history-result",
            "jx://schemas/v1/operations-result",
            "jx://schemas/v1/extended-result",
            "jx://schemas/v1/control-result",
            "jx://schemas/v1/gate-result",
            "jx://schemas/v1/config-result",
            "jx://schemas/v1/evidence-manifest",
        ],
        "profiles": [
            {"name": item["name"], "version": item["version"]}
            for item in registered_profiles()
        ],
        "features": {
            category: [
                {"name": name, "state": state} for name, state in items
            ] for category, items in FEATURES.items()
        },
        "flags": {
            "implemented": [
                "--protocol", "--json", "--jsonl", "-y", "--yes",
                "--async", "--wait", "--profile", "--limit", "--timeout",
                "--failed", "--new-failures", "--baseline", "--text", "--tail", "--stage", "--contains",
                "--last-green", "--baseline-limit", "--kind", "--state", "--id",
                "--idempotency-key", "--branch", "--sha", "--approve",
                "--cursor", "--worker-timeout", "--plan", "--param", "--confirm",
                "--head", "--stage-id", "--any-of", "--ignore-case", "--stage-limit", "--build-limit",
                "--download", "--from-xml", "--parameter", "--source-sha", "--expected-timer", "--out",
            ],
            "planned": [
                "--lease-file", "--approval-file",
                "--evidence-tier", "--fields",
            ],
            "yes": {
                "nonInteractive": True,
                "impliesJson": True,
                "asyncUnlessWait": True,
                "bypassesPolicy": False,
            },
        },
        "backends": [{"name": "jkit", "supportedVersions": ["0.6.0-ext.2", "0.6.0-ext.3", "0.6.0-ext.4", "0.10.1-ext.1", "0.10.1-ext.2", "0.10.1-ext.3", "0.10.1-ext.4", "0.10.1-ext.5"]}],
        "stage": 5,
        "machineDefaults": dict(options),
        "execution": execution_data(options),
        "disabled": {
            "jenkinsReads": False,
            "jenkinsBuilds": False,
            "jenkinsMutations": False,
            "shellRouting": False,
        },
    }
