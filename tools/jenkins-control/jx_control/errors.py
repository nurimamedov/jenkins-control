import re


EXIT_SUCCESS = 0
EXIT_USAGE = 2
EXIT_AUTH = 3
EXIT_POLICY = 4
EXIT_PRECONDITION = 5
EXIT_REMOTE = 6
EXIT_UNCERTAIN = 7
EXIT_INTERNAL = 8


READ_ERROR_SPECS = {
    'admin_backend': ('Administration requires jkit 0.10.1-ext.5', EXIT_PRECONDITION, False),
    'admin_approval': ('Request or live state differs from the approved plan', EXIT_POLICY, False),
    'admin_preflight': ('Check input, key, Jenkins permissions and plugin support', EXIT_PRECONDITION, False),
    'admin_uncertain': ('Do not retry. Check admin local receipt with the original key and verify Jenkins state', EXIT_UNCERTAIN, False),
    'invalid_cursor': ('Pagination cursor is invalid or belongs to another query/profile', EXIT_USAGE, False),
    'cursor_expired': ('Pagination snapshot expired; start a new query', EXIT_PRECONDITION, False),
    'pagination_snapshot_limit': ('Pagination snapshot exceeds its supported bound', EXIT_PRECONDITION, False),
    'worker_invalid_request': ('Background request is invalid', EXIT_USAGE, False),
    'worker_profile_mismatch': ('Background result belongs to another source/profile', EXIT_PRECONDITION, False),
    'worker_failed': ('Background worker failed; inspect saved operation state', EXIT_UNCERTAIN, False),
    'worker_unavailable': ('Background worker could not be started or read', EXIT_PRECONDITION, False),
    'worker_source_changed': ('Worker source identity changed', EXIT_PRECONDITION, False),
    'worker_interrupted': ('Worker stopped; inspect and resume the durable operation', EXIT_UNCERTAIN, False),
    'worker_deadline': ('Background operation reached its lifetime limit', EXIT_UNCERTAIN, False),
    'worker_conflict': ('Worker belongs to another request', EXIT_PRECONDITION, False),
    'worker_not_found': ('Background result was not found', EXIT_PRECONDITION, False),
    'destination_exists': ('Destination job already exists', EXIT_PRECONDITION, False),
    'destination_unavailable': ('Cannot establish that the destination is absent', EXIT_REMOTE, False),
    'parent_unavailable': ('Parent must be an accessible existing Jenkins folder', EXIT_PRECONDITION, False),
    'creation_rejected': ('Jenkins rejected the job creation', EXIT_REMOTE, False),
    'job_disabled': ('Jenkins job is disabled or not buildable', EXIT_PRECONDITION, False),
    'submission_rejected': ('Jenkins rejected the build request', EXIT_REMOTE, False),
    'submission_not_sent': ('Build request failed before POST', EXIT_REMOTE, False),
    'control_backend_required': ('Job controls require the supported extended jkit backend', EXIT_PRECONDITION, False),
    'control_invalid_request': ('Job control request or executable job type is invalid', EXIT_USAGE, False),
    'control_confirmation_required': ('Copy requires distinct jobs in the same profile scope and --confirm CREATE', EXIT_POLICY, False),
    'control_request_drift': ('Job control source identity changed', EXIT_PRECONDITION, False),
    'artifact_size_limit': ('Artifact exceeds the 512 MiB download limit', EXIT_REMOTE, False),
    'artifact_backend_required': ('Artifact downloads require jkit 0.10.1-ext.3, 0.10.1-ext.4 or 0.10.1-ext.5', EXIT_PRECONDITION, False),
    'queue_backend_required': ('Queue receipt reads require jkit 0.6.0-ext.3, 0.6.0-ext.4, 0.10.1-ext.1, 0.10.1-ext.2, 0.10.1-ext.3, 0.10.1-ext.4 or 0.10.1-ext.5', EXIT_PRECONDITION, False),
    "invalid_request": ("Request arguments are invalid", EXIT_USAGE, False),
    "invalid_read_target": ("Read target or build selection is invalid", EXIT_USAGE, False),
    "invalid_read_limits": ("Read limits are outside the supported range", EXIT_USAGE, False),
    "backend_unavailable": ("jkit is unavailable", EXIT_PRECONDITION, False),
    "backend_incompatible": ("This adapter requires jkit 0.6.0-ext.2, 0.6.0-ext.3, 0.6.0-ext.4, 0.10.1-ext.1, 0.10.1-ext.2, 0.10.1-ext.3, 0.10.1-ext.4 or 0.10.1-ext.5; earlier versions have known security issues", EXIT_PRECONDITION, False),
    "backend_failed": ("jkit read failed; raw diagnostics withheld", EXIT_REMOTE, False),
    'backend_not_found': ('Selected Jenkins resource was not found or is not visible', EXIT_REMOTE, False),
    'backend_auth': ('Jenkins authentication is required', EXIT_AUTH, False),
    'backend_permission': ('Jenkins denied access to the selected resource', EXIT_AUTH, False),
    'backend_unreachable': ('Jenkins is unreachable; check network or VPN', EXIT_REMOTE, True),
    "backend_timeout": ("jkit read exceeded its deadline", EXIT_REMOTE, True),
    "backend_output_limit": ("Read exceeded its output limit", EXIT_REMOTE, False),
    "backend_invalid_response": ("jkit returned an invalid or inconsistent response", EXIT_REMOTE, False),
    "backend_no_data": ("jkit returned no data for the selected target", EXIT_REMOTE, False),
    "baseline_unavailable": ("A valid older control build or test report is required", EXIT_PRECONDITION, False),
}


GATE_ERROR_SPECS = {
    "control_blocked": ("An uncertain build submission blocks this request", EXIT_UNCERTAIN, False),
    "idempotency_conflict": ("Idempotency key belongs to another request", EXIT_PRECONDITION, False),
    "operation_not_found": ("Operation was not found", EXIT_PRECONDITION, False),
    "stale_operation": ("Operation changed; read its current state", EXIT_PRECONDITION, True),
    "invalid_transition": ("State transition is forbidden", EXIT_PRECONDITION, False),
    "gate_approval_required": ("Exact request hash approval is required", EXIT_POLICY, False),
    "gate_request_drift": ("Gate request identity changed", EXIT_PRECONDITION, False),
    "gate_deadline": ("Gate step exceeded its deadline", EXIT_UNCERTAIN, True),
    "gate_backend_required": ("Gate requires the supported receipt backend", EXIT_PRECONDITION, False),
    "gate_invalid_request": ("Gate request is invalid", EXIT_USAGE, False),
    "gate_interrupted": ("Gate step was interrupted; read the durable operation state", EXIT_UNCERTAIN, False),
    "gate_execution_failed": ("Gate step failed; read the durable operation state", EXIT_INTERNAL, False),
}


CONFIG_ERROR_SPECS = {
    "config_invalid_request": ("Configuration request or XML is invalid", EXIT_USAGE, False),
    "config_request_drift": ("Configuration request identity changed", EXIT_PRECONDITION, False),
    "config_approval_required": ("Exact configuration hash approval is required", EXIT_POLICY, False),
    "config_preimage_mismatch": ("Live configuration differs from the approved baseline", EXIT_PRECONDITION, False),
    "config_readback_mismatch": ("Live configuration failed the approved policy checks", EXIT_PRECONDITION, False),
    "config_backend_required": ("Configuration requires jkit 0.6.0-ext.4, 0.10.1-ext.1, 0.10.1-ext.2, 0.10.1-ext.3, 0.10.1-ext.4 or 0.10.1-ext.5", EXIT_PRECONDITION, False),
    "config_deadline": ("Configuration step exceeded its deadline", EXIT_UNCERTAIN, False),
    "config_interrupted": ("Configuration step interrupted; read the durable operation", EXIT_UNCERTAIN, False),
    "config_execution_failed": ("Configuration step failed; read the durable operation", EXIT_INTERNAL, False),
}


def config_error(code, details=None):
    message, exit_code, retryable = CONFIG_ERROR_SPECS[code]
    return ControlError(code, message, exit_code, retryable, details=details)


def gate_error(code, details=None):
    message, exit_code, retryable = GATE_ERROR_SPECS[code]
    failure = ControlError(code, message, exit_code, retryable, details=details)
    if code == 'control_blocked':
        blocker = failure.details['operationId']
        failure.message = 'Build submission blocked by %s; run jx op reconcile %s' % (blocker, blocker)
        failure.next_actions = reconcile_action(blocker)
    return failure


def reconcile_action(operation_id):
    return [{'command': 'jx op reconcile ' + operation_id,
             'reason': 'Check this submission against the Jenkins queue and build history'}]


def read_error(code):
    message, exit_code, retryable = READ_ERROR_SPECS[code]
    return ControlError(code, message, exit_code, retryable)


LOCAL_ERROR_SPECS = {
    "forbidden_payload": ("Payload cannot be safely processed", 2, False),
    "unsafe_path": ("State path is unsafe", 5, False),
    "unsafe_permissions": ("State permissions are unsafe", 5, False),
    "durability_unavailable": ("Required durability is unavailable", 5, False),
    "journal_identity_changed": ("Journal identity changed", 5, False),
    "doctor_failed": ("Doctor checks failed", 5, False),
    "journal_busy": ("Journal is busy", 5, True),
    "migration_failed": ("Journal migration failed", 8, False),
}
LOCAL_ERROR_DETAIL_FIELDS = {
    "forbidden_payload": (),
    "unsafe_path": (),
    "unsafe_permissions": (),
    "durability_unavailable": (),
    "journal_identity_changed": (),
    "doctor_failed": ("failedChecks",),
    "journal_busy": ("retryAfterMs",),
    "migration_failed": ("schemaVersion",),
}
SAFE_DETAIL_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")


def safe_local_details(code, details):
    if code in GATE_ERROR_SPECS or code in CONFIG_ERROR_SPECS:
        value = {} if details is None else details
        if (type(value) is not dict or
                any(key not in ("operationId", "requestHash") for key in value)):
            raise ValueError("invalid gate error details")
        for key, item in value.items():
            pattern = r"op_[0-9a-f]{64}" if key == "operationId" else r"[0-9a-f]{64}"
            if type(item) is not str or re.fullmatch(pattern, item) is None:
                raise ValueError("invalid gate error details")
        return dict(value)
    if code not in LOCAL_ERROR_SPECS:
        return {} if details is None else details
    value = {} if details is None else details
    if type(value) is not dict:
        raise ValueError("invalid local error details")
    allowed = LOCAL_ERROR_DETAIL_FIELDS[code]
    if any(key not in allowed for key in value):
        raise ValueError("invalid local error details")
    result = {}
    if "retryAfterMs" in value:
        retry = value["retryAfterMs"]
        if type(retry) is not int or retry < 0:
            raise ValueError("invalid local error details")
        result["retryAfterMs"] = retry
    if "schemaVersion" in value:
        version = value["schemaVersion"]
        if type(version) is not int or version < 0:
            raise ValueError("invalid local error details")
        result["schemaVersion"] = version
    if "failedChecks" in value:
        checks = value["failedChecks"]
        if (type(checks) is not list or any(
                type(item) is not str or SAFE_DETAIL_NAME.match(item) is None
                for item in checks)):
            raise ValueError("invalid local error details")
        result["failedChecks"] = list(checks)
    return result


class ControlError(Exception):
    def __init__(self, code, message, exit_code, retryable=False,
                 details=None, next_actions=None):
        if code in LOCAL_ERROR_SPECS:
            message, exit_code, retryable = LOCAL_ERROR_SPECS[code]
            details = safe_local_details(code, details)
        elif code in GATE_ERROR_SPECS:
            message, exit_code, retryable = GATE_ERROR_SPECS[code]
            details = safe_local_details(code, details)
        elif code in CONFIG_ERROR_SPECS:
            message, exit_code, retryable = CONFIG_ERROR_SPECS[code]
            details = safe_local_details(code, details)
        super(ControlError, self).__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.retryable = bool(retryable)
        self.details = {} if details is None else details
        self.next_actions = [] if next_actions is None else next_actions


def local_error(code, details=None, next_actions=None):
    message, exit_code, retryable = LOCAL_ERROR_SPECS[code]
    return ControlError(
        code, message, exit_code, retryable,
        details=details, next_actions=next_actions,
    )
