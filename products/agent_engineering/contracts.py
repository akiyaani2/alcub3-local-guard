from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ContractValidationError(ValueError):
    """Raised when an agent-engineering contract is not executable."""


TASK_DESCRIPTOR_REQUIRED = {
    "schema_version",
    "task_id",
    "task_type",
    "owner",
    "source_packet_ref",
    "benchmark_suite_ref",
    "allowed_providers",
    "sandbox_policy",
    "approval_requirements",
    "acceptance_criteria",
    "result_manifest_expectation",
    "budget",
    "rollback",
}

SOURCE_PACKET_REQUIRED = {
    "schema_version",
    "source_packet_id",
    "owner",
    "classification",
    "allowed_use",
    "sources",
    "opportunity_refs",
    "claim_boundaries",
    "red_lines",
}

BENCHMARK_SUITE_REQUIRED = {
    "schema_version",
    "benchmark_suite_id",
    "owner",
    "task_family",
    "cases",
    "metrics",
    "negative_cases",
}

RESULT_MANIFEST_REQUIRED = {
    "schema_version",
    "result_id",
    "task_id",
    "status",
    "provider",
    "source_packet_ref",
    "benchmark_suite_ref",
    "adapter_trace_id",
    "failure_class",
    "external_actions_authorized",
    "outputs",
    "metrics",
    "provenance",
    "review_state",
    "claim_boundary",
    "red_lines",
}

APPROVAL_RECORD_REQUIRED = {
    "schema_version",
    "approval_id",
    "task_id",
    "approval_authority",
    "decision",
    "allowed_actions",
    "external_actions_authorized",
    "credential_use_authorized",
    "network_authorized",
    "expires_at",
    "evidence_refs",
}

APPROVAL_REQUEST_REQUIRED = {
    "schema_version",
    "request_id",
    "task_id",
    "requested_decision",
    "requested_by",
    "approval_authority",
    "promotion_plan_ref",
    "requested_actions",
    "external_actions_requested",
    "credential_use_requested",
    "network_requested",
    "safety_controls",
    "not_authorized",
    "expires_at",
    "evidence_refs",
    "approval_record_template",
}

CREDENTIAL_SCOPE_REQUIRED = {
    "schema_version",
    "scope_id",
    "task_id",
    "provider",
    "credential_use",
    "secrets_allowed",
    "network_allowed",
    "external_actions_allowed",
    "approved_by",
    "expires_at",
}

EXECUTION_PLAN_REQUIRED = {
    "schema_version",
    "execution_id",
    "task_id",
    "provider",
    "task_descriptor_ref",
    "approval_ref",
    "credential_scope_ref",
    "worktree_policy",
    "commands",
    "output_dir",
    "expected_artifacts",
}

EPIC_PROMOTION_PLAN_REQUIRED = {
    "schema_version",
    "promotion_id",
    "mode",
    "source_epic_dir",
    "destination",
    "approval_ref",
    "issue_bodies",
    "external_actions_authorized",
}

VALID_STATUSES = {"green", "yellow", "blocked", "rejected", "approved-for-agent-build"}
VALID_RESULT_STATUSES = {"succeeded", "failed", "blocked", "partial"}
VALID_APPROVAL_DECISIONS = {
    "not-approved",
    "approved-internal-dry-run",
    "approved-live-provider",
    "approved-external-action",
}
VALID_CREDENTIAL_USES = {"none", "read-only", "scoped-live"}
VALID_PROMOTION_MODES = {"dry-run", "live-github"}
CURRENT_SCHEMA_VERSIONS = {
    "TaskDescriptor": "agent-task-v1",
    "SourcePacket": "source-packet-v1",
    "BenchmarkSuite": "benchmark-suite-v1",
    "ResultManifest": "result-manifest-v1",
    "ApprovalRecord": "approval-record-v1",
    "ApprovalRequest": "approval-request-v1",
    "CredentialScope": "credential-scope-v1",
    "ExecutionPlan": "execution-plan-v1",
    "EpicPromotionPlan": "epic-promotion-plan-v1",
}


def load_json(path: str | Path) -> dict[str, Any]:
    import json

    resolved = Path(path)
    with resolved.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict):
        raise ContractValidationError(f"{resolved} must contain a JSON object")
    return payload


def _require_keys(payload: dict[str, Any], required: set[str], label: str) -> None:
    missing = sorted(required - payload.keys())
    if missing:
        raise ContractValidationError(f"{label} missing required keys: {', '.join(missing)}")


def _require_non_empty_list(payload: dict[str, Any], key: str, label: str) -> None:
    value = payload.get(key)
    if not isinstance(value, list) or not value:
        raise ContractValidationError(f"{label}.{key} must be a non-empty list")


def _require_dict(payload: dict[str, Any], key: str, label: str) -> None:
    if not isinstance(payload.get(key), dict):
        raise ContractValidationError(f"{label}.{key} must be an object")


def _require_bool(payload: dict[str, Any], key: str, label: str) -> None:
    if not isinstance(payload.get(key), bool):
        raise ContractValidationError(f"{label}.{key} must be a boolean")


def _require_schema_version(payload: dict[str, Any], label: str) -> None:
    expected = CURRENT_SCHEMA_VERSIONS[label]
    if payload.get("schema_version") != expected:
        raise ContractValidationError(f"{label}.schema_version must be {expected}")


def _require_unique_strings(values: list[Any], label: str) -> None:
    if not all(isinstance(value, str) and value.strip() for value in values):
        raise ContractValidationError(f"{label} must contain only non-empty strings")
    if len(set(values)) != len(values):
        raise ContractValidationError(f"{label} must not contain duplicates")


def _as_relative_path(value: str, label: str) -> Path:
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        raise ContractValidationError(f"{label} must be a repo-relative path without '..'")
    return path


def _parse_utc_timestamp(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ContractValidationError(f"{label} must be a UTC timestamp ending in Z")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ContractValidationError(f"{label} must be an ISO-8601 UTC timestamp") from exc


def _require_not_expired(value: Any, label: str) -> None:
    expires_at = _parse_utc_timestamp(value, label)
    if expires_at <= datetime.now(timezone.utc):
        raise ContractValidationError(f"{label} is expired")


def validate_task_descriptor(payload: dict[str, Any]) -> dict[str, Any]:
    _require_keys(payload, TASK_DESCRIPTOR_REQUIRED, "TaskDescriptor")
    _require_schema_version(payload, "TaskDescriptor")
    _require_non_empty_list(payload, "allowed_providers", "TaskDescriptor")
    _require_unique_strings(payload["allowed_providers"], "TaskDescriptor.allowed_providers")
    _require_non_empty_list(payload, "acceptance_criteria", "TaskDescriptor")
    _require_unique_strings(payload["acceptance_criteria"], "TaskDescriptor.acceptance_criteria")
    _require_dict(payload, "sandbox_policy", "TaskDescriptor")
    _require_dict(payload, "approval_requirements", "TaskDescriptor")
    _require_dict(payload, "budget", "TaskDescriptor")
    _require_dict(payload, "rollback", "TaskDescriptor")
    _require_dict(payload, "result_manifest_expectation", "TaskDescriptor")
    _as_relative_path(payload["source_packet_ref"], "TaskDescriptor.source_packet_ref")
    _as_relative_path(payload["benchmark_suite_ref"], "TaskDescriptor.benchmark_suite_ref")
    if payload["sandbox_policy"].get("network") != "disabled":
        raise ContractValidationError("TaskDescriptor.sandbox_policy.network must be disabled for current gate")
    if payload["sandbox_policy"].get("external_credentials") != "forbidden":
        raise ContractValidationError("TaskDescriptor.sandbox_policy.external_credentials must be forbidden")
    if payload["approval_requirements"].get("external_actions") != "not_authorized":
        raise ContractValidationError("TaskDescriptor external actions must be not_authorized")
    if payload["approval_requirements"].get("human_review_required") is not True:
        raise ContractValidationError("TaskDescriptor.approval_requirements.human_review_required must be true")
    if payload["budget"].get("max_network_calls") != 0:
        raise ContractValidationError("TaskDescriptor.budget.max_network_calls must be 0")
    if payload["budget"].get("max_external_actions") != 0:
        raise ContractValidationError("TaskDescriptor.budget.max_external_actions must be 0")
    if not isinstance(payload["budget"].get("max_wall_clock_seconds"), int) or payload["budget"]["max_wall_clock_seconds"] <= 0:
        raise ContractValidationError("TaskDescriptor.budget.max_wall_clock_seconds must be a positive integer")
    if payload["rollback"].get("destructive_actions_required") is not False:
        raise ContractValidationError("TaskDescriptor.rollback.destructive_actions_required must be false")
    return payload


def validate_source_packet(payload: dict[str, Any]) -> dict[str, Any]:
    _require_keys(payload, SOURCE_PACKET_REQUIRED, "SourcePacket")
    _require_schema_version(payload, "SourcePacket")
    _require_non_empty_list(payload, "sources", "SourcePacket")
    _require_non_empty_list(payload, "claim_boundaries", "SourcePacket")
    _require_non_empty_list(payload, "red_lines", "SourcePacket")
    _require_unique_strings(payload["claim_boundaries"], "SourcePacket.claim_boundaries")
    _require_unique_strings(payload["red_lines"], "SourcePacket.red_lines")
    if payload["allowed_use"] != "internal_definition_and_evaluation_only":
        raise ContractValidationError("SourcePacket.allowed_use must be internal_definition_and_evaluation_only")
    refs = set()
    for source in payload["sources"]:
        if not isinstance(source, dict) or not source.get("ref") or not source.get("path"):
            raise ContractValidationError("SourcePacket.sources entries require ref and path")
        if source["ref"] in refs:
            raise ContractValidationError(f"SourcePacket.sources duplicate ref: {source['ref']}")
        refs.add(source["ref"])
        _as_relative_path(source["path"], "SourcePacket.sources.path")
    return payload


def validate_benchmark_suite(payload: dict[str, Any]) -> dict[str, Any]:
    _require_keys(payload, BENCHMARK_SUITE_REQUIRED, "BenchmarkSuite")
    _require_schema_version(payload, "BenchmarkSuite")
    _require_non_empty_list(payload, "cases", "BenchmarkSuite")
    _require_non_empty_list(payload, "metrics", "BenchmarkSuite")
    _require_non_empty_list(payload, "negative_cases", "BenchmarkSuite")
    _require_unique_strings(payload["metrics"], "BenchmarkSuite.metrics")
    case_ids = {case.get("case_id") for case in payload["cases"] if isinstance(case, dict)}
    if len(case_ids) != len(payload["cases"]):
        raise ContractValidationError("BenchmarkSuite cases require unique case_id values")
    negative_case_ids = {case.get("case_id") for case in payload["negative_cases"] if isinstance(case, dict)}
    if len(negative_case_ids) != len(payload["negative_cases"]):
        raise ContractValidationError("BenchmarkSuite negative cases require unique case_id values")
    return payload


def validate_review_state(payload: dict[str, Any]) -> dict[str, Any]:
    _require_keys(payload, {"state", "human_review_required", "approval_authority"}, "ReviewState")
    if payload["state"] not in VALID_STATUSES:
        raise ContractValidationError(f"ReviewState.state must be one of {sorted(VALID_STATUSES)}")
    if payload["human_review_required"] is not True:
        raise ContractValidationError("ReviewState.human_review_required must be true")
    return payload


def validate_result_manifest(payload: dict[str, Any]) -> dict[str, Any]:
    _require_keys(payload, RESULT_MANIFEST_REQUIRED, "ResultManifest")
    _require_schema_version(payload, "ResultManifest")
    if payload["status"] not in VALID_RESULT_STATUSES:
        raise ContractValidationError(f"ResultManifest.status must be one of {sorted(VALID_RESULT_STATUSES)}")
    _as_relative_path(payload["source_packet_ref"], "ResultManifest.source_packet_ref")
    _as_relative_path(payload["benchmark_suite_ref"], "ResultManifest.benchmark_suite_ref")
    _require_bool(payload, "external_actions_authorized", "ResultManifest")
    if payload["external_actions_authorized"] is not False:
        raise ContractValidationError("ResultManifest.external_actions_authorized must be false for current gate")
    _require_non_empty_list(payload, "outputs", "ResultManifest")
    _require_dict(payload, "metrics", "ResultManifest")
    _require_dict(payload, "provenance", "ResultManifest")
    _require_non_empty_list(payload, "claim_boundary", "ResultManifest")
    _require_non_empty_list(payload, "red_lines", "ResultManifest")
    validate_review_state(payload["review_state"])
    return payload


def validate_approval_record(payload: dict[str, Any]) -> dict[str, Any]:
    _require_keys(payload, APPROVAL_RECORD_REQUIRED, "ApprovalRecord")
    _require_schema_version(payload, "ApprovalRecord")
    _require_non_empty_list(payload, "allowed_actions", "ApprovalRecord")
    _require_non_empty_list(payload, "evidence_refs", "ApprovalRecord")
    _require_unique_strings(payload["allowed_actions"], "ApprovalRecord.allowed_actions")
    if payload["decision"] not in VALID_APPROVAL_DECISIONS:
        raise ContractValidationError(f"ApprovalRecord.decision must be one of {sorted(VALID_APPROVAL_DECISIONS)}")
    _require_bool(payload, "external_actions_authorized", "ApprovalRecord")
    _require_bool(payload, "credential_use_authorized", "ApprovalRecord")
    _require_bool(payload, "network_authorized", "ApprovalRecord")
    _require_not_expired(payload["expires_at"], "ApprovalRecord.expires_at")
    if payload["decision"] in {"not-approved", "approved-internal-dry-run"}:
        if payload["external_actions_authorized"] or payload["credential_use_authorized"] or payload["network_authorized"]:
            raise ContractValidationError("ApprovalRecord internal/no-approval gates cannot authorize network, credentials, or external actions")
    return payload


def validate_approval_request(payload: dict[str, Any]) -> dict[str, Any]:
    _require_keys(payload, APPROVAL_REQUEST_REQUIRED, "ApprovalRequest")
    _require_schema_version(payload, "ApprovalRequest")
    _as_relative_path(payload["promotion_plan_ref"], "ApprovalRequest.promotion_plan_ref")
    _require_non_empty_list(payload, "requested_actions", "ApprovalRequest")
    _require_non_empty_list(payload, "safety_controls", "ApprovalRequest")
    _require_non_empty_list(payload, "not_authorized", "ApprovalRequest")
    _require_non_empty_list(payload, "evidence_refs", "ApprovalRequest")
    _require_unique_strings(payload["requested_actions"], "ApprovalRequest.requested_actions")
    _require_unique_strings(payload["not_authorized"], "ApprovalRequest.not_authorized")
    _require_bool(payload, "external_actions_requested", "ApprovalRequest")
    _require_bool(payload, "credential_use_requested", "ApprovalRequest")
    _require_bool(payload, "network_requested", "ApprovalRequest")
    _require_dict(payload, "approval_record_template", "ApprovalRequest")
    _require_not_expired(payload["expires_at"], "ApprovalRequest.expires_at")
    if payload["requested_decision"] not in VALID_APPROVAL_DECISIONS:
        raise ContractValidationError(f"ApprovalRequest.requested_decision must be one of {sorted(VALID_APPROVAL_DECISIONS)}")
    if (
        payload["external_actions_requested"]
        or payload["credential_use_requested"]
        or payload["network_requested"]
    ) and payload["requested_decision"] != "approved-external-action":
        raise ContractValidationError("ApprovalRequest live external/network/credential requests require approved-external-action")

    template = payload["approval_record_template"]
    expected_template = {
        "schema_version",
        "task_id",
        "approval_authority",
        "decision",
        "allowed_actions",
        "external_actions_authorized",
        "credential_use_authorized",
        "network_authorized",
        "evidence_refs",
    }
    _require_keys(template, expected_template, "ApprovalRequest.approval_record_template")
    if template["task_id"] != payload["task_id"]:
        raise ContractValidationError("ApprovalRequest.approval_record_template.task_id must match request task_id")
    if template["approval_authority"] != payload["approval_authority"]:
        raise ContractValidationError("ApprovalRequest.approval_record_template.approval_authority must match request authority")
    if template["decision"] != payload["requested_decision"]:
        raise ContractValidationError("ApprovalRequest.approval_record_template.decision must match requested_decision")
    _require_bool(template, "external_actions_authorized", "ApprovalRequest.approval_record_template")
    _require_bool(template, "credential_use_authorized", "ApprovalRequest.approval_record_template")
    _require_bool(template, "network_authorized", "ApprovalRequest.approval_record_template")
    if template["external_actions_authorized"] != payload["external_actions_requested"]:
        raise ContractValidationError("ApprovalRequest approval template external-action flag must match request")
    if template["credential_use_authorized"] != payload["credential_use_requested"]:
        raise ContractValidationError("ApprovalRequest approval template credential flag must match request")
    if template["network_authorized"] != payload["network_requested"]:
        raise ContractValidationError("ApprovalRequest approval template network flag must match request")
    return payload


def validate_credential_scope(payload: dict[str, Any]) -> dict[str, Any]:
    _require_keys(payload, CREDENTIAL_SCOPE_REQUIRED, "CredentialScope")
    _require_schema_version(payload, "CredentialScope")
    if payload["credential_use"] not in VALID_CREDENTIAL_USES:
        raise ContractValidationError(f"CredentialScope.credential_use must be one of {sorted(VALID_CREDENTIAL_USES)}")
    _require_bool(payload, "secrets_allowed", "CredentialScope")
    _require_bool(payload, "network_allowed", "CredentialScope")
    _require_bool(payload, "external_actions_allowed", "CredentialScope")
    _require_not_expired(payload["expires_at"], "CredentialScope.expires_at")
    if payload["credential_use"] == "none":
        if payload["secrets_allowed"] or payload["network_allowed"] or payload["external_actions_allowed"]:
            raise ContractValidationError("CredentialScope credential_use=none cannot allow secrets, network, or external actions")
    return payload


def validate_execution_plan(payload: dict[str, Any]) -> dict[str, Any]:
    _require_keys(payload, EXECUTION_PLAN_REQUIRED, "ExecutionPlan")
    _require_schema_version(payload, "ExecutionPlan")
    _as_relative_path(payload["task_descriptor_ref"], "ExecutionPlan.task_descriptor_ref")
    _as_relative_path(payload["approval_ref"], "ExecutionPlan.approval_ref")
    _as_relative_path(payload["credential_scope_ref"], "ExecutionPlan.credential_scope_ref")
    _as_relative_path(payload["output_dir"], "ExecutionPlan.output_dir")
    _require_dict(payload, "worktree_policy", "ExecutionPlan")
    _require_non_empty_list(payload, "commands", "ExecutionPlan")
    _require_non_empty_list(payload, "expected_artifacts", "ExecutionPlan")
    if payload["worktree_policy"].get("destructive_actions_allowed") is not False:
        raise ContractValidationError("ExecutionPlan.worktree_policy.destructive_actions_allowed must be false")
    if payload["worktree_policy"].get("network") != "disabled":
        raise ContractValidationError("ExecutionPlan.worktree_policy.network must be disabled")
    for command in payload["commands"]:
        if not isinstance(command, dict) or not command.get("name") or not command.get("argv"):
            raise ContractValidationError("ExecutionPlan.commands entries require name and argv")
        argv = command["argv"]
        if not isinstance(argv, list) or not argv:
            raise ContractValidationError("ExecutionPlan.commands.argv must be a non-empty list")
        if not all(isinstance(value, str) and value.strip() for value in argv):
            raise ContractValidationError("ExecutionPlan.commands.argv must contain only non-empty strings")
    return payload


def validate_epic_promotion_plan(payload: dict[str, Any]) -> dict[str, Any]:
    _require_keys(payload, EPIC_PROMOTION_PLAN_REQUIRED, "EpicPromotionPlan")
    _require_schema_version(payload, "EpicPromotionPlan")
    if payload["mode"] not in VALID_PROMOTION_MODES:
        raise ContractValidationError(f"EpicPromotionPlan.mode must be one of {sorted(VALID_PROMOTION_MODES)}")
    _as_relative_path(payload["source_epic_dir"], "EpicPromotionPlan.source_epic_dir")
    _as_relative_path(payload["approval_ref"], "EpicPromotionPlan.approval_ref")
    if "approval_request_ref" in payload:
        _as_relative_path(payload["approval_request_ref"], "EpicPromotionPlan.approval_request_ref")
    _require_dict(payload, "destination", "EpicPromotionPlan")
    _require_non_empty_list(payload, "issue_bodies", "EpicPromotionPlan")
    _require_bool(payload, "external_actions_authorized", "EpicPromotionPlan")
    if payload["mode"] == "dry-run" and payload["external_actions_authorized"]:
        raise ContractValidationError("EpicPromotionPlan dry-run cannot authorize external actions")
    if payload["mode"] == "live-github" and not payload["external_actions_authorized"]:
        raise ContractValidationError("EpicPromotionPlan live-github requires explicit external action authorization")
    if payload["mode"] == "live-github" and not payload.get("approval_request_ref"):
        raise ContractValidationError("EpicPromotionPlan live-github requires approval_request_ref")
    for issue in payload["issue_bodies"]:
        if not isinstance(issue, dict) or not issue.get("path") or not issue.get("title"):
            raise ContractValidationError("EpicPromotionPlan.issue_bodies entries require path and title")
        _as_relative_path(issue["path"], "EpicPromotionPlan.issue_bodies.path")
    return payload


def validate_source_packet_files(source_packet: dict[str, Any], root: str | Path) -> dict[str, Any]:
    validate_source_packet(source_packet)
    root_path = Path(root)
    for source in source_packet["sources"]:
        path = root_path / source["path"]
        if not path.exists():
            raise ContractValidationError(f"SourcePacket source path does not exist: {source['path']}")
        if not path.is_file():
            raise ContractValidationError(f"SourcePacket source path is not a file: {source['path']}")
    return source_packet


def validate_task_contract_bundle(
    task: dict[str, Any],
    source_packet: dict[str, Any],
    benchmark: dict[str, Any],
    root: str | Path | None = None,
) -> dict[str, Any]:
    validate_task_descriptor(task)
    if task["source_packet_ref"] != f"products/agent_engineering/fixtures/source-packets/{source_packet['source_packet_id']}.source-packet.json":
        # Keep this as a warning-shaped hard gate for now: fixture bundles must be explicit.
        if not task["source_packet_ref"].endswith(".source-packet.json"):
            raise ContractValidationError("TaskDescriptor.source_packet_ref must point to a .source-packet.json contract")
    validate_source_packet_files(source_packet, root) if root else validate_source_packet(source_packet)
    validate_benchmark_suite(benchmark)
    task_lanes = set(task.get("evaluation_lanes", []))
    benchmark_lanes = {case.get("lane") for case in benchmark["cases"] if isinstance(case, dict) and case.get("lane")}
    if task_lanes and not task_lanes.issubset(benchmark_lanes):
        missing = sorted(task_lanes - benchmark_lanes)
        raise ContractValidationError(f"BenchmarkSuite missing cases for evaluation lanes: {', '.join(missing)}")
    return {"task": task, "source_packet": source_packet, "benchmark": benchmark}


def validate_result_against_task(
    result: dict[str, Any],
    task: dict[str, Any],
    benchmark: dict[str, Any],
) -> dict[str, Any]:
    validate_result_manifest(result)
    validate_task_descriptor(task)
    validate_benchmark_suite(benchmark)
    if result["task_id"] != task["task_id"]:
        raise ContractValidationError("ResultManifest.task_id does not match TaskDescriptor.task_id")
    if result["provider"] not in task["allowed_providers"]:
        raise ContractValidationError(f"ResultManifest.provider is not allowed by task: {result['provider']}")
    if result["source_packet_ref"] != task["source_packet_ref"]:
        raise ContractValidationError("ResultManifest.source_packet_ref does not match TaskDescriptor.source_packet_ref")
    if result["benchmark_suite_ref"] != task["benchmark_suite_ref"]:
        raise ContractValidationError("ResultManifest.benchmark_suite_ref does not match TaskDescriptor.benchmark_suite_ref")
    expected_review_state = task["result_manifest_expectation"].get("review_state")
    if expected_review_state and result["review_state"]["state"] != expected_review_state:
        raise ContractValidationError("ResultManifest.review_state does not match task expectation")
    missing_metrics = [metric for metric in benchmark["metrics"] if metric not in result["metrics"]]
    if missing_metrics:
        raise ContractValidationError(f"ResultManifest missing benchmark metrics: {', '.join(missing_metrics)}")
    return result


def classify_contract(payload: dict[str, Any]) -> str:
    if "result_id" in payload:
        validate_result_manifest(payload)
        return "ResultManifest"
    if "request_id" in payload:
        validate_approval_request(payload)
        return "ApprovalRequest"
    if "approval_id" in payload:
        validate_approval_record(payload)
        return "ApprovalRecord"
    if "scope_id" in payload:
        validate_credential_scope(payload)
        return "CredentialScope"
    if "execution_id" in payload:
        validate_execution_plan(payload)
        return "ExecutionPlan"
    if "promotion_id" in payload:
        validate_epic_promotion_plan(payload)
        return "EpicPromotionPlan"
    if "task_id" in payload:
        validate_task_descriptor(payload)
        return "TaskDescriptor"
    if "source_packet_id" in payload:
        validate_source_packet(payload)
        return "SourcePacket"
    if "benchmark_suite_id" in payload:
        validate_benchmark_suite(payload)
        return "BenchmarkSuite"
    if "state" in payload and "approval_authority" in payload:
        validate_review_state(payload)
        return "ReviewState"
    raise ContractValidationError("Unknown agent-engineering contract type")
