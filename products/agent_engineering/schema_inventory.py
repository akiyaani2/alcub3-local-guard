from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .contracts import (
    APPROVAL_RECORD_REQUIRED,
    APPROVAL_REQUEST_REQUIRED,
    BENCHMARK_SUITE_REQUIRED,
    CREDENTIAL_SCOPE_REQUIRED,
    CURRENT_SCHEMA_VERSIONS,
    EPIC_PROMOTION_PLAN_REQUIRED,
    EXECUTION_PLAN_REQUIRED,
    RESULT_MANIFEST_REQUIRED,
    SOURCE_PACKET_REQUIRED,
    TASK_DESCRIPTOR_REQUIRED,
    ContractValidationError,
)
from .release_manifest import REQUIRED_KEYS as RELEASE_GATE_MANIFEST_REQUIRED
from .release_report import REQUIRED_REPORT_KEYS as RELEASE_GATE_REPORT_REQUIRED
from .source_packets import ROOT


SCHEMA_DIR = ROOT / "products/agent_engineering/schemas"
JSON_SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
SCHEMA_BASE_ID = "https://alcub3.internal/schemas/agent-engineering"

EVIDENCE_BUNDLE_REQUIRED = {
    "schema_version",
    "generated_at",
    "status",
    "external_actions_authorized",
    "credential_use_authorized",
    "network_authorized",
    "readiness_status",
    "production_readiness_status",
    "live_execution_status",
    "live_execution_blockers",
    "git_provenance",
    "release_gate_commands",
    "file_evidence",
    "approval_request_status",
    "approval_request_id",
    "live_approval_binding_required",
    "approval_request_payload_count",
    "approval_request_payload_hashes",
    "promotion_payload_count",
    "promotion_payload_hashes",
}


@dataclass(frozen=True)
class SchemaSpec:
    contract_type: str
    filename: str
    required: set[str]
    schema_version: str | None


SCHEMA_SPECS = [
    SchemaSpec("TaskDescriptor", "task_descriptor.schema.json", TASK_DESCRIPTOR_REQUIRED, CURRENT_SCHEMA_VERSIONS["TaskDescriptor"]),
    SchemaSpec("SourcePacket", "source_packet.schema.json", SOURCE_PACKET_REQUIRED, CURRENT_SCHEMA_VERSIONS["SourcePacket"]),
    SchemaSpec("BenchmarkSuite", "benchmark_suite.schema.json", BENCHMARK_SUITE_REQUIRED, CURRENT_SCHEMA_VERSIONS["BenchmarkSuite"]),
    SchemaSpec("ResultManifest", "result_manifest.schema.json", RESULT_MANIFEST_REQUIRED, CURRENT_SCHEMA_VERSIONS["ResultManifest"]),
    SchemaSpec("ApprovalRecord", "approval_record.schema.json", APPROVAL_RECORD_REQUIRED, CURRENT_SCHEMA_VERSIONS["ApprovalRecord"]),
    SchemaSpec("ApprovalRequest", "approval_request.schema.json", APPROVAL_REQUEST_REQUIRED, CURRENT_SCHEMA_VERSIONS["ApprovalRequest"]),
    SchemaSpec("CredentialScope", "credential_scope.schema.json", CREDENTIAL_SCOPE_REQUIRED, CURRENT_SCHEMA_VERSIONS["CredentialScope"]),
    SchemaSpec("ExecutionPlan", "execution_plan.schema.json", EXECUTION_PLAN_REQUIRED, CURRENT_SCHEMA_VERSIONS["ExecutionPlan"]),
    SchemaSpec("EpicPromotionPlan", "epic_promotion_plan.schema.json", EPIC_PROMOTION_PLAN_REQUIRED, CURRENT_SCHEMA_VERSIONS["EpicPromotionPlan"]),
    SchemaSpec("ReviewState", "review_state.schema.json", {"state", "human_review_required", "approval_authority"}, None),
    SchemaSpec("ReleaseGateManifest", "release_gate_manifest.schema.json", RELEASE_GATE_MANIFEST_REQUIRED, "agent-engineering-release-gate-manifest-v1"),
    SchemaSpec("ReleaseGateReport", "release_gate_report.schema.json", RELEASE_GATE_REPORT_REQUIRED, "agent-engineering-release-gate-v1"),
    SchemaSpec("EvidenceBundle", "evidence_bundle.schema.json", EVIDENCE_BUNDLE_REQUIRED, "agent-engineering-evidence-bundle-v1"),
]


def load_schema(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict):
        raise ContractValidationError(f"{path} must contain a JSON object")
    return payload


def validate_schema_spec(spec: SchemaSpec) -> dict[str, Any]:
    path = SCHEMA_DIR / spec.filename
    if not path.exists():
        raise ContractValidationError(f"Missing schema file for {spec.contract_type}: {path.relative_to(ROOT)}")
    schema = load_schema(path)
    expected_id = f"{SCHEMA_BASE_ID}/{spec.filename}"
    if schema.get("$schema") != JSON_SCHEMA_DRAFT:
        raise ContractValidationError(f"{spec.filename} must use JSON Schema draft 2020-12")
    if schema.get("$id") != expected_id:
        raise ContractValidationError(f"{spec.filename} $id must be {expected_id}")
    if schema.get("type") != "object":
        raise ContractValidationError(f"{spec.filename} type must be object")
    required = set(schema.get("required", []))
    if required != spec.required:
        missing = sorted(spec.required - required)
        extra = sorted(required - spec.required)
        raise ContractValidationError(f"{spec.filename} required mismatch missing={missing} extra={extra}")
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        raise ContractValidationError(f"{spec.filename} properties must be an object")
    missing_properties = sorted(required - properties.keys())
    if missing_properties:
        raise ContractValidationError(f"{spec.filename} missing properties for required fields: {missing_properties}")
    if spec.schema_version:
        actual_version = properties.get("schema_version", {}).get("const")
        if actual_version != spec.schema_version:
            raise ContractValidationError(f"{spec.filename} schema_version const must be {spec.schema_version}")
    return {
        "contract_type": spec.contract_type,
        "path": str(path.relative_to(ROOT)),
        "required_count": len(required),
        "schema_version": spec.schema_version,
        "status": "green",
    }


def validate_schema_inventory() -> dict[str, Any]:
    expected_files = {spec.filename for spec in SCHEMA_SPECS}
    actual_files = {path.name for path in SCHEMA_DIR.glob("*.schema.json")}
    missing_files = sorted(expected_files - actual_files)
    extra_files = sorted(actual_files - expected_files)
    if missing_files or extra_files:
        raise ContractValidationError(f"Schema inventory mismatch missing={missing_files} extra={extra_files}")
    schemas = [validate_schema_spec(spec) for spec in SCHEMA_SPECS]
    return {
        "schema_version": "agent-engineering-schema-inventory-v1",
        "status": "green",
        "schema_count": len(schemas),
        "schemas": schemas,
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Validate agent-engineering JSON schemas against Python contract definitions.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        report = validate_schema_inventory()
    except (ContractValidationError, OSError, json.JSONDecodeError) as exc:
        if args.json:
            print(json.dumps({"status": "red", "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print("SCHEMA_INVENTORY_STATUS=red")
            print(f"error={exc}")
        return 1

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"SCHEMA_INVENTORY_STATUS={report['status']}")
        print(f"schema_count={report['schema_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
