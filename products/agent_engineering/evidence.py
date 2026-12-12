from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .artifact_limits import MAX_EVIDENCE_BUNDLE_BYTES
from .audit import SECRET_PATTERNS, redact_payload, stable_digest
from .approval_requests import DEFAULT_APPROVAL_REQUEST, build_approval_request_packet
from .production_readiness import LIVE_EXECUTION_BLOCKERS, build_production_readiness_report
from .promotion import build_promotion_report
from .readiness import DEFAULT_PROMOTION_PLAN, run_readiness_audit
from .release_gate import CONTRACT_FIXTURES, TARGETED_TESTS, git_provenance, release_gate_commands
from .source_packets import ROOT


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

EVIDENCE_FILES = [
    ".github/workflows/agent-engineering-release-gate.yml",
    "products/agent_engineering/README.md",
    "products/agent_engineering/__init__.py",
    "products/agent_engineering/adapters.py",
    "products/agent_engineering/artifact_limits.py",
    "products/agent_engineering/audit.py",
    "products/agent_engineering/contracts.py",
    "products/agent_engineering/evidence.py",
    "products/agent_engineering/approval_requests.py",
    "products/agent_engineering/execution.py",
    "products/agent_engineering/live_boundary_smoke.py",
    "products/agent_engineering/local_runner.py",
    "products/agent_engineering/production_readiness.py",
    "products/agent_engineering/promotion.py",
    "products/agent_engineering/promotion_consistency.py",
    "products/agent_engineering/readiness.py",
    "products/agent_engineering/release_manifest.py",
    "products/agent_engineering/release_gate.py",
    "products/agent_engineering/release_report.py",
    "products/agent_engineering/report_safety.py",
    "products/agent_engineering/schema_inventory.py",
    "products/agent_engineering/source_packets.py",
    "products/agent_engineering/validator.py",
    "products/agent_engineering/fixtures/approval-requests/live-github-promotion.approval-request.json",
    "products/agent_engineering/fixtures/approval-requests/internal-dry-run-renewal.request.json",
    "products/agent_engineering/fixtures/approvals/internal-dry-run.approval.json",
    "products/agent_engineering/fixtures/credential-scopes/no-credentials.scope.json",
    "products/agent_engineering/fixtures/execution-plans/physical-ai-harness.execution-plan.json",
    "products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json",
    "products/agent_engineering/fixtures/local-runner/synthetic-local-review.snapshot.json",
    "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json",
    "products/agent_engineering/fixtures/source-packets/physical-ai-top-opportunities.source-packet.json",
    "products/agent_engineering/fixtures/benchmarks/physical-ai-evaluation.benchmark.json",
    "products/agent_engineering/fixtures/promotions/agent-engineering-epics.dry-run-promotion.json",
    "products/agent_engineering/fixtures/promotions/agent-engineering-epics.live-promotion.template.json",
    "products/agent_engineering/fixtures/release-gates/agent-engineering-release-gate.manifest.json",
    "products/agent_engineering/schemas/approval_record.schema.json",
    "products/agent_engineering/schemas/approval_request.schema.json",
    "products/agent_engineering/schemas/benchmark_suite.schema.json",
    "products/agent_engineering/schemas/credential_scope.schema.json",
    "products/agent_engineering/schemas/evidence_bundle.schema.json",
    "products/agent_engineering/schemas/epic_promotion_plan.schema.json",
    "products/agent_engineering/schemas/execution_plan.schema.json",
    "products/agent_engineering/schemas/release_gate_manifest.schema.json",
    "products/agent_engineering/schemas/release_gate_report.schema.json",
    "products/agent_engineering/schemas/result_manifest.schema.json",
    "products/agent_engineering/schemas/review_state.schema.json",
    "products/agent_engineering/schemas/source_packet.schema.json",
    "products/agent_engineering/schemas/task_descriptor.schema.json",
    "tests/test_agent_engineering_approval_requests.py",
    "tests/test_agent_engineering_contracts.py",
    "tests/test_agent_engineering_ci_workflow.py",
    "tests/test_agent_engineering_execution_gates.py",
    "tests/test_agent_engineering_local_runner.py",
    "tests/test_agent_engineering_evidence.py",
    "tests/test_agent_engineering_readiness.py",
    "tests/test_agent_engineering_schema_inventory.py",
    "tests/test_physical_ai_research_evaluation_harness.py",
]

REQUIRED_PACKAGE_MODULES = {
    str(path.relative_to(ROOT)).replace("\\", "/")
    for path in (ROOT / "products/agent_engineering").glob("*.py")
}
REQUIRED_SCHEMA_FILES = {
    str(path.relative_to(ROOT)).replace("\\", "/")
    for path in (ROOT / "products/agent_engineering/schemas").glob("*.schema.json")
}
REQUIRED_EVIDENCE_FILES = REQUIRED_PACKAGE_MODULES | REQUIRED_SCHEMA_FILES | set(TARGETED_TESTS) | set(CONTRACT_FIXTURES) | {
    ".github/workflows/agent-engineering-release-gate.yml",
    "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json",
    "products/agent_engineering/fixtures/source-packets/physical-ai-top-opportunities.source-packet.json",
    "products/agent_engineering/fixtures/benchmarks/physical-ai-evaluation.benchmark.json",
    "products/agent_engineering/fixtures/release-gates/agent-engineering-release-gate.manifest.json",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with repo_path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_evidence(path: str) -> dict[str, Any]:
    resolved = repo_path(path)
    return {
        "path": path,
        "exists": resolved.exists(),
        "sha256": sha256_file(path) if resolved.exists() else None,
        "byte_size": resolved.stat().st_size if resolved.exists() else None,
    }


def validate_evidence_file_set(paths: list[str] = EVIDENCE_FILES) -> list[str]:
    from .contracts import ContractValidationError

    if len(paths) != len(set(paths)):
        raise ContractValidationError("EvidenceBundle file set must not contain duplicates")
    missing_required = sorted(REQUIRED_EVIDENCE_FILES - set(paths))
    if missing_required:
        raise ContractValidationError(f"EvidenceBundle file set missing required paths: {', '.join(missing_required)}")
    missing_on_disk = sorted(path for path in paths if not repo_path(path).exists())
    if missing_on_disk:
        raise ContractValidationError(f"EvidenceBundle file set references missing paths: {', '.join(missing_on_disk)}")
    return paths


def summarize_git_provenance() -> dict[str, Any]:
    provenance = git_provenance()
    status_short = provenance["status_short"]
    return {
        "head_sha": provenance["head_sha"],
        "branch": provenance["branch"],
        "dirty": provenance["dirty"],
        "status_count": len(status_short),
        "status_digest": stable_digest(status_short),
    }


def json_paths(value: Any, prefix: str = "$") -> list[tuple[str, Any]]:
    paths = [(prefix, value)]
    if isinstance(value, dict):
        for key, item in value.items():
            paths.extend(json_paths(item, f"{prefix}.{key}"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            paths.extend(json_paths(item, f"{prefix}[{index}]"))
    return paths


def has_secret_like_value(value: Any) -> bool:
    if isinstance(value, str):
        return any(pattern.search(value) for pattern in SECRET_PATTERNS)
    if isinstance(value, list):
        return any(has_secret_like_value(item) for item in value)
    if isinstance(value, dict):
        return any(has_secret_like_value(item) for item in value.values())
    return False


def serialized_size(value: Any) -> int:
    return len(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def validate_evidence_bundle_payload(bundle: dict[str, Any]) -> dict[str, Any]:
    missing = sorted(EVIDENCE_BUNDLE_REQUIRED - bundle.keys())
    if missing:
        from .contracts import ContractValidationError

        raise ContractValidationError(f"EvidenceBundle missing required keys: {', '.join(missing)}")
    if bundle["schema_version"] != "agent-engineering-evidence-bundle-v1":
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle.schema_version is not current")
    if bundle["status"] not in {"green", "red"}:
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle.status must be green or red")
    if serialized_size(bundle) > MAX_EVIDENCE_BUNDLE_BYTES:
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle exceeds maximum artifact size")
    if bundle["external_actions_authorized"] or bundle["credential_use_authorized"] or bundle["network_authorized"]:
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle cannot authorize external actions, credentials, or network")
    if bundle["approval_request_status"] != "approval-required":
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle.approval_request_status must be approval-required")
    if bundle["live_approval_binding_required"] is not True:
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle.live_approval_binding_required must be true")
    if not isinstance(bundle["git_provenance"], dict) or "status_short" in bundle["git_provenance"]:
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle.git_provenance must be compact and omit status_short")
    if not isinstance(bundle["file_evidence"], list) or not bundle["file_evidence"]:
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle.file_evidence must be a non-empty list")
    evidence_paths = [item.get("path") for item in bundle["file_evidence"] if isinstance(item, dict)]
    if evidence_paths != EVIDENCE_FILES:
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle.file_evidence paths must match the expected evidence file set")
    if not all(item.get("exists") and item.get("sha256") for item in bundle["file_evidence"] if isinstance(item, dict)):
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle.file_evidence entries must exist and have sha256")
    if has_secret_like_value(bundle):
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle contains unredacted secret-like values")
    forbidden_keys = {"stdout", "stderr", "stdout_tail", "stderr_tail", "body"}
    forbidden_paths = [
        json_path
        for json_path, _value in json_paths(bundle)
        if json_path.rsplit(".", 1)[-1] in forbidden_keys
    ]
    if forbidden_paths:
        from .contracts import ContractValidationError

        raise ContractValidationError(f"EvidenceBundle contains forbidden raw payload fields: {', '.join(forbidden_paths[:5])}")
    return bundle


def build_evidence_bundle(output: str | Path | None = None) -> dict[str, Any]:
    readiness = run_readiness_audit()
    production = build_production_readiness_report()
    promotion = build_promotion_report(DEFAULT_PROMOTION_PLAN)
    approval_request = build_approval_request_packet(DEFAULT_APPROVAL_REQUEST)
    command_manifest = [{"name": name, "argv": argv} for name, argv in release_gate_commands()]
    validate_evidence_file_set()
    bundle = {
        "schema_version": "agent-engineering-evidence-bundle-v1",
        "generated_at": utc_now(),
        "status": "green"
        if readiness["status"] == "green" and production["status"] == "local-production-ready"
        else "red",
        "external_actions_authorized": False,
        "credential_use_authorized": False,
        "network_authorized": False,
        "readiness_status": readiness["status"],
        "production_readiness_status": production["status"],
        "live_execution_status": production["live_execution_status"],
        "live_execution_blockers": LIVE_EXECUTION_BLOCKERS,
        "git_provenance": summarize_git_provenance(),
        "release_gate_commands": command_manifest,
        "file_evidence": [file_evidence(path) for path in EVIDENCE_FILES],
        "approval_request_status": approval_request["status"],
        "approval_request_id": approval_request["request_id"],
        "live_approval_binding_required": True,
        "approval_request_payload_count": approval_request["issue_payload_count"],
        "approval_request_payload_hashes": approval_request["issue_payload_hashes"],
        "promotion_payload_count": len(promotion["issue_payloads"]),
        "promotion_payload_hashes": [
            {
                "title": payload["title"],
                "source_path": payload["source_path"],
                "source_sha256": payload["source_sha256"],
                "payload_digest": stable_digest(payload),
            }
            for payload in promotion["issue_payloads"]
        ],
    }
    bundle = redact_payload(bundle)
    validate_evidence_bundle_payload(bundle)
    if output:
        resolved = repo_path(output)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return bundle


def validate_evidence_bundle_file(path: str | Path) -> dict[str, Any]:
    resolved = repo_path(path)
    try:
        if resolved.stat().st_size > MAX_EVIDENCE_BUNDLE_BYTES:
            from .contracts import ContractValidationError

            raise ContractValidationError("EvidenceBundle file exceeds maximum artifact size")
        payload = json.loads(resolved.read_text(encoding="utf-8"))
    except OSError as exc:
        from .contracts import ContractValidationError

        raise ContractValidationError(f"EvidenceBundle file could not be read: {exc}") from exc
    except json.JSONDecodeError as exc:
        from .contracts import ContractValidationError

        raise ContractValidationError(f"EvidenceBundle file is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        from .contracts import ContractValidationError

        raise ContractValidationError("EvidenceBundle file must contain a JSON object")
    return validate_evidence_bundle_payload(payload)


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Build a sanitized ALCUB3 agent-engineering evidence bundle.")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--validate", type=Path, help="Validate an existing evidence bundle file instead of building one.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    if args.validate:
        bundle = validate_evidence_bundle_file(args.validate)
    else:
        bundle = build_evidence_bundle(args.output)
    if args.json:
        print(json.dumps(bundle, indent=2, sort_keys=True))
    else:
        print(f"EVIDENCE_BUNDLE_STATUS={bundle['status']}")
        print(f"promotion_payload_count={bundle['promotion_payload_count']}")
        print(f"external_actions_authorized={str(bundle['external_actions_authorized']).lower()}")
    return 0 if bundle["status"] == "green" else 1


if __name__ == "__main__":
    raise SystemExit(main())
