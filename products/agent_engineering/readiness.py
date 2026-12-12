from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .adapters import PROVIDER_REGISTRY, preflight_provider
from .approval_requests import DEFAULT_APPROVAL_REQUEST, build_approval_request_packet
from .contracts import (
    ContractValidationError,
    load_json,
    validate_approval_request,
    validate_approval_record,
    validate_credential_scope,
    validate_epic_promotion_plan,
    validate_execution_plan,
    validate_task_contract_bundle,
)
from .execution import load_execution_bundle, run_execution_plan
from .promotion import build_promotion_report
from .source_packets import ROOT, compile_source_packet


DEFAULT_TASK = ROOT / "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json"
DEFAULT_APPROVAL = ROOT / "products/agent_engineering/fixtures/approvals/internal-dry-run.approval.json"
DEFAULT_CREDENTIAL_SCOPE = ROOT / "products/agent_engineering/fixtures/credential-scopes/no-credentials.scope.json"
DEFAULT_EXECUTION_PLAN = ROOT / "products/agent_engineering/fixtures/execution-plans/physical-ai-harness.execution-plan.json"
DEFAULT_PROMOTION_PLAN = ROOT / "products/agent_engineering/fixtures/promotions/agent-engineering-epics.dry-run-promotion.json"
EPIC_DIR = ROOT / "products/agent_engineering/github_epics"


def _check(name: str, fn) -> dict[str, Any]:
    try:
        value = fn()
        return {"name": name, "status": "green", "details": value}
    except (ContractValidationError, OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        return {"name": name, "status": "red", "error": str(exc)}


def load_contract_bundle(task_path: str | Path = DEFAULT_TASK) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    task = load_json(task_path)
    source_packet = load_json(ROOT / task["source_packet_ref"])
    benchmark = load_json(ROOT / task["benchmark_suite_ref"])
    validate_task_contract_bundle(task, source_packet, benchmark, ROOT)
    return task, source_packet, benchmark


def audit_epic_inventory(epic_dir: str | Path = EPIC_DIR) -> dict[str, Any]:
    path = Path(epic_dir)
    issue_bodies = sorted(path.glob("issue-body-*.md"))
    if len(issue_bodies) < 8:
        raise ContractValidationError(f"Expected at least 8 local epic bodies, found {len(issue_bodies)}")
    missing_markers = []
    required_markers = ["Goal", "Acceptance Criteria", "Red Lines"]
    for body in issue_bodies:
        text = body.read_text(encoding="utf-8")
        for marker in required_markers:
            if marker not in text:
                missing_markers.append({"path": str(body.relative_to(ROOT)), "marker": marker})
    if missing_markers:
        raise ContractValidationError(f"Epic bodies missing required markers: {missing_markers}")
    return {"epic_count": len(issue_bodies), "paths": [str(path.relative_to(ROOT)) for path in issue_bodies]}


def audit_provider_registry(task: dict[str, Any]) -> dict[str, Any]:
    providers = []
    for provider_id in task["allowed_providers"]:
        spec = preflight_provider(task, provider_id)
        providers.append(
            {
                "provider_id": spec.provider_id,
                "mode": spec.mode,
                "production_status": spec.production_status,
                "network_required": spec.network_required,
                "credentials_required": spec.credentials_required,
                "external_actions_supported": spec.external_actions_supported,
            }
        )
    unused_registered = sorted(set(PROVIDER_REGISTRY) - set(task["allowed_providers"]))
    return {"allowed_provider_count": len(providers), "providers": providers, "unused_registered": unused_registered}


def run_readiness_audit(task_path: str | Path = DEFAULT_TASK) -> dict[str, Any]:
    task_holder: dict[str, Any] = {}
    source_holder: dict[str, Any] = {}
    benchmark_holder: dict[str, Any] = {}

    def bundle_check() -> dict[str, Any]:
        task, source_packet, benchmark = load_contract_bundle(task_path)
        task_holder["task"] = task
        source_holder["source_packet"] = source_packet
        benchmark_holder["benchmark"] = benchmark
        return {
            "task_id": task["task_id"],
            "source_packet_id": source_packet["source_packet_id"],
            "benchmark_suite_id": benchmark["benchmark_suite_id"],
            "evaluation_lanes": task.get("evaluation_lanes", []),
        }

    checks = [_check("contract_bundle", bundle_check)]

    def source_proofs_check() -> dict[str, Any]:
        source_packet = source_holder.get("source_packet")
        if not source_packet:
            _, source_packet, _ = load_contract_bundle(task_path)
        compiled = compile_source_packet(source_packet, ROOT)
        return {"source_count": compiled["source_count"], "sources": compiled["sources"]}

    checks.append(_check("source_file_proofs", source_proofs_check))

    def provider_check() -> dict[str, Any]:
        task = task_holder.get("task")
        if not task:
            task, _, _ = load_contract_bundle(task_path)
        return audit_provider_registry(task)

    checks.append(_check("provider_registry", provider_check))
    checks.append(_check("local_epic_inventory", audit_epic_inventory))

    def approval_check() -> dict[str, Any]:
        approval = validate_approval_record(load_json(DEFAULT_APPROVAL))
        return {
            "approval_id": approval["approval_id"],
            "decision": approval["decision"],
            "external_actions_authorized": approval["external_actions_authorized"],
        }

    checks.append(_check("approval_gate", approval_check))

    def credential_check() -> dict[str, Any]:
        scope = validate_credential_scope(load_json(DEFAULT_CREDENTIAL_SCOPE))
        return {
            "scope_id": scope["scope_id"],
            "credential_use": scope["credential_use"],
            "secrets_allowed": scope["secrets_allowed"],
        }

    checks.append(_check("credential_scope", credential_check))

    def execution_check() -> dict[str, Any]:
        plan = validate_execution_plan(load_json(DEFAULT_EXECUTION_PLAN))
        load_execution_bundle(DEFAULT_EXECUTION_PLAN)
        report = run_execution_plan(DEFAULT_EXECUTION_PLAN, execute=False)
        return {
            "execution_id": plan["execution_id"],
            "status": report["status"],
            "command_count": len(plan["commands"]),
        }

    checks.append(_check("execution_plan", execution_check))

    def promotion_check() -> dict[str, Any]:
        plan = validate_epic_promotion_plan(load_json(DEFAULT_PROMOTION_PLAN))
        report = build_promotion_report(DEFAULT_PROMOTION_PLAN)
        return {
            "promotion_id": plan["promotion_id"],
            "status": report["status"],
            "would_create_count": report["would_create_count"],
            "external_actions_authorized": report["external_actions_authorized"],
        }

    checks.append(_check("epic_promotion_dry_run", promotion_check))

    def approval_request_check() -> dict[str, Any]:
        request = validate_approval_request(load_json(DEFAULT_APPROVAL_REQUEST))
        packet = build_approval_request_packet(DEFAULT_APPROVAL_REQUEST)
        return {
            "request_id": request["request_id"],
            "status": packet["status"],
            "issue_payload_count": packet["issue_payload_count"],
            "external_actions_authorized": packet["external_actions_authorized"],
        }

    checks.append(_check("approval_request_packet", approval_request_check))

    status = "green" if all(check["status"] == "green" for check in checks) else "red"
    return {"status": status, "checks": checks}


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Audit ALCUB3 agent-engineering production readiness.")
    parser.add_argument("--task", type=Path, default=DEFAULT_TASK)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    result = run_readiness_audit(args.task)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"READINESS_STATUS={result['status']}")
        for check in result["checks"]:
            line = f"{check['name']}={check['status']}"
            if check["status"] != "green":
                line += f" error={check['error']}"
            print(line)
    return 0 if result["status"] == "green" else 1


if __name__ == "__main__":
    raise SystemExit(main())
