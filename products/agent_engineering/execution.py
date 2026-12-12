from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adapters import preflight_provider
from .audit import redact_payload, redact_text
from .contracts import (
    ContractValidationError,
    load_json,
    validate_approval_record,
    validate_credential_scope,
    validate_execution_plan,
    validate_task_descriptor,
)
from .source_packets import ROOT


ALLOWED_MODULE_COMMANDS = {
    "products.agent_engineering.validator",
    "products.agent_engineering.readiness",
    "products.physical_ai_research_evaluation_harness.harness",
}
INTERNAL_RENEWAL_REQUEST = "products/agent_engineering/fixtures/approval-requests/internal-dry-run-renewal.request.json"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def stable_digest(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def load_execution_bundle(plan_path: str | Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    plan = validate_execution_plan(load_json(plan_path))
    task = validate_task_descriptor(load_json(ROOT / plan["task_descriptor_ref"]))
    approval = validate_approval_record(load_json(ROOT / plan["approval_ref"]))
    credential_scope = validate_credential_scope(load_json(ROOT / plan["credential_scope_ref"]))
    validate_execution_bundle(plan, task, approval, credential_scope)
    return plan, task, approval, credential_scope


def validate_execution_bundle(
    plan: dict[str, Any],
    task: dict[str, Any],
    approval: dict[str, Any],
    credential_scope: dict[str, Any],
) -> dict[str, Any]:
    validate_execution_plan(plan)
    validate_task_descriptor(task)
    validate_approval_record(approval)
    validate_credential_scope(credential_scope)
    if plan["task_id"] != task["task_id"]:
        raise ContractValidationError("ExecutionPlan.task_id does not match TaskDescriptor.task_id")
    if approval["task_id"] != task["task_id"]:
        raise ContractValidationError("ApprovalRecord.task_id does not match TaskDescriptor.task_id")
    if credential_scope["task_id"] != task["task_id"]:
        raise ContractValidationError("CredentialScope.task_id does not match TaskDescriptor.task_id")
    if credential_scope["provider"] != plan["provider"]:
        raise ContractValidationError("CredentialScope.provider does not match ExecutionPlan.provider")
    preflight_provider(task, plan["provider"])
    if approval["external_actions_authorized"] or approval["credential_use_authorized"] or approval["network_authorized"]:
        raise ContractValidationError("ExecutionPlan current gate only accepts no-network/no-credential/no-external approvals")
    if credential_scope["credential_use"] != "none":
        raise ContractValidationError("ExecutionPlan current gate only accepts credential_use=none")
    validate_commands(plan)
    return {"plan": plan, "task": task, "approval": approval, "credential_scope": credential_scope}


def validate_commands(plan: dict[str, Any]) -> None:
    for command in plan["commands"]:
        argv = command["argv"]
        if argv[0] != "python3":
            raise ContractValidationError(f"ExecutionPlan command must start with python3: {command['name']}")
        if len(argv) < 3 or argv[1] != "-m":
            raise ContractValidationError(f"ExecutionPlan command must use python3 -m: {command['name']}")
        if argv[2] not in ALLOWED_MODULE_COMMANDS:
            raise ContractValidationError(f"ExecutionPlan command module is not allowed: {argv[2]}")


def execution_report(
    plan: dict[str, Any],
    task: dict[str, Any],
    approval: dict[str, Any],
    credential_scope: dict[str, Any],
    command_results: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    expected_artifacts = [
        {
            "path": path,
            "exists": repo_path(path).exists(),
        }
        for path in plan["expected_artifacts"]
    ]
    status = "succeeded" if command_results and all(result["returncode"] == 0 for result in command_results) else "preflighted"
    if command_results and not all(artifact["exists"] for artifact in expected_artifacts):
        status = "artifact-missing"
    return {
        "schema_version": "execution-report-v1",
        "execution_id": plan["execution_id"],
        "task_id": task["task_id"],
        "provider": plan["provider"],
        "status": status,
        "generated_at": utc_now(),
        "approval_id": approval["approval_id"],
        "credential_scope_id": credential_scope["scope_id"],
        "external_actions_authorized": False,
        "credential_use": credential_scope["credential_use"],
        "network": plan["worktree_policy"]["network"],
        "plan_digest": stable_digest(plan),
        "command_results": redact_payload(command_results or []),
        "expected_artifacts": expected_artifacts,
    }


def run_execution_plan(plan_path: str | Path, execute: bool = False) -> dict[str, Any]:
    plan, task, approval, credential_scope = load_execution_bundle(plan_path)
    if not execute:
        return execution_report(plan, task, approval, credential_scope)

    output_dir = repo_path(plan["output_dir"])
    if output_dir.exists() and plan["worktree_policy"].get("requires_clean_output_dir") is True:
        raise ContractValidationError(f"ExecutionPlan output_dir already exists: {plan['output_dir']}")

    command_results = []
    for command in plan["commands"]:
        completed = subprocess.run(
            command["argv"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        command_results.append(
            {
                "name": command["name"],
                "argv": redact_payload(command["argv"]),
                "returncode": completed.returncode,
                "stdout": redact_text(completed.stdout or "")[-4000:],
                "stderr": redact_text(completed.stderr or "")[-4000:],
            }
        )
        if completed.returncode != 0:
            break
    report = execution_report(plan, task, approval, credential_scope, command_results)
    report_path = output_dir / "execution_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(redact_payload(report), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Preflight or run an approved ALCUB3 agent-engineering execution plan.")
    parser.add_argument("plan", type=Path)
    parser.add_argument("--execute", action="store_true", help="Run commands after preflight. Defaults to preflight only.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        report = run_execution_plan(args.plan, execute=args.execute)
    except (ContractValidationError, OSError, json.JSONDecodeError) as exc:
        print("EXECUTION_STATUS=blocked")
        print(f"error={exc}")
        if "ApprovalRecord.expires_at is expired" in str(exc):
            print(f"approval_renewal_request={INTERNAL_RENEWAL_REQUEST}")
        return 1
    if args.json:
        print(json.dumps(redact_payload(report), indent=2, sort_keys=True))
    else:
        print(f"EXECUTION_STATUS={report['status']}")
        print(f"execution_id={report['execution_id']}")
        print(f"provider={report['provider']}")
        print(f"external_actions_authorized={str(report['external_actions_authorized']).lower()}")
    return 0 if report["status"] in {"preflighted", "succeeded"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
