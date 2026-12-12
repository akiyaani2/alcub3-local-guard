from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .audit import redact_payload, redact_text
from .contracts import (
    ContractValidationError,
    load_json,
    validate_approval_request,
    validate_approval_record,
    validate_epic_promotion_plan,
)
from .source_packets import ROOT


REQUIRED_EPIC_MARKERS = ["Goal", "Owners", "Acceptance Criteria", "Red Lines"]


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_live_approval_binding(plan: dict[str, Any], approval: dict[str, Any]) -> dict[str, Any]:
    request_ref = plan.get("approval_request_ref")
    if not request_ref:
        raise ContractValidationError("Live GitHub promotion requires approval_request_ref")
    request = validate_approval_request(load_json(ROOT / request_ref))
    request_plan = validate_epic_promotion_plan(load_json(ROOT / request["promotion_plan_ref"]))
    if request_plan["promotion_id"] != plan["promotion_id"]:
        raise ContractValidationError("Live GitHub approval request promotion_id does not match plan")
    if request_plan["destination"] != plan["destination"]:
        raise ContractValidationError("Live GitHub approval request destination does not match plan")
    if request_plan["issue_bodies"] != plan["issue_bodies"]:
        raise ContractValidationError("Live GitHub approval request issue bodies do not match plan")
    if approval["task_id"] != request["task_id"]:
        raise ContractValidationError("Live GitHub approval task_id does not match approval request")
    if approval["approval_authority"] != request["approval_authority"]:
        raise ContractValidationError("Live GitHub approval authority does not match approval request")
    if approval["decision"] != request["requested_decision"]:
        raise ContractValidationError("Live GitHub approval decision does not match approval request")
    if approval["external_actions_authorized"] != request["external_actions_requested"]:
        raise ContractValidationError("Live GitHub approval external-action flag does not match approval request")
    if approval["credential_use_authorized"] != request["credential_use_requested"]:
        raise ContractValidationError("Live GitHub approval credential flag does not match approval request")
    if approval["network_authorized"] != request["network_requested"]:
        raise ContractValidationError("Live GitHub approval network flag does not match approval request")
    if set(approval["allowed_actions"]) != set(request["requested_actions"]):
        raise ContractValidationError("Live GitHub approval allowed_actions must match approval request")
    if request_ref not in approval["evidence_refs"]:
        raise ContractValidationError("Live GitHub approval evidence_refs must include approval_request_ref")
    return {"request": request, "request_plan": request_plan}


def validate_promotion_bundle(plan: dict[str, Any], approval: dict[str, Any]) -> dict[str, Any]:
    validate_epic_promotion_plan(plan)
    validate_approval_record(approval)
    if plan["mode"] == "live-github":
        if approval["decision"] != "approved-external-action" or not approval["external_actions_authorized"]:
            raise ContractValidationError("Live GitHub promotion requires approved-external-action approval")
        validate_live_approval_binding(plan, approval)
    if plan["mode"] == "dry-run" and approval["external_actions_authorized"]:
        raise ContractValidationError("Dry-run promotion cannot use an external-action approval")
    return {"plan": plan, "approval": approval}


def inspect_issue_body(path: str | Path) -> dict[str, Any]:
    resolved = repo_path(path)
    if not resolved.exists():
        raise ContractValidationError(f"Epic issue body does not exist: {path}")
    text = resolved.read_text(encoding="utf-8")
    missing = [marker for marker in REQUIRED_EPIC_MARKERS if marker not in text]
    if missing:
        raise ContractValidationError(f"Epic issue body missing required markers {missing}: {path}")
    return {
        "path": str(Path(path)),
        "byte_size": len(text.encode("utf-8")),
        "sha256": sha256_text(text),
        "body": text,
        "has_goal": "Goal" in text,
        "has_acceptance_criteria": "Acceptance Criteria" in text,
        "has_red_lines": "Red Lines" in text,
    }


def issue_payload(plan: dict[str, Any], issue: dict[str, Any], inspected: dict[str, Any]) -> dict[str, Any]:
    destination = plan["destination"]
    return {
        "repository": destination["repository"],
        "title": issue["title"],
        "body": inspected["body"],
        "labels": destination.get("labels", []),
        "source_path": inspected["path"],
        "source_sha256": inspected["sha256"],
    }


def build_promotion_report(plan_path: str | Path, output: str | Path | None = None) -> dict[str, Any]:
    plan = validate_epic_promotion_plan(load_json(plan_path))
    approval = validate_approval_record(load_json(ROOT / plan["approval_ref"]))
    validate_promotion_bundle(plan, approval)
    issues = []
    payloads = []
    for issue in plan["issue_bodies"]:
        inspected = inspect_issue_body(issue["path"])
        payloads.append(issue_payload(plan, issue, inspected))
        inspected = {key: value for key, value in inspected.items() if key != "body"}
        inspected["title"] = issue["title"]
        issues.append(inspected)
    status = "dry-run-ready" if plan["mode"] == "dry-run" else "live-ready"
    report = {
        "schema_version": "epic-promotion-report-v1",
        "promotion_id": plan["promotion_id"],
        "mode": plan["mode"],
        "status": status,
        "generated_at": utc_now(),
        "destination": plan["destination"],
        "approval_id": approval["approval_id"],
        "external_actions_authorized": plan["external_actions_authorized"],
        "would_create_count": len(issues),
        "issue_bodies": issues,
        "issue_payloads": payloads,
    }
    if output:
        resolved = repo_path(output)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def gh_issue_create_argv(payload: dict[str, Any]) -> list[str]:
    argv = [
        "gh",
        "issue",
        "create",
        "--repo",
        payload["repository"],
        "--title",
        payload["title"],
        "--body",
        payload["body"],
    ]
    for label in payload["labels"]:
        argv.extend(["--label", label])
    return argv


def execute_live_promotion(
    plan: dict[str, Any],
    approval: dict[str, Any],
    *,
    confirm_external_action: bool,
    confirm_repository: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, Any]:
    validate_promotion_bundle(plan, approval)
    if plan["mode"] != "live-github":
        raise ContractValidationError("Live promotion executor requires mode=live-github")
    repository = plan["destination"]["repository"]
    if not confirm_external_action:
        raise ContractValidationError("Live promotion requires confirm_external_action=true")
    if confirm_repository != repository:
        raise ContractValidationError("Live promotion confirm_repository must match destination repository")

    payloads = []
    for issue in plan["issue_bodies"]:
        inspected = inspect_issue_body(issue["path"])
        payloads.append(issue_payload(plan, issue, inspected))

    results = []
    for payload in payloads:
        argv = gh_issue_create_argv(payload)
        completed = runner(
            argv,
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )
        results.append(
            {
                "title": payload["title"],
                "source_path": payload["source_path"],
                "source_sha256": payload["source_sha256"],
                "argv": [part if part != payload["body"] else "<body omitted>" for part in argv],
                "returncode": completed.returncode,
                "stdout": redact_text(completed.stdout or "")[-4000:],
                "stderr": redact_text(completed.stderr or "")[-4000:],
            }
        )
        if completed.returncode != 0:
            break

    status = "live-created" if len(results) == len(payloads) and all(result["returncode"] == 0 for result in results) else "live-failed"
    return redact_payload({
        "schema_version": "epic-live-promotion-execution-v1",
        "promotion_id": plan["promotion_id"],
        "approval_id": approval["approval_id"],
        "status": status,
        "generated_at": utc_now(),
        "repository": repository,
        "attempted_count": len(results),
        "expected_count": len(payloads),
        "external_actions_authorized": True,
        "results": results,
    })


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Build or execute a guarded promotion for local epic bodies.")
    parser.add_argument("plan", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--execute-live", action="store_true", help="Create live GitHub issues. Requires live approval and confirmations.")
    parser.add_argument("--confirm-external-action", action="store_true", help="Required with --execute-live.")
    parser.add_argument("--confirm-repository", help="Required with --execute-live and must match the plan destination repository.")
    args = parser.parse_args()

    try:
        if args.execute_live:
            plan = validate_epic_promotion_plan(load_json(args.plan))
            approval = validate_approval_record(load_json(ROOT / plan["approval_ref"]))
            report = execute_live_promotion(
                plan,
                approval,
                confirm_external_action=args.confirm_external_action,
                confirm_repository=args.confirm_repository or "",
            )
            if args.output:
                resolved = repo_path(args.output)
                resolved.parent.mkdir(parents=True, exist_ok=True)
                resolved.write_text(json.dumps(redact_payload(report), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        else:
            report = build_promotion_report(args.plan, args.output)
    except ContractValidationError as exc:
        if args.json:
            print(json.dumps({"status": "blocked", "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print("PROMOTION_STATUS=blocked")
            print(f"error={exc}")
        return 1
    if args.json:
        print(json.dumps(redact_payload(report), indent=2, sort_keys=True))
    else:
        print(f"PROMOTION_STATUS={report['status']}")
        print(f"promotion_id={report['promotion_id']}")
        if "would_create_count" in report:
            print(f"would_create_count={report['would_create_count']}")
        if "attempted_count" in report:
            print(f"attempted_count={report['attempted_count']}")
        print(f"external_actions_authorized={str(report['external_actions_authorized']).lower()}")
    return 0 if report["status"] not in {"live-failed"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
