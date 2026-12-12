from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import redact_payload, stable_digest
from .contracts import ContractValidationError
from .execution import run_execution_plan
from .live_boundary_smoke import run_live_boundary_smoke
from .promotion import build_promotion_report
from .promotion_consistency import validate_promotion_review_consistency
from .readiness import (
    DEFAULT_EXECUTION_PLAN,
    DEFAULT_PROMOTION_PLAN,
    run_readiness_audit,
)
from .schema_inventory import validate_schema_inventory
from .source_packets import ROOT


LIVE_EXECUTION_BLOCKERS = [
    "No approved-live-provider ApprovalRecord exists.",
    "No scoped-live CredentialScope exists.",
    "No live provider adapter is registered as production-ready.",
    "No explicit external-action approval exists for live GitHub issue creation.",
    "No live ApprovalRecord is bound to the reviewed ApprovalRequest evidence packet.",
    "No sandbox worktree policy has been approved for destructive or networked commands.",
]
INTERNAL_RENEWAL_REQUEST = "products/agent_engineering/fixtures/approval-requests/internal-dry-run-renewal.request.json"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def summarize_promotion_report(report: dict[str, Any]) -> dict[str, Any]:
    if "issue_payloads" not in report:
        return report
    return {
        key: value
        for key, value in report.items()
        if key != "issue_payloads"
    } | {
        "issue_payload_summaries": [
            {
                "title": payload["title"],
                "repository": payload["repository"],
                "labels": payload["labels"],
                "source_path": payload["source_path"],
                "source_sha256": payload["source_sha256"],
                "payload_digest": stable_digest(payload),
            }
            for payload in report["issue_payloads"]
        ],
    }


def blocked_check(fn) -> dict[str, Any]:
    try:
        return fn()
    except ContractValidationError as exc:
        report = {"status": "blocked", "error": str(exc)}
        if "ApprovalRecord.expires_at is expired" in str(exc):
            report["status"] = "blocked-pending-internal-renewal"
            report["approval_renewal_request"] = INTERNAL_RENEWAL_REQUEST
        return report


def aggregate_production_status(local_green: bool, reports: list[dict[str, Any]]) -> str:
        if local_green:
            return "local-production-ready"
        if any(report.get("status") == "blocked-pending-internal-renewal" for report in reports):
            return "blocked-pending-internal-renewal"
        return "not-ready"


def build_production_readiness_report(output: str | Path | None = None) -> dict[str, Any]:
    schema_inventory = validate_schema_inventory()
    readiness = run_readiness_audit()
    execution_preflight = blocked_check(lambda: run_execution_plan(DEFAULT_EXECUTION_PLAN, execute=False))
    promotion_report = blocked_check(lambda: build_promotion_report(DEFAULT_PROMOTION_PLAN))
    promotion_consistency = blocked_check(validate_promotion_review_consistency)
    live_boundary = blocked_check(run_live_boundary_smoke)
    local_green = (
        schema_inventory["status"] == "green"
        and readiness["status"] == "green"
        and execution_preflight["status"] == "preflighted"
        and promotion_report["status"] == "dry-run-ready"
        and promotion_report["external_actions_authorized"] is False
        and promotion_consistency["status"] == "green"
        and live_boundary["status"] == "green"
        and live_boundary["blocked_before_external_action"] is True
    )
    status = aggregate_production_status(
        local_green,
        [
            schema_inventory,
            readiness,
            execution_preflight,
            promotion_report,
            promotion_consistency,
            live_boundary,
        ],
    )
    report = {
        "schema_version": "agent-engineering-production-readiness-v1",
        "generated_at": utc_now(),
        "status": status,
        "live_execution_status": "blocked-pending-explicit-approval",
        "schema_inventory": schema_inventory,
        "readiness": readiness,
        "execution_preflight": execution_preflight,
        "epic_promotion": summarize_promotion_report(promotion_report),
        "promotion_review_consistency": promotion_consistency,
        "live_boundary_smoke": live_boundary,
        "live_execution_blockers": LIVE_EXECUTION_BLOCKERS,
        "authorized_now": [
            "local contract validation",
            "local source-packet proof compilation",
            "local no-network execution plan",
            "local dry-run epic promotion report",
            "local non-authorizing approval request packet",
            "local schema inventory validation",
            "local promotion-review consistency validation",
            "local live-boundary smoke validation",
        ],
        "not_authorized": [
            "live provider SDK calls",
            "networked execution",
            "credential use",
            "live GitHub issue creation",
            "external submissions",
            "customer or sponsor outreach",
            "public launch",
        ],
    }
    if output:
        resolved = repo_path(output)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(json.dumps(redact_payload(report), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Generate the ALCUB3 agent-engineering production-readiness report.")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    report = build_production_readiness_report(args.output)
    if args.json:
        print(json.dumps(redact_payload(report), indent=2, sort_keys=True))
    else:
        print(f"PRODUCTION_READINESS_STATUS={report['status']}")
        print(f"live_execution_status={report['live_execution_status']}")
        print(f"blocker_count={len(report['live_execution_blockers'])}")
    return 0 if report["status"] == "local-production-ready" else 1


if __name__ == "__main__":
    raise SystemExit(main())
