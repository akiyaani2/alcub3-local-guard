from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .approval_requests import DEFAULT_APPROVAL_REQUEST, build_approval_request_packet
from .contracts import ContractValidationError
from .promotion import build_promotion_report
from .readiness import DEFAULT_PROMOTION_PLAN
from .source_packets import ROOT


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def source_index(items: list[dict[str, Any]], *, path_key: str = "source_path") -> dict[tuple[str, str], dict[str, Any]]:
    indexed = {}
    for item in items:
        key = (item["title"], item[path_key])
        if key in indexed:
            raise ContractValidationError(f"Duplicate promotion source entry: {key}")
        indexed[key] = item
    return indexed


def validate_promotion_review_consistency(
    dry_run_plan: str | Path = DEFAULT_PROMOTION_PLAN,
    approval_request: str | Path = DEFAULT_APPROVAL_REQUEST,
    output: str | Path | None = None,
) -> dict[str, Any]:
    dry_run = build_promotion_report(dry_run_plan)
    request_packet = build_approval_request_packet(approval_request)
    dry_index = source_index(dry_run["issue_payloads"])
    request_index = source_index(request_packet["issue_payload_hashes"])
    if set(dry_index) != set(request_index):
        missing = sorted(set(dry_index) - set(request_index))
        extra = sorted(set(request_index) - set(dry_index))
        raise ContractValidationError(f"Promotion review source set mismatch missing={missing} extra={extra}")

    compared = []
    for key in sorted(dry_index):
        dry_item = dry_index[key]
        request_item = request_index[key]
        if dry_item["source_sha256"] != request_item["source_sha256"]:
            raise ContractValidationError(f"Promotion source hash mismatch for {key[1]}")
        compared.append(
            {
                "title": key[0],
                "source_path": key[1],
                "source_sha256": dry_item["source_sha256"],
            }
        )

    report = {
        "schema_version": "promotion-review-consistency-v1",
        "status": "green",
        "dry_run_promotion_id": dry_run["promotion_id"],
        "approval_request_id": request_packet["request_id"],
        "source_count": len(compared),
        "labels_may_differ": True,
        "compared_sources": compared,
    }
    if output:
        resolved = repo_path(output)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Verify dry-run promotion and approval request reference the same reviewed sources.")
    parser.add_argument("--dry-run-plan", type=Path, default=DEFAULT_PROMOTION_PLAN)
    parser.add_argument("--approval-request", type=Path, default=DEFAULT_APPROVAL_REQUEST)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        report = validate_promotion_review_consistency(args.dry_run_plan, args.approval_request, args.output)
    except (ContractValidationError, OSError, json.JSONDecodeError) as exc:
        if args.json:
            print(json.dumps({"status": "red", "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print("PROMOTION_REVIEW_CONSISTENCY_STATUS=red")
            print(f"error={exc}")
        return 1

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"PROMOTION_REVIEW_CONSISTENCY_STATUS={report['status']}")
        print(f"source_count={report['source_count']}")
        print(f"labels_may_differ={str(report['labels_may_differ']).lower()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
