from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import redact_payload, stable_digest
from .contracts import (
    ContractValidationError,
    load_json,
    validate_approval_request,
    validate_epic_promotion_plan,
)
from .promotion import inspect_issue_body, issue_payload
from .source_packets import ROOT


DEFAULT_APPROVAL_REQUEST = ROOT / "products/agent_engineering/fixtures/approval-requests/live-github-promotion.approval-request.json"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def build_approval_request_packet(request_path: str | Path = DEFAULT_APPROVAL_REQUEST, output: str | Path | None = None) -> dict[str, Any]:
    request = validate_approval_request(load_json(request_path))
    plan = validate_epic_promotion_plan(load_json(ROOT / request["promotion_plan_ref"]))
    if plan["mode"] != "live-github":
        raise ContractValidationError("ApprovalRequest.promotion_plan_ref must point to a live-github promotion plan")
    if plan["destination"].get("system") != "github":
        raise ContractValidationError("ApprovalRequest live promotion destination must be GitHub")

    payloads = []
    for issue in plan["issue_bodies"]:
        inspected = inspect_issue_body(issue["path"])
        payload = issue_payload(plan, issue, inspected)
        payloads.append(
            {
                "title": payload["title"],
                "repository": payload["repository"],
                "source_path": payload["source_path"],
                "source_sha256": payload["source_sha256"],
                "payload_digest": stable_digest(payload),
            }
        )

    packet = {
        "schema_version": "approval-request-packet-v1",
        "request_id": request["request_id"],
        "status": "approval-required",
        "generated_at": utc_now(),
        "task_id": request["task_id"],
        "requested_decision": request["requested_decision"],
        "requested_by": request["requested_by"],
        "approval_authority": request["approval_authority"],
        "promotion_id": plan["promotion_id"],
        "destination": plan["destination"],
        "external_actions_requested": request["external_actions_requested"],
        "credential_use_requested": request["credential_use_requested"],
        "network_requested": request["network_requested"],
        "external_actions_authorized": False,
        "credential_use_authorized": False,
        "network_authorized": False,
        "requested_actions": request["requested_actions"],
        "safety_controls": request["safety_controls"],
        "not_authorized": request["not_authorized"],
        "evidence_refs": request["evidence_refs"],
        "approval_record_template": request["approval_record_template"],
        "issue_payload_count": len(payloads),
        "issue_payload_hashes": payloads,
        "operator_instructions": [
            "Review this approval request packet and the referenced local epic bodies.",
            "Create a separate ApprovalRecord only if the requested live GitHub issue creation is approved.",
            "Do not treat this ApprovalRequest or packet as authorization to perform live actions.",
        ],
    }
    packet = redact_payload(packet)
    if output:
        resolved = repo_path(output)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(json.dumps(packet, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return packet


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Build a non-authorizing approval request packet for guarded live actions.")
    parser.add_argument("request", nargs="?", type=Path, default=DEFAULT_APPROVAL_REQUEST)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        packet = build_approval_request_packet(args.request, args.output)
    except (ContractValidationError, OSError, json.JSONDecodeError) as exc:
        if args.json:
            print(json.dumps({"status": "blocked", "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print("APPROVAL_REQUEST_STATUS=blocked")
            print(f"error={exc}")
        return 1

    if args.json:
        print(json.dumps(packet, indent=2, sort_keys=True))
    else:
        print(f"APPROVAL_REQUEST_STATUS={packet['status']}")
        print(f"request_id={packet['request_id']}")
        print(f"issue_payload_count={packet['issue_payload_count']}")
        print(f"external_actions_authorized={str(packet['external_actions_authorized']).lower()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
