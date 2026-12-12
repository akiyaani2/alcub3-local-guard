from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .audit import SECRET_PATTERNS, stable_digest
from .contracts import ContractValidationError
from .source_packets import ROOT


DEFAULT_REPORTS = [
    "tmp/agent-engineering-production-readiness.json",
    "tmp/agent-engineering-epic-promotion-report.json",
    "tmp/agent-engineering-approval-request-packet.json",
    "tmp/agent-engineering-promotion-review-consistency.json",
    "tmp/agent-engineering-evidence-bundle.json",
    "tmp/agent-engineering-live-boundary-smoke.json",
]


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def json_paths(value: Any, prefix: str = "$") -> list[tuple[str, Any]]:
    paths = [(prefix, value)]
    if isinstance(value, dict):
        for key, item in value.items():
            paths.extend(json_paths(item, f"{prefix}.{key}"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            paths.extend(json_paths(item, f"{prefix}[{index}]"))
    return paths


def _body_key_allowed(report_path: str, json_path: str) -> bool:
    return (
        report_path.endswith("agent-engineering-epic-promotion-report.json")
        and json_path.startswith("$.issue_payloads[")
        and json_path.endswith(".body")
    )


def scan_report(path: str | Path) -> dict[str, Any]:
    resolved = repo_path(path)
    if not resolved.exists():
        raise ContractValidationError(f"Report safety input missing: {path}")
    text = resolved.read_text(encoding="utf-8")
    secret_hits = [pattern.pattern for pattern in SECRET_PATTERNS if pattern.search(text)]
    if secret_hits:
        raise ContractValidationError(f"Report safety found unredacted secret-like value in {path}")
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ContractValidationError(f"Report safety input must be a JSON object: {path}")

    body_paths: list[str] = []
    stdout_stderr_paths: list[str] = []
    for json_path, value in json_paths(payload):
        key = json_path.rsplit(".", 1)[-1]
        if key == "body" and not _body_key_allowed(str(path), json_path):
            body_paths.append(json_path)
        if key in {"stdout", "stderr", "stdout_tail", "stderr_tail"}:
            stdout_stderr_paths.append(json_path)
    if body_paths:
        raise ContractValidationError(f"Report safety found disallowed body fields in {path}: {', '.join(body_paths[:5])}")
    if str(path).endswith("agent-engineering-evidence-bundle.json") and stdout_stderr_paths:
        raise ContractValidationError("Evidence bundle cannot include command stdout/stderr fields")

    return {
        "path": str(path),
        "status": "green",
        "byte_size": resolved.stat().st_size,
        "digest": stable_digest(payload),
        "body_field_count": sum(1 for json_path, _value in json_paths(payload) if json_path.endswith(".body")),
        "stdout_stderr_field_count": len(stdout_stderr_paths),
    }


def build_report_safety_report(paths: list[str | Path] | None = None) -> dict[str, Any]:
    checked_paths = paths or DEFAULT_REPORTS
    scans = [scan_report(path) for path in checked_paths]
    return {
        "schema_version": "agent-engineering-report-safety-v1",
        "status": "green",
        "report_count": len(scans),
        "reports": scans,
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Scan generated agent-engineering reports for unsafe payload leakage.")
    parser.add_argument("reports", nargs="*", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    paths = [str(path) for path in args.reports] if args.reports else None
    try:
        report = build_report_safety_report(paths)
    except (ContractValidationError, OSError, json.JSONDecodeError) as exc:
        if args.json:
            print(json.dumps({"status": "red", "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print("REPORT_SAFETY_STATUS=red")
            print(f"error={exc}")
        return 1

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"REPORT_SAFETY_STATUS={report['status']}")
        print(f"report_count={report['report_count']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
