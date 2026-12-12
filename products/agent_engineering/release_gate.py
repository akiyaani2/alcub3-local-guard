from __future__ import annotations

import json
import os
import shutil
import subprocess
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .artifact_limits import MAX_COMMAND_OUTPUT_CHARS
from .audit import redact_payload, redact_text
from .release_report import release_manifest_provenance, validate_release_report_payload
from .source_packets import ROOT


TARGETED_TESTS = [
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

CONTRACT_FIXTURES = [
    "products/agent_engineering/fixtures/approval-requests/live-github-promotion.approval-request.json",
    "products/agent_engineering/fixtures/approvals/internal-dry-run.approval.json",
    "products/agent_engineering/fixtures/credential-scopes/no-credentials.scope.json",
    "products/agent_engineering/fixtures/execution-plans/physical-ai-harness.execution-plan.json",
    "products/agent_engineering/fixtures/promotions/agent-engineering-epics.dry-run-promotion.json",
]

PROVIDER_MANIFESTS = [
    "tmp/physical-ai-evaluation/provider_results/deterministic-script.result_manifest.json",
    "tmp/physical-ai-evaluation/provider_results/codex-local-review.result_manifest.json",
    "tmp/physical-ai-evaluation/provider_results/local-ollama-review.result_manifest.json",
]

RELEASE_OUTPUTS = [
    "tmp/physical-ai-evaluation",
    "tmp/agent-engineering-approval-request-packet.json",
    "tmp/agent-engineering-evidence-bundle.json",
    "tmp/agent-engineering-live-boundary-smoke.json",
    "tmp/agent-engineering-epic-promotion-report.json",
    "tmp/agent-engineering-promotion-review-consistency.json",
    "tmp/agent-engineering-production-readiness.json",
]

MANAGED_CACHE_ROOTS = [
    "products/agent_engineering",
    "products/physical_ai_research_evaluation_harness",
    "tests",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def run_command(name: str, argv: list[str]) -> dict[str, Any]:
    completed = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, check=False)
    return {
        "name": name,
        "argv": redact_payload(argv),
        "returncode": completed.returncode,
        "stdout": redact_text(completed.stdout or "")[-MAX_COMMAND_OUTPUT_CHARS:],
        "stderr": redact_text(completed.stderr or "")[-MAX_COMMAND_OUTPUT_CHARS:],
        "status": "green" if completed.returncode == 0 else "red",
    }


def parse_docs_map_status(output: str) -> str:
    for line in output.splitlines():
        if line.startswith("DOCS_MAP_STATUS="):
            return line.split("=", 1)[1].strip()
    return "unknown"


def ci_context() -> dict[str, Any]:
    return {
        "github_actions": os.environ.get("GITHUB_ACTIONS") == "true",
        "github_workflow": os.environ.get("GITHUB_WORKFLOW"),
        "github_run_id": os.environ.get("GITHUB_RUN_ID"),
        "github_ref": os.environ.get("GITHUB_REF"),
        "github_sha": os.environ.get("GITHUB_SHA"),
    }


def _git_output(argv: list[str]) -> str:
    completed = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, check=False)
    if completed.returncode != 0:
        return "unknown"
    return (completed.stdout or "").strip() or "unknown"


def git_provenance() -> dict[str, Any]:
    status_lines = [
        line
        for line in _git_output(["git", "status", "--short", "--untracked-files=all"]).splitlines()
        if line.strip() and line != "unknown"
    ]
    return redact_payload(
        {
            "head_sha": _git_output(["git", "rev-parse", "HEAD"]),
            "branch": _git_output(["git", "branch", "--show-current"]),
            "dirty": bool(status_lines),
            "status_short": status_lines,
        }
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def managed_output_evidence() -> list[dict[str, Any]]:
    evidence = []
    for output_path in RELEASE_OUTPUTS:
        resolved = repo_path(output_path)
        if resolved.is_file():
            evidence.append(
                {
                    "path": output_path,
                    "kind": "file",
                    "exists": True,
                    "byte_size": resolved.stat().st_size,
                    "sha256": sha256_file(resolved),
                }
            )
        elif resolved.is_dir():
            files = []
            for path in sorted(resolved.rglob("*")):
                if path.is_file():
                    files.append(
                        {
                            "path": str(path.relative_to(ROOT)).replace("\\", "/"),
                            "byte_size": path.stat().st_size,
                            "sha256": sha256_file(path),
                        }
                    )
            evidence.append(
                {
                    "path": output_path,
                    "kind": "directory",
                    "exists": True,
                    "file_count": len(files),
                    "tree_digest": hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(),
                }
            )
        else:
            evidence.append(
                {
                    "path": output_path,
                    "kind": "missing",
                    "exists": False,
                    "sha256": None,
                }
            )
    return redact_payload(evidence)


def clean_release_outputs() -> None:
    for path in [repo_path(path) for path in RELEASE_OUTPUTS]:
        if path.is_dir():
            shutil.rmtree(path)
        elif path.exists():
            path.unlink()


def clean_managed_cache_outputs() -> None:
    for root in [repo_path(path) for path in MANAGED_CACHE_ROOTS]:
        if root.exists():
            for path in root.rglob("__pycache__"):
                if path.is_dir():
                    shutil.rmtree(path)


def remaining_release_outputs() -> list[str]:
    return [path for path in RELEASE_OUTPUTS if repo_path(path).exists()]


def remaining_managed_cache_outputs() -> list[str]:
    remaining = []
    for root in [repo_path(path) for path in MANAGED_CACHE_ROOTS]:
        if root.exists():
            remaining.extend(
                str(path.relative_to(ROOT)).replace("\\", "/")
                for path in root.rglob("__pycache__")
                if path.is_dir()
            )
    return sorted(remaining)


def release_gate_commands() -> list[tuple[str, list[str]]]:
    return [
        (
            "compileall",
            [
                "python3",
                "-m",
                "compileall",
                "-q",
                "products/agent_engineering",
                "products/physical_ai_research_evaluation_harness",
                *TARGETED_TESTS,
            ],
        ),
        ("targeted-unittest", ["python3", "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py"]),
        ("release-manifest", ["python3", "-m", "products.agent_engineering.release_manifest"]),
        ("schema-inventory", ["python3", "-m", "products.agent_engineering.schema_inventory"]),
        ("contract-fixtures", ["python3", "-m", "products.agent_engineering.validator", *CONTRACT_FIXTURES]),
        (
            "task-bundle",
            [
                "python3",
                "-m",
                "products.agent_engineering.validator",
                "--bundle",
                "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json",
            ],
        ),
        ("readiness", ["python3", "-m", "products.agent_engineering.readiness"]),
        (
            "production-readiness",
            [
                "python3",
                "-m",
                "products.agent_engineering.production_readiness",
                "--output",
                "tmp/agent-engineering-production-readiness.json",
            ],
        ),
        (
            "promotion-dry-run",
            [
                "python3",
                "-m",
                "products.agent_engineering.promotion",
                "products/agent_engineering/fixtures/promotions/agent-engineering-epics.dry-run-promotion.json",
                "--output",
                "tmp/agent-engineering-epic-promotion-report.json",
            ],
        ),
        (
            "approval-request",
            [
                "python3",
                "-m",
                "products.agent_engineering.approval_requests",
                "products/agent_engineering/fixtures/approval-requests/live-github-promotion.approval-request.json",
                "--output",
                "tmp/agent-engineering-approval-request-packet.json",
            ],
        ),
        (
            "promotion-review-consistency",
            [
                "python3",
                "-m",
                "products.agent_engineering.promotion_consistency",
                "--output",
                "tmp/agent-engineering-promotion-review-consistency.json",
            ],
        ),
        (
            "evidence-bundle",
            [
                "python3",
                "-m",
                "products.agent_engineering.evidence",
                "--output",
                "tmp/agent-engineering-evidence-bundle.json",
            ],
        ),
        (
            "evidence-bundle-validate",
            [
                "python3",
                "-m",
                "products.agent_engineering.evidence",
                "--validate",
                "tmp/agent-engineering-evidence-bundle.json",
            ],
        ),
        (
            "approved-local-execution",
            [
                "python3",
                "-m",
                "products.agent_engineering.execution",
                "products/agent_engineering/fixtures/execution-plans/physical-ai-harness.execution-plan.json",
                "--execute",
            ],
        ),
        (
            "live-boundary-smoke",
            [
                "python3",
                "-m",
                "products.agent_engineering.live_boundary_smoke",
                "--output",
                "tmp/agent-engineering-live-boundary-smoke.json",
            ],
        ),
        ("report-safety", ["python3", "-m", "products.agent_engineering.report_safety"]),
        ("provider-manifests", ["python3", "-m", "products.agent_engineering.validator", *PROVIDER_MANIFESTS]),
        ("diff-check", ["git", "diff", "--check"]),
    ]


def run_release_gate(output: str | Path | None = None, execute: bool = True) -> dict[str, Any]:
    if not execute:
        return {
            "schema_version": "agent-engineering-release-gate-v1",
            "generated_at": utc_now(),
            "status": "preflighted",
            "ci_context": ci_context(),
            "git_provenance": git_provenance(),
            "release_manifest": release_manifest_provenance(),
            "commands": [{"name": name, "argv": argv} for name, argv in release_gate_commands()],
        }

    clean_release_outputs()
    results = []
    for name, argv in release_gate_commands():
        result = run_command(name, argv)
        if name == "knowledge-systems":
            docs_map_status = parse_docs_map_status(result["stdout"])
            result["docs_map_status"] = docs_map_status
            if result["returncode"] == 0 and docs_map_status != "green":
                result["status"] = "red"
        results.append(result)
        if result["status"] != "green":
            break

    status = "green" if all(result["status"] == "green" for result in results) else "red"
    report = {
        "schema_version": "agent-engineering-release-gate-v1",
        "generated_at": utc_now(),
        "status": status,
        "ci_context": ci_context(),
        "git_provenance": git_provenance(),
        "release_manifest": release_manifest_provenance(),
        "command_count": len(results),
        "commands": results,
        "managed_output_evidence": managed_output_evidence(),
        "temp_outputs_cleaned": False,
        "remaining_temp_outputs": [],
        "cache_outputs_cleaned": False,
        "remaining_cache_outputs": [],
    }
    clean_release_outputs()
    clean_managed_cache_outputs()
    remaining = remaining_release_outputs()
    remaining_cache = remaining_managed_cache_outputs()
    report["remaining_temp_outputs"] = remaining
    report["temp_outputs_cleaned"] = not remaining
    report["remaining_cache_outputs"] = remaining_cache
    report["cache_outputs_cleaned"] = not remaining_cache
    if remaining or remaining_cache:
        report["status"] = "red"
    validate_release_report_payload(report)

    if output:
        resolved = repo_path(output)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(json.dumps(redact_payload(report), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run the ALCUB3 agent-engineering release gate.")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--preflight", action="store_true", help="List the release commands without running them.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    report = run_release_gate(args.output, execute=not args.preflight)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"RELEASE_GATE_STATUS={report['status']}")
        print(f"command_count={report['command_count'] if 'command_count' in report else len(report['commands'])}")
        if report.get("temp_outputs_cleaned") is not None:
            print(f"temp_outputs_cleaned={str(report['temp_outputs_cleaned']).lower()}")
    return 0 if report["status"] in {"green", "preflighted"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
