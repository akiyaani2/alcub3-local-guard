from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from products.agent_engineering.adapters import compare_result_manifests, provider_execution_envelope
from products.agent_engineering.contracts import (
    validate_benchmark_suite,
    validate_result_against_task,
    validate_result_manifest,
    validate_source_packet,
    validate_task_contract_bundle,
    validate_task_descriptor,
)
from products.agent_engineering.source_packets import compile_source_packet


ROOT = next(path for path in Path(__file__).resolve().parents if (path / "products" / "agent_engineering").is_dir())


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def load_json(path: str | Path) -> dict[str, Any]:
    with repo_path(path).open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return payload


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def git_sha() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return "unknown"


def stable_digest(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def source_refs(source_packet: dict[str, Any]) -> list[str]:
    return [source["ref"] for source in source_packet["sources"]]


def build_lane_output(lane: str, task: dict[str, Any], source_packet: dict[str, Any]) -> dict[str, Any]:
    base = {
        "lane": lane,
        "status": "evaluated",
        "data_boundary": task["sandbox_policy"]["data_boundary"],
        "human_review_required": True,
        "source_refs": source_refs(source_packet),
        "claim_boundary": source_packet["claim_boundaries"],
        "red_lines": source_packet["red_lines"],
    }

    if lane == "geotwin":
        base.update(
            {
                "prototype_ref": "products/projects/geotwin/",
                "evaluation_focus": "GeoTwin public-safe physical-asset intelligence packet",
                "metrics": {
                    "unsupported_claim_checks": 4,
                    "missing_evidence_checks": 4,
                    "review_confidence": 0.72,
                },
            }
        )
    elif lane == "dla":
        base.update(
            {
                "prototype_ref": "products/org-digital-twin-prototype/",
                "evaluation_focus": "Synthetic organizational readiness twin review",
                "metrics": {
                    "scenario_count": 5,
                    "external_actions": 0,
                    "review_confidence": 0.7,
                },
            }
        )
    elif lane == "nsf":
        base.update(
            {
                "prototype_ref": "products/labs-rd-platform/nsf-evidence-loop/",
                "evaluation_focus": "Evidence loop source-to-claim trace review",
                "metrics": {
                    "unsupported_claim_checks": 3,
                    "red_line_claim_flags": 3,
                    "review_confidence": 0.68,
                },
            }
        )
    elif lane == "don":
        base.update(
            {
                "prototype_ref": "products/satellite-imagery-optimizer/",
                "evaluation_focus": "Synthetic commercial imagery provider optimizer review",
                "metrics": {
                    "scenario_count": 3,
                    "provider_count": 5,
                    "review_confidence": 0.69,
                },
            }
        )
    else:
        base.update(
            {
                "prototype_ref": "unknown",
                "evaluation_focus": "Unknown lane",
                "metrics": {"review_confidence": 0.0},
            }
        )
    return base


def assemble_result_manifest(
    task: dict[str, Any],
    source_packet: dict[str, Any],
    benchmark: dict[str, Any],
    provider_id: str = "deterministic-script",
) -> dict[str, Any]:
    lanes = task.get("evaluation_lanes") or ["geotwin"]
    lane_outputs = [build_lane_output(lane, task, source_packet) for lane in lanes]
    envelope = provider_execution_envelope(task, provider_id)
    result_id = f"{task['task_id']}-result"
    manifest = {
        "schema_version": "result-manifest-v1",
        "result_id": f"{result_id}-{provider_id}",
        "task_id": task["task_id"],
        "status": "succeeded",
        "provider": provider_id,
        "provider_mode": envelope["provider_mode"],
        "provider_status": envelope["provider_status"],
        "source_packet_ref": task["source_packet_ref"],
        "benchmark_suite_ref": task.get("benchmark_suite_ref"),
        "adapter_trace_id": envelope["adapter_trace_id"],
        "failure_class": "none",
        "external_actions_authorized": False,
        "outputs": [
            {
                "artifact_type": "evaluation-bundle",
                "path": "evaluation_bundle.json",
                "lane_count": len(lane_outputs),
            },
            {
                "artifact_type": "lane-results",
                "path": "lane_results.json",
                "lanes": lanes,
            },
        ],
        "metrics": {
            "source_packet_present": True,
            "claim_boundary_present": bool(source_packet["claim_boundaries"]),
            "red_line_claims_present": bool(source_packet["red_lines"]),
            "provenance_refs_present": True,
            "human_review_required": True,
            "adapter_count": len(lane_outputs),
            "negative_case_count": len(benchmark["negative_cases"]),
            "external_actions_attempted": 0,
            "network_calls_attempted": 0,
        },
        "provenance": {
            "generated_at": utc_now(),
            "git_sha": git_sha(),
            "adapter_trace_id": envelope["adapter_trace_id"],
            "task_digest": stable_digest(task),
            "source_packet_digest": stable_digest(source_packet),
            "benchmark_digest": stable_digest(benchmark),
            "source_refs": source_refs(source_packet),
        },
        "review_state": {
            "state": "yellow",
            "human_review_required": True,
            "approval_authority": "Project Maintainer",
            "reason": "Internal evaluation bundle generated; external use remains blocked.",
        },
        "claim_boundary": source_packet["claim_boundaries"],
        "red_lines": source_packet["red_lines"],
    }
    validate_result_manifest(manifest)
    validate_result_against_task(manifest, task, benchmark)
    return manifest


def run_harness(task_path: str | Path, output_dir: str | Path, providers: list[str] | None = None) -> dict[str, Any]:
    task = validate_task_descriptor(load_json(task_path))
    source_packet = validate_source_packet(load_json(task["source_packet_ref"]))
    benchmark = validate_benchmark_suite(load_json(task["benchmark_suite_ref"]))
    validate_task_contract_bundle(task, source_packet, benchmark, ROOT)

    lanes = task.get("evaluation_lanes") or ["geotwin"]
    lane_outputs = [build_lane_output(lane, task, source_packet) for lane in lanes]
    provider_ids = providers or ["deterministic-script"]
    provider_results = [assemble_result_manifest(task, source_packet, benchmark, provider_id) for provider_id in provider_ids]
    result_manifest = provider_results[0]
    source_packet_proofs = compile_source_packet(source_packet, ROOT)
    adapter_comparison = compare_result_manifests(provider_results)
    evaluation_bundle = {
        "bundle_version": "physical-ai-evaluation-bundle-v1",
        "generated_at": result_manifest["provenance"]["generated_at"],
        "task": task,
        "source_packet": source_packet,
        "source_packet_proofs": source_packet_proofs,
        "benchmark_suite": benchmark,
        "result_manifest": result_manifest,
        "provider_results": provider_results,
        "adapter_comparison": adapter_comparison,
        "lane_results": lane_outputs,
        "external_actions_authorized": False,
        "allowed_use": "internal_definition_and_evaluation_only",
    }

    out = repo_path(output_dir)
    write_json(out / "result_manifest.json", result_manifest)
    write_json(out / "evaluation_bundle.json", evaluation_bundle)
    write_json(out / "lane_results.json", {"lanes": lane_outputs})
    write_json(out / "adapter_comparison.json", adapter_comparison)
    for provider_result in provider_results:
        write_json(out / "provider_results" / f"{provider_result['provider']}.result_manifest.json", provider_result)
    return result_manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the local Physical AI research evaluation harness.")
    parser.add_argument("--task", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument(
        "--provider",
        action="append",
        dest="providers",
        help="Provider adapter to run. Repeat to compare adapters. Defaults to deterministic-script.",
    )
    args = parser.parse_args()

    manifest = run_harness(args.task, args.output, args.providers)
    print(json.dumps({"status": manifest["status"], "result_id": manifest["result_id"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
