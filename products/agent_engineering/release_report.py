from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .audit import SECRET_PATTERNS, stable_digest
from .contracts import ContractValidationError, load_json
from .source_packets import ROOT


DEFAULT_RELEASE_MANIFEST = ROOT / "products/agent_engineering/fixtures/release-gates/agent-engineering-release-gate.manifest.json"
REQUIRED_REPORT_KEYS = {
    "schema_version",
    "generated_at",
    "status",
    "ci_context",
    "git_provenance",
    "release_manifest",
    "command_count",
    "commands",
    "managed_output_evidence",
    "temp_outputs_cleaned",
    "remaining_temp_outputs",
    "cache_outputs_cleaned",
    "remaining_cache_outputs",
}
REQUIRED_COMMAND_KEYS = {"name", "argv", "returncode", "stdout", "stderr", "status"}
REQUIRED_GIT_PROVENANCE_KEYS = {"head_sha", "branch", "dirty", "status_short"}
REQUIRED_RELEASE_MANIFEST_KEYS = {
    "release_gate_id",
    "manifest_digest",
    "command_count",
    "max_evidence_bundle_bytes",
    "max_release_gate_report_bytes",
    "max_command_output_chars",
}


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def _text_has_secret_like_value(value: str) -> bool:
    return any(pattern.search(value) for pattern in SECRET_PATTERNS)


def _scan_for_secret_like_values(value: Any) -> bool:
    if isinstance(value, str):
        return _text_has_secret_like_value(value)
    if isinstance(value, list):
        return any(_scan_for_secret_like_values(item) for item in value)
    if isinstance(value, dict):
        return any(_scan_for_secret_like_values(item) for item in value.values())
    return False


def _serialized_size(value: Any) -> int:
    return len(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _command_names_from_manifest(manifest_path: str | Path = DEFAULT_RELEASE_MANIFEST) -> list[str]:
    manifest = load_json(repo_path(manifest_path))
    command_names = manifest.get("command_names")
    if not isinstance(command_names, list) or not all(isinstance(name, str) and name for name in command_names):
        raise ContractValidationError("ReleaseGateManifest.command_names must be a non-empty list of strings")
    return command_names


def release_manifest_limits(manifest_path: str | Path = DEFAULT_RELEASE_MANIFEST) -> dict[str, int]:
    manifest = load_json(repo_path(manifest_path))
    limits = {
        "max_evidence_bundle_bytes": manifest.get("max_evidence_bundle_bytes"),
        "max_release_gate_report_bytes": manifest.get("max_release_gate_report_bytes"),
        "max_command_output_chars": manifest.get("max_command_output_chars"),
    }
    invalid = sorted(key for key, value in limits.items() if not isinstance(value, int) or value <= 0)
    if invalid:
        raise ContractValidationError(f"ReleaseGateManifest artifact limits must be positive integers: {', '.join(invalid)}")
    return limits


def release_manifest_provenance(manifest_path: str | Path = DEFAULT_RELEASE_MANIFEST) -> dict[str, Any]:
    manifest = load_json(repo_path(manifest_path))
    limits = release_manifest_limits(manifest_path)
    return {
        "release_gate_id": manifest.get("release_gate_id"),
        "manifest_digest": stable_digest(manifest),
        "command_count": manifest.get("command_count"),
        **limits,
    }


def _managed_temp_outputs_from_manifest(manifest_path: str | Path = DEFAULT_RELEASE_MANIFEST) -> list[str]:
    manifest = load_json(repo_path(manifest_path))
    paths = manifest.get("managed_temp_outputs")
    if not isinstance(paths, list) or not all(isinstance(path, str) and path for path in paths):
        raise ContractValidationError("ReleaseGateManifest.managed_temp_outputs must be a non-empty list of strings")
    return paths


def clean_manifest_cache_roots(manifest_path: str | Path = DEFAULT_RELEASE_MANIFEST) -> list[str]:
    manifest = load_json(repo_path(manifest_path))
    cache_roots = manifest.get("managed_cache_roots")
    if not isinstance(cache_roots, list) or not all(isinstance(root, str) and root for root in cache_roots):
        raise ContractValidationError("ReleaseGateManifest.managed_cache_roots must be a non-empty list of strings")
    removed: list[str] = []
    for root in cache_roots:
        resolved_root = repo_path(root)
        if not resolved_root.exists():
            continue
        for path in sorted(resolved_root.rglob("__pycache__")):
            if path.is_dir():
                import shutil

                shutil.rmtree(path)
                removed.append(str(path.relative_to(ROOT)).replace("\\", "/"))
    return removed


def validate_release_report_payload(report: dict[str, Any], manifest_path: str | Path = DEFAULT_RELEASE_MANIFEST) -> dict[str, Any]:
    limits = release_manifest_limits(manifest_path)
    missing = sorted(REQUIRED_REPORT_KEYS - report.keys())
    if missing:
        raise ContractValidationError(f"ReleaseGateReport missing required keys: {', '.join(missing)}")
    if report["schema_version"] != "agent-engineering-release-gate-v1":
        raise ContractValidationError("ReleaseGateReport.schema_version is not current")
    if report["status"] not in {"green", "red"}:
        raise ContractValidationError("ReleaseGateReport.status must be green or red")
    if _serialized_size(report) > limits["max_release_gate_report_bytes"]:
        raise ContractValidationError("ReleaseGateReport exceeds maximum artifact size")
    if not isinstance(report["commands"], list) or not report["commands"]:
        raise ContractValidationError("ReleaseGateReport.commands must be a non-empty list")
    if report["command_count"] != len(report["commands"]):
        raise ContractValidationError("ReleaseGateReport.command_count must match command list length")
    if not isinstance(report["ci_context"], dict):
        raise ContractValidationError("ReleaseGateReport.ci_context must be an object")
    if not isinstance(report["git_provenance"], dict):
        raise ContractValidationError("ReleaseGateReport.git_provenance must be an object")
    missing_git_keys = sorted(REQUIRED_GIT_PROVENANCE_KEYS - report["git_provenance"].keys())
    if missing_git_keys:
        raise ContractValidationError(f"ReleaseGateReport.git_provenance missing keys: {', '.join(missing_git_keys)}")
    if not isinstance(report["git_provenance"]["head_sha"], str) or not report["git_provenance"]["head_sha"]:
        raise ContractValidationError("ReleaseGateReport.git_provenance.head_sha must be a non-empty string")
    if not isinstance(report["git_provenance"]["branch"], str) or not report["git_provenance"]["branch"]:
        raise ContractValidationError("ReleaseGateReport.git_provenance.branch must be a non-empty string")
    if not isinstance(report["git_provenance"]["dirty"], bool):
        raise ContractValidationError("ReleaseGateReport.git_provenance.dirty must be a boolean")
    if not isinstance(report["git_provenance"]["status_short"], list) or not all(
        isinstance(item, str) for item in report["git_provenance"]["status_short"]
    ):
        raise ContractValidationError("ReleaseGateReport.git_provenance.status_short must be a list of strings")
    if report["git_provenance"]["dirty"] != bool(report["git_provenance"]["status_short"]):
        raise ContractValidationError("ReleaseGateReport.git_provenance.dirty must match status_short presence")
    if not isinstance(report["release_manifest"], dict):
        raise ContractValidationError("ReleaseGateReport.release_manifest must be an object")
    missing_manifest_keys = sorted(REQUIRED_RELEASE_MANIFEST_KEYS - report["release_manifest"].keys())
    if missing_manifest_keys:
        raise ContractValidationError(f"ReleaseGateReport.release_manifest missing keys: {', '.join(missing_manifest_keys)}")
    expected_manifest = release_manifest_provenance(manifest_path)
    if report["release_manifest"] != expected_manifest:
        raise ContractValidationError("ReleaseGateReport.release_manifest does not match current release manifest")
    if not isinstance(report["managed_output_evidence"], list) or not report["managed_output_evidence"]:
        raise ContractValidationError("ReleaseGateReport.managed_output_evidence must be a non-empty list")
    output_paths = [item.get("path") for item in report["managed_output_evidence"] if isinstance(item, dict)]
    expected_output_paths = _managed_temp_outputs_from_manifest(manifest_path)
    if report["status"] == "green" and output_paths != expected_output_paths:
        raise ContractValidationError("Green ReleaseGateReport managed output evidence must match release manifest")
    if report["status"] == "green":
        for item in report["managed_output_evidence"]:
            if not isinstance(item, dict) or item.get("exists") is not True:
                raise ContractValidationError("Green ReleaseGateReport managed output evidence must exist")
            if item.get("kind") == "file" and not item.get("sha256"):
                raise ContractValidationError("Green ReleaseGateReport managed file evidence requires sha256")
            if item.get("kind") == "directory" and not item.get("tree_digest"):
                raise ContractValidationError("Green ReleaseGateReport managed directory evidence requires tree_digest")
    if not isinstance(report["temp_outputs_cleaned"], bool):
        raise ContractValidationError("ReleaseGateReport.temp_outputs_cleaned must be a boolean")
    if not isinstance(report["remaining_temp_outputs"], list):
        raise ContractValidationError("ReleaseGateReport.remaining_temp_outputs must be a list")
    if not isinstance(report["cache_outputs_cleaned"], bool):
        raise ContractValidationError("ReleaseGateReport.cache_outputs_cleaned must be a boolean")
    if not isinstance(report["remaining_cache_outputs"], list):
        raise ContractValidationError("ReleaseGateReport.remaining_cache_outputs must be a list")

    manifest_command_names = _command_names_from_manifest(manifest_path)
    executed_names = [command.get("name") for command in report["commands"] if isinstance(command, dict)]
    if executed_names != manifest_command_names[: len(executed_names)]:
        raise ContractValidationError("ReleaseGateReport command sequence does not match release manifest")
    if report["status"] == "green" and executed_names != manifest_command_names:
        raise ContractValidationError("Green ReleaseGateReport must include every manifest command")
    if report["status"] == "green" and not report["temp_outputs_cleaned"]:
        raise ContractValidationError("Green ReleaseGateReport requires temp_outputs_cleaned=true")
    if report["status"] == "green" and report["remaining_temp_outputs"]:
        raise ContractValidationError("Green ReleaseGateReport cannot have remaining temp outputs")
    if report["status"] == "green" and not report["cache_outputs_cleaned"]:
        raise ContractValidationError("Green ReleaseGateReport requires cache_outputs_cleaned=true")
    if report["status"] == "green" and report["remaining_cache_outputs"]:
        raise ContractValidationError("Green ReleaseGateReport cannot have remaining cache outputs")

    for command in report["commands"]:
        if not isinstance(command, dict):
            raise ContractValidationError("ReleaseGateReport.commands entries must be objects")
        missing_command_keys = sorted(REQUIRED_COMMAND_KEYS - command.keys())
        if missing_command_keys:
            raise ContractValidationError(f"ReleaseGateReport command missing keys: {', '.join(missing_command_keys)}")
        if command["status"] not in {"green", "red"}:
            raise ContractValidationError("ReleaseGateReport command status must be green or red")
        if not isinstance(command["argv"], list) or not all(isinstance(part, str) for part in command["argv"]):
            raise ContractValidationError("ReleaseGateReport command argv must be a list of strings")
        if not isinstance(command["returncode"], int):
            raise ContractValidationError("ReleaseGateReport command returncode must be an integer")
        if not isinstance(command["stdout"], str) or not isinstance(command["stderr"], str):
            raise ContractValidationError("ReleaseGateReport command stdout/stderr must be strings")
        if (
            len(command["stdout"]) > limits["max_command_output_chars"]
            or len(command["stderr"]) > limits["max_command_output_chars"]
        ):
            raise ContractValidationError("ReleaseGateReport command stdout/stderr exceeds maximum captured output length")

    if _scan_for_secret_like_values(report):
        raise ContractValidationError("ReleaseGateReport contains unredacted secret-like values")

    return {
        "schema_version": "agent-engineering-release-report-validation-v1",
        "status": "green",
        "command_count": report["command_count"],
        "report_digest": stable_digest(report),
    }


def validate_release_report_file(path: str | Path, manifest_path: str | Path = DEFAULT_RELEASE_MANIFEST) -> dict[str, Any]:
    resolved = repo_path(path)
    limits = release_manifest_limits(manifest_path)
    if resolved.stat().st_size > limits["max_release_gate_report_bytes"]:
        raise ContractValidationError("ReleaseGateReport file exceeds maximum artifact size")
    report = load_json(resolved)
    return validate_release_report_payload(report, manifest_path)


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Validate a generated agent-engineering release-gate report.")
    parser.add_argument("report", type=Path)
    parser.add_argument("--clean-managed-cache", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        validation = validate_release_report_file(args.report)
        if args.clean_managed_cache:
            validation["removed_cache_outputs"] = clean_manifest_cache_roots()
    except (ContractValidationError, OSError, json.JSONDecodeError) as exc:
        if args.json:
            print(json.dumps({"status": "red", "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print("RELEASE_REPORT_STATUS=red")
            print(f"error={exc}")
        return 1

    if args.json:
        print(json.dumps(validation, indent=2, sort_keys=True))
    else:
        print(f"RELEASE_REPORT_STATUS={validation['status']}")
        print(f"command_count={validation['command_count']}")
        print(f"report_digest={validation['report_digest']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
