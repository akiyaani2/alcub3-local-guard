from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .artifact_limits import MAX_COMMAND_OUTPUT_CHARS, MAX_EVIDENCE_BUNDLE_BYTES, MAX_RELEASE_GATE_REPORT_BYTES
from .audit import stable_digest
from .contracts import ContractValidationError, load_json
from .release_gate import (
    CONTRACT_FIXTURES,
    MANAGED_CACHE_ROOTS,
    PROVIDER_MANIFESTS,
    RELEASE_OUTPUTS,
    TARGETED_TESTS,
    release_gate_commands,
)
from .source_packets import ROOT


DEFAULT_RELEASE_MANIFEST = ROOT / "products/agent_engineering/fixtures/release-gates/agent-engineering-release-gate.manifest.json"
REQUIRED_KEYS = {
    "schema_version",
    "release_gate_id",
    "owner",
    "mode",
    "command_count",
    "command_names",
    "targeted_tests",
    "contract_fixtures",
    "provider_manifests",
    "managed_temp_outputs",
    "managed_cache_roots",
    "max_evidence_bundle_bytes",
    "max_release_gate_report_bytes",
    "max_command_output_chars",
    "live_actions_authorized",
    "network_authorized",
    "credential_use_authorized",
}


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return ROOT / candidate


def _require_list(payload: dict[str, Any], key: str) -> list[str]:
    value = payload.get(key)
    if not isinstance(value, list) or not value or not all(isinstance(item, str) and item for item in value):
        raise ContractValidationError(f"ReleaseGateManifest.{key} must be a non-empty list of strings")
    if len(set(value)) != len(value):
        raise ContractValidationError(f"ReleaseGateManifest.{key} must not contain duplicates")
    return value


def _require_positive_int(payload: dict[str, Any], key: str) -> int:
    value = payload.get(key)
    if not isinstance(value, int) or value <= 0:
        raise ContractValidationError(f"ReleaseGateManifest.{key} must be a positive integer")
    return value


def validate_release_manifest(manifest_path: str | Path = DEFAULT_RELEASE_MANIFEST) -> dict[str, Any]:
    manifest = load_json(repo_path(manifest_path))
    missing = sorted(REQUIRED_KEYS - manifest.keys())
    if missing:
        raise ContractValidationError(f"ReleaseGateManifest missing required keys: {', '.join(missing)}")
    if manifest["schema_version"] != "agent-engineering-release-gate-manifest-v1":
        raise ContractValidationError("ReleaseGateManifest.schema_version is not current")
    if manifest["mode"] != "local-no-network":
        raise ContractValidationError("ReleaseGateManifest.mode must be local-no-network")
    if manifest["live_actions_authorized"] or manifest["network_authorized"] or manifest["credential_use_authorized"]:
        raise ContractValidationError("ReleaseGateManifest cannot authorize live actions, network, or credentials")

    command_names = _require_list(manifest, "command_names")
    expected_command_names = [name for name, _argv in release_gate_commands()]
    if manifest["command_count"] != len(expected_command_names):
        raise ContractValidationError("ReleaseGateManifest.command_count does not match implementation")
    if command_names != expected_command_names:
        raise ContractValidationError("ReleaseGateManifest.command_names do not match implementation")
    if _require_list(manifest, "targeted_tests") != TARGETED_TESTS:
        raise ContractValidationError("ReleaseGateManifest.targeted_tests do not match implementation")
    if _require_list(manifest, "contract_fixtures") != CONTRACT_FIXTURES:
        raise ContractValidationError("ReleaseGateManifest.contract_fixtures do not match implementation")
    if _require_list(manifest, "provider_manifests") != PROVIDER_MANIFESTS:
        raise ContractValidationError("ReleaseGateManifest.provider_manifests do not match implementation")
    if _require_list(manifest, "managed_temp_outputs") != RELEASE_OUTPUTS:
        raise ContractValidationError("ReleaseGateManifest.managed_temp_outputs do not match implementation")
    if _require_list(manifest, "managed_cache_roots") != MANAGED_CACHE_ROOTS:
        raise ContractValidationError("ReleaseGateManifest.managed_cache_roots do not match implementation")
    if _require_positive_int(manifest, "max_evidence_bundle_bytes") != MAX_EVIDENCE_BUNDLE_BYTES:
        raise ContractValidationError("ReleaseGateManifest.max_evidence_bundle_bytes does not match implementation")
    if _require_positive_int(manifest, "max_release_gate_report_bytes") != MAX_RELEASE_GATE_REPORT_BYTES:
        raise ContractValidationError("ReleaseGateManifest.max_release_gate_report_bytes does not match implementation")
    if _require_positive_int(manifest, "max_command_output_chars") != MAX_COMMAND_OUTPUT_CHARS:
        raise ContractValidationError("ReleaseGateManifest.max_command_output_chars does not match implementation")

    return {
        "schema_version": "agent-engineering-release-gate-manifest-report-v1",
        "status": "green",
        "manifest_path": str(Path(manifest_path)),
        "release_gate_id": manifest["release_gate_id"],
        "command_count": manifest["command_count"],
        "max_evidence_bundle_bytes": manifest["max_evidence_bundle_bytes"],
        "max_release_gate_report_bytes": manifest["max_release_gate_report_bytes"],
        "max_command_output_chars": manifest["max_command_output_chars"],
        "command_names": command_names,
        "manifest_digest": stable_digest(manifest),
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Validate the agent-engineering release-gate manifest.")
    parser.add_argument("manifest", nargs="?", type=Path, default=DEFAULT_RELEASE_MANIFEST)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    try:
        report = validate_release_manifest(args.manifest)
    except (ContractValidationError, OSError, json.JSONDecodeError) as exc:
        if args.json:
            print(json.dumps({"status": "red", "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print("RELEASE_MANIFEST_STATUS=red")
            print(f"error={exc}")
        return 1

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"RELEASE_MANIFEST_STATUS={report['status']}")
        print(f"command_count={report['command_count']}")
        print(f"manifest_digest={report['manifest_digest']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
