from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .contracts import ContractValidationError, validate_task_descriptor


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def stable_digest(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


@dataclass(frozen=True)
class ProviderAdapterSpec:
    provider_id: str
    display_name: str
    mode: str
    network_required: bool
    credentials_required: bool
    external_actions_supported: bool
    production_status: str


PROVIDER_REGISTRY: dict[str, ProviderAdapterSpec] = {
    "deterministic-script": ProviderAdapterSpec(
        provider_id="deterministic-script",
        display_name="Deterministic Script Adapter",
        mode="local-script",
        network_required=False,
        credentials_required=False,
        external_actions_supported=False,
        production_status="production-seed",
    ),
    "local-ollama-review": ProviderAdapterSpec(
        provider_id="local-ollama-review",
        display_name="Local Ollama Review Adapter",
        mode="local-http-loopback-only",
        network_required=False,
        credentials_required=False,
        external_actions_supported=False,
        production_status="internal-prototype",
    ),
    "codex-local-review": ProviderAdapterSpec(
        provider_id="codex-local-review",
        display_name="Codex Local Review Adapter",
        mode="dry-run-no-model-call",
        network_required=False,
        credentials_required=False,
        external_actions_supported=False,
        production_status="pre-release-stub",
    ),
}


def adapter_trace_id(provider_id: str, task: dict[str, Any]) -> str:
    return f"{provider_id}:{stable_digest({'provider': provider_id, 'task_id': task['task_id']})[:16]}"


def require_registered_provider(provider_id: str) -> ProviderAdapterSpec:
    try:
        return PROVIDER_REGISTRY[provider_id]
    except KeyError as exc:
        raise ContractValidationError(f"Unsupported provider adapter: {provider_id}") from exc


def preflight_provider(task: dict[str, Any], provider_id: str) -> ProviderAdapterSpec:
    validate_task_descriptor(task)
    spec = require_registered_provider(provider_id)
    if provider_id not in task["allowed_providers"]:
        raise ContractValidationError(f"Provider is not allowed by task: {provider_id}")
    if spec.network_required and task["sandbox_policy"].get("network") == "disabled":
        raise ContractValidationError(f"Provider requires network but task disables it: {provider_id}")
    if spec.credentials_required and task["sandbox_policy"].get("external_credentials") == "forbidden":
        raise ContractValidationError(f"Provider requires credentials but task forbids them: {provider_id}")
    if spec.external_actions_supported and task["approval_requirements"].get("external_actions") != "authorized":
        raise ContractValidationError(f"Provider supports external actions but task has not authorized them: {provider_id}")
    return spec


def provider_execution_envelope(task: dict[str, Any], provider_id: str) -> dict[str, Any]:
    spec = preflight_provider(task, provider_id)
    return {
        "provider": spec.provider_id,
        "provider_mode": spec.mode,
        "provider_status": spec.production_status,
        "adapter_trace_id": adapter_trace_id(spec.provider_id, task),
        "preflighted_at": utc_now(),
        "network_required": spec.network_required,
        "credentials_required": spec.credentials_required,
        "external_actions_supported": spec.external_actions_supported,
        "external_actions_authorized": False,
        "task_digest": stable_digest(task),
    }


def compare_result_manifests(results: list[dict[str, Any]]) -> dict[str, Any]:
    if not results:
        raise ContractValidationError("At least one result manifest is required for comparison")
    comparison_keys = ["task_id", "source_packet_ref", "benchmark_suite_ref", "status"]
    baseline = {key: results[0].get(key) for key in comparison_keys}
    mismatches = []
    for result in results[1:]:
        for key in comparison_keys:
            if result.get(key) != baseline[key]:
                mismatches.append(
                    {
                        "provider": result.get("provider"),
                        "field": key,
                        "expected": baseline[key],
                        "actual": result.get(key),
                    }
                )
    return {
        "provider_count": len(results),
        "providers": [result.get("provider") for result in results],
        "baseline": baseline,
        "comparable": not mismatches,
        "mismatches": mismatches,
    }
