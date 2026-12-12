from __future__ import annotations

import json
import unittest

from products.agent_engineering.contracts import (
    ContractValidationError,
    classify_contract,
    load_json,
    validate_benchmark_suite,
    validate_result_against_task,
    validate_source_packet,
    validate_source_packet_files,
    validate_task_contract_bundle,
    validate_task_descriptor,
)
from products.agent_engineering.source_packets import compile_source_packet
from products.physical_ai_research_evaluation_harness.harness import assemble_result_manifest
from tests._helpers import ContractTestCase, ROOT


class TestAgentEngineeringContracts(ContractTestCase):
    def test_seed_contracts_validate(self):
        task = validate_task_descriptor(
            load_json(ROOT / "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json")
        )
        source_packet = validate_source_packet(load_json(ROOT / task["source_packet_ref"]))
        benchmark = validate_benchmark_suite(load_json(ROOT / task["benchmark_suite_ref"]))

        self.assertEqual(task["sandbox_policy"]["network"], "disabled")
        self.assertEqual(source_packet["allowed_use"], "internal_definition_and_evaluation_only")
        self.assertTrue(benchmark["negative_cases"])

    def test_seed_contract_bundle_resolves_source_files(self):
        task = load_json(ROOT / "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json")
        source_packet = load_json(ROOT / task["source_packet_ref"])
        benchmark = load_json(ROOT / task["benchmark_suite_ref"])

        bundle = validate_task_contract_bundle(task, source_packet, benchmark, ROOT)
        compiled = compile_source_packet(source_packet, ROOT)

        self.assertEqual(bundle["task"]["task_id"], task["task_id"])
        self.assertEqual(compiled["source_count"], len(source_packet["sources"]))
        self.assertTrue(all(source["sha256"] for source in compiled["sources"]))

    def test_external_actions_are_blocked(self):
        source = ROOT / "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json"
        payload = json.loads(source.read_text(encoding="utf-8"))
        payload["approval_requirements"]["external_actions"] = "authorized"

        with self.assertRaisesRegex(ContractValidationError, "external actions"):
            validate_task_descriptor(payload)

    def test_source_packet_requires_sources(self):
        source_packet = load_json(
            ROOT / "products/agent_engineering/fixtures/source-packets/physical-ai-top-opportunities.source-packet.json"
        )
        source_packet["sources"] = []

        with self.assertRaisesRegex(ContractValidationError, "sources"):
            validate_source_packet(source_packet)

    def test_source_packet_file_validation_fails_on_missing_path(self):
        source_packet = load_json(
            ROOT / "products/agent_engineering/fixtures/source-packets/physical-ai-top-opportunities.source-packet.json"
        )
        source_packet["sources"][0]["path"] = "missing/nope.md"

        with self.assertRaisesRegex(ContractValidationError, "does not exist"):
            validate_source_packet_files(source_packet, ROOT)

    def test_result_manifest_must_use_allowed_provider(self):
        task = load_json(ROOT / "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json")
        benchmark = load_json(ROOT / task["benchmark_suite_ref"])
        result = {
            "schema_version": "result-manifest-v1",
            "result_id": "bad-provider",
            "task_id": task["task_id"],
            "status": "succeeded",
            "provider": "unapproved-provider",
            "source_packet_ref": task["source_packet_ref"],
            "benchmark_suite_ref": task["benchmark_suite_ref"],
            "adapter_trace_id": "trace",
            "failure_class": "none",
            "external_actions_authorized": False,
            "outputs": [{"artifact_type": "test", "path": "out.json"}],
            "metrics": {metric: True for metric in benchmark["metrics"]},
            "provenance": {"generated_at": "2026-06-24T00:00:00Z"},
            "review_state": {
                "state": "yellow",
                "human_review_required": True,
                "approval_authority": "Project Maintainer",
            },
            "claim_boundary": ["Internal only."],
            "red_lines": ["No external action."],
        }

        with self.assertRaisesRegex(ContractValidationError, "not allowed"):
            validate_result_against_task(result, task, benchmark)

    def test_result_manifest_classifies_before_task_descriptor(self):
        task = load_json(ROOT / "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json")
        source_packet = load_json(ROOT / task["source_packet_ref"])
        benchmark = load_json(ROOT / task["benchmark_suite_ref"])
        result = assemble_result_manifest(task, source_packet, benchmark)

        self.assertEqual(classify_contract(result), "ResultManifest")


if __name__ == "__main__":
    unittest.main()
