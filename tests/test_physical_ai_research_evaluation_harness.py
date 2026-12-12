from __future__ import annotations

import json
import unittest
from pathlib import Path

from products.agent_engineering.contracts import ContractValidationError, validate_result_manifest
from products.physical_ai_research_evaluation_harness.harness import run_harness
from tests._helpers import ContractTestCase, ROOT


class TestPhysicalAIResearchEvaluationHarness(ContractTestCase):
    def test_physical_ai_harness_generates_review_gated_bundle(self):
        result = run_harness(
            ROOT / "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json",
            self.tmp_path,
        )

        validate_result_manifest(result)

        bundle = json.loads((self.tmp_path / "evaluation_bundle.json").read_text(encoding="utf-8"))
        lane_results = json.loads((self.tmp_path / "lane_results.json").read_text(encoding="utf-8"))

        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(result["review_state"]["state"], "yellow")
        self.assertIs(result["review_state"]["human_review_required"], True)
        self.assertIs(bundle["external_actions_authorized"], False)
        self.assertEqual({lane["lane"] for lane in lane_results["lanes"]}, {"geotwin", "dla", "nsf", "don"})
        self.assertTrue(all(lane["human_review_required"] for lane in lane_results["lanes"]))
        self.assertTrue(any("No external submission" in red_line for red_line in result["red_lines"]))

    def test_physical_ai_harness_compares_provider_adapters(self):
        run_harness(
            ROOT / "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json",
            self.tmp_path,
            providers=["deterministic-script", "codex-local-review", "local-ollama-review"],
        )

        comparison = json.loads((self.tmp_path / "adapter_comparison.json").read_text(encoding="utf-8"))
        provider_results = sorted((self.tmp_path / "provider_results").glob("*.result_manifest.json"))
        bundle = json.loads((self.tmp_path / "evaluation_bundle.json").read_text(encoding="utf-8"))

        self.assertIs(comparison["comparable"], True)
        self.assertEqual(comparison["provider_count"], 3)
        self.assertEqual(len(provider_results), 3)
        self.assertGreaterEqual(bundle["source_packet_proofs"]["source_count"], 3)
        self.assertEqual(
            {result["provider"] for result in bundle["provider_results"]},
            {"deterministic-script", "codex-local-review", "local-ollama-review"},
        )

    def test_physical_ai_harness_blocks_unsupported_provider(self):
        with self.assertRaisesRegex(ContractValidationError, "Unsupported provider"):
            run_harness(
                ROOT / "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json",
                self.tmp_path,
                providers=["unsupported"],
            )


if __name__ == "__main__":
    unittest.main()
