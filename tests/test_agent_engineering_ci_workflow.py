from __future__ import annotations

import unittest

from tests._helpers import ContractTestCase, ROOT


WORKFLOW = ROOT / ".github/workflows/agent-engineering-release-gate.yml"


class TestAgentEngineeringCIWorkflow(ContractTestCase):
    def test_agent_engineering_release_gate_workflow_is_scoped_and_read_only(self):
        text = WORKFLOW.read_text(encoding="utf-8")

        self.assertIn("Agent Engineering Release Gate", text)
        self.assertIn("products/agent_engineering/**", text)
        self.assertIn("products/physical_ai_research_evaluation_harness/**", text)
        self.assertIn("permissions:\n  contents: read", text)
        self.assertIn("python3 -m products.agent_engineering.release_gate --preflight", text)
        self.assertIn("python3 -m products.agent_engineering.release_gate --output", text)
        self.assertIn(
            "python3 -m products.agent_engineering.release_report tmp/agent-engineering-release-gate-report.json --clean-managed-cache",
            text,
        )
        self.assertIn("actions/upload-artifact@v4", text)
        self.assertIn("tmp/agent-engineering-release-gate-report.json", text)

    def test_agent_engineering_release_gate_workflow_does_not_perform_live_mutations(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        forbidden = [
            "GH_TOKEN",
            "secrets.",
            "gh issue create",
            "gh pr edit",
            "curl ",
        ]

        for marker in forbidden:
            self.assertNotIn(marker, text)


if __name__ == "__main__":
    unittest.main()
