from __future__ import annotations

import unittest

from products.agent_engineering.readiness import run_readiness_audit
from tests._helpers import ContractTestCase


class TestAgentEngineeringReadiness(ContractTestCase):
    def test_agent_engineering_readiness_audit_is_green_for_seed_bundle(self):
        result = run_readiness_audit()

        self.assertEqual(result["status"], "green")
        self.assertEqual(
            {check["name"] for check in result["checks"]},
            {
                "contract_bundle",
                "source_file_proofs",
                "provider_registry",
                "local_epic_inventory",
                "approval_gate",
                "credential_scope",
                "execution_plan",
                "epic_promotion_dry_run",
                "approval_request_packet",
            },
        )


if __name__ == "__main__":
    unittest.main()
