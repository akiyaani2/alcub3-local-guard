from __future__ import annotations

import unittest
from dataclasses import replace

from products.agent_engineering.contracts import ContractValidationError
from products.agent_engineering.schema_inventory import (
    SCHEMA_SPECS,
    validate_schema_inventory,
    validate_schema_spec,
)
from tests._helpers import ContractTestCase


class TestAgentEngineeringSchemaInventory(ContractTestCase):
    def test_schema_inventory_is_green_and_covers_all_contract_schemas(self):
        report = validate_schema_inventory()

        self.assertEqual(report["status"], "green")
        self.assertEqual(report["schema_count"], 13)
        contract_types = {schema["contract_type"] for schema in report["schemas"]}
        self.assertEqual(contract_types, {spec.contract_type for spec in SCHEMA_SPECS})
        self.assertIn("ReleaseGateManifest", contract_types)
        self.assertIn("ReleaseGateReport", contract_types)
        self.assertIn("EvidenceBundle", contract_types)

    def test_schema_spec_rejects_required_field_drift(self):
        real_spec = next(spec for spec in SCHEMA_SPECS if spec.contract_type == "ApprovalRequest")
        drifted_spec = replace(real_spec, required=real_spec.required | {"untracked_field"})

        with self.assertRaisesRegex(ContractValidationError, "required mismatch"):
            validate_schema_spec(drifted_spec)


if __name__ == "__main__":
    unittest.main()
