from __future__ import annotations

import copy
import json
import unittest

from products.agent_engineering.approval_requests import build_approval_request_packet
from products.agent_engineering.contracts import (
    ContractValidationError,
    classify_contract,
    load_json,
    validate_approval_request,
)
from products.agent_engineering.promotion_consistency import validate_promotion_review_consistency
from tests._helpers import ContractTestCase, ROOT


REQUEST = ROOT / "products/agent_engineering/fixtures/approval-requests/live-github-promotion.approval-request.json"
PROMOTION_PLAN = ROOT / "products/agent_engineering/fixtures/promotions/agent-engineering-epics.dry-run-promotion.json"


class TestAgentEngineeringApprovalRequests(ContractTestCase):
    def test_live_github_approval_request_validates_and_classifies(self):
        request = validate_approval_request(load_json(REQUEST))

        self.assertEqual(request["requested_decision"], "approved-external-action")
        self.assertIs(request["external_actions_requested"], True)
        self.assertEqual(classify_contract(request), "ApprovalRequest")

    def test_approval_request_packet_is_non_authorizing(self):
        packet = build_approval_request_packet(REQUEST)

        self.assertEqual(packet["status"], "approval-required")
        self.assertEqual(packet["issue_payload_count"], 8)
        self.assertIs(packet["external_actions_requested"], True)
        self.assertIs(packet["credential_use_requested"], True)
        self.assertIs(packet["network_requested"], True)
        self.assertIs(packet["external_actions_authorized"], False)
        self.assertIs(packet["credential_use_authorized"], False)
        self.assertIs(packet["network_authorized"], False)
        self.assertEqual(len(packet["issue_payload_hashes"]), 8)
        self.assertTrue(all(item["payload_digest"] for item in packet["issue_payload_hashes"]))
        self.assertEqual(packet["approval_record_template"]["decision"], "approved-external-action")

    def test_approval_request_template_flags_must_match_request(self):
        request = copy.deepcopy(load_json(REQUEST))
        request["approval_record_template"]["external_actions_authorized"] = False

        with self.assertRaisesRegex(ContractValidationError, "external-action flag"):
            validate_approval_request(request)

    def test_promotion_review_consistency_matches_dry_run_and_approval_request_sources(self):
        report = validate_promotion_review_consistency()

        self.assertEqual(report["status"], "green")
        self.assertEqual(report["source_count"], 8)
        self.assertIs(report["labels_may_differ"], True)
        self.assertTrue(all(item["source_sha256"] for item in report["compared_sources"]))

    def test_promotion_review_consistency_rejects_source_drift(self):
        dry_run_payload = copy.deepcopy(load_json(PROMOTION_PLAN))
        dry_run_payload["issue_bodies"][0]["path"] = dry_run_payload["issue_bodies"][1]["path"]
        drifted_dry_run = self.tmp_path / "drifted-dry-run-promotion.json"
        drifted_dry_run.write_text(json.dumps(dry_run_payload), encoding="utf-8")

        with self.assertRaisesRegex(ContractValidationError, "source set mismatch"):
            validate_promotion_review_consistency(dry_run_plan=drifted_dry_run)


class TestAgentEngineeringApprovalRequestRealExpiry(ContractTestCase):
    real_contract_expiry = True

    def test_approval_request_fails_closed_when_expired(self):
        request = copy.deepcopy(load_json(REQUEST))
        request["expires_at"] = "2026-01-01T00:00:00Z"
        expired = self.tmp_path / "expired.approval-request.json"
        expired.write_text(json.dumps(request), encoding="utf-8")

        with self.assertRaisesRegex(ContractValidationError, "expired"):
            validate_approval_request(load_json(expired))


if __name__ == "__main__":
    unittest.main()
