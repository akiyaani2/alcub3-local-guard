from __future__ import annotations

import unittest

from products.agent_engineering.artifact_limits import MAX_COMMAND_OUTPUT_CHARS
from products.agent_engineering.audit import audit_event, redact_payload
from products.agent_engineering.contracts import ContractValidationError
from products.agent_engineering.evidence import (
    EVIDENCE_FILES,
    MAX_EVIDENCE_BUNDLE_BYTES,
    build_evidence_bundle,
    validate_evidence_bundle_file,
    validate_evidence_bundle_payload,
    validate_evidence_file_set,
)
from products.agent_engineering.release_gate import TARGETED_TESTS, run_command
from products.agent_engineering.report_safety import build_report_safety_report, scan_report
from tests._helpers import ContractTestCase, ROOT

SYNTHETIC_GHP_TOKEN = "gh" + "p_1234567890abcdefghijklmnop"
SYNTHETIC_SK_TOKEN = "sk" + "-testvalue1234567890"


class TestAgentEngineeringEvidence(ContractTestCase):
    def test_audit_event_redacts_secret_like_values(self):
        event = audit_event(
            "test",
            "green",
            {
                "line": f"token={SYNTHETIC_GHP_TOKEN}",
                "nested": {"api_key": SYNTHETIC_SK_TOKEN},
            },
        )

        rendered = str(event)
        self.assertNotIn(SYNTHETIC_GHP_TOKEN, rendered)
        self.assertNotIn(SYNTHETIC_SK_TOKEN, rendered)
        self.assertTrue(event["event_digest"])

    def test_redact_payload_preserves_shape(self):
        payload = {"items": ["secret=my-secret-value", {"ok": True}]}
        redacted = redact_payload(payload)

        self.assertIsInstance(redacted["items"], list)
        self.assertEqual(redacted["items"][0], "secret=<redacted>")
        self.assertIs(redacted["items"][1]["ok"], True)

    def test_evidence_bundle_is_sanitized_and_hashes_key_files(self):
        bundle = build_evidence_bundle()
        evidence_paths = [item["path"] for item in bundle["file_evidence"]]

        self.assertEqual(bundle["status"], "green")
        self.assertIs(bundle["external_actions_authorized"], False)
        self.assertIs(bundle["credential_use_authorized"], False)
        self.assertIs(bundle["network_authorized"], False)
        self.assertEqual(bundle["approval_request_status"], "approval-required")
        self.assertIs(bundle["live_approval_binding_required"], True)
        self.assertTrue(bundle["git_provenance"]["head_sha"])
        self.assertTrue(bundle["git_provenance"]["branch"])
        self.assertIsInstance(bundle["git_provenance"]["dirty"], bool)
        self.assertIsInstance(bundle["git_provenance"]["status_count"], int)
        self.assertTrue(bundle["git_provenance"]["status_digest"])
        self.assertNotIn("status_short", bundle["git_provenance"])
        self.assertEqual(bundle["approval_request_payload_count"], 8)
        self.assertEqual(bundle["promotion_payload_count"], 8)
        self.assertTrue(all(item["exists"] for item in bundle["file_evidence"]))
        self.assertTrue(all(item["sha256"] for item in bundle["file_evidence"]))
        self.assertEqual(evidence_paths, EVIDENCE_FILES)
        self.assertTrue(set(TARGETED_TESTS).issubset(evidence_paths))
        self.assertTrue(all("payload_digest" in item for item in bundle["approval_request_payload_hashes"]))
        self.assertTrue(all("payload_digest" in item for item in bundle["promotion_payload_hashes"]))

    def test_evidence_file_set_covers_release_gate_targeted_tests(self):
        paths = validate_evidence_file_set()
        self.assertTrue(set(TARGETED_TESTS).issubset(paths))

    def test_evidence_file_set_covers_package_modules_and_schemas(self):
        paths = set(validate_evidence_file_set())
        package_modules = {
            str(path.relative_to(ROOT)).replace("\\", "/")
            for path in (ROOT / "products/agent_engineering").glob("*.py")
        }
        schema_files = {
            str(path.relative_to(ROOT)).replace("\\", "/")
            for path in (ROOT / "products/agent_engineering/schemas").glob("*.schema.json")
        }

        self.assertTrue(package_modules.issubset(paths))
        self.assertTrue(schema_files.issubset(paths))

    def test_evidence_file_set_rejects_missing_targeted_test(self):
        incomplete = [path for path in EVIDENCE_FILES if path != TARGETED_TESTS[0]]
        with self.assertRaisesRegex(ContractValidationError, "missing required paths"):
            validate_evidence_file_set(incomplete)

    def test_evidence_bundle_validator_rejects_authorizing_payload(self):
        bundle = build_evidence_bundle()
        bundle["external_actions_authorized"] = True
        with self.assertRaisesRegex(ContractValidationError, "cannot authorize"):
            validate_evidence_bundle_payload(bundle)

    def test_evidence_bundle_validator_rejects_full_status_short(self):
        bundle = build_evidence_bundle()
        bundle["git_provenance"]["status_short"] = [" M secret"]
        with self.assertRaisesRegex(ContractValidationError, "omit status_short"):
            validate_evidence_bundle_payload(bundle)

    def test_evidence_bundle_validator_rejects_secret_like_values(self):
        bundle = build_evidence_bundle()
        bundle["file_evidence"][0]["sha256"] = f"token={SYNTHETIC_GHP_TOKEN}"
        with self.assertRaisesRegex(ContractValidationError, "secret-like"):
            validate_evidence_bundle_payload(bundle)

    def test_evidence_bundle_validator_rejects_raw_command_or_body_fields(self):
        bundle = build_evidence_bundle()
        bundle["command_results"] = [{"stdout": "raw output"}]
        with self.assertRaisesRegex(ContractValidationError, "forbidden raw payload fields"):
            validate_evidence_bundle_payload(bundle)

    def test_evidence_bundle_validator_rejects_missing_expected_file_evidence_path(self):
        bundle = build_evidence_bundle()
        bundle["file_evidence"] = bundle["file_evidence"][1:]
        with self.assertRaisesRegex(ContractValidationError, "expected evidence file set"):
            validate_evidence_bundle_payload(bundle)

    def test_evidence_bundle_validator_rejects_oversized_payload(self):
        bundle = build_evidence_bundle()
        bundle["oversized"] = "x" * MAX_EVIDENCE_BUNDLE_BYTES
        with self.assertRaisesRegex(ContractValidationError, "maximum artifact size"):
            validate_evidence_bundle_payload(bundle)

    def test_evidence_bundle_file_validator_accepts_persisted_bundle(self):
        output = self.tmp_path / "evidence-bundle.json"
        bundle = build_evidence_bundle(output)
        validated = validate_evidence_bundle_file(output)
        self.assertEqual(validated["status"], "green")
        self.assertEqual(validated["approval_request_id"], bundle["approval_request_id"])

    def test_evidence_bundle_file_validator_rejects_malformed_json(self):
        output = self.tmp_path / "evidence-bundle.json"
        output.write_text("{not-json", encoding="utf-8")
        with self.assertRaisesRegex(ContractValidationError, "not valid JSON"):
            validate_evidence_bundle_file(output)

    def test_evidence_bundle_file_validator_rejects_oversized_file(self):
        output = self.tmp_path / "evidence-bundle.json"
        output.write_text(" " * (MAX_EVIDENCE_BUNDLE_BYTES + 1), encoding="utf-8")
        with self.assertRaisesRegex(ContractValidationError, "maximum artifact size"):
            validate_evidence_bundle_file(output)

    def test_release_gate_command_output_is_redacted_before_report_capture(self):
        result = run_command(
            "redaction-smoke",
            [
                "python3",
                "-c",
                "import sys; print('token=' + 'gh' + 'p_1234567890abcdefghijklmnop'); "
                "print('api_key=' + 'sk' + '-testvalue1234567890', file=sys.stderr)",
            ],
        )

        rendered = str(result)
        self.assertEqual(result["status"], "green")
        self.assertNotIn(SYNTHETIC_GHP_TOKEN, rendered)
        self.assertNotIn(SYNTHETIC_SK_TOKEN, rendered)
        self.assertIn("token=<redacted>", result["stdout"])
        self.assertIn("api_key=<redacted>", result["stderr"])

    def test_release_gate_command_output_is_bounded_before_report_capture(self):
        result = run_command(
            "output-bound-smoke",
            [
                "python3",
                "-c",
                "import sys; print('x' * 7000); print('y' * 7000, file=sys.stderr)",
            ],
        )

        self.assertEqual(result["status"], "green")
        self.assertLessEqual(len(result["stdout"]), MAX_COMMAND_OUTPUT_CHARS)
        self.assertLessEqual(len(result["stderr"]), MAX_COMMAND_OUTPUT_CHARS)

    def test_report_safety_allows_only_dry_run_promotion_issue_bodies(self):
        promotion = self.tmp_path / "agent-engineering-epic-promotion-report.json"
        promotion.write_text(
            '{"issue_payloads":[{"title":"x","body":"allowed local issue body"}]}\n',
            encoding="utf-8",
        )
        unsafe = self.tmp_path / "agent-engineering-production-readiness.json"
        unsafe.write_text('{"epic_promotion":{"body":"not allowed here"}}\n', encoding="utf-8")

        self.assertEqual(scan_report(promotion)["status"], "green")
        with self.assertRaisesRegex(ContractValidationError, "disallowed body fields"):
            scan_report(unsafe)

    def test_report_safety_rejects_unredacted_secrets(self):
        unsafe = self.tmp_path / "agent-engineering-evidence-bundle.json"
        unsafe.write_text(
            f'{{"line":"token={SYNTHETIC_GHP_TOKEN}"}}\n', encoding="utf-8"
        )

        with self.assertRaisesRegex(ContractValidationError, "unredacted secret-like value"):
            build_report_safety_report([unsafe])


if __name__ == "__main__":
    unittest.main()
