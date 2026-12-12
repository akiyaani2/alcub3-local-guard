from __future__ import annotations

import copy
import json
import subprocess
import unittest
from pathlib import Path

from products.agent_engineering.artifact_limits import (
    MAX_COMMAND_OUTPUT_CHARS,
    MAX_EVIDENCE_BUNDLE_BYTES,
    MAX_RELEASE_GATE_REPORT_BYTES,
)
from products.agent_engineering.contracts import (
    ContractValidationError,
    classify_contract,
    load_json,
    validate_approval_record,
    validate_credential_scope,
    validate_epic_promotion_plan,
)
from products.agent_engineering.execution import (
    execution_report,
    load_execution_bundle,
    run_execution_plan,
    validate_execution_bundle,
)
from products.agent_engineering.live_boundary_smoke import run_live_boundary_smoke
from products.agent_engineering.production_readiness import build_production_readiness_report
from products.agent_engineering.promotion import (
    build_promotion_report,
    execute_live_promotion,
    validate_promotion_bundle,
)
from products.agent_engineering.release_gate import (
    clean_managed_cache_outputs,
    clean_release_outputs,
    remaining_managed_cache_outputs,
    remaining_release_outputs,
    repo_path,
    run_release_gate,
)
from products.agent_engineering.release_manifest import validate_release_manifest
from products.agent_engineering.release_report import (
    clean_manifest_cache_roots,
    release_manifest_limits,
    release_manifest_provenance,
    validate_release_report_file,
    validate_release_report_payload,
)
from tests._helpers import ContractTestCase, ROOT

SYNTHETIC_GHP_TOKEN = "gh" + "p_1234567890abcdefghijklmnop"
SYNTHETIC_SK_TOKEN = "sk" + "-testvalue1234567890"


APPROVAL = ROOT / "products/agent_engineering/fixtures/approvals/internal-dry-run.approval.json"
CREDENTIAL_SCOPE = ROOT / "products/agent_engineering/fixtures/credential-scopes/no-credentials.scope.json"
EXECUTION_PLAN = ROOT / "products/agent_engineering/fixtures/execution-plans/physical-ai-harness.execution-plan.json"
PROMOTION_PLAN = ROOT / "products/agent_engineering/fixtures/promotions/agent-engineering-epics.dry-run-promotion.json"
LIVE_PROMOTION_TEMPLATE = ROOT / "products/agent_engineering/fixtures/promotions/agent-engineering-epics.live-promotion.template.json"
APPROVAL_REQUEST = ROOT / "products/agent_engineering/fixtures/approval-requests/live-github-promotion.approval-request.json"


def synthetic_git_provenance() -> dict[str, object]:
    return {
        "head_sha": "0" * 40,
        "branch": "test-branch",
        "dirty": True,
        "status_short": [" M products/agent_engineering/release_gate.py"],
    }


def synthetic_managed_output_evidence() -> list[dict[str, object]]:
    return [
        {"path": "tmp/physical-ai-evaluation", "kind": "directory", "exists": True, "file_count": 3, "tree_digest": "d" * 64},
        {"path": "tmp/agent-engineering-approval-request-packet.json", "kind": "file", "exists": True, "byte_size": 1, "sha256": "a" * 64},
        {"path": "tmp/agent-engineering-evidence-bundle.json", "kind": "file", "exists": True, "byte_size": 1, "sha256": "b" * 64},
        {"path": "tmp/agent-engineering-live-boundary-smoke.json", "kind": "file", "exists": True, "byte_size": 1, "sha256": "c" * 64},
        {"path": "tmp/agent-engineering-epic-promotion-report.json", "kind": "file", "exists": True, "byte_size": 1, "sha256": "d" * 64},
        {"path": "tmp/agent-engineering-promotion-review-consistency.json", "kind": "file", "exists": True, "byte_size": 1, "sha256": "e" * 64},
        {"path": "tmp/agent-engineering-production-readiness.json", "kind": "file", "exists": True, "byte_size": 1, "sha256": "f" * 64},
    ]


class TestAgentEngineeringExecutionGates(ContractTestCase):
    def write_manifest_with_overrides(self, **overrides) -> Path:
        manifest = load_json(
            ROOT / "products/agent_engineering/fixtures/release-gates/agent-engineering-release-gate.manifest.json"
        )
        manifest.update(overrides)
        path = self.tmp_path / "release-gate.manifest.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return path

    def executable_release_report(self, manifest_path: Path | None = None) -> dict[str, object]:
        report = run_release_gate(execute=False)
        provenance = release_manifest_provenance(manifest_path) if manifest_path else release_manifest_provenance()
        return {
            "schema_version": "agent-engineering-release-gate-v1",
            "generated_at": report["generated_at"],
            "status": "green",
            "ci_context": report["ci_context"],
            "git_provenance": synthetic_git_provenance(),
            "release_manifest": provenance,
            "command_count": len(report["commands"]),
            "commands": [
                {
                    "name": command["name"],
                    "argv": command["argv"],
                    "returncode": 0,
                    "stdout": "",
                    "stderr": "",
                    "status": "green",
                }
                for command in report["commands"]
            ],
            "managed_output_evidence": synthetic_managed_output_evidence(),
            "temp_outputs_cleaned": True,
            "remaining_temp_outputs": [],
            "cache_outputs_cleaned": True,
            "remaining_cache_outputs": [],
        }

    def test_new_gate_contracts_classify_correctly(self):
        self.assertEqual(classify_contract(load_json(APPROVAL)), "ApprovalRecord")
        self.assertEqual(classify_contract(load_json(CREDENTIAL_SCOPE)), "CredentialScope")
        self.assertEqual(classify_contract(load_json(EXECUTION_PLAN)), "ExecutionPlan")
        self.assertEqual(classify_contract(load_json(PROMOTION_PLAN)), "EpicPromotionPlan")

    def test_no_credential_scope_fails_if_secrets_are_enabled(self):
        scope = load_json(CREDENTIAL_SCOPE)
        scope["secrets_allowed"] = True

        with self.assertRaisesRegex(ContractValidationError, "credential_use=none"):
            validate_credential_scope(scope)

    def test_expired_approval_record_fails_closed(self):
        approval = load_json(APPROVAL)
        approval["expires_at"] = "2026-01-01T00:00:00Z"

        with self.assertRaisesRegex(ContractValidationError, "expired"):
            validate_approval_record(approval)

    def test_expired_credential_scope_fails_closed(self):
        scope = load_json(CREDENTIAL_SCOPE)
        scope["expires_at"] = "2026-01-01T00:00:00Z"

        with self.assertRaisesRegex(ContractValidationError, "expired"):
            validate_credential_scope(scope)

    def test_execution_plan_preflights_without_running_commands(self):
        report = run_execution_plan(EXECUTION_PLAN, execute=False)

        self.assertEqual(report["status"], "preflighted")
        self.assertIs(report["external_actions_authorized"], False)
        self.assertEqual(report["credential_use"], "none")
        self.assertEqual(report["network"], "disabled")

    def test_execution_plan_rejects_unapproved_command_module(self):
        plan, task, approval, credential_scope = load_execution_bundle(EXECUTION_PLAN)
        unsafe_plan = copy.deepcopy(plan)
        unsafe_plan["commands"][0]["argv"][2] = "os"

        with self.assertRaisesRegex(ContractValidationError, "not allowed"):
            validate_execution_bundle(unsafe_plan, task, approval, credential_scope)

    def test_dry_run_promotion_report_never_authorizes_external_actions(self):
        report = build_promotion_report(PROMOTION_PLAN)

        self.assertEqual(report["status"], "dry-run-ready")
        self.assertEqual(report["would_create_count"], 8)
        self.assertIs(report["external_actions_authorized"], False)
        self.assertTrue(all(issue["sha256"] for issue in report["issue_bodies"]))
        self.assertEqual(len(report["issue_payloads"]), 8)
        self.assertTrue(all(payload["body"] for payload in report["issue_payloads"]))
        self.assertTrue(all("agent-engineering" in payload["labels"] for payload in report["issue_payloads"]))

    def test_dry_run_promotion_rejects_external_action_authorization(self):
        plan = load_json(PROMOTION_PLAN)
        plan["external_actions_authorized"] = True

        with self.assertRaisesRegex(ContractValidationError, "dry-run"):
            validate_epic_promotion_plan(plan)

    def test_live_promotion_plan_requires_approval_request_ref(self):
        plan = load_json(LIVE_PROMOTION_TEMPLATE)
        plan.pop("approval_request_ref")

        with self.assertRaisesRegex(ContractValidationError, "approval_request_ref"):
            validate_epic_promotion_plan(plan)

    def test_live_promotion_template_is_defined_but_blocked_by_internal_approval(self):
        plan = validate_epic_promotion_plan(load_json(LIVE_PROMOTION_TEMPLATE))
        approval = validate_approval_record(load_json(APPROVAL))

        self.assertEqual(plan["mode"], "live-github")
        self.assertIs(plan["external_actions_authorized"], True)
        self.assertEqual(plan["approval_request_ref"], str(APPROVAL_REQUEST.relative_to(ROOT)))
        with self.assertRaisesRegex(ContractValidationError, "approved-external-action"):
            validate_promotion_bundle(plan, approval)

    def test_live_promotion_executor_requires_confirmation_flags(self):
        plan = validate_epic_promotion_plan(load_json(LIVE_PROMOTION_TEMPLATE))
        approval = validate_approval_record(load_json(APPROVAL))

        with self.assertRaisesRegex(ContractValidationError, "approved-external-action"):
            execute_live_promotion(
                plan,
                approval,
                confirm_external_action=False,
                confirm_repository="alcub3-local-guard",
            )

    def _approved_live_record(self) -> dict:
        request = load_json(APPROVAL_REQUEST)
        approval = load_json(APPROVAL)
        approval["decision"] = "approved-external-action"
        approval["external_actions_authorized"] = True
        approval["credential_use_authorized"] = True
        approval["network_authorized"] = True
        approval["allowed_actions"] = request["requested_actions"]
        approval["evidence_refs"] = [str(APPROVAL_REQUEST.relative_to(ROOT))]
        return validate_approval_record(approval)

    def test_live_promotion_executor_runs_only_with_live_approval_and_confirmations(self):
        plan = validate_epic_promotion_plan(load_json(LIVE_PROMOTION_TEMPLATE))
        approval = self._approved_live_record()
        calls = []

        class Completed:
            returncode = 0
            stdout = "https://github.com/akiyaani2/alcub3-local-guard/issues/123\n"
            stderr = ""

        def fake_runner(argv, **kwargs):
            calls.append({"argv": argv, "kwargs": kwargs})
            return Completed()

        report = execute_live_promotion(
            plan,
            approval,
            confirm_external_action=True,
            confirm_repository="alcub3-local-guard",
            runner=fake_runner,
        )

        self.assertEqual(report["status"], "live-created")
        self.assertEqual(report["attempted_count"], 8)
        self.assertEqual(len(calls), 8)
        self.assertTrue(all(call["argv"][:3] == ["gh", "issue", "create"] for call in calls))
        self.assertTrue(all(call["kwargs"]["check"] is False for call in calls))

    def test_live_promotion_execution_report_redacts_command_output(self):
        plan = validate_epic_promotion_plan(load_json(LIVE_PROMOTION_TEMPLATE))
        approval = self._approved_live_record()

        class Completed:
            returncode = 0
            stdout = f"token={SYNTHETIC_GHP_TOKEN}\n"
            stderr = f"api_key={SYNTHETIC_SK_TOKEN}\n"

        report = execute_live_promotion(
            plan,
            approval,
            confirm_external_action=True,
            confirm_repository="alcub3-local-guard",
            runner=lambda argv, **kwargs: Completed(),
        )

        rendered = str(report)
        self.assertNotIn(SYNTHETIC_GHP_TOKEN, rendered)
        self.assertNotIn(SYNTHETIC_SK_TOKEN, rendered)
        self.assertEqual(report["results"][0]["stdout"], "token=<redacted>\n")
        self.assertEqual(report["results"][0]["stderr"], "api_key=<redacted>\n")

    def test_live_promotion_executor_requires_repository_confirmation(self):
        plan = validate_epic_promotion_plan(load_json(LIVE_PROMOTION_TEMPLATE))
        approval = self._approved_live_record()

        with self.assertRaisesRegex(ContractValidationError, "confirm_repository"):
            execute_live_promotion(
                plan,
                approval,
                confirm_external_action=True,
                confirm_repository="wrong-repo",
            )

    def test_live_promotion_rejects_approval_not_bound_to_request(self):
        plan = validate_epic_promotion_plan(load_json(LIVE_PROMOTION_TEMPLATE))
        request = load_json(APPROVAL_REQUEST)
        approval = load_json(APPROVAL)
        approval["decision"] = "approved-external-action"
        approval["external_actions_authorized"] = True
        approval["credential_use_authorized"] = True
        approval["network_authorized"] = True
        approval["allowed_actions"] = request["requested_actions"]
        approval["evidence_refs"] = [
            "products/agent_engineering/fixtures/source-docs/agent-engineering-protocol-contract-standard.md"
        ]
        approval = validate_approval_record(approval)

        with self.assertRaisesRegex(ContractValidationError, "approval_request_ref"):
            validate_promotion_bundle(plan, approval)

    def test_live_promotion_rejects_approval_action_drift(self):
        plan = validate_epic_promotion_plan(load_json(LIVE_PROMOTION_TEMPLATE))
        request = load_json(APPROVAL_REQUEST)
        approval = load_json(APPROVAL)
        approval["decision"] = "approved-external-action"
        approval["external_actions_authorized"] = True
        approval["credential_use_authorized"] = True
        approval["network_authorized"] = True
        approval["allowed_actions"] = request["requested_actions"] + ["create unrelated production tasks"]
        approval["evidence_refs"] = [str(APPROVAL_REQUEST.relative_to(ROOT))]
        approval = validate_approval_record(approval)

        with self.assertRaisesRegex(ContractValidationError, "allowed_actions"):
            validate_promotion_bundle(plan, approval)

    def test_live_promotion_cli_blocks_without_traceback(self):
        completed = subprocess.run(
            [
                "python3",
                "-m",
                "products.agent_engineering.promotion",
                str(LIVE_PROMOTION_TEMPLATE.relative_to(ROOT)),
                "--execute-live",
                "--confirm-external-action",
                "--confirm-repository",
                "alcub3-local-guard",
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 1)
        self.assertIn("PROMOTION_STATUS=blocked", completed.stdout)
        self.assertNotIn("Traceback", completed.stderr)

    def test_live_boundary_smoke_proves_live_path_blocks_before_external_action(self):
        report = run_live_boundary_smoke()

        self.assertEqual(report["status"], "green")
        self.assertIs(report["blocked_before_external_action"], True)
        self.assertEqual(report["returncode"], 1)
        self.assertIn("PROMOTION_STATUS=blocked", report["stdout_tail"])
        self.assertNotIn("Traceback", report["stderr_tail"])

    def test_production_readiness_report_separates_local_ready_from_live_blocked(self):
        report = build_production_readiness_report()

        self.assertEqual(report["status"], "local-production-ready")
        self.assertEqual(report["live_execution_status"], "blocked-pending-explicit-approval")
        self.assertIn("live GitHub issue creation", report["not_authorized"])
        self.assertEqual(report["schema_inventory"]["status"], "green")
        self.assertEqual(report["readiness"]["status"], "green")
        self.assertEqual(report["promotion_review_consistency"]["status"], "green")
        self.assertEqual(report["live_boundary_smoke"]["status"], "green")
        self.assertIs(report["live_boundary_smoke"]["blocked_before_external_action"], True)
        self.assertNotIn("issue_payloads", report["epic_promotion"])
        self.assertEqual(len(report["epic_promotion"]["issue_payload_summaries"]), 8)
        self.assertTrue(all("body" not in summary for summary in report["epic_promotion"]["issue_payload_summaries"]))
        self.assertTrue(all(summary["payload_digest"] for summary in report["epic_promotion"]["issue_payload_summaries"]))

    def test_release_gate_preflight_lists_required_checks(self):
        report = run_release_gate(execute=False)
        command_names = [command["name"] for command in report["commands"]]

        self.assertEqual(report["status"], "preflighted")
        self.assertEqual(len(report["commands"]), 18)
        self.assertEqual(
            command_names,
            [
                "compileall",
                "targeted-unittest",
                "release-manifest",
                "schema-inventory",
                "contract-fixtures",
                "task-bundle",
                "readiness",
                "production-readiness",
                "promotion-dry-run",
                "approval-request",
                "promotion-review-consistency",
                "evidence-bundle",
                "evidence-bundle-validate",
                "approved-local-execution",
                "live-boundary-smoke",
                "report-safety",
                "provider-manifests",
                "diff-check",
            ],
        )

    def test_release_gate_manifest_matches_implementation(self):
        report = validate_release_manifest()

        self.assertEqual(report["status"], "green")
        self.assertEqual(report["command_count"], 18)
        self.assertEqual(report["max_evidence_bundle_bytes"], MAX_EVIDENCE_BUNDLE_BYTES)
        self.assertEqual(report["max_release_gate_report_bytes"], MAX_RELEASE_GATE_REPORT_BYTES)
        self.assertEqual(report["max_command_output_chars"], MAX_COMMAND_OUTPUT_CHARS)
        self.assertEqual(report["command_names"][0], "compileall")
        self.assertEqual(report["command_names"][-1], "diff-check")
        self.assertTrue(report["manifest_digest"])
        provenance = release_manifest_provenance()
        self.assertEqual(provenance["max_evidence_bundle_bytes"], MAX_EVIDENCE_BUNDLE_BYTES)
        self.assertEqual(provenance["max_release_gate_report_bytes"], MAX_RELEASE_GATE_REPORT_BYTES)
        self.assertEqual(provenance["max_command_output_chars"], MAX_COMMAND_OUTPUT_CHARS)

    def test_release_gate_manifest_rejects_artifact_limit_drift(self):
        manifest = load_json(
            ROOT / "products/agent_engineering/fixtures/release-gates/agent-engineering-release-gate.manifest.json"
        )
        manifest["max_evidence_bundle_bytes"] = MAX_EVIDENCE_BUNDLE_BYTES + 1
        drifted = self.tmp_path / "release-gate.manifest.json"
        drifted.write_text(json.dumps(manifest), encoding="utf-8")

        with self.assertRaisesRegex(ContractValidationError, "max_evidence_bundle_bytes"):
            validate_release_manifest(drifted)

    def test_release_gate_manifest_rejects_command_output_limit_drift(self):
        manifest = load_json(
            ROOT / "products/agent_engineering/fixtures/release-gates/agent-engineering-release-gate.manifest.json"
        )
        manifest["max_command_output_chars"] = MAX_COMMAND_OUTPUT_CHARS + 1
        drifted = self.tmp_path / "release-gate.manifest.json"
        drifted.write_text(json.dumps(manifest), encoding="utf-8")

        with self.assertRaisesRegex(ContractValidationError, "max_command_output_chars"):
            validate_release_manifest(drifted)

    def test_release_report_reads_artifact_limits_from_manifest(self):
        manifest_path = self.write_manifest_with_overrides(max_command_output_chars=3)
        limits = release_manifest_limits(manifest_path)
        self.assertEqual(limits["max_command_output_chars"], 3)

    def test_release_gate_report_contract_matches_manifest_sequence(self):
        executable_report = self.executable_release_report()
        validation = validate_release_report_payload(executable_report)
        self.assertEqual(validation["status"], "green")
        self.assertEqual(validation["command_count"], 18)
        self.assertTrue(validation["report_digest"])

    def test_release_gate_report_contract_rejects_secret_like_output(self):
        executable_report = self.executable_release_report()
        executable_report["commands"][0]["stdout"] = f"token={SYNTHETIC_GHP_TOKEN}\n"
        with self.assertRaisesRegex(ContractValidationError, "unredacted secret-like"):
            validate_release_report_payload(executable_report)

    def test_release_gate_report_contract_rejects_oversized_payload(self):
        executable_report = self.executable_release_report()
        executable_report["commands"][0]["stdout"] = "x" * MAX_RELEASE_GATE_REPORT_BYTES
        with self.assertRaisesRegex(ContractValidationError, "maximum artifact size"):
            validate_release_report_payload(executable_report)

    def test_release_gate_report_contract_rejects_overlong_command_output(self):
        executable_report = self.executable_release_report()
        executable_report["commands"][0]["stdout"] = "x" * (MAX_COMMAND_OUTPUT_CHARS + 1)
        with self.assertRaisesRegex(ContractValidationError, "maximum captured output length"):
            validate_release_report_payload(executable_report)

    def test_release_gate_report_contract_uses_manifest_command_output_limit(self):
        manifest_path = self.write_manifest_with_overrides(max_command_output_chars=3)
        executable_report = self.executable_release_report(manifest_path)
        executable_report["commands"][0]["stdout"] = "xxxx"
        with self.assertRaisesRegex(ContractValidationError, "maximum captured output length"):
            validate_release_report_payload(executable_report, manifest_path)

    def test_release_gate_report_file_rejects_oversized_file(self):
        output = self.tmp_path / "release-gate-report.json"
        output.write_text(" " * (MAX_RELEASE_GATE_REPORT_BYTES + 1), encoding="utf-8")
        with self.assertRaisesRegex(ContractValidationError, "maximum artifact size"):
            validate_release_report_file(output)

    def test_release_gate_report_file_uses_manifest_report_size_limit(self):
        manifest_path = self.write_manifest_with_overrides(max_release_gate_report_bytes=10)
        output = self.tmp_path / "release-gate-report.json"
        output.write_text('{"schema_version":"agent-engineering-release-gate-v1"}\n', encoding="utf-8")
        with self.assertRaisesRegex(ContractValidationError, "maximum artifact size"):
            validate_release_report_file(output, manifest_path)

    def test_release_gate_report_contract_requires_git_provenance(self):
        executable_report = self.executable_release_report()
        executable_report.pop("git_provenance")
        with self.assertRaisesRegex(ContractValidationError, "git_provenance"):
            validate_release_report_payload(executable_report)

    def test_release_gate_report_contract_requires_current_release_manifest(self):
        executable_report = self.executable_release_report()
        executable_report["release_manifest"] = release_manifest_provenance() | {"manifest_digest": "wrong"}
        with self.assertRaisesRegex(ContractValidationError, "release_manifest"):
            validate_release_report_payload(executable_report)

    def test_release_gate_report_contract_requires_managed_output_evidence_for_green(self):
        executable_report = self.executable_release_report()
        executable_report["managed_output_evidence"] = synthetic_managed_output_evidence()[1:]
        with self.assertRaisesRegex(ContractValidationError, "managed output evidence"):
            validate_release_report_payload(executable_report)

    def test_release_gate_temp_cleanup_is_verified(self):
        temp_output = repo_path("tmp/agent-engineering-evidence-bundle.json")
        temp_output.parent.mkdir(parents=True, exist_ok=True)
        temp_output.write_text("{}", encoding="utf-8")
        try:
            self.assertIn("tmp/agent-engineering-evidence-bundle.json", remaining_release_outputs())
            clean_release_outputs()
            self.assertNotIn("tmp/agent-engineering-evidence-bundle.json", remaining_release_outputs())
        finally:
            if temp_output.parent.exists() and not any(temp_output.parent.iterdir()):
                temp_output.parent.rmdir()

    def test_release_gate_cache_cleanup_is_verified(self):
        cache_dir = repo_path("products/agent_engineering/__pycache__")
        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / "sentinel.pyc").write_bytes(b"cache")

        self.assertIn("products/agent_engineering/__pycache__", remaining_managed_cache_outputs())
        clean_managed_cache_outputs()
        self.assertNotIn("products/agent_engineering/__pycache__", remaining_managed_cache_outputs())

    def test_release_report_cli_cleanup_uses_manifest_cache_roots(self):
        cache_dir = repo_path("products/agent_engineering/__pycache__")
        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / "sentinel.pyc").write_bytes(b"cache")

        removed = clean_manifest_cache_roots()
        self.assertIn("products/agent_engineering/__pycache__", removed)
        self.assertNotIn("products/agent_engineering/__pycache__", remaining_managed_cache_outputs())

    def test_release_gate_report_contract_requires_cache_cleanup_for_green(self):
        executable_report = self.executable_release_report()
        executable_report["cache_outputs_cleaned"] = False
        executable_report["remaining_cache_outputs"] = ["products/agent_engineering/__pycache__"]
        with self.assertRaisesRegex(ContractValidationError, "cache_outputs_cleaned"):
            validate_release_report_payload(executable_report)

    def test_execution_report_redacts_command_results_when_called_directly(self):
        plan, task, approval, credential_scope = load_execution_bundle(EXECUTION_PLAN)
        report = execution_report(
            plan,
            task,
            approval,
            credential_scope,
            [
                {
                    "name": "unsafe-output",
                    "argv": ["python3", "-c", "print('secret=my-secret-value')"],
                    "returncode": 0,
                    "stdout": f"token={SYNTHETIC_GHP_TOKEN}\n",
                    "stderr": f"api_key={SYNTHETIC_SK_TOKEN}\n",
                }
            ],
        )

        rendered = str(report)
        self.assertNotIn("my-secret-value", rendered)
        self.assertNotIn(SYNTHETIC_GHP_TOKEN, rendered)
        self.assertNotIn(SYNTHETIC_SK_TOKEN, rendered)
        self.assertEqual(report["command_results"][0]["stdout"], "token=<redacted>\n")
        self.assertEqual(report["command_results"][0]["stderr"], "api_key=<redacted>\n")


if __name__ == "__main__":
    unittest.main()
