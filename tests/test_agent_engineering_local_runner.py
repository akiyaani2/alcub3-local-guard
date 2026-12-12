from __future__ import annotations

import fcntl
import json
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import products.agent_engineering.local_runner as local_runner
import products.agent_engineering.production_readiness as production_readiness
from products.agent_engineering.local_runner import (
    DEFAULT_GUARD_POLICY,
    LOCAL_REVIEW_ACTION,
    LocalExecutionGuard,
    LocalGuardPolicy,
    LocalRunnerError,
    build_snapshot,
    call_local_ollama,
    load_local_review_task,
    replay_snapshot,
    run_local_review,
    validate_loopback_endpoint,
    verify_model_unloaded,
)
from products.agent_engineering.production_readiness import aggregate_production_status
from tests._helpers import ContractTestCase, ROOT


TASK = ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json"
SNAPSHOT = ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.snapshot.json"
EXPIRED_APPROVAL = ROOT / "products/agent_engineering/fixtures/approvals/internal-dry-run.approval.json"


def write_test_approval(tmp_path: Path) -> Path:
    approval = {
        "schema_version": "approval-record-v1",
        "approval_id": "test-only-local-review-approval",
        "task_id": "synthetic-local-review-2026-07-11",
        "approval_authority": "test-only",
        "decision": "approved-internal-dry-run",
        "allowed_actions": [LOCAL_REVIEW_ACTION],
        "external_actions_authorized": False,
        "credential_use_authorized": False,
        "network_authorized": False,
        "expires_at": "2099-01-01T00:00:00Z",
        "evidence_refs": ["tests/test_agent_engineering_local_runner.py"],
    }
    path = tmp_path / "test-only.approval.json"
    path.write_text(json.dumps(approval), encoding="utf-8")
    return path


class OllamaHandler(BaseHTTPRequestHandler):
    received: dict[str, object] = {}
    cleanup_requests = 0
    loaded_models: list[dict[str, str]] = []

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.__class__.received = {"path": self.path, "payload": json.loads(body)}
        response = json.dumps({"response": "Synthetic review: no unsupported claims."}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def do_GET(self) -> None:
        self.__class__.cleanup_requests += 1
        response = json.dumps({"models": self.__class__.loaded_models}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, format: str, *args: object) -> None:
        return


class SlowOllamaHandler(OllamaHandler):
    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self.__class__.loaded_models = [{"name": "llama3.2:1b"}]
        time.sleep(0.2)
        response = json.dumps({"response": "late response"}).encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)
        except (BrokenPipeError, ConnectionResetError):
            return


@contextmanager
def mock_ollama_server(handler_cls=OllamaHandler):
    handler_cls.received = {}
    handler_cls.cleanup_requests = 0
    handler_cls.loaded_models = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/api/generate"
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def wait_until(predicate, timeout_seconds=1.0):
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.005)
    raise AssertionError("condition was not reached before timeout")


class TestAgentEngineeringLocalRunner(ContractTestCase):
    def test_synthetic_snapshot_replays_deterministically(self):
        first = replay_snapshot(SNAPSHOT)
        second = replay_snapshot(SNAPSHOT)

        self.assertEqual(first, second)
        self.assertEqual(first["status"], "replayed")
        self.assertEqual(
            first["request_digest"],
            "1c3423066474547158bb33d4811b5c07c95b107f0e926e279c92d48bc4b711f5",
        )

    def test_snapshot_fixture_matches_task(self):
        self.assertEqual(
            build_snapshot(load_local_review_task(TASK)),
            json.loads(SNAPSHOT.read_text(encoding="utf-8")),
        )

    def test_snapshot_carries_hard_context_output_and_unload_caps(self):
        snapshot = build_snapshot(load_local_review_task(TASK))

        self.assertEqual(snapshot["guard_policy"], DEFAULT_GUARD_POLICY.to_dict())
        self.assertEqual(snapshot["request"]["keep_alive"], 0)
        self.assertEqual(
            snapshot["request"]["options"],
            {
                "temperature": 0,
                "num_ctx": 8192,
                "num_predict": 512,
            },
        )

    def test_oversized_prompt_fails_closed_instead_of_being_trimmed(self):
        task = load_local_review_task(TASK)
        task["prompt"] = "x" * (DEFAULT_GUARD_POLICY.max_prompt_bytes + 1)

        with self.assertRaisesRegex(LocalRunnerError, "cap is 7680 bytes") as ctx:
            build_snapshot(task)

        self.assertEqual(ctx.exception.failure_class, "context_cap_exceeded")

    def test_oversized_prompt_run_writes_preflight_failure_status(self):
        task = load_local_review_task(TASK)
        task["prompt"] = "x" * (DEFAULT_GUARD_POLICY.max_prompt_bytes + 1)
        task_path = self.tmp_path / "oversized.task.json"
        task_path.write_text(json.dumps(task), encoding="utf-8")
        status_path = self.tmp_path / "local-review-status.json"
        guard = LocalExecutionGuard(state_path=self.tmp_path / "queue.json")

        with self.assertRaisesRegex(LocalRunnerError, "cap is 7680 bytes"):
            run_local_review(
                task_path,
                write_test_approval(self.tmp_path),
                status_output=status_path,
                guard=guard,
            )

        status = json.loads(status_path.read_text(encoding="utf-8"))
        self.assertEqual(status["status"], "blocked")
        self.assertEqual(status["failure_class"], "context_cap_exceeded")
        self.assertIsNone(status["request_digest"])
        self.assertIsNone(status["cleanup_verified"])

    def test_loopback_policy_rejects_nonconforming_endpoints(self):
        bad_endpoints = [
            "https://127.0.0.1:11434/api/generate",
            "http://example.com:11434/api/generate",
            "http://localhost:11434/api/generate",
            "http://127.0.0.1:99999/api/generate",
            "http://127.0.0.1:11434/other",
            "http://user:pass@127.0.0.1:11434/api/generate",
        ]
        for endpoint in bad_endpoints:
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(LocalRunnerError):
                    validate_loopback_endpoint(endpoint)

    def test_loopback_policy_accepts_literal_ipv4_and_ipv6_endpoints(self):
        self.assertEqual(
            validate_loopback_endpoint("http://127.0.0.1:11434/api/generate"),
            "http://127.0.0.1:11434/api/generate",
        )
        self.assertEqual(
            validate_loopback_endpoint("http://[::1]:11434/api/generate"),
            "http://[::1]:11434/api/generate",
        )

    def test_non_renewal_failure_reports_generic_not_ready(self):
        self.assertEqual(
            aggregate_production_status(
                local_green=False,
                reports=[
                    {"status": "green"},
                    {"status": "blocked", "error": "live-boundary smoke failed"},
                ],
            ),
            "not-ready",
        )

    def test_renewal_failure_reports_renewal_specific_status(self):
        self.assertEqual(
            aggregate_production_status(
                local_green=False,
                reports=[
                    {"status": "green"},
                    {"status": "blocked-pending-internal-renewal"},
                ],
            ),
            "blocked-pending-internal-renewal",
        )

    def test_production_readiness_reports_non_renewal_failure_as_not_ready(self):
        with ExitStack() as stack:
            stack.enter_context(patch.object(production_readiness, "validate_schema_inventory", lambda: {"status": "green"}))
            stack.enter_context(patch.object(production_readiness, "run_readiness_audit", lambda: {"status": "green"}))
            stack.enter_context(
                patch.object(production_readiness, "run_execution_plan", lambda *_args, **_kwargs: {"status": "preflighted"})
            )
            stack.enter_context(
                patch.object(
                    production_readiness,
                    "build_promotion_report",
                    lambda *_args: {"status": "dry-run-ready", "external_actions_authorized": False},
                )
            )
            stack.enter_context(
                patch.object(production_readiness, "validate_promotion_review_consistency", lambda: {"status": "green"})
            )
            stack.enter_context(
                patch.object(
                    production_readiness,
                    "run_live_boundary_smoke",
                    lambda: {"status": "blocked", "error": "simulated non-renewal boundary failure"},
                )
            )
            report = production_readiness.build_production_readiness_report()

        self.assertEqual(report["status"], "not-ready")
        self.assertEqual(report["live_boundary_smoke"]["error"], "simulated non-renewal boundary failure")

    def test_renewal_request_is_explicit_and_non_authorizing(self):
        request = json.loads(
            (
                ROOT
                / "products/agent_engineering/fixtures/approval-requests/internal-dry-run-renewal.request.json"
            ).read_text(encoding="utf-8")
        )

        self.assertEqual(request["status"], "approval-required")
        self.assertEqual(request["external_paths_status"], "blocked")
        self.assertIs(request["external_actions_requested"], False)
        self.assertIs(request["credential_use_requested"], False)
        self.assertIs(request["network_requested"], False)
        self.assertNotIn("approval_authority", request)

    def test_real_ollama_call_is_guarded_cleaned_and_writes_redacted_status(self):
        with mock_ollama_server(OllamaHandler) as ollama_server:
            status_path = self.tmp_path / "local-review-status.json"
            guard = LocalExecutionGuard(state_path=self.tmp_path / "queue.json")
            result = run_local_review(
                TASK,
                write_test_approval(self.tmp_path),
                ollama_server,
                status_output=status_path,
                guard=guard,
            )

            self.assertEqual(result["status"], "succeeded")
            self.assertEqual(result["provider"], "local-ollama-review")
            self.assertEqual(result["network_scope"], "loopback-only")
            self.assertEqual(result["credential_use"], "none")
            self.assertIs(result["cleanup_verified"], True)
            self.assertEqual(result["status_artifact"], str(status_path.relative_to(ROOT)))
            self.assertEqual(OllamaHandler.received["path"], "/api/generate")
            self.assertEqual(
                OllamaHandler.received["payload"],
                {
                    "keep_alive": 0,
                    "model": "llama3.2:1b",
                    "options": {"temperature": 0, "num_ctx": 8192, "num_predict": 512},
                    "prompt": "Review this synthetic record for unsupported claims: {'claim': 'demo only', 'evidence': 'synthetic fixture'}. Return one concise finding.",
                    "stream": False,
                },
            )
            self.assertEqual(OllamaHandler.cleanup_requests, 1)

            status = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(status["status"], "succeeded")
            self.assertIs(status["cleanup_verified"], True)
            self.assertIsNone(status["failure_class"])
            self.assertEqual(status["request_digest"], result["request_digest"])
            self.assertNotIn("response", status)
            self.assertNotIn("prompt", status)

    def test_cleanup_failure_blocks_result_and_writes_failure_status(self):
        with mock_ollama_server(OllamaHandler) as ollama_server:
            OllamaHandler.loaded_models = [{"name": "llama3.2:1b"}]
            status_path = self.tmp_path / "local-review-status.json"
            guard = LocalExecutionGuard(state_path=self.tmp_path / "queue.json")

            with self.assertRaisesRegex(LocalRunnerError, "remained loaded") as ctx:
                run_local_review(
                    TASK,
                    write_test_approval(self.tmp_path),
                    ollama_server,
                    status_output=status_path,
                    guard=guard,
                )

            self.assertEqual(ctx.exception.failure_class, "cleanup_failed")
            self.assertIs(ctx.exception.cleanup_verified, False)
            status = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(status["status"], "blocked")
            self.assertEqual(status["failure_class"], "cleanup_failed")
            self.assertIs(status["cleanup_verified"], False)
            with self.assertRaisesRegex(LocalRunnerError, "queue is poisoned") as poison_ctx:
                with guard.slot():
                    self.fail("cleanup failure must poison subsequent admission")
            self.assertEqual(poison_ctx.exception.failure_class, "queue_poisoned")

    def test_cleanup_check_normalizes_implicit_latest_tag(self):
        with mock_ollama_server(OllamaHandler) as ollama_server:
            OllamaHandler.loaded_models = [{"name": "llama3.2:latest"}]

            with self.assertRaisesRegex(LocalRunnerError, "remained loaded") as ctx:
                verify_model_unloaded(ollama_server, "llama3.2", 1.0)

            self.assertEqual(ctx.exception.failure_class, "cleanup_failed")

    def test_cleanup_check_rejects_model_entries_without_identity(self):
        with mock_ollama_server(OllamaHandler) as ollama_server:
            OllamaHandler.loaded_models = [{}]

            with self.assertRaisesRegex(LocalRunnerError, "without an identity") as ctx:
                verify_model_unloaded(ollama_server, "llama3.2:1b", 1.0)

            self.assertEqual(ctx.exception.failure_class, "cleanup_unverified")
            self.assertIs(ctx.exception.cleanup_verified, False)

    def test_inflight_timeout_with_loaded_model_poisons_future_admission(self):
        with mock_ollama_server(SlowOllamaHandler) as slow_ollama_server:
            guard = LocalExecutionGuard(state_path=self.tmp_path / "queue.json")
            status_path = self.tmp_path / "local-review-status.json"

            with self.assertRaisesRegex(LocalRunnerError, "cleanup could not be verified") as ctx:
                run_local_review(
                    TASK,
                    write_test_approval(self.tmp_path),
                    slow_ollama_server,
                    timeout_seconds=0.05,
                    status_output=status_path,
                    guard=guard,
                )

            self.assertEqual(ctx.exception.failure_class, "cleanup_failed")
            self.assertIs(ctx.exception.cleanup_verified, False)
            status = json.loads(status_path.read_text(encoding="utf-8"))
            self.assertEqual(status["failure_class"], "cleanup_failed")
            with self.assertRaisesRegex(LocalRunnerError, "queue is poisoned"):
                with guard.slot():
                    self.fail("timed-out loaded model must block future admission")

    def test_request_timeout_runs_cleanup_and_releases_guard(self):
        snapshot = build_snapshot(load_local_review_task(TASK))
        guard = LocalExecutionGuard(state_path=self.tmp_path / "queue.json")
        cleanup_calls = []

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def read(self, _size):
                return b'{"models":[]}'

        def fake_urlopen(request, timeout):
            if request.get_method() == "POST":
                raise TimeoutError("simulated timeout")
            cleanup_calls.append((request.full_url, timeout))
            return FakeResponse()

        with patch.object(local_runner, "urlopen", fake_urlopen):
            with self.assertRaisesRegex(LocalRunnerError, "request timeout") as ctx:
                call_local_ollama(snapshot, "http://127.0.0.1:11434/api/generate", guard=guard)

        self.assertEqual(ctx.exception.failure_class, "request_timeout")
        self.assertIs(ctx.exception.cleanup_verified, True)
        self.assertEqual(cleanup_calls, [("http://127.0.0.1:11434/api/ps", 5.0)])
        self.assertEqual(guard.active_count, 0)
        self.assertEqual(guard.queue_depth, 0)

    def test_transport_error_runs_cleanup_and_releases_guard(self):
        snapshot = build_snapshot(load_local_review_task(TASK))
        guard = LocalExecutionGuard(state_path=self.tmp_path / "queue.json")
        cleanup_calls = []

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def read(self, _size):
                return b'{"models":[]}'

        def fake_urlopen(request, timeout):
            if request.get_method() == "POST":
                raise ConnectionResetError("simulated reset")
            cleanup_calls.append((request.full_url, timeout))
            return FakeResponse()

        with patch.object(local_runner, "urlopen", fake_urlopen):
            with self.assertRaisesRegex(LocalRunnerError, "transport failed") as ctx:
                call_local_ollama(snapshot, "http://127.0.0.1:11434/api/generate", guard=guard)

        self.assertEqual(ctx.exception.failure_class, "transport_error")
        self.assertIs(ctx.exception.cleanup_verified, True)
        self.assertEqual(cleanup_calls, [("http://127.0.0.1:11434/api/ps", 5.0)])
        self.assertEqual(guard.active_count, 0)
        self.assertEqual(guard.queue_depth, 0)

    def test_request_timeout_value_above_cap_is_rejected_before_admission(self):
        snapshot = build_snapshot(load_local_review_task(TASK))
        guard = LocalExecutionGuard(state_path=self.tmp_path / "queue.json")

        with self.assertRaisesRegex(LocalRunnerError, "at most 60.0") as ctx:
            call_local_ollama(
                snapshot,
                "http://127.0.0.1:11434/api/generate",
                timeout_seconds=60.1,
                guard=guard,
            )

        self.assertEqual(ctx.exception.failure_class, "invalid_timeout")
        self.assertEqual(guard.active_count, 0)
        self.assertEqual(guard.queue_depth, 0)

    def test_bounded_queue_is_fifo_and_rejects_overflow_without_leaking_slots(self):
        policy = LocalGuardPolicy(queue_timeout_seconds=1.0)
        guard = LocalExecutionGuard(policy, self.tmp_path / "queue.json")
        release_first = threading.Event()
        entered: list[str] = []
        failures: list[BaseException] = []

        def worker(name, release=None):
            try:
                with guard.slot():
                    entered.append(name)
                    if release is not None:
                        assert release.wait(1.0)
            except BaseException as exc:
                failures.append(exc)

        first = threading.Thread(target=worker, args=("first", release_first))
        second = threading.Thread(target=worker, args=("second",))
        third = threading.Thread(target=worker, args=("third",))
        first.start()
        wait_until(lambda: guard.active_count == 1)
        second.start()
        wait_until(lambda: guard.queue_depth == 1)
        third.start()
        wait_until(lambda: guard.queue_depth == 2)

        with self.assertRaisesRegex(LocalRunnerError, "queue is full") as ctx:
            with guard.slot():
                self.fail("overflow caller must not enter")

        self.assertEqual(ctx.exception.failure_class, "queue_full")
        release_first.set()
        for thread in (first, second, third):
            thread.join(1.0)
            self.assertFalse(thread.is_alive())

        self.assertEqual(failures, [])
        self.assertEqual(entered, ["first", "second", "third"])
        self.assertEqual(guard.active_count, 0)
        self.assertEqual(guard.queue_depth, 0)

    def test_queue_timeout_removes_waiter_and_preserves_active_lease(self):
        policy = LocalGuardPolicy(queue_timeout_seconds=0.05)
        guard = LocalExecutionGuard(policy, self.tmp_path / "queue.json")
        failures: list[LocalRunnerError] = []

        def waiter():
            try:
                with guard.slot():
                    self.fail("timed-out waiter must not enter")
            except LocalRunnerError as exc:
                failures.append(exc)

        with guard.slot():
            thread = threading.Thread(target=waiter)
            thread.start()
            wait_until(lambda: guard.queue_depth == 1)
            thread.join(1.0)
            self.assertFalse(thread.is_alive())
            self.assertEqual(guard.active_count, 1)
            self.assertEqual(guard.queue_depth, 0)

        self.assertEqual([error.failure_class for error in failures], ["queue_timeout"])
        self.assertEqual(guard.active_count, 0)
        self.assertEqual(guard.queue_depth, 0)

    def test_guard_serializes_separate_processes(self):
        state_path = self.tmp_path / "queue.json"
        ready_path = self.tmp_path / "ready"
        script = """
import sys
import time
from pathlib import Path
from products.agent_engineering.local_runner import LocalExecutionGuard, LocalGuardPolicy

guard = LocalExecutionGuard(LocalGuardPolicy(queue_timeout_seconds=2.0), Path(sys.argv[1]))
with guard.slot():
    Path(sys.argv[2]).write_text("ready", encoding="utf-8")
    time.sleep(0.3)
"""
        env = os.environ.copy()
        process = subprocess.Popen(
            [sys.executable, "-c", script, str(state_path), str(ready_path)],
            cwd=ROOT,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            wait_until(ready_path.exists, timeout_seconds=3.0)
            guard = LocalExecutionGuard(
                LocalGuardPolicy(queue_timeout_seconds=2.0),
                state_path,
            )
            started_at = time.monotonic()
            with guard.slot():
                waited = time.monotonic() - started_at
            stdout, stderr = process.communicate(timeout=2.0)
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=1.0)

        self.assertEqual(process.returncode, 0, (stdout, stderr))
        self.assertGreaterEqual(waited, 0.2)
        self.assertEqual(guard.active_count, 0)
        self.assertEqual(guard.queue_depth, 0)

    def test_crashed_active_process_poisons_queue_until_operator_cleanup(self):
        state_path = self.tmp_path / "queue.json"
        script = """
import os
import sys
from pathlib import Path
from products.agent_engineering.local_runner import LocalExecutionGuard

guard = LocalExecutionGuard(state_path=Path(sys.argv[1]))
with guard.slot():
    os._exit(0)
"""
        completed = subprocess.run(
            [sys.executable, "-c", script, str(state_path)],
            cwd=ROOT,
            env=os.environ.copy(),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

        guard = LocalExecutionGuard(state_path=state_path)
        with self.assertRaisesRegex(LocalRunnerError, "queue is poisoned") as ctx:
            with guard.slot():
                self.fail("poisoned queue must not admit a new call")

        self.assertEqual(ctx.exception.failure_class, "queue_poisoned")
        self.assertIs(ctx.exception.cleanup_verified, False)
        self.assertEqual(guard.active_count, 0)
        self.assertEqual(guard.queue_depth, 0)

    def test_cli_blocks_expired_approval_without_traceback(self):
        status_path = self.tmp_path / "local-review-status.json"
        completed = subprocess.run(
            [
                "python3",
                "-m",
                "products.agent_engineering.local_runner",
                "review",
                str(TASK.relative_to(ROOT)),
                "--status-output",
                str(status_path),
            ],
            cwd=ROOT,
            env=os.environ.copy(),
            text=True,
            capture_output=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 1)
        self.assertIn("LOCAL_REVIEW_STATUS=blocked", completed.stdout)
        self.assertIn("internal-dry-run-renewal.request.json", completed.stdout)
        self.assertNotIn("Traceback", completed.stderr)
        self.assertEqual(json.loads(status_path.read_text(encoding="utf-8"))["status"], "blocked")

    def test_execution_cli_reports_expired_approval_without_traceback(self):
        completed = subprocess.run(
            [
                "python3",
                "-m",
                "products.agent_engineering.execution",
                "products/agent_engineering/fixtures/execution-plans/physical-ai-harness.execution-plan.json",
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 1)
        self.assertIn("EXECUTION_STATUS=blocked", completed.stdout)
        self.assertIn(
            "approval_renewal_request=products/agent_engineering/fixtures/approval-requests/internal-dry-run-renewal.request.json",
            completed.stdout,
        )
        self.assertNotIn("Traceback", completed.stderr)

    def test_production_readiness_cli_reports_expired_approval_without_traceback(self):
        completed = subprocess.run(
            ["python3", "-m", "products.agent_engineering.production_readiness"],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 1)
        self.assertIn("PRODUCTION_READINESS_STATUS=blocked-pending-internal-renewal", completed.stdout)
        self.assertNotIn("Traceback", completed.stderr)


class TestAgentEngineeringLocalRunnerRealExpiry(ContractTestCase):
    real_contract_expiry = True

    def test_expired_approval_blocks_before_any_model_call(self):
        status_path = self.tmp_path / "local-review-status.json"
        with self.assertRaisesRegex(LocalRunnerError, "renewal is required"):
            run_local_review(
                TASK,
                EXPIRED_APPROVAL,
                "http://example.com:11434/api/generate",
                status_output=status_path,
                guard=LocalExecutionGuard(state_path=self.tmp_path / "queue.json"),
            )

        status = json.loads(status_path.read_text(encoding="utf-8"))
        self.assertEqual(status["status"], "blocked")
        self.assertEqual(status["failure_class"], "safety-policy")
        self.assertIsNone(status["cleanup_verified"])


class TricklingOllamaHandler(OllamaHandler):
    """Sends headers at once, then drips the body slower than the caller's deadline."""

    def do_POST(self) -> None:
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "64")
        self.end_headers()
        try:
            for _ in range(20):
                self.wfile.write(b" ")
                self.wfile.flush()
                time.sleep(0.1)
        except (BrokenPipeError, ConnectionResetError):
            return


HOLD_UNTIL_RELEASED = """
import sys
import time
from pathlib import Path
from products.agent_engineering.local_runner import LocalExecutionGuard

guard = LocalExecutionGuard(state_path=Path(sys.argv[1]))
with guard.slot():
    Path(sys.argv[2]).write_text("ready", encoding="utf-8")
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and not Path(sys.argv[3]).exists():
        time.sleep(0.01)
"""


class TestLocalExecutionGuardHardening(ContractTestCase):
    """Regressions for the failure modes found by benchmarks/adversarial_stress.py."""

    def short_guard(self, state_path: Path, queue_timeout_seconds: float = 0.2) -> LocalExecutionGuard:
        return LocalExecutionGuard(LocalGuardPolicy(queue_timeout_seconds=queue_timeout_seconds), state_path)

    def read_state(self, state_path: Path) -> dict:
        return json.loads(state_path.read_text(encoding="utf-8"))

    def write_state(self, state_path: Path, **overrides) -> None:
        state = LocalExecutionGuard._initial_state()
        state.update(overrides)
        state_path.write_text(json.dumps(state), encoding="utf-8")

    def ticket(self, **overrides) -> dict:
        ticket = {
            "id": "forged-ticket",
            "sequence": 1,
            "pid": os.getpid(),
            "created_at": "2026-12-03T00:00:00Z",
            "expires_at": local_runner.guard_clock() + 30.0,
            "lease_path": str(LocalExecutionGuard._ensure_process_lease()),
        }
        ticket.update(overrides)
        return ticket

    def start_holder(self, state_path: Path) -> tuple[subprocess.Popen, Path]:
        ready_path = self.tmp_path / "ready"
        release_path = self.tmp_path / "release"
        process = subprocess.Popen(
            [sys.executable, "-c", HOLD_UNTIL_RELEASED, str(state_path), str(ready_path), str(release_path)],
            cwd=ROOT,
            env=os.environ.copy(),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(lambda: process.poll() is None and process.kill())
        self.addCleanup(lambda: [stream.close() for stream in (process.stdout, process.stderr)])
        wait_until(ready_path.exists, timeout_seconds=5.0)
        return process, release_path

    def test_forked_child_cannot_release_or_unlock_the_parents_slot(self):
        state_path = self.tmp_path / "queue.json"
        script = """
import json
import os
import sys
from pathlib import Path
from products.agent_engineering.local_runner import LocalExecutionGuard

state_path = Path(sys.argv[1])
guard = LocalExecutionGuard(state_path=state_path)
with guard.slot():
    lease = LocalExecutionGuard._process_lease_path
    child = os.fork()
    if child:
        os.waitpid(child, 0)
        active = json.loads(state_path.read_text(encoding="utf-8"))["active"]
        print("still_active", active is not None and active["pid"] == os.getpid())
        print("lease_exists", lease.exists())
if not child:
    sys.exit(0)
print("released", json.loads(state_path.read_text(encoding="utf-8"))["active"] is None)
"""
        completed = subprocess.run(
            [sys.executable, "-c", script, str(state_path)],
            cwd=ROOT,
            env=os.environ.copy(),
            text=True,
            capture_output=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            completed.stdout.split(),
            ["still_active", "True", "lease_exists", "True", "released", "True"],
        )
        self.assertIsNone(self.read_state(state_path)["poisoned"])

    def test_dead_owner_is_detected_while_its_forked_child_lives_on(self):
        state_path = self.tmp_path / "queue.json"
        ready_path = self.tmp_path / "ready"
        script = """
import os
import sys
import time
from pathlib import Path
from products.agent_engineering.local_runner import LocalExecutionGuard

guard = LocalExecutionGuard(state_path=Path(sys.argv[1]))
with guard.slot():
    child = os.fork()
    if not child:
        time.sleep(5.0)
        os._exit(0)
    Path(sys.argv[2]).write_text(str(child), encoding="utf-8")
    time.sleep(10.0)
"""
        owner = subprocess.Popen(
            [sys.executable, "-c", script, str(state_path), str(ready_path)],
            cwd=ROOT,
            env=os.environ.copy(),
        )
        try:
            wait_until(lambda: ready_path.exists() and ready_path.read_text(encoding="utf-8"), timeout_seconds=5.0)
            lingering_child = int(ready_path.read_text(encoding="utf-8"))
            owner.kill()
            owner.wait(timeout=2.0)
            try:
                with self.assertRaises(LocalRunnerError) as ctx:
                    with self.short_guard(state_path).slot():
                        self.fail("a dead owner's slot must not be handed out")
            finally:
                os.kill(lingering_child, signal.SIGKILL)
        finally:
            if owner.poll() is None:
                owner.kill()
                owner.wait(timeout=2.0)

        self.assertEqual(ctx.exception.failure_class, "queue_poisoned")
        self.assertEqual(self.read_state(state_path)["poisoned"]["failure_class"], "stale_active_owner")

    def test_symlinked_state_path_shares_one_lock_and_one_slot(self):
        real_path = self.tmp_path / "real.queue.json"
        alias_path = self.tmp_path / "alias.queue.json"
        real_guard = self.short_guard(real_path)
        with real_guard.slot():
            pass
        alias_path.symlink_to(real_path)
        alias_guard = self.short_guard(alias_path)

        self.assertEqual(alias_guard.lock_path, real_guard.lock_path)
        with alias_guard.slot():
            with self.assertRaises(LocalRunnerError) as ctx:
                with real_guard.slot():
                    self.fail("the alias and the real path must share one slot")
        self.assertEqual(ctx.exception.failure_class, "queue_timeout")
        self.assertTrue(alias_path.is_symlink())

    def test_state_file_deleted_mid_call_does_not_admit_a_second_process(self):
        state_path = self.tmp_path / "queue.json"
        holder, release_path = self.start_holder(state_path)

        for tamper in ("delete", "replace-with-idle-state"):
            if tamper == "delete":
                state_path.unlink()
            else:
                self.write_state(state_path)
            with self.assertRaises(LocalRunnerError, msg=tamper) as ctx:
                with self.short_guard(state_path).slot():
                    self.fail(f"second caller admitted after {tamper}")
            self.assertEqual(ctx.exception.failure_class, "queue_timeout", tamper)
            self.assertEqual(self.read_state(state_path)["active"]["pid"], holder.pid, tamper)

        release_path.write_text("go", encoding="utf-8")
        self.assertEqual(holder.wait(timeout=5.0), 0, holder.stderr.read())
        state = self.read_state(state_path)
        self.assertIsNone(state["active"])
        self.assertIsNone(state["poisoned"])
        with self.short_guard(state_path).slot():
            pass

    def test_queue_lock_wait_is_bounded_by_the_queue_timeout(self):
        state_path = self.tmp_path / "queue.json"
        guard = self.short_guard(state_path, queue_timeout_seconds=0.2)
        with guard.slot():
            pass
        blocker = os.open(guard.lock_path, os.O_RDWR)
        self.addCleanup(os.close, blocker)
        fcntl.flock(blocker, fcntl.LOCK_EX)

        started_at = time.monotonic()
        with self.assertRaisesRegex(LocalRunnerError, "lock wait exceeded") as ctx:
            with guard.slot():
                self.fail("the queue lock is held elsewhere")
        elapsed = time.monotonic() - started_at

        self.assertEqual(ctx.exception.failure_class, "queue_timeout")
        self.assertLess(elapsed, 1.0)

    def test_lock_file_unlinked_while_waiting_is_reopened_not_trusted(self):
        state_path = self.tmp_path / "queue.json"
        guard = self.short_guard(state_path, queue_timeout_seconds=2.0)
        with guard.slot():
            pass
        stale = os.open(guard.lock_path, os.O_RDWR)
        self.addCleanup(os.close, stale)
        fcntl.flock(stale, fcntl.LOCK_EX)
        acquired = threading.Event()
        release = threading.Event()
        errors = []

        def waiter():
            try:
                with guard.slot():
                    acquired.set()
                    release.wait(2.0)
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=waiter)
        thread.start()
        time.sleep(0.05)  # the waiter is now contending for the original lock inode
        guard.lock_path.unlink()
        fcntl.flock(stale, fcntl.LOCK_UN)
        try:
            self.assertTrue(acquired.wait(2.0), errors)
            # Winning the flock on an unlinked inode excludes nobody, so the
            # guard must have moved to a lock file that is really at the path.
            self.assertTrue(guard.lock_path.exists())
            self.assertNotEqual(os.fstat(stale).st_ino, guard.lock_path.stat().st_ino)
        finally:
            release.set()
            thread.join(2.0)
        self.assertEqual(errors, [])

    def test_wall_clock_step_does_not_expire_a_live_owner(self):
        state_path = self.tmp_path / "queue.json"
        guard = self.short_guard(state_path)
        real_time = time.time
        with guard.slot():
            with patch.object(time, "time", lambda: real_time() + 3600.0):
                self.assertEqual(self.short_guard(state_path).active_count, 1)
            self.assertIsNone(self.read_state(state_path)["poisoned"])
        self.assertEqual(guard.active_count, 0)

    def test_deadline_beyond_any_grantable_lifetime_is_treated_as_stale(self):
        state_path = self.tmp_path / "queue.json"
        dead_lease = local_runner.SYSTEM_TEMP_ROOT / f"{local_runner.LEASE_PREFIX}999999-dead.lease"
        self.write_state(
            state_path,
            active=self.ticket(pid=999999, lease_path=str(dead_lease), expires_at=local_runner.guard_clock() + 3600.0),
        )
        dead_lease.write_text("999999\n", encoding="utf-8")
        # Unopenable, so only the lifetime ceiling can rule the ticket out.
        os.chmod(dead_lease, 0)
        try:
            with self.assertRaises(LocalRunnerError) as ctx:
                with self.short_guard(state_path).slot():
                    self.fail("forged far-future ticket must not be honoured or skipped silently")
        finally:
            os.chmod(dead_lease, 0o600)

        self.assertEqual(ctx.exception.failure_class, "queue_poisoned")

    def test_malformed_state_fails_closed_with_a_structured_error(self):
        state_path = self.tmp_path / "queue.json"
        valid = json.dumps(LocalExecutionGuard._initial_state())
        variants = {
            "ticket is not an object": valid.replace('"queue": []', '"queue": [42]'),
            "ticket holds a list": valid.replace('"queue": []', '"queue": [[{"a": 1}]]'),
            "deadline is NaN": json.dumps({**LocalExecutionGuard._initial_state(), "active": self.ticket(expires_at=float("nan"))}),
            "deeply nested": "[" * 100_000,
            "huge sequence": valid.replace('"next_sequence": 1', '"next_sequence": ' + "9" * 5000),
            "oversized": " " * (local_runner.MAX_QUEUE_STATE_BYTES + 1) + valid,
            "not utf-8": None,
        }
        for label, text in variants.items():
            with self.subTest(label):
                if text is None:
                    state_path.write_bytes(b"\xff\xfe\x00{")
                else:
                    state_path.write_text(text, encoding="utf-8")
                with self.assertRaises(LocalRunnerError) as ctx:
                    with self.short_guard(state_path).slot():
                        self.fail("malformed state must not admit")
                self.assertEqual(ctx.exception.failure_class, "queue_state_invalid")

    def test_dangling_symlink_at_the_state_path_is_not_an_empty_queue(self):
        state_path = self.tmp_path / "queue.json"
        guard = self.short_guard(state_path)
        state_path.symlink_to(self.tmp_path / "missing-target.json")

        with self.assertRaises(LocalRunnerError) as ctx:
            with guard.slot():
                self.fail("a symlink swapped in after start-up must not read as an idle queue")

        self.assertEqual(ctx.exception.failure_class, "queue_state_invalid")

    def test_legacy_v2_state_is_migrated_in_place(self):
        state_path = self.tmp_path / "queue.json"
        self.write_state(state_path, schema_version=local_runner.LEGACY_QUEUE_SCHEMA_VERSION, next_sequence=7)

        with self.short_guard(state_path).slot():
            pass

        state = self.read_state(state_path)
        self.assertEqual(state["schema_version"], local_runner.QUEUE_SCHEMA_VERSION)
        self.assertEqual(state["next_sequence"], 8)

    def test_read_only_transaction_does_not_rewrite_the_state_file(self):
        state_path = self.tmp_path / "queue.json"
        guard = self.short_guard(state_path)
        with guard.slot():
            pass
        inode = state_path.stat().st_ino

        self.assertEqual(guard.active_count, 0)
        self.assertEqual(guard.queue_depth, 0)

        self.assertEqual(state_path.stat().st_ino, inode)
        self.assertEqual([path.name for path in self.tmp_path.glob(".queue.json*")], [])

    def test_release_without_the_active_lease_poisons_instead_of_raising_runtime_error(self):
        state_path = self.tmp_path / "queue.json"
        guard = self.short_guard(state_path)

        with self.assertRaisesRegex(LocalRunnerError, "lost its active lease") as ctx:
            with guard.slot():
                self.write_state(state_path, active=self.ticket(id="someone-else"))

        self.assertEqual(ctx.exception.failure_class, "lease_lost")
        self.assertIs(ctx.exception.cleanup_verified, False)
        self.assertEqual(self.read_state(state_path)["poisoned"]["failure_class"], "lease_lost")

    def test_poison_refusal_names_the_cause_and_the_reset_command(self):
        state_path = self.tmp_path / "queue.json"
        guard = self.short_guard(state_path)
        guard.poison("cleanup_failed")

        with self.assertRaises(LocalRunnerError) as ctx:
            with guard.slot():
                self.fail("poisoned queue must not admit")

        message = str(ctx.exception)
        self.assertIn("queue is poisoned (cleanup_failed", message)
        self.assertIn(f"local_runner reset --state {guard.state_path}", message)

    def test_reset_clears_poison_and_repairs_unreadable_state(self):
        state_path = self.tmp_path / "queue.json"
        guard = self.short_guard(state_path)
        guard.poison("cleanup_unverified")

        report = guard.reset()

        self.assertEqual(report["cleared_poison"]["failure_class"], "cleanup_unverified")
        self.assertIs(report["state_was_invalid"], False)
        with guard.slot():
            pass

        state_path.write_text('{"schema_version": ', encoding="utf-8")
        self.assertIs(guard.reset()["state_was_invalid"], True)
        with guard.slot():
            pass

    def test_reset_is_refused_while_a_live_process_owns_the_slot(self):
        state_path = self.tmp_path / "queue.json"
        holder, release_path = self.start_holder(state_path)
        guard = self.short_guard(state_path)
        guard.poison("cleanup_unverified")

        for tamper in ("none", "state-deleted"):
            if tamper == "state-deleted":
                state_path.unlink()
            with self.assertRaisesRegex(LocalRunnerError, f"pid {holder.pid} still owns the slot", msg=tamper) as ctx:
                guard.reset()
            self.assertEqual(ctx.exception.failure_class, "reset_refused", tamper)

        release_path.write_text("go", encoding="utf-8")
        holder.wait(timeout=5.0)
        guard.reset()
        with guard.slot():
            pass

    def test_reset_removes_files_left_by_killed_processes(self):
        state_path = self.tmp_path / "queue.json"
        guard = self.short_guard(state_path)
        dead_lease = local_runner.SYSTEM_TEMP_ROOT / f"{local_runner.LEASE_PREFIX}999999-dead.lease"
        dead_lease.write_text("999999\n", encoding="utf-8")
        old_temp = self.tmp_path / ".queue.json.abc123.tmp"
        fresh_temp = self.tmp_path / ".queue.json.def456.tmp"
        unrelated = self.tmp_path / ".other.json.abc123.tmp"
        for path in (old_temp, fresh_temp, unrelated):
            path.write_text("{}", encoding="utf-8")
        long_ago = time.time() - 3600.0
        os.utime(old_temp, (long_ago, long_ago))
        os.utime(unrelated, (long_ago, long_ago))

        report = guard.reset()

        self.assertEqual(report["removed_orphans"], {"temp_files": 1, "lease_files": 1})
        self.assertFalse(dead_lease.exists())
        self.assertFalse(old_temp.exists())
        self.assertTrue(fresh_temp.exists())
        self.assertTrue(unrelated.exists())
        self.assertTrue(LocalExecutionGuard._ensure_process_lease().exists())

    def test_reset_command_rechecks_the_model_before_clearing_poison(self):
        with mock_ollama_server(OllamaHandler) as ollama_server:
            state_path = self.tmp_path / "queue.json"
            guard = LocalExecutionGuard(state_path=state_path)
            guard.poison("cleanup_failed")

            with self.assertRaisesRegex(LocalRunnerError, "--model") as ctx:
                local_runner.reset_local_queue(state_path, ollama_server)
            self.assertEqual(ctx.exception.failure_class, "reset_refused")

            OllamaHandler.loaded_models = [{"name": "llama3.2:1b"}]
            with self.assertRaisesRegex(LocalRunnerError, "remained loaded"):
                local_runner.reset_local_queue(state_path, ollama_server, ["llama3.2:1b"])
            self.assertIsNotNone(self.read_state(state_path)["poisoned"])

            OllamaHandler.loaded_models = []
            report = local_runner.reset_local_queue(state_path, ollama_server, ["llama3.2:1b"])
            self.assertEqual(report["cleanup_verified_models"], ["llama3.2:1b"])
            self.assertIsNone(self.read_state(state_path)["poisoned"])

    def test_reset_cli_reports_refusal_without_traceback(self):
        state_path = self.tmp_path / "queue.json"
        LocalExecutionGuard(state_path=state_path).poison("cleanup_failed")
        base = [sys.executable, "-m", "products.agent_engineering.local_runner", "reset", "--state", str(state_path)]

        refused = subprocess.run(base, cwd=ROOT, env=os.environ.copy(), text=True, capture_output=True, check=False)
        cleared = subprocess.run(
            [*base, "--unverified"], cwd=ROOT, env=os.environ.copy(), text=True, capture_output=True, check=False
        )

        self.assertEqual(refused.returncode, 1)
        self.assertIn("LOCAL_QUEUE_STATUS=reset-refused", refused.stdout)
        self.assertNotIn("Traceback", refused.stdout + refused.stderr)
        self.assertEqual(cleared.returncode, 0, cleared.stderr)
        self.assertIn("LOCAL_QUEUE_STATUS=reset", cleared.stdout)
        self.assertIsNone(self.read_state(state_path)["poisoned"])

    def cleanup_urlopen(self, cleanup_outcomes: list) -> tuple:
        """Fake transport: the POST succeeds; each /api/ps call pops one outcome."""
        cleanup_calls = []

        class FakeResponse:
            def __init__(self, body: bytes) -> None:
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return None

            def read(self, _size):
                return self.body

        def fake_urlopen(request, timeout):
            if request.get_method() == "POST":
                return FakeResponse(b'{"response": "ok"}')
            cleanup_calls.append(timeout)
            outcome = cleanup_outcomes[min(len(cleanup_calls), len(cleanup_outcomes)) - 1]
            if isinstance(outcome, Exception):
                raise outcome
            return FakeResponse(json.dumps({"models": outcome}).encode("utf-8"))

        return fake_urlopen, cleanup_calls

    def test_one_transient_cleanup_failure_is_retried_instead_of_poisoning(self):
        snapshot = build_snapshot(load_local_review_task(TASK))
        for label, first_outcome in (
            ("dropped connection", ConnectionResetError("simulated reset")),
            ("model still unloading", [{"name": snapshot["model"]}]),
        ):
            with self.subTest(label):
                guard = LocalExecutionGuard(state_path=self.tmp_path / f"{label.split()[0]}.queue.json")
                fake_urlopen, cleanup_calls = self.cleanup_urlopen([first_outcome, []])

                with patch.object(local_runner, "urlopen", fake_urlopen):
                    result = call_local_ollama(snapshot, "http://127.0.0.1:11434/api/generate", guard=guard)

                self.assertIs(result["cleanup_verified"], True)
                self.assertEqual(len(cleanup_calls), 2)
                self.assertEqual(cleanup_calls[0], 5.0)
                self.assertLess(cleanup_calls[1], 5.0)
                with guard.slot():
                    pass

    def test_persistent_cleanup_failure_still_poisons_after_bounded_retries(self):
        snapshot = build_snapshot(load_local_review_task(TASK))
        guard = LocalExecutionGuard(state_path=self.tmp_path / "queue.json")
        fake_urlopen, cleanup_calls = self.cleanup_urlopen([ConnectionResetError("simulated reset")])

        started_at = time.monotonic()
        with patch.object(local_runner, "urlopen", fake_urlopen):
            with self.assertRaises(LocalRunnerError) as ctx:
                call_local_ollama(snapshot, "http://127.0.0.1:11434/api/generate", guard=guard)
        elapsed = time.monotonic() - started_at

        self.assertEqual(ctx.exception.failure_class, "cleanup_unverified")
        self.assertEqual(len(cleanup_calls), local_runner.CLEANUP_VERIFY_ATTEMPTS)
        self.assertLess(elapsed, DEFAULT_GUARD_POLICY.cleanup_timeout_seconds)
        with self.assertRaisesRegex(LocalRunnerError, "queue is poisoned"):
            with guard.slot():
                self.fail("persistent cleanup failure must poison")

    def test_request_deadline_is_wall_clock_not_per_socket_operation(self):
        with mock_ollama_server(TricklingOllamaHandler) as ollama_server:
            snapshot = build_snapshot(load_local_review_task(TASK))
            guard = LocalExecutionGuard(state_path=self.tmp_path / "queue.json")

            started_at = time.monotonic()
            with self.assertRaisesRegex(LocalRunnerError, "request timeout") as ctx:
                call_local_ollama(snapshot, ollama_server, timeout_seconds=0.3, guard=guard)
            elapsed = time.monotonic() - started_at

            self.assertEqual(ctx.exception.failure_class, "request_timeout")
            self.assertIs(ctx.exception.cleanup_verified, True)
            self.assertLess(elapsed, 1.0)
            self.assertEqual(guard.active_count, 0)


if __name__ == "__main__":
    unittest.main()
