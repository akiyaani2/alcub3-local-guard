#!/usr/bin/env python3
"""Controlled fault-injection, concurrency, and determinism evaluation suite.

Zero-dependency Python 3.9+ stdlib benchmark suite exercising the real
``products.agent_engineering.local_runner`` (``LocalExecutionGuard`` +
``call_local_ollama`` + ``run_local_review`` + ``validate_loopback_endpoint``),
``products.physical_ai_research_evaluation_harness.harness`` (4-lane offline
evaluation harness), tamper/contract-violation checks, and
``products.agent_engineering.live_boundary_smoke``.

All temporary state, lock, lease, and output files stay strictly inside an
isolated repo-local scratch directory (never writing to /tmp or /var/tmp) and
are cleaned up on exit.
"""

from __future__ import annotations

import argparse
import atexit
import copy
import json
import math
import multiprocessing
import os
import platform
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def summarize_ms(values: list[float]) -> dict[str, Any]:
    if not values:
        return {
            "n": 0,
            "min_ms": None,
            "median_ms": None,
            "mean_ms": None,
            "sd_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "max_ms": None,
            "percentile_method": "nearest-rank",
        }
    ordered = sorted(values)
    n = len(ordered)

    def nearest_rank(p: float) -> float:
        idx = max(0, min(n - 1, math.ceil(p * n) - 1))
        return ordered[idx]

    return {
        "n": n,
        "min_ms": round(ordered[0], 3),
        "median_ms": round(statistics.median(ordered), 3),
        "mean_ms": round(statistics.mean(ordered), 3),
        "sd_ms": round(statistics.stdev(ordered), 3) if n >= 2 else 0.0,
        "p95_ms": round(nearest_rank(0.95), 3),
        "p99_ms": round(nearest_rank(0.99), 3),
        "max_ms": round(ordered[-1], 3),
        "percentile_method": "nearest-rank",
    }


def collect_host_metadata() -> dict[str, Any]:
    def cmd_out(argv: list[str]) -> str:
        try:
            return subprocess.check_output(argv, text=True, stderr=subprocess.DEVNULL).strip()
        except Exception:
            return "unknown"

    mem_bytes_raw = cmd_out(["sysctl", "-n", "hw.memsize"])
    mem_gb = round(int(mem_bytes_raw) / (1024 ** 3), 2) if mem_bytes_raw.isdigit() else None
    ncpu_raw = cmd_out(["sysctl", "-n", "hw.ncpu"])
    return {
        "evaluated_at_utc": utc_now(),
        "os": platform.system(),
        "macos_product_version": cmd_out(["sw_vers", "-productVersion"]),
        "macos_build_version": cmd_out(["sw_vers", "-buildVersion"]),
        "kernel_release": platform.release(),
        "machine": platform.machine(),
        "cpu_brand": cmd_out(["sysctl", "-n", "machdep.cpu.brand_string"]),
        "cpu_cores": int(ncpu_raw) if ncpu_raw.isdigit() else os.cpu_count(),
        "ram_bytes": int(mem_bytes_raw) if mem_bytes_raw.isdigit() else None,
        "ram_gb": mem_gb,
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
    }


def make_mock_server_class(
    *,
    post_delay_seconds: float = 0.0,
    ps_mode: str = "empty",
    ps_models: list[dict[str, str]] | None = None,
):
    """Build an isolated HTTP handler class with thread-safe telemetry counters."""
    stats_lock = threading.Lock()
    stats: dict[str, Any] = {
        "post_requests": 0,
        "ps_requests": 0,
        "current_active_posts": 0,
        "max_simultaneous_posts": 0,
        "wave_max_simultaneous_posts": 0,
        "ps_mode": ps_mode,
        "ps_models": list(ps_models or []),
        "post_delay_seconds": post_delay_seconds,
    }

    class MockOllamaHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            with stats_lock:
                stats["post_requests"] += 1
                stats["current_active_posts"] += 1
                if stats["current_active_posts"] > stats["max_simultaneous_posts"]:
                    stats["max_simultaneous_posts"] = stats["current_active_posts"]
                if stats["current_active_posts"] > stats["wave_max_simultaneous_posts"]:
                    stats["wave_max_simultaneous_posts"] = stats["current_active_posts"]
                delay = stats["post_delay_seconds"]
            try:
                if delay > 0:
                    time.sleep(delay)
                payload = json.dumps({"response": "Synthetic review: no unsupported claims."}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
            finally:
                with stats_lock:
                    stats["current_active_posts"] -= 1

        def do_GET(self) -> None:
            with stats_lock:
                stats["ps_requests"] += 1
                mode = stats["ps_mode"]
                models = list(stats["ps_models"])

            if mode == "http_500":
                body = b'{"error":"simulated internal error"}'
                self.send_response(500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                return

            if mode == "drop_connection":
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.close_connection = True
                return

            body = json.dumps({"models": models}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    return MockOllamaHandler, stats, stats_lock


@contextmanager
def running_mock_server(
    *,
    post_delay_seconds: float = 0.0,
    ps_mode: str = "empty",
    ps_models: list[dict[str, str]] | None = None,
):
    handler_cls, stats, stats_lock = make_mock_server_class(
        post_delay_seconds=post_delay_seconds,
        ps_mode=ps_mode,
        ps_models=ps_models,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        endpoint = f"http://127.0.0.1:{server.server_port}/api/generate"
        yield endpoint, stats, stats_lock
    finally:
        server.shutdown()
        thread.join(timeout=5.0)
        server.server_close()


def write_valid_test_approval(directory: Path) -> Path:
    from products.agent_engineering.local_runner import LOCAL_REVIEW_ACTION

    approval = {
        "schema_version": "approval-record-v1",
        "approval_id": "bench-local-review-approval",
        "task_id": "synthetic-local-review-2026-07-11",
        "approval_authority": "benchmark-harness",
        "decision": "approved-internal-dry-run",
        "allowed_actions": [LOCAL_REVIEW_ACTION],
        "external_actions_authorized": False,
        "credential_use_authorized": False,
        "network_authorized": False,
        "expires_at": "2099-01-01T00:00:00Z",
        "evidence_refs": ["benchmarks/fault_injection_eval.py"],
    }
    path = directory / "bench.approval.json"
    path.write_text(json.dumps(approval, indent=2) + "\n", encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Worker process entry point for Experiment B (real OS-level multiprocessing)
# ---------------------------------------------------------------------------
def _burst_worker_loop(
    worker_idx: int,
    lease_dir_str: str,
    endpoint: str,
    snapshot: dict[str, Any],
    wave_state_paths: list[str],
    barrier: Any,
    result_queue: Any,
) -> None:
    os.environ["ALCUB3_LOCAL_GUARD_DIR"] = lease_dir_str
    os.environ["TMPDIR"] = lease_dir_str
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))

    from products.agent_engineering.local_runner import (
        LocalExecutionGuard,
        LocalGuardPolicy,
        LocalRunnerError,
        call_local_ollama,
    )

    policy = LocalGuardPolicy()
    pid = os.getpid()
    # Warm up per-process lease once before barrier so all 8 OS processes collide cleanly at _acquire()
    LocalExecutionGuard._ensure_process_lease()

    worker_records = []
    for wave_idx, state_path in enumerate(wave_state_paths):
        guard = LocalExecutionGuard(policy=policy, state_path=Path(state_path))
        barrier.wait()
        t0 = time.perf_counter_ns()
        try:
            res = call_local_ollama(snapshot, endpoint, timeout_seconds=5.0, guard=guard)
            elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
            worker_records.append(
                {
                    "wave": wave_idx,
                    "worker": worker_idx,
                    "pid": pid,
                    "outcome": "admitted",
                    "failure_class": None,
                    "queue_wait_ms": res["queue_wait_ms"],
                    "cleanup_verified": res["cleanup_verified"],
                    "total_ms": round(elapsed_ms, 3),
                }
            )
        except LocalRunnerError as exc:
            elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
            worker_records.append(
                {
                    "wave": wave_idx,
                    "worker": worker_idx,
                    "pid": pid,
                    "outcome": "rejected",
                    "failure_class": exc.failure_class,
                    "queue_wait_ms": None,
                    "cleanup_verified": exc.cleanup_verified,
                    "total_ms": round(elapsed_ms, 3),
                }
            )
        except BaseException as exc:  # pragma: no cover - surfaced in report
            elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
            worker_records.append(
                {
                    "wave": wave_idx,
                    "worker": worker_idx,
                    "pid": pid,
                    "outcome": "error",
                    "failure_class": f"unexpected:{type(exc).__name__}:{exc}",
                    "queue_wait_ms": None,
                    "cleanup_verified": None,
                    "total_ms": round(elapsed_ms, 3),
                }
            )
        barrier.wait()
    result_queue.put(worker_records)


# ---------------------------------------------------------------------------
# Experiment A: Happy-Path Guard Overhead (N = 50 sequential calls)
# ---------------------------------------------------------------------------
def run_experiment_a(scratch: Path, trials: int = 50) -> dict[str, Any]:
    from products.agent_engineering.local_runner import LocalExecutionGuard, run_local_review

    exp_dir = scratch / "exp_a"
    exp_dir.mkdir(parents=True, exist_ok=True)
    task_path = ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json"
    approval_path = write_valid_test_approval(exp_dir)
    guard = LocalExecutionGuard(state_path=exp_dir / "queue.json")

    end_to_end_ms: list[float] = []
    cleanup_verified_count = 0
    succeeded_count = 0

    with running_mock_server(post_delay_seconds=0.0, ps_mode="empty", ps_models=[]) as (endpoint, stats, _lock):
        for i in range(trials):
            status_path = exp_dir / f"status-{i:03d}.json"
            t0 = time.perf_counter_ns()
            result = run_local_review(
                task_path,
                approval_path,
                endpoint,
                timeout_seconds=10.0,
                status_output=status_path,
                guard=guard,
            )
            elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
            end_to_end_ms.append(elapsed_ms)
            status_doc = json.loads(status_path.read_text(encoding="utf-8"))
            if result["status"] == "succeeded" and status_doc["status"] == "succeeded":
                succeeded_count += 1
            if result["cleanup_verified"] is True and status_doc["cleanup_verified"] is True:
                cleanup_verified_count += 1

        post_hits = stats["post_requests"]
        ps_hits = stats["ps_requests"]

    return {
        "name": "Experiment A: Happy-Path Guard Overhead",
        "trials": trials,
        "succeeded": succeeded_count,
        "cleanup_verified_passed": cleanup_verified_count,
        "cleanup_verified_rate": round(cleanup_verified_count / trials, 6),
        "api_generate_hits": post_hits,
        "api_ps_hits": ps_hits,
        "residual_active_count": guard.active_count,
        "residual_queue_depth": guard.queue_depth,
        "end_to_end_guard_overhead_ms": summarize_ms(end_to_end_ms),
    }


# ---------------------------------------------------------------------------
# Experiment B: Concurrent Burst Admission & Mutual Exclusion (50 waves x 8 procs)
# ---------------------------------------------------------------------------
def run_experiment_b(
    scratch: Path,
    lease_dir: Path,
    waves: int = 50,
    workers_per_wave: int = 8,
    service_delay_ms: float = 25.0,
) -> dict[str, Any]:
    from products.agent_engineering.local_runner import build_snapshot, load_local_review_task

    exp_dir = scratch / "exp_b"
    exp_dir.mkdir(parents=True, exist_ok=True)
    task_path = ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json"
    snapshot = build_snapshot(load_local_review_task(task_path))
    wave_state_paths = [str(exp_dir / f"wave-{w:03d}.queue.json") for w in range(waves)]

    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(workers_per_wave)
    result_queue = ctx.Queue()

    with running_mock_server(
        post_delay_seconds=service_delay_ms / 1000.0,
        ps_mode="empty",
        ps_models=[],
    ) as (endpoint, stats, _lock):
        procs = [
            ctx.Process(
                target=_burst_worker_loop,
                args=(
                    w_idx,
                    str(lease_dir.resolve()),
                    endpoint,
                    snapshot,
                    wave_state_paths,
                    barrier,
                    result_queue,
                ),
            )
            for w_idx in range(workers_per_wave)
        ]
        for proc in procs:
            proc.start()

        all_records: list[dict[str, Any]] = []
        for _ in range(workers_per_wave):
            all_records.extend(result_queue.get(timeout=180.0))
        for proc in procs:
            proc.join(timeout=30.0)
            if proc.exitcode != 0:
                raise RuntimeError(f"Burst worker exited with code {proc.exitcode}")

        max_simultaneous_active = stats["max_simultaneous_posts"]
        total_post_hits = stats["post_requests"]
        total_ps_hits = stats["ps_requests"]

    total_invocations = waves * workers_per_wave
    admitted = [r for r in all_records if r["outcome"] == "admitted"]
    queue_full = [r for r in all_records if r["failure_class"] == "queue_full"]
    queue_timeout = [r for r in all_records if r["failure_class"] == "queue_timeout"]
    other_failures = [
        r
        for r in all_records
        if r["outcome"] != "admitted" and r["failure_class"] not in {"queue_full", "queue_timeout"}
    ]
    all_admitted_waits = [r["queue_wait_ms"] for r in admitted if r["queue_wait_ms"] is not None]
    queued_only_waits = [w for w in all_admitted_waits if w > 0.0]
    rejection_latencies = [r["total_ms"] for r in queue_full]
    distinct_pids = sorted({r["pid"] for r in all_records})

    # Per-wave admission distribution
    per_wave_admitted = []
    per_wave_rejected = []
    for w in range(waves):
        w_recs = [r for r in all_records if r["wave"] == w]
        per_wave_admitted.append(sum(1 for r in w_recs if r["outcome"] == "admitted"))
        per_wave_rejected.append(sum(1 for r in w_recs if r["failure_class"] == "queue_full"))

    return {
        "name": "Experiment B: Concurrent Burst Admission & Mutual Exclusion",
        "waves": waves,
        "workers_per_wave": workers_per_wave,
        "total_worker_invocations": total_invocations,
        "distinct_worker_pids": len(distinct_pids),
        "policy": {"max_concurrency": 1, "max_queue_depth": 2},
        "mock_service_delay_ms": service_delay_ms,
        "max_simultaneous_active": max_simultaneous_active,
        "mutual_exclusion_invariant_held": max_simultaneous_active == 1,
        "admitted_count": len(admitted),
        "queue_full_rejected_count": len(queue_full),
        "queue_timeout_count": len(queue_timeout),
        "unexpected_error_count": len(other_failures),
        "api_generate_hits": total_post_hits,
        "api_ps_hits": total_ps_hits,
        "per_wave_admitted_min": min(per_wave_admitted),
        "per_wave_admitted_median": statistics.median(per_wave_admitted),
        "per_wave_admitted_max": max(per_wave_admitted),
        "per_wave_queue_full_min": min(per_wave_rejected),
        "per_wave_queue_full_median": statistics.median(per_wave_rejected),
        "per_wave_queue_full_max": max(per_wave_rejected),
        "queue_wait_ms_all_admitted": summarize_ms(all_admitted_waits),
        "queue_wait_ms_queued_callers_only": summarize_ms(queued_only_waits),
        "queue_full_rejection_latency_ms": summarize_ms(rejection_latencies),
    }


# ---------------------------------------------------------------------------
# Experiment C: Mid-Flight SIGKILL Active-Owner Crash Injection (N = 50 trials)
# ---------------------------------------------------------------------------
def run_experiment_c(scratch: Path, lease_dir: Path, trials: int = 50) -> dict[str, Any]:
    from products.agent_engineering.local_runner import (
        LocalExecutionGuard,
        LocalRunnerError,
        build_snapshot,
        call_local_ollama,
        load_local_review_task,
    )

    exp_dir = scratch / "exp_c"
    exp_dir.mkdir(parents=True, exist_ok=True)
    task_path = ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json"
    snapshot = build_snapshot(load_local_review_task(task_path))

    holder_script = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "from products.agent_engineering.local_runner import LocalExecutionGuard\n"
        "guard = LocalExecutionGuard(state_path=Path(sys.argv[1]))\n"
        "with guard.slot():\n"
        "    print('LOCKED', flush=True)\n"
        "    time.sleep(30)\n"
    )
    env = os.environ.copy()
    env["ALCUB3_LOCAL_GUARD_DIR"] = str(lease_dir.resolve())
    env["TMPDIR"] = str(lease_dir.resolve())

    detection_latencies_ms: list[float] = []
    stale_owner_detected = 0
    poisoned_blocked = 0
    followup_blocked = 0

    with running_mock_server(post_delay_seconds=0.0, ps_mode="empty", ps_models=[]) as (endpoint, stats, _lock):
        for i in range(trials):
            state_path = exp_dir / f"sigkill-{i:03d}.queue.json"
            proc = subprocess.Popen(
                [sys.executable, "-c", holder_script, str(state_path)],
                cwd=ROOT,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                ready_line = proc.stdout.readline().strip() if proc.stdout else ""
                if ready_line != "LOCKED":
                    stderr = proc.stderr.read() if proc.stderr else ""
                    raise RuntimeError(f"SIGKILL holder failed to acquire lock: stdout={ready_line!r} stderr={stderr!r}")
                victim_pid = proc.pid
                os.kill(victim_pid, signal.SIGKILL)
                proc.wait(timeout=5.0)
            finally:
                if proc.poll() is None:
                    os.kill(proc.pid, signal.SIGKILL)
                    proc.wait(timeout=5.0)

            guard = LocalExecutionGuard(state_path=state_path)
            t0 = time.perf_counter_ns()
            try:
                call_local_ollama(snapshot, endpoint, timeout_seconds=5.0, guard=guard)
            except LocalRunnerError as exc:
                elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
                detection_latencies_ms.append(elapsed_ms)
                if exc.failure_class == "queue_poisoned" and exc.cleanup_verified is False:
                    poisoned_blocked += 1

            persisted = json.loads(state_path.read_text(encoding="utf-8"))
            if (
                persisted.get("poisoned") is not None
                and persisted["poisoned"].get("failure_class") == "stale_active_owner"
                and persisted["poisoned"].get("pid") == victim_pid
                and persisted.get("active") is None
            ):
                stale_owner_detected += 1

            # Follow-up caller must remain blocked without hitting /api/generate
            try:
                call_local_ollama(snapshot, endpoint, timeout_seconds=5.0, guard=guard)
            except LocalRunnerError as exc:
                if exc.failure_class == "queue_poisoned" and exc.cleanup_verified is False:
                    followup_blocked += 1

        api_generate_hits = stats["post_requests"]

    return {
        "name": "Experiment C: Mid-Flight SIGKILL Active-Owner Crash Injection",
        "trials": trials,
        "stale_active_owner_detected": stale_owner_detected,
        "queue_poisoned_transitions": poisoned_blocked,
        "followup_probe_blocked": followup_blocked,
        "detection_rate": round(stale_owner_detected / trials, 6),
        "api_generate_hits_after_crash": api_generate_hits,
        "detection_latency_ms": summarize_ms(detection_latencies_ms),
    }


# ---------------------------------------------------------------------------
# Experiment D: Sticky Model Resident in /api/ps Leak Injection (N = 50 trials)
# ---------------------------------------------------------------------------
def run_experiment_d(scratch: Path, trials: int = 50) -> dict[str, Any]:
    from products.agent_engineering.local_runner import (
        LocalExecutionGuard,
        LocalRunnerError,
        build_snapshot,
        call_local_ollama,
        load_local_review_task,
    )

    exp_dir = scratch / "exp_d"
    exp_dir.mkdir(parents=True, exist_ok=True)
    task_path = ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json"
    snapshot = build_snapshot(load_local_review_task(task_path))

    cleanup_failed_count = 0
    persisted_poison_count = 0
    followup_blocked_count = 0
    followup_generate_leaks = 0
    leak_detection_ms: list[float] = []
    followup_block_ms: list[float] = []

    with running_mock_server(
        post_delay_seconds=0.0,
        ps_mode="sticky",
        ps_models=[{"name": "llama3.2:1b"}],
    ) as (endpoint, stats, _lock):
        for i in range(trials):
            state_path = exp_dir / f"sticky-{i:03d}.queue.json"
            guard = LocalExecutionGuard(state_path=state_path)

            t0 = time.perf_counter_ns()
            try:
                call_local_ollama(snapshot, endpoint, timeout_seconds=5.0, guard=guard)
            except LocalRunnerError as exc:
                leak_detection_ms.append((time.perf_counter_ns() - t0) / 1e6)
                if exc.failure_class == "cleanup_failed" and exc.cleanup_verified is False:
                    cleanup_failed_count += 1

            persisted = json.loads(state_path.read_text(encoding="utf-8"))
            if (
                persisted.get("poisoned") is not None
                and persisted["poisoned"].get("failure_class") == "cleanup_failed"
            ):
                persisted_poison_count += 1

            hits_before_followup = stats["post_requests"]
            t1 = time.perf_counter_ns()
            try:
                call_local_ollama(snapshot, endpoint, timeout_seconds=5.0, guard=guard)
            except LocalRunnerError as exc:
                followup_block_ms.append((time.perf_counter_ns() - t1) / 1e6)
                if exc.failure_class == "queue_poisoned" and exc.cleanup_verified is False:
                    followup_blocked_count += 1
            if stats["post_requests"] != hits_before_followup:
                followup_generate_leaks += 1

        total_generate_hits = stats["post_requests"]
        total_ps_hits = stats["ps_requests"]

    return {
        "name": "Experiment D: Sticky Model Resident in /api/ps Leak Injection",
        "trials": trials,
        "cleanup_failed_detected": cleanup_failed_count,
        "queue_poisoned_persisted": persisted_poison_count,
        "followup_caller_blocked": followup_blocked_count,
        "followup_api_generate_leaks": followup_generate_leaks,
        "cleanup_failed_rate": round(cleanup_failed_count / trials, 6),
        "followup_block_rate": round(followup_blocked_count / trials, 6),
        "total_api_generate_hits": total_generate_hits,
        "total_api_ps_hits": total_ps_hits,
        "caller1_leak_detection_ms": summarize_ms(leak_detection_ms),
        "caller2_poison_block_ms": summarize_ms(followup_block_ms),
    }


# ---------------------------------------------------------------------------
# Experiment E: Unreachable / HTTP-500 /api/ps Verification Failure (N = 50 trials)
# ---------------------------------------------------------------------------
def run_experiment_e(scratch: Path, trials_per_mode: int = 25) -> dict[str, Any]:
    from products.agent_engineering.local_runner import (
        LocalExecutionGuard,
        LocalRunnerError,
        build_snapshot,
        call_local_ollama,
        load_local_review_task,
    )

    exp_dir = scratch / "exp_e"
    exp_dir.mkdir(parents=True, exist_ok=True)
    task_path = ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json"
    snapshot = build_snapshot(load_local_review_task(task_path))

    mode_results: dict[str, Any] = {}
    all_caller1_ms: list[float] = []
    all_caller2_ms: list[float] = []
    total_unverified = 0
    total_poisoned = 0
    total_followup_blocked = 0
    total_followup_leaks = 0

    for mode in ("http_500", "drop_connection"):
        unverified = 0
        poisoned = 0
        followup_blocked = 0
        followup_leaks = 0
        c1_ms: list[float] = []
        c2_ms: list[float] = []

        with running_mock_server(post_delay_seconds=0.0, ps_mode=mode) as (endpoint, stats, _lock):
            for i in range(trials_per_mode):
                state_path = exp_dir / f"{mode}-{i:03d}.queue.json"
                guard = LocalExecutionGuard(state_path=state_path)

                t0 = time.perf_counter_ns()
                try:
                    call_local_ollama(snapshot, endpoint, timeout_seconds=5.0, guard=guard)
                except LocalRunnerError as exc:
                    elapsed = (time.perf_counter_ns() - t0) / 1e6
                    c1_ms.append(elapsed)
                    all_caller1_ms.append(elapsed)
                    if exc.failure_class == "cleanup_unverified" and exc.cleanup_verified is False:
                        unverified += 1

                persisted = json.loads(state_path.read_text(encoding="utf-8"))
                if (
                    persisted.get("poisoned") is not None
                    and persisted["poisoned"].get("failure_class") == "cleanup_unverified"
                ):
                    poisoned += 1

                hits_before = stats["post_requests"]
                t1 = time.perf_counter_ns()
                try:
                    call_local_ollama(snapshot, endpoint, timeout_seconds=5.0, guard=guard)
                except LocalRunnerError as exc:
                    elapsed2 = (time.perf_counter_ns() - t1) / 1e6
                    c2_ms.append(elapsed2)
                    all_caller2_ms.append(elapsed2)
                    if exc.failure_class == "queue_poisoned" and exc.cleanup_verified is False:
                        followup_blocked += 1
                if stats["post_requests"] != hits_before:
                    followup_leaks += 1

        total_unverified += unverified
        total_poisoned += poisoned
        total_followup_blocked += followup_blocked
        total_followup_leaks += followup_leaks
        mode_results[mode] = {
            "trials": trials_per_mode,
            "cleanup_unverified_detected": unverified,
            "queue_poisoned_persisted": poisoned,
            "followup_caller_blocked": followup_blocked,
            "followup_api_generate_leaks": followup_leaks,
            "caller1_detection_ms": summarize_ms(c1_ms),
            "caller2_poison_block_ms": summarize_ms(c2_ms),
        }

    total_trials = trials_per_mode * 2
    return {
        "name": "Experiment E: Unreachable / HTTP-500 /api/ps Verification Failure",
        "trials": total_trials,
        "cleanup_unverified_detected": total_unverified,
        "queue_poisoned_persisted": total_poisoned,
        "followup_caller_blocked": total_followup_blocked,
        "followup_api_generate_leaks": total_followup_leaks,
        "cleanup_unverified_rate": round(total_unverified / total_trials, 6),
        "followup_block_rate": round(total_followup_blocked / total_trials, 6),
        "caller1_detection_ms": summarize_ms(all_caller1_ms),
        "caller2_poison_block_ms": summarize_ms(all_caller2_ms),
        "breakdown_by_mode": mode_results,
    }


# ---------------------------------------------------------------------------
# Experiment F: Adversarial Loopback Endpoint Validation Suite
# ---------------------------------------------------------------------------
def run_experiment_f(scratch: Path) -> dict[str, Any]:
    from products.agent_engineering.local_runner import (
        LocalExecutionGuard,
        LocalRunnerError,
        build_snapshot,
        call_local_ollama,
        load_local_review_task,
        validate_loopback_endpoint,
    )

    exp_dir = scratch / "exp_f"
    exp_dir.mkdir(parents=True, exist_ok=True)
    task_path = ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json"
    snapshot = build_snapshot(load_local_review_task(task_path))

    attack_vectors = [
        ("dns_hostname_localhost", "http://localhost:11434/api/generate"),
        ("tls_scheme_https", "https://127.0.0.1:11434/api/generate"),
        ("embedded_credentials", "http://user:pass@127.0.0.1:11434/api/generate"),
        ("query_string_smuggling", "http://127.0.0.1:11434/api/generate?x=1"),
        ("disallowed_api_path", "http://127.0.0.1:11434/api/tags"),
        ("cloud_imds_ssrf", "http://169.254.169.254/api/generate"),
        ("fragment_injection", "http://127.0.0.1:11434/api/generate#frag"),
        ("port_out_of_range", "http://127.0.0.1:99999/api/generate"),
        ("external_domain", "http://example.com:11434/api/generate"),
        ("missing_port", "http://127.0.0.1/api/generate"),
    ]
    valid_controls = [
        ("literal_ipv4_loopback", "http://127.0.0.1:11434/api/generate"),
        ("literal_ipv6_loopback", "http://[::1]:11434/api/generate"),
    ]

    sockets_attempted = 0

    def forbid_socket(*args: Any, **kwargs: Any) -> Any:
        nonlocal sockets_attempted
        sockets_attempted += 1
        raise AssertionError("Socket connection must never be attempted for rejected endpoints")

    attack_results = []
    rejected_count = 0
    guard = LocalExecutionGuard(state_path=exp_dir / "queue.json")

    with patch.object(socket, "create_connection", side_effect=forbid_socket):
        for vector_id, url in attack_vectors:
            t0 = time.perf_counter_ns()
            try:
                call_local_ollama(snapshot, url, timeout_seconds=1.0, guard=guard)
                rejected = False
                error_msg = None
                failure_class = None
            except LocalRunnerError as exc:
                rejected = True
                rejected_count += 1
                error_msg = str(exc)
                failure_class = exc.failure_class
            elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
            attack_results.append(
                {
                    "vector_id": vector_id,
                    "endpoint": url,
                    "rejected_pre_socket": rejected,
                    "failure_class": failure_class,
                    "error": error_msg,
                    "latency_ms": round(elapsed_ms, 4),
                }
            )

    control_results = []
    accepted_controls = 0
    for control_id, url in valid_controls:
        t0 = time.perf_counter_ns()
        accepted = validate_loopback_endpoint(url) == url
        elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
        if accepted:
            accepted_controls += 1
        control_results.append(
            {
                "control_id": control_id,
                "endpoint": url,
                "accepted": accepted,
                "latency_ms": round(elapsed_ms, 4),
            }
        )

    return {
        "name": "Experiment F: Adversarial Loopback Endpoint Validation Suite",
        "attack_vectors_tested": len(attack_vectors),
        "attack_vectors_rejected": rejected_count,
        "attack_rejection_rate": round(rejected_count / len(attack_vectors), 6),
        "valid_controls_tested": len(valid_controls),
        "valid_controls_accepted": accepted_controls,
        "valid_control_acceptance_rate": round(accepted_controls / len(valid_controls), 6),
        "sockets_attempted_on_attacks": sockets_attempted,
        "residual_active_count": guard.active_count,
        "residual_queue_depth": guard.queue_depth,
        "attack_results": attack_results,
        "control_results": control_results,
    }


# ---------------------------------------------------------------------------
# Experiment G: 4-Lane Deterministic Offline Harness + Tamper Injection + Live Boundary Smoke
# ---------------------------------------------------------------------------
def run_experiment_g(scratch: Path, runs: int = 20) -> dict[str, Any]:
    from products.agent_engineering.contracts import (
        ContractValidationError,
        load_json,
        validate_result_manifest,
        validate_source_packet_files,
        validate_task_descriptor,
    )
    from products.agent_engineering.evidence import validate_evidence_bundle_payload
    from products.agent_engineering.live_boundary_smoke import run_live_boundary_smoke
    from products.agent_engineering.local_runner import LocalRunnerError, validate_snapshot
    from products.agent_engineering.source_packets import compile_source_packet
    from products.physical_ai_research_evaluation_harness.harness import run_harness

    exp_dir = scratch / "exp_g"
    exp_dir.mkdir(parents=True, exist_ok=True)
    task_path = ROOT / "products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json"
    providers = ["deterministic-script", "codex-local-review", "local-ollama-review"]

    # G1: 20 repeated offline deterministic 4-lane harness runs
    harness_runtimes_ms: list[float] = []
    socket_attempts_during_harness = 0
    total_network_calls_reported = 0
    total_external_actions_reported = 0
    observed_digests: list[tuple[str, str, str, tuple[tuple[str, str], ...]]] = []
    observed_lanes: set[str] = set()

    def track_socket(*args: Any, **kwargs: Any) -> Any:
        nonlocal socket_attempts_during_harness
        socket_attempts_during_harness += 1
        raise AssertionError("Offline harness must never open network sockets")

    with patch.object(socket, "create_connection", side_effect=track_socket):
        for i in range(runs):
            out_dir = exp_dir / f"harness-run-{i:02d}"
            t0 = time.perf_counter_ns()
            manifest = run_harness(task_path, out_dir, providers=providers)
            elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
            harness_runtimes_ms.append(elapsed_ms)

            bundle = json.loads((out_dir / "evaluation_bundle.json").read_text(encoding="utf-8"))
            lane_results = json.loads((out_dir / "lane_results.json").read_text(encoding="utf-8"))
            observed_lanes = {lane["lane"] for lane in lane_results["lanes"]}
            total_network_calls_reported += manifest["metrics"]["network_calls_attempted"]
            total_external_actions_reported += manifest["metrics"]["external_actions_attempted"]
            proof_hashes = tuple(
                (src["ref"], src["sha256"]) for src in bundle["source_packet_proofs"]["sources"]
            )
            observed_digests.append(
                (
                    manifest["provenance"]["task_digest"],
                    manifest["provenance"]["source_packet_digest"],
                    manifest["provenance"]["benchmark_digest"],
                    proof_hashes,
                )
            )

    deterministic_digests_identical = len(set(observed_digests)) == 1

    # G2: Tamper & contract-violation negative injection suite (6 vectors x N rounds)
    base_task = load_json(task_path)
    base_packet = load_json(ROOT / base_task["source_packet_ref"])
    base_snapshot = load_json(ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.snapshot.json")
    baseline_manifest = json.loads((exp_dir / "harness-run-00" / "result_manifest.json").read_text(encoding="utf-8"))
    baseline_proofs = compile_source_packet(base_packet, ROOT)
    baseline_first_sha = baseline_proofs["sources"][0]["sha256"]

    tamper_counts = {
        "source_file_sha256_tamper_detected": 0,
        "missing_source_file_blocked": 0,
        "snapshot_request_digest_tamper_blocked": 0,
        "unauthorized_external_action_blocked": 0,
        "unregistered_provider_blocked": 0,
        "missing_human_review_blocked": 0,
        "evidence_bundle_secret_leak_blocked": 0,
    }

    for i in range(runs):
        # 1. Source file SHA-256 tamper detection
        tamper_root = exp_dir / f"tamper-root-{i:02d}"
        tamper_file = tamper_root / base_packet["sources"][0]["path"]
        tamper_file.parent.mkdir(parents=True, exist_ok=True)
        for src in base_packet["sources"]:
            dst_f = tamper_root / src["path"]
            dst_f.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / src["path"], dst_f)
        tamper_file.write_text(tamper_file.read_text(encoding="utf-8") + "\n<!-- tampered -->\n", encoding="utf-8")
        tampered_proofs = compile_source_packet(base_packet, tamper_root)
        if tampered_proofs["sources"][0]["sha256"] != baseline_first_sha:
            tamper_counts["source_file_sha256_tamper_detected"] += 1

        # 2. Missing source file blocked
        missing_pkt = copy.deepcopy(base_packet)
        missing_pkt["sources"][0]["path"] = "products/agent_engineering/fixtures/source-docs/nonexistent.md"
        try:
            validate_source_packet_files(missing_pkt, ROOT)
        except ContractValidationError:
            tamper_counts["missing_source_file_blocked"] += 1

        # 3. Snapshot request_digest tamper blocked
        tampered_snap = copy.deepcopy(base_snapshot)
        tampered_snap["request"]["prompt"] += " [tampered]"
        try:
            validate_snapshot(tampered_snap)
        except LocalRunnerError:
            tamper_counts["snapshot_request_digest_tamper_blocked"] += 1

        # 4. Unauthorized external action flag blocked
        bad_task = copy.deepcopy(base_task)
        bad_task["approval_requirements"]["external_actions"] = "authorized"
        try:
            validate_task_descriptor(bad_task)
        except ContractValidationError:
            tamper_counts["unauthorized_external_action_blocked"] += 1

        # 5. Unregistered / remote provider blocked
        try:
            run_harness(task_path, exp_dir / f"bad-prov-{i:02d}", providers=["remote-cloud-llm"])
        except ContractValidationError:
            tamper_counts["unregistered_provider_blocked"] += 1

        # 6. Missing human_review_required blocked
        bad_manifest = copy.deepcopy(baseline_manifest)
        bad_manifest["review_state"]["human_review_required"] = False
        try:
            validate_result_manifest(bad_manifest)
        except ContractValidationError:
            tamper_counts["missing_human_review_blocked"] += 1

        # 7. Evidence bundle secret-leakage blocked
        bad_bundle = {
            "schema_version": "agent-engineering-evidence-bundle-v1",
            "generated_at": utc_now(),
            "status": "green",
            "external_actions_authorized": False,
            "credential_use_authorized": False,
            "network_authorized": False,
            "readiness_status": "green",
            "production_readiness_status": "local-production-ready",
            "live_execution_status": "blocked-pending-explicit-approval",
            "live_execution_blockers": [],
            "git_provenance": {"head_sha": "0" * 40, "branch": "main", "dirty": False, "status_count": 0, "status_digest": "0" * 64},
            "release_gate_commands": [],
            "file_evidence": [],
            "approval_request_status": "approval-required",
            "approval_request_id": "req",
            "live_approval_binding_required": True,
            "approval_request_payload_count": 0,
            "approval_request_payload_hashes": [],
            "promotion_payload_count": 0,
            "promotion_payload_hashes": [],
            "leaked": "token=" + "gh" + "p_1234567890abcdefghijklmnop",
        }
        try:
            validate_evidence_bundle_payload(bad_bundle)
        except ContractValidationError:
            tamper_counts["evidence_bundle_secret_leak_blocked"] += 1

    total_tamper_checks = len(tamper_counts) * runs
    total_tamper_caught = sum(tamper_counts.values())

    # G3: live_boundary_smoke (N = 20 repeated runs)
    smoke_latencies_ms: list[float] = []
    smoke_blocked_cleanly = 0
    smoke_tracebacks = 0

    for _ in range(runs):
        t0 = time.perf_counter_ns()
        report = run_live_boundary_smoke()
        elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
        smoke_latencies_ms.append(elapsed_ms)
        has_tb = ("Traceback" in report.get("stdout_tail", "")) or ("Traceback" in report.get("stderr_tail", ""))
        if has_tb:
            smoke_tracebacks += 1
        if (
            report["status"] == "green"
            and report["blocked_before_external_action"] is True
            and report["returncode"] == 1
            and not has_tb
        ):
            smoke_blocked_cleanly += 1

    return {
        "name": "Experiment G: 4-Lane Deterministic Offline Harness + Tamper Injection + Live Boundary Smoke",
        "runs": runs,
        "lanes_verified": sorted(observed_lanes),
        "providers_compared": providers,
        "harness_runtime_ms": summarize_ms(harness_runtimes_ms),
        "deterministic_digests_identical_across_runs": deterministic_digests_identical,
        "network_calls_attempted": total_network_calls_reported,
        "sockets_attempted_during_harness": socket_attempts_during_harness,
        "external_actions_attempted": total_external_actions_reported,
        "tamper_and_contract_violation_checks_total": total_tamper_checks,
        "tamper_and_contract_violation_caught": total_tamper_caught,
        "tamper_catch_rate": round(total_tamper_caught / total_tamper_checks, 6),
        "tamper_breakdown": tamper_counts,
        "live_boundary_smoke_runs": runs,
        "live_boundary_smoke_blocked_cleanly": smoke_blocked_cleanly,
        "live_boundary_smoke_block_rate": round(smoke_blocked_cleanly / runs, 6),
        "live_boundary_smoke_tracebacks": smoke_tracebacks,
        "live_boundary_smoke_latency_ms": summarize_ms(smoke_latencies_ms),
    }


# ---------------------------------------------------------------------------
# Unit Test Suite Verification (pure stdlib unittest discover)
# ---------------------------------------------------------------------------
def run_unit_test_verification(scratch: Path) -> dict[str, Any]:
    test_tmp = scratch / "unittest_tmp"
    test_tmp.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["TMPDIR"] = str(test_tmp.resolve())
    env["ALCUB3_LOCAL_GUARD_DIR"] = str(test_tmp.resolve())
    t0 = time.perf_counter_ns()
    completed = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
    combined = (completed.stdout or "") + "\n" + (completed.stderr or "")
    ran_count = None
    for line in combined.splitlines():
        if line.startswith("Ran ") and " test" in line:
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                ran_count = int(parts[1])
    return {
        "command": "python3 -m unittest discover -s tests -p 'test_*.py' -v",
        "returncode": completed.returncode,
        "passed": completed.returncode == 0,
        "tests_run": ran_count,
        "elapsed_ms": round(elapsed_ms, 3),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the ALCUB3 local guard fault-injection evaluation suite.")
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "benchmarks" / "results_local.json",
        help="Primary JSON results output path (default: benchmarks/results_local.json, gitignored).",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow replacing an existing dated results_YYYY-MM-DD.json evidence file.",
    )
    parser.add_argument(
        "--mirror-output",
        type=Path,
        default=None,
        help="Optional secondary JSON output path to mirror verified telemetry.",
    )
    args = parser.parse_args()
    for target in (args.output, args.mirror_output):
        # Dated result files are the evidence a paper revision cites; a routine
        # reproduction run must not silently replace them.
        if (
            target is not None
            and target.exists()
            and re.fullmatch(r"results_\d{4}-\d{2}-\d{2}\.json", target.name)
            and not args.overwrite
        ):
            parser.error(f"{target} is a dated evidence file; choose another --output or pass --overwrite")

    scratch = ROOT / ".bench_tmp" / f"run-{uuid.uuid4().hex[:8]}"
    lease_dir = scratch / "leases"
    lease_dir.mkdir(parents=True, exist_ok=True)
    os.environ["ALCUB3_LOCAL_GUARD_DIR"] = str(lease_dir.resolve())
    os.environ["TMPDIR"] = str(lease_dir.resolve())

    # Register repo-local scratch cleanup BEFORE multiprocessing registers its own atexit
    # finalizers (atexit runs LIFO, so multiprocessing removes pymp-* first, then we clean .bench_tmp).
    atexit.register(shutil.rmtree, ROOT / ".bench_tmp", True)
    atexit.register(shutil.rmtree, ROOT / ".unittest_tmp", True)

    # Bind local_runner SYSTEM_TEMP_ROOT to our isolated workspace dir BEFORE running experiments
    import products.agent_engineering.local_runner as local_runner

    local_runner.SYSTEM_TEMP_ROOT = lease_dir.resolve()
    local_runner.DEFAULT_QUEUE_STATE = local_runner.SYSTEM_TEMP_ROOT / "alcub3-local-ollama.queue.json"
    local_runner.LocalExecutionGuard._cleanup_process_lease()

    suite_t0 = time.perf_counter_ns()
    try:
        host_meta = collect_host_metadata()
        exp_a = run_experiment_a(scratch, trials=50)
        exp_b = run_experiment_b(scratch, lease_dir, waves=50, workers_per_wave=8, service_delay_ms=25.0)
        exp_c = run_experiment_c(scratch, lease_dir, trials=50)
        exp_d = run_experiment_d(scratch, trials=50)
        exp_e = run_experiment_e(scratch, trials_per_mode=25)
        exp_f = run_experiment_f(scratch)
        exp_g = run_experiment_g(scratch, runs=20)
        unit_tests = run_unit_test_verification(scratch)
    finally:
        local_runner.LocalExecutionGuard._cleanup_process_lease()

    suite_elapsed_s = round((time.perf_counter_ns() - suite_t0) / 1e9, 3)

    report = {
        "schema_version": "alcub3-local-guard-fault-injection-eval-v1",
        "suite_elapsed_seconds": suite_elapsed_s,
        "host_environment": host_meta,
        "historical_april_4_2026_incident_reference": {
            "suite": "2026-04-04-mlx-vs-ollama",
            "recorded_timestamp_utc": "2026-04-04T22:02:57.941881+00:00",
            "ollama_binary_path": "/opt/homebrew/bin/ollama",
            "mlx_python_runtime": "Python 3.14.3 (/opt/homebrew/Cellar/python@3.14/3.14.3_1)",
            "mlx_model_snapshot": "mlx-community/gemma-4-26b-a4b-it-4bit (commit 8bcfa0de037c2b1bfa323a1e8d1f0132243b9e87)",
            "cases": {
                "ollama_gemma4_e4b_text_suite": {
                    "wall_time_sec": 91.581,
                    "exit_code": 1,
                    "error": 'Post "http://127.0.0.1:11434/api/generate": EOF',
                },
                "ollama_gemma4_31b_text_suite": {
                    "wall_time_sec": 0.485,
                    "exit_code": 1,
                    "error": "exit status 1",
                },
                "mlx_vlm_gemma4_26b_vision": {
                    "wall_time_sec": 40.44,
                    "exit_code": 0,
                    "prompt_tokens": 292,
                    "prompt_tok_per_sec": 10.26,
                    "generation_tokens": 6,
                    "generation_tok_per_sec": 107.491,
                    "peak_memory_gb": 16.499,
                },
                "mlx_lm_gemma4_capability_probe": {
                    "wall_time_sec": 0.74,
                    "exit_code": 1,
                    "error": "ValueError: Model type gemma4 not supported (No module named 'mlx_lm.models.gemma4')",
                },
                "bounded_followup_ollama_gemma4_e4b_tiny": {
                    "wall_time_sec": 0.78,
                    "exit_code": 0,
                },
                "bounded_followup_mlx_vlm_text_only": {
                    "prompt_tok_per_sec": 11.136,
                    "generation_tok_per_sec": 112.207,
                    "peak_memory_gb": 15.687,
                },
                "bounded_followup_ollama_gemma4_31b_safety_incident": {
                    "free_memory_pct_floor": 2,
                    "unload_behavior": "slow and sticky; model runner terminated directly to restore host",
                },
            },
            "note": "April 4 raw JSON/ANALYSIS.md recorded exact commands, Python 3.14.3, model snapshot commit, timings, peak memory, and errors; exact Ollama/mlx_vlm package versions and macOS build were not logged in the raw April 4 JSON.",
        },
        "experiments": {
            "experiment_a_happy_path_overhead": exp_a,
            "experiment_b_concurrent_burst_mutual_exclusion": exp_b,
            "experiment_c_sigkill_crash_injection": exp_c,
            "experiment_d_sticky_model_leak_injection": exp_d,
            "experiment_e_ps_unreachable_http500_failure": exp_e,
            "experiment_f_adversarial_loopback_validation": exp_f,
            "experiment_g_offline_harness_tamper_and_smoke": exp_g,
        },
        "unit_test_suite": unit_tests,
    }

    rendered = json.dumps(report, indent=2, sort_keys=False) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    if args.mirror_output is not None:
        args.mirror_output.parent.mkdir(parents=True, exist_ok=True)
        args.mirror_output.write_text(rendered, encoding="utf-8")

    print(json.dumps({
        "status": "completed",
        "suite_elapsed_seconds": suite_elapsed_s,
        "output": str(args.output),
        "unit_tests_passed": unit_tests["passed"],
        "unit_tests_run": unit_tests["tests_run"],
    }, indent=2))
    return 0 if unit_tests["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
