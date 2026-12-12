#!/usr/bin/env python3
"""Seed-paired A/B/C/D ablation of the local execution guard.

The benchmark uses the real ``running_mock_server`` fixture, real child
processes, and POSIX ``flock``.  Arm D calls the unmodified
``LocalExecutionGuard`` and ``call_local_ollama`` implementation.
"""

from __future__ import annotations

import argparse
import csv
import fcntl
import json
import math
import multiprocessing
import multiprocessing.util
import os
import random
import shutil
import signal
import statistics
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.fault_injection_eval import running_mock_server, summarize_ms

ARMS = ("unguarded", "mutex_only", "mutex_cleanup_single", "complete_local_guard")
ARM_LABELS = {
    "unguarded": "A: unguarded",
    "mutex_only": "B: mutex_only",
    "mutex_cleanup_single": "C: mutex_cleanup_single",
    "complete_local_guard": "D: complete_local_guard",
}
MASTER_SEED = 20261212
MODEL = "llama3.2:1b"


def _ps_endpoint(endpoint: str) -> str:
    parsed = urlsplit(endpoint)
    return urlunsplit((parsed.scheme, parsed.netloc, "/api/ps", "", ""))


def _read_json_response(request: Request, timeout: float) -> dict[str, Any]:
    with urlopen(request, timeout=timeout) as response:
        body = response.read(1_000_001)
    if len(body) > 1_000_000:
        raise RuntimeError("response_too_large")
    payload = json.loads(body)
    if not isinstance(payload, dict):
        raise RuntimeError("invalid_response")
    return payload


def _post(snapshot: dict[str, Any], endpoint: str, timeout: float) -> None:
    request = Request(
        endpoint,
        data=json.dumps(snapshot["request"], sort_keys=True, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    payload = _read_json_response(request, timeout)
    if not isinstance(payload.get("response"), str):
        raise RuntimeError("invalid_response")


def _single_ps_check(endpoint: str, model: str, timeout: float) -> None:
    request = Request(_ps_endpoint(endpoint), method="GET")
    try:
        payload = _read_json_response(request, timeout)
    except (HTTPError, URLError, OSError, ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"cleanup_unverified:{exc}") from exc
    models = payload.get("models")
    if not isinstance(models, list) or not all(isinstance(item, dict) for item in models):
        raise RuntimeError("cleanup_unverified:invalid models list")
    names = []
    for item in models:
        item_names = [item.get("name"), item.get("model")]
        names.extend(name for name in item_names if isinstance(name, str) and name)
    if not names and models:
        raise RuntimeError("cleanup_unverified:model identity missing")
    wanted = model.removesuffix(":latest") if model.endswith(":latest") else model
    loaded = {name.removesuffix(":latest") if name.endswith(":latest") else name for name in names}
    if wanted in loaded:
        raise RuntimeError("cleanup_failed:resident model")


def _call_arm(
    arm: str,
    snapshot: dict[str, Any],
    endpoint: str,
    state_path: Path,
    timeout: float,
) -> dict[str, Any]:
    started = time.perf_counter()
    queue_wait = 0.0
    try:
        if arm == "unguarded":
            _post(snapshot, endpoint, timeout)
        elif arm == "mutex_only":
            lock_path = state_path.with_suffix(state_path.suffix + ".lock")
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            with lock_path.open("a+b") as handle:
                lock_started = time.perf_counter()
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                queue_wait = time.perf_counter() - lock_started
                try:
                    _post(snapshot, endpoint, timeout)
                finally:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        elif arm == "mutex_cleanup_single":
            lock_path = state_path.with_suffix(state_path.suffix + ".lock")
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            with lock_path.open("a+b") as handle:
                lock_started = time.perf_counter()
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                queue_wait = time.perf_counter() - lock_started
                try:
                    _post(snapshot, endpoint, timeout)
                    _single_ps_check(endpoint, snapshot["model"], timeout)
                finally:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        elif arm == "complete_local_guard":
            from products.agent_engineering.local_runner import LocalExecutionGuard, call_local_ollama

            result = call_local_ollama(
                snapshot,
                endpoint,
                timeout_seconds=timeout,
                guard=LocalExecutionGuard(state_path=state_path),
            )
            queue_wait = result["queue_wait_ms"] / 1000.0
        else:
            raise ValueError(f"Unknown arm: {arm}")
        return {
            "outcome": "admitted",
            "failure_class": None,
            "total_ms": round((time.perf_counter() - started) * 1000, 3),
            "queue_wait_ms": round(queue_wait * 1000, 3),
        }
    except BaseException as exc:
        failure_class = getattr(exc, "failure_class", None)
        if failure_class is None:
            text = str(exc)
            failure_class = text.split(":", 1)[0] if ":" in text else type(exc).__name__
        return {
            "outcome": "rejected",
            "failure_class": failure_class,
            "error": f"{type(exc).__name__}: {exc}",
            "total_ms": round((time.perf_counter() - started) * 1000, 3),
            "queue_wait_ms": round(queue_wait * 1000, 3),
        }


def _arm_worker(
    arm: str,
    snapshot: dict[str, Any],
    endpoint: str,
    state_path_str: str,
    timeout: float,
    result_queue: Any,
    barrier: Any = None,
) -> None:
    if barrier is not None:
        barrier.wait()
    result_queue.put(_call_arm(arm, snapshot, endpoint, Path(state_path_str), timeout))


def _spawn_call(
    context: Any,
    arm: str,
    snapshot: dict[str, Any],
    endpoint: str,
    state_path: Path,
    timeout: float = 5.0,
    start_wait: bool = False,
) -> tuple[Any, Any]:
    queue = context.Queue()
    barrier = context.Barrier(2) if start_wait else None
    proc = context.Process(
        target=_arm_worker,
        args=(arm, snapshot, endpoint, str(state_path), timeout, queue, barrier),
    )
    proc.start()
    if barrier is not None:
        barrier.wait()
    return proc, queue


def _finish_call(proc: Any, queue: Any, timeout: float = 15.0) -> dict[str, Any]:
    result = queue.get(timeout=timeout)
    proc.join(timeout=5.0)
    if proc.exitcode != 0:
        raise RuntimeError(f"arm worker exited with {proc.exitcode}")
    queue.close()
    queue.join_thread()
    return result


def _one_process_call(
    context: Any,
    arm: str,
    snapshot: dict[str, Any],
    endpoint: str,
    state_path: Path,
    timeout: float = 5.0,
) -> dict[str, Any]:
    proc, queue = _spawn_call(context, arm, snapshot, endpoint, state_path, timeout)
    return _finish_call(proc, queue)


def _arm_orders(seed_base: int, count: int) -> list[tuple[int, list[str]]]:
    rng = random.Random(seed_base)
    return [(seed, rng.sample(list(ARMS), k=len(ARMS))) for seed in range(count)]


def _reset_server(stats: dict[str, Any], stats_lock: threading.Lock, ps_mode: str = "empty") -> None:
    with stats_lock:
        stats["post_requests"] = 0
        stats["ps_requests"] = 0
        stats["current_active_posts"] = 0
        stats["max_simultaneous_posts"] = 0
        stats["wave_max_simultaneous_posts"] = 0
        stats["ps_mode"] = ps_mode
        stats["ps_models"] = []


def _server_counts(stats: dict[str, Any], stats_lock: threading.Lock) -> tuple[int, int, int]:
    with stats_lock:
        return (
            int(stats["post_requests"]),
            int(stats["ps_requests"]),
            int(stats["max_simultaneous_posts"]),
        )


def _arm_summary(records: list[dict[str, Any]], *, include_rejected: bool = False) -> dict[str, Any]:
    admitted = [record for record in records if record["outcome"] == "admitted"]
    chosen = records if include_rejected else admitted
    latencies = [record["total_ms"] for record in chosen]
    return {
        "latency_ms": summarize_ms(latencies),
        "admitted_count": len(admitted),
        "rejected_count": len(records) - len(admitted),
    }


def _throughput(count: int, elapsed_ms_sum: float) -> dict[str, float]:
    seconds = elapsed_ms_sum / 1000.0
    per_second = count / seconds if seconds else 0.0
    return {
        "completions_per_sec": round(per_second, 3),
        "completions_per_min": round(per_second * 60.0, 3),
    }


def percentile(values: list[float], probability: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * probability
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def uncertainty(
    values: list[float],
    rng: random.Random,
    *,
    samples: int = 1000,
) -> dict[str, Any]:
    if not values:
        return {
            "n": 0,
            "iqr_ms": [None, None],
            "bootstrap_95_ci_ms": [None, None],
            "bootstrap_replicates": samples,
            "bootstrap_resample_unit": "paired seed",
            "bootstrap_seed": MASTER_SEED,
        }
    medians = []
    for _ in range(samples):
        resample = [rng.choice(values) for _ in range(len(values))]
        medians.append(statistics.median(resample))
    return {
        "n": len(values),
        "iqr_ms": [round(percentile(values, 0.25), 3), round(percentile(values, 0.75), 3)],
        "bootstrap_95_ci_ms": [
            round(percentile(medians, 0.025), 3),
            round(percentile(medians, 0.975), 3),
        ],
        "bootstrap_replicates": samples,
        "bootstrap_resample_unit": "paired seed",
        "bootstrap_seed": MASTER_SEED,
    }


def run_normal_sequential(
    scratch: Path,
    context: Any,
    snapshot: dict[str, Any],
    seeds: int = 30,
    delay25_seeds: int = 20,
) -> dict[str, Any]:
    cases = []
    for delay_ms, count, seed_offset in ((0.0, seeds, 0), (25.0, delay25_seeds, 10000)):
        records: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARMS}
        schedule = _arm_orders(MASTER_SEED + seed_offset, count)
        with running_mock_server(post_delay_seconds=delay_ms / 1000.0, ps_mode="empty") as (
            endpoint,
            _stats,
            _stats_lock,
        ):
            for seed, order in schedule:
                for arm in order:
                    state = scratch / "normal" / f"d{int(delay_ms)}-s{seed}-{arm}.json"
                    record = _one_process_call(context, arm, snapshot, endpoint, state)
                    record.update({"seed": seed, "delay_ms": delay_ms, "arm": arm})
                    records[arm].append(record)

        by_seed = {
            arm: {record["seed"]: record for record in values}
            for arm, values in records.items()
        }
        paired_deltas: dict[str, Any] = {}
        paired_deltas_ms: dict[str, list[float]] = {}
        uncertainty_rng = random.Random(MASTER_SEED)
        delta_labels = {
            "mutex_only": "B_minus_A_ms",
            "mutex_cleanup_single": "C_minus_A_ms",
            "complete_local_guard": "D_minus_A_ms",
        }
        for arm in ("mutex_only", "mutex_cleanup_single", "complete_local_guard"):
            deltas = [
                by_seed[arm][seed]["total_ms"] - by_seed["unguarded"][seed]["total_ms"]
                for seed, _order in schedule
            ]
            paired_deltas_ms[delta_labels[arm]] = [round(delta, 3) for delta in deltas]
            paired_deltas[delta_labels[arm]] = summarize_ms(deltas)
            paired_deltas[delta_labels[arm]].update(uncertainty(deltas, uncertainty_rng))
            paired_deltas[delta_labels[arm]]["paired_deltas_ms"] = paired_deltas_ms[
                delta_labels[arm]
            ]
        arm_results = {}
        for arm in ARMS:
            summary = _arm_summary(records[arm])
            elapsed_sum = sum(record["total_ms"] for record in records[arm])
            summary.update(_throughput(len(records[arm]), elapsed_sum))
            arm_results[arm] = summary
        cases.append(
            {
                "name": "normal_sequential",
                "mock_delay_ms": delay_ms,
                "seeds": count,
                "arm_order_by_seed": schedule,
                "arms": arm_results,
                "paired_incremental_latency": paired_deltas,
                "paired_deltas_ms": paired_deltas_ms,
            }
        )
    return {"name": "normal_sequential", "cases": cases}


def _run_burst_wave(
    scratch: Path,
    context: Any,
    arm: str,
    seed: int,
    snapshot: dict[str, Any],
    endpoint: str,
    stats: dict[str, Any],
    stats_lock: threading.Lock,
    workers: int = 8,
) -> dict[str, Any]:
    _reset_server(stats, stats_lock)
    barrier = context.Barrier(workers)
    result_queue = context.Queue()
    state_path = scratch / "burst" / f"s{seed}" / arm / "queue.json"
    procs = [
        context.Process(
            target=_arm_worker,
            args=(arm, snapshot, endpoint, str(state_path), 5.0, result_queue, barrier),
        )
        for _worker in range(workers)
    ]
    started = time.perf_counter()
    for proc in procs:
        proc.start()
    records = [result_queue.get(timeout=30.0) for _ in range(workers)]
    for proc in procs:
        proc.join(timeout=10.0)
        if proc.exitcode != 0:
            raise RuntimeError(f"burst worker exited with {proc.exitcode}")
    result_queue.close()
    result_queue.join_thread()
    elapsed_ms = (time.perf_counter() - started) * 1000
    post_hits, ps_hits, max_active = _server_counts(stats, stats_lock)
    admitted = sum(record["outcome"] == "admitted" for record in records)
    admitted_records = [record for record in records if record["outcome"] == "admitted"]
    return {
        "records": records,
        "seed": seed,
        "arm": arm,
        "wall_ms": round(elapsed_ms, 3),
        "completed_tail_ms": round(
            max((record["total_ms"] for record in admitted_records), default=0.0), 3
        ),
        "max_simultaneous_active": max_active,
        "admitted_count": admitted,
        "rejected_count": workers - admitted,
        "api_generate_hits": post_hits,
        "api_ps_hits": ps_hits,
    }


def run_burst_waves(
    scratch: Path,
    context: Any,
    snapshot: dict[str, Any],
    seeds: int = 20,
    workers: int = 8,
) -> dict[str, Any]:
    schedule = _arm_orders(MASTER_SEED + 20000, seeds)
    by_arm: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARMS}
    with running_mock_server(post_delay_seconds=0.025, ps_mode="empty") as (
        endpoint,
        stats,
        stats_lock,
    ):
        for seed, order in schedule:
            for arm in order:
                by_arm[arm].append(
                    _run_burst_wave(
                        scratch, context, arm, seed, snapshot, endpoint, stats, stats_lock, workers
                    )
                )
    arms = {}
    for arm, waves in by_arm.items():
        all_records = [record for wave in waves for record in wave["records"]]
        admitted = [record for record in all_records if record["outcome"] == "admitted"]
        rejected = [record for record in all_records if record["outcome"] != "admitted"]
        completion_elapsed = sum(wave["completed_tail_ms"] for wave in waves)
        useful = _throughput(len(admitted), completion_elapsed)["completions_per_min"]
        queue_waits = [record["queue_wait_ms"] for record in admitted]
        per_wave_metrics = []
        per_wave_throughputs = []
        for wave in waves:
            wave_admitted = [
                record for record in wave["records"] if record["outcome"] == "admitted"
            ]
            wave_rejected = [
                record for record in wave["records"] if record["outcome"] != "admitted"
            ]
            tail_ms = max(
                (record["total_ms"] for record in wave_admitted), default=0.0
            )
            wave_throughput = (
                len(wave_admitted) * 60_000.0 / tail_ms if tail_ms else 0.0
            )
            per_wave_throughputs.append(wave_throughput)
            per_wave_metrics.append(
                {
                    "wave_seed": wave["seed"],
                    "completed_count": len(wave_admitted),
                    "rejected_count": len(wave_rejected),
                    "max_simultaneous_active": wave["max_simultaneous_active"],
                    "useful_completions_per_min": round(wave_throughput, 3),
                    "completed_latency_ms": summarize_ms(
                        [record["total_ms"] for record in wave_admitted]
                    ),
                    "rejected_latency_ms": summarize_ms(
                        [record["total_ms"] for record in wave_rejected]
                    ),
                    "per_wave_max_tail_ms": round(tail_ms, 3),
                }
            )
        burst_rng = random.Random(MASTER_SEED)
        throughput_bootstrap = []
        latency_bootstrap = []
        for _ in range(1000):
            sampled = [burst_rng.choice(waves) for _ in waves]
            admitted_total = sum(
                sum(record["outcome"] == "admitted" for record in wave["records"])
                for wave in sampled
            )
            elapsed_total = sum(wave["completed_tail_ms"] for wave in sampled)
            throughput_bootstrap.append(
                admitted_total * 60_000.0 / elapsed_total if elapsed_total else 0.0
            )
            sampled_completed = [
                record["total_ms"]
                for wave in sampled
                for record in wave["records"]
                if record["outcome"] == "admitted"
            ]
            latency_bootstrap.append(
                statistics.median(sampled_completed) if sampled_completed else 0.0
            )
        arms[arm] = {
            "waves": seeds,
            "workers_per_wave": workers,
            "total_calls": seeds * workers,
            "max_simultaneous_active": max(wave["max_simultaneous_active"] for wave in waves),
            "useful_completions_per_min": useful,
            "admitted_count": len(admitted),
            "rejected_count": len(rejected),
            "rejection_rate": round(len(rejected) / (seeds * workers), 6),
            "completed_latency_ms": summarize_ms(
                [record["total_ms"] for record in admitted]
            ),
            "rejected_latency_ms": summarize_ms(
                [record["total_ms"] for record in rejected]
            ),
            "admitted_queue_wait_ms": summarize_ms(queue_waits),
            "api_generate_hits": sum(wave["api_generate_hits"] for wave in waves),
            "api_ps_hits": sum(wave["api_ps_hits"] for wave in waves),
            "per_wave_max_tail_ms": summarize_ms(
                [wave["completed_tail_ms"] for wave in waves]
            ),
            "per_wave_metrics": per_wave_metrics,
            "useful_completions_per_min_iqr": [
                round(percentile(per_wave_throughputs, 0.25), 3),
                round(percentile(per_wave_throughputs, 0.75), 3),
            ],
            "useful_completions_per_min_bootstrap_95_ci": [
                round(percentile(throughput_bootstrap, 0.025), 3),
                round(percentile(throughput_bootstrap, 0.975), 3),
            ],
            "completed_latency_ms_bootstrap_95_ci": [
                round(percentile(latency_bootstrap, 0.025), 3),
                round(percentile(latency_bootstrap, 0.975), 3),
            ],
            "completed_latency_ms_iqr": [
                round(percentile([r["total_ms"] for r in admitted], 0.25), 3),
                round(percentile([r["total_ms"] for r in admitted], 0.75), 3),
            ],
            "uncertainty_method": {
                "confidence_level": 0.95,
                "method": "percentile bootstrap",
                "replicates": 1000,
                "resample_unit": "wave, with all 8 worker outcomes kept together",
                "seed": MASTER_SEED,
            },
        }
    return {
        "name": "burst_waves",
        "label": f"{seeds} waves x {workers} OS worker processes",
        "service_delay_ms": 25.0,
        "queue_timeout_seconds": 5.0,
        "arm_order_by_seed": schedule,
        "arms": arms,
    }


def _wait_for_posts(stats: dict[str, Any], stats_lock: threading.Lock, minimum: int) -> None:
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        with stats_lock:
            if stats["post_requests"] >= minimum:
                return
        time.sleep(0.002)
    raise RuntimeError("crash holder did not reach POST before deadline")


def run_sigkill_recovery(
    scratch: Path,
    context: Any,
    snapshot: dict[str, Any],
    seeds: int = 25,
) -> dict[str, Any]:
    schedule = _arm_orders(MASTER_SEED + 30000, seeds)
    records: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARMS}
    with running_mock_server(post_delay_seconds=0.15, ps_mode="empty") as (
        endpoint,
        stats,
        stats_lock,
    ):
        for seed, order in schedule:
            for arm in order:
                _reset_server(stats, stats_lock)
                state = scratch / "sigkill" / f"s{seed}-{arm}.json"
                holder, holder_queue = _spawn_call(context, arm, snapshot, endpoint, state)
                _wait_for_posts(stats, stats_lock, 1)
                os.kill(holder.pid, signal.SIGKILL)
                holder.join(timeout=5.0)
                holder_queue.close()
                probe_started = time.perf_counter()
                probe = _one_process_call(context, arm, snapshot, endpoint, state)
                probe_ms = (time.perf_counter() - probe_started) * 1000
                admitted_after_crash = stats["post_requests"] >= 2
                safe_block = (
                    probe["outcome"] != "admitted"
                    and not admitted_after_crash
                    and arm == "complete_local_guard"
                )
                reset_ms = None
                restoration = None
                intervention = "none"
                if arm == "complete_local_guard":
                    from products.agent_engineering.local_runner import reset_local_queue

                    reset_started = time.perf_counter()
                    reset_local_queue(state, endpoint, unverified=True)
                    restoration = _one_process_call(context, arm, snapshot, endpoint, state)
                    reset_ms = (time.perf_counter() - reset_started) * 1000
                    intervention = (
                        "python -m products.agent_engineering.local_runner reset "
                        f"--state <staged-state> --unverified"
                    )
                else:
                    intervention = "no automatic guard reset; operator must inspect unguarded service state"
                records[arm].append(
                    {
                        "seed": seed,
                        "probe": probe,
                        "probe_process_wall_ms": round(probe_ms, 3),
                        "incorrect_post_crash_admission": admitted_after_crash,
                        "safe_block": safe_block,
                        "time_to_safe_restoration_ms": round(reset_ms, 3) if reset_ms is not None else None,
                        "restored_probe_outcome": restoration["outcome"] if restoration else None,
                        "manual_intervention": intervention,
                    }
                )
    arms = {}
    for arm, values in records.items():
        restoration_times = [
            value["time_to_safe_restoration_ms"]
            for value in values
            if value["time_to_safe_restoration_ms"] is not None
        ]
        arms[arm] = {
            "incorrect_post_crash_admissions": sum(
                value["incorrect_post_crash_admission"] for value in values
            ),
            "safe_blocks": sum(value["safe_block"] for value in values),
            "time_to_safe_restoration_ms": summarize_ms(restoration_times),
            "probe_latency_ms": summarize_ms(
                [value["probe"]["total_ms"] for value in values]
            ),
            "manual_intervention": values[0]["manual_intervention"],
        }
    return {
        "name": "sigkill_crash_recovery",
        "seeds": seeds,
        "arm_order_by_seed": schedule,
        "arms": arms,
    }


def _first_then_followup(
    context: Any,
    arm: str,
    seed: int,
    snapshot: dict[str, Any],
    endpoint: str,
    state: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    first = _one_process_call(context, arm, snapshot, endpoint, state)
    followup = _one_process_call(context, arm, snapshot, endpoint, state)
    first["seed"] = seed
    followup["seed"] = seed
    return first, followup


def run_sticky_model_leak(
    scratch: Path,
    context: Any,
    snapshot: dict[str, Any],
    seeds: int = 25,
) -> dict[str, Any]:
    schedule = _arm_orders(MASTER_SEED + 40000, seeds)
    by_arm: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARMS}
    with running_mock_server(
        post_delay_seconds=0.0,
        ps_mode="sticky",
        ps_models=[{"name": MODEL}],
    ) as (endpoint, stats, stats_lock):
        for seed, order in schedule:
            for arm in order:
                before_posts, _ps, _active = _server_counts(stats, stats_lock)
                state = scratch / "sticky" / f"s{seed}-{arm}.json"
                first, followup = _first_then_followup(
                    context, arm, seed, snapshot, endpoint, state
                )
                after_posts, _ps, _active = _server_counts(stats, stats_lock)
                by_arm[arm].append(
                    {
                        "first": first,
                        "followup": followup,
                        "followup_post_requests": after_posts - before_posts - 1,
                        "block_latency_ms": followup["total_ms"]
                        if followup["outcome"] != "admitted"
                        else None,
                    }
                )
    arms = {}
    for arm, records in by_arm.items():
        blocks = [
            record["block_latency_ms"]
            for record in records
            if record["block_latency_ms"] is not None
        ]
        arms[arm] = {
            "incorrect_followup_admissions": sum(
                record["followup_post_requests"] for record in records
            ),
            "safe_blocks": sum(
                record["followup_post_requests"] == 0
                and record["followup"]["outcome"] != "admitted"
                for record in records
            ),
            "block_latency_ms": summarize_ms(blocks),
        }
    return {
        "name": "sticky_model_leak",
        "seeds": seeds,
        "arm_order_by_seed": schedule,
        "arms": arms,
    }


def _blip_watcher(
    stats: dict[str, Any],
    stats_lock: threading.Lock,
    baseline: int,
) -> threading.Thread:
    def switch_after_first_probe() -> None:
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            with stats_lock:
                if stats["ps_requests"] > baseline:
                    stats["ps_mode"] = "empty"
                    return
            time.sleep(0.001)

    thread = threading.Thread(target=switch_after_first_probe, daemon=True)
    thread.start()
    return thread


def run_transient_status_blip(
    scratch: Path,
    context: Any,
    snapshot: dict[str, Any],
    seeds: int = 25,
) -> dict[str, Any]:
    schedule = _arm_orders(MASTER_SEED + 50000, seeds)
    by_arm: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARMS}
    with running_mock_server(post_delay_seconds=0.0, ps_mode="empty") as (
        endpoint,
        stats,
        stats_lock,
    ):
        for seed, order in schedule:
            for arm in order:
                with stats_lock:
                    stats["ps_mode"] = "http_500" if arm in ARMS[2:] else "empty"
                    baseline = stats["ps_requests"]
                watcher = _blip_watcher(stats, stats_lock, baseline) if arm in ARMS[2:] else None
                result = _one_process_call(
                    context,
                    arm,
                    snapshot,
                    endpoint,
                    scratch / "transient" / f"s{seed}-{arm}.json",
                )
                if watcher is not None:
                    watcher.join(timeout=1.0)
                with stats_lock:
                    ps_delta = stats["ps_requests"] - baseline
                by_arm[arm].append({**result, "ps_requests": ps_delta})
    arms = {}
    for arm, records in by_arm.items():
        unnecessary = sum(
            record["outcome"] != "admitted"
            and record["failure_class"] in {"cleanup_unverified", "cleanup_failed"}
            for record in records
        )
        arms[arm] = {
            "unnecessary_denials_or_false_poisons": unnecessary,
            "unnecessary_denials": unnecessary,
            "false_poisonings": sum(
                arm == "complete_local_guard"
                and record["outcome"] != "admitted"
                for record in records
            ),
            "successful_recoveries_without_poison": sum(
                arm == "complete_local_guard" and record["outcome"] == "admitted"
                for record in records
            ),
            "ps_requests_per_call": round(
                sum(record["ps_requests"] for record in records) / seeds, 6
            ),
            "latency_ms": summarize_ms([record["total_ms"] for record in records]),
        }
    return {
        "name": "transient_status_blip",
        "seeds": seeds,
        "arm_order_by_seed": schedule,
        "arms": arms,
    }


def run_persistent_status_outage(
    scratch: Path,
    context: Any,
    snapshot: dict[str, Any],
    seeds: int = 25,
) -> dict[str, Any]:
    schedule = _arm_orders(MASTER_SEED + 60000, seeds)
    by_arm: dict[str, list[dict[str, Any]]] = {arm: [] for arm in ARMS}
    with running_mock_server(post_delay_seconds=0.0, ps_mode="http_500") as (
        endpoint,
        stats,
        stats_lock,
    ):
        for seed, order in schedule:
            for arm in order:
                before_posts, _ps, _active = _server_counts(stats, stats_lock)
                state = scratch / "outage" / f"s{seed}-{arm}.json"
                with stats_lock:
                    stats["ps_mode"] = "http_500"
                first, followup = _first_then_followup(
                    context, arm, seed, snapshot, endpoint, state
                )
                after_posts, _ps, _active = _server_counts(stats, stats_lock)
                reset_ms = None
                restoration = None
                intervention = "none"
                if arm == "complete_local_guard":
                    from products.agent_engineering.local_runner import reset_local_queue

                    with stats_lock:
                        stats["ps_mode"] = "empty"
                    reset_started = time.perf_counter()
                    reset_local_queue(state, endpoint, [MODEL])
                    restoration = _one_process_call(context, arm, snapshot, endpoint, state)
                    reset_ms = (time.perf_counter() - reset_started) * 1000
                    intervention = (
                        "python -m products.agent_engineering.local_runner reset "
                        f"--state <staged-state> --model {MODEL}"
                    )
                by_arm[arm].append(
                    {
                        "first": first,
                        "followup": followup,
                        "followup_post_requests": after_posts - before_posts - 1,
                        "reset_ms": round(reset_ms, 3) if reset_ms is not None else None,
                        "restored": restoration["outcome"] if restoration else None,
                        "manual_intervention": intervention,
                    }
                )
    arms = {}
    for arm, records in by_arm.items():
        reset_values = [
            record["reset_ms"] for record in records if record["reset_ms"] is not None
        ]
        arms[arm] = {
            "unverified_followup_admissions": sum(
                record["followup_post_requests"] for record in records
            ),
            "safe_fail_closed_blocks": sum(
                record["followup_post_requests"] == 0
                and record["followup"]["outcome"] != "admitted"
                for record in records
            ),
            "reset_restoration_time_ms": summarize_ms(reset_values),
            "manual_intervention": records[0]["manual_intervention"],
            "restorations_succeeded": sum(record["restored"] == "admitted" for record in records),
        }
    return {
        "name": "persistent_status_outage",
        "seeds": seeds,
        "arm_order_by_seed": schedule,
        "arms": arms,
    }


def _snapshot() -> dict[str, Any]:
    from products.agent_engineering.local_runner import build_snapshot, load_local_review_task

    task = ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json"
    return build_snapshot(load_local_review_task(task))


def run_suite() -> dict[str, Any]:
    scratch = ROOT / "benchmarks" / ".ablation_scratch"
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True)
    lease_dir = scratch / "leases"
    lease_dir.mkdir()
    os.environ["ALCUB3_LOCAL_GUARD_DIR"] = str(lease_dir.resolve())
    os.environ["TMPDIR"] = str(scratch.resolve())
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    context = multiprocessing.get_context("spawn")
    snapshot = _snapshot()
    suite_started = time.perf_counter()
    try:
        return {
            "schema_version": "alcub3-local-guard-matched-ablation-v1",
            "evaluated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "master_seed": MASTER_SEED,
            "python_version": sys.version.split()[0],
            "os_processes": True,
            "posix_flock": True,
            "method": {
                "pairing": "identical seeded workloads; randomized arm order within each seed",
                "burst_label": "waves x 8 OS worker processes; never 160 simultaneous workers",
                "arm_d": "unmodified LocalExecutionGuard and call_local_ollama",
            },
            "arms": ARM_LABELS,
            "workloads": {
                "normal_sequential": run_normal_sequential(scratch, context, snapshot),
                "burst_waves": run_burst_waves(scratch, context, snapshot),
                "sigkill_crash_recovery": run_sigkill_recovery(scratch, context, snapshot),
                "sticky_model_leak": run_sticky_model_leak(scratch, context, snapshot),
                "transient_status_blip": run_transient_status_blip(scratch, context, snapshot),
                "persistent_status_outage": run_persistent_status_outage(
                    scratch, context, snapshot
                ),
            },
            "suite_elapsed_seconds": round(time.perf_counter() - suite_started, 3),
        }
    finally:
        # Flush multiprocessing's child/temp finalizers before deleting the
        # repo-local scratch directory selected via TMPDIR.
        multiprocessing.util._exit_function()
        shutil.rmtree(scratch, ignore_errors=True)


def _flatten_csv(results: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    normal = results["workloads"]["normal_sequential"]
    paired_labels = {
        "mutex_only": "B_minus_A_ms",
        "mutex_cleanup_single": "C_minus_A_ms",
        "complete_local_guard": "D_minus_A_ms",
    }
    for case in normal["cases"]:
        for arm, values in case["arms"].items():
            paired = case.get("paired_incremental_latency", {}).get(
                paired_labels.get(arm, ""), {}
            )
            rows.append(
                {
                    "workload": "normal_sequential",
                    "case": f"{case['seeds']} seeds @ {case['mock_delay_ms']:g} ms",
                    "arm": arm,
                    "completed": values["admitted_count"],
                    "rejected": values["rejected_count"],
                    "median_ms": values["latency_ms"]["median_ms"],
                    "mean_ms": values["latency_ms"]["mean_ms"],
                    "sd_ms": values["latency_ms"]["sd_ms"],
                    "p95_ms": values["latency_ms"]["p95_ms"],
                    "completions_per_min": values["completions_per_min"],
                    "completions_per_min_ci_low": "",
                    "completions_per_min_ci_high": "",
                    "completed_median_ms": values["latency_ms"]["median_ms"],
                    "completed_ci_low_ms": "",
                    "completed_ci_high_ms": "",
                    "rejected_median_ms": "",
                    "paired_delta_median_ms": paired.get("median_ms", ""),
                    "paired_delta_ci_low_ms": (
                        paired.get("bootstrap_95_ci_ms", ["", ""])[0]
                    ),
                    "paired_delta_ci_high_ms": (
                        paired.get("bootstrap_95_ci_ms", ["", ""])[1]
                    ),
                    "paired_delta_iqr_low_ms": paired.get("iqr_ms", ["", ""])[0],
                    "paired_delta_iqr_high_ms": paired.get("iqr_ms", ["", ""])[1],
                    "paired_deltas_ms": json.dumps(
                        paired.get("paired_deltas_ms", []), separators=(",", ":")
                    ),
                    "per_wave_metrics": "",
                    "incorrect_or_unverified": "",
                    "safe_blocks": "",
                    "restoration_ms": "",
                }
            )
    for workload_name in ("burst_waves", "sigkill_crash_recovery", "sticky_model_leak", "transient_status_blip", "persistent_status_outage"):
        workload = results["workloads"][workload_name]
        for arm, values in workload["arms"].items():
            completed = values.get("completed_latency_ms", {})
            rejected = values.get("rejected_latency_ms", {})
            completed_ci = values.get("completed_latency_ms_bootstrap_95_ci", ["", ""])
            throughput_ci = values.get(
                "useful_completions_per_min_bootstrap_95_ci", ["", ""]
            )
            rows.append(
                {
                    "workload": workload_name,
                    "case": workload.get("label", ""),
                    "arm": arm,
                    "completed": values.get("admitted_count", ""),
                    "rejected": values.get("rejected_count", ""),
                    "median_ms": values.get("probe_latency_ms", values.get("latency_ms", values.get("block_latency_ms", values.get("completed_latency_ms", {})))).get("median_ms", ""),
                    "mean_ms": values.get("probe_latency_ms", values.get("latency_ms", values.get("block_latency_ms", values.get("completed_latency_ms", {})))).get("mean_ms", ""),
                    "sd_ms": values.get("probe_latency_ms", values.get("latency_ms", values.get("block_latency_ms", values.get("completed_latency_ms", {})))).get("sd_ms", ""),
                    "p95_ms": values.get("probe_latency_ms", values.get("latency_ms", values.get("block_latency_ms", values.get("completed_latency_ms", {})))).get("p95_ms", ""),
                    "completions_per_min": values.get("useful_completions_per_min", ""),
                    "completions_per_min_ci_low": throughput_ci[0],
                    "completions_per_min_ci_high": throughput_ci[1],
                    "completed_median_ms": completed.get("median_ms", ""),
                    "completed_ci_low_ms": completed_ci[0],
                    "completed_ci_high_ms": completed_ci[1],
                    "rejected_median_ms": rejected.get("median_ms", ""),
                    "paired_delta_median_ms": "",
                    "paired_delta_ci_low_ms": "",
                    "paired_delta_ci_high_ms": "",
                    "paired_delta_iqr_low_ms": "",
                    "paired_delta_iqr_high_ms": "",
                    "paired_deltas_ms": "",
                    "per_wave_metrics": (
                        json.dumps(values.get("per_wave_metrics", []), separators=(",", ":"))
                        if workload_name == "burst_waves"
                        else ""
                    ),
                    "incorrect_or_unverified": values.get(
                        "incorrect_post_crash_admissions",
                        values.get(
                            "incorrect_followup_admissions",
                            values.get(
                                "unnecessary_denials_or_false_poisons",
                                values.get("unverified_followup_admissions", ""),
                            ),
                        ),
                    ),
                    "safe_blocks": values.get(
                        "safe_blocks", values.get("safe_fail_closed_blocks", "")
                    ),
                    "restoration_ms": values.get(
                        "time_to_safe_restoration_ms",
                        values.get("reset_restoration_time_ms", {}),
                    ).get("median_ms", "") if isinstance(
                        values.get(
                            "time_to_safe_restoration_ms",
                            values.get("reset_restoration_time_ms", {}),
                        ),
                        dict,
                    ) else "",
                }
            )
    return rows


def write_outputs(
    results: dict[str, Any],
    output: Path,
    csv_output: Path,
    *,
    allow_overwrite: bool = False,
) -> None:
    for destination in (output, csv_output):
        if destination.exists() and not allow_overwrite:
            raise FileExistsError(
                f"refusing to overwrite existing evidence: {destination}; "
                "choose a fresh --out-dir or pass --allow-overwrite explicitly"
            )
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    rows = _flatten_csv(results)
    csv_output.parent.mkdir(parents=True, exist_ok=True)
    with csv_output.open("w", encoding="utf-8", newline="") as handle:
        fields = list(rows[0])
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=ROOT / "results/repro",
        help="fresh reproduction directory (default: results/repro; never canonical benchmarks/)",
    )
    parser.add_argument("--output", type=Path, help="advanced explicit JSON destination")
    parser.add_argument("--csv", type=Path, help="advanced explicit CSV destination")
    parser.add_argument(
        "--allow-overwrite",
        action="store_true",
        help="allow replacement of an existing output; never implied by defaults",
    )
    args = parser.parse_args()
    out_dir = args.out_dir if args.out_dir.is_absolute() else ROOT / args.out_dir
    output = (
        args.output
        if args.output is not None
        else out_dir / "ablation_results_2026-12-12.json"
    )
    csv_output = (
        args.csv if args.csv is not None else out_dir / "ablation_results_2026-12-12.csv"
    )
    output = output if output.is_absolute() else ROOT / output
    csv_output = csv_output if csv_output.is_absolute() else ROOT / csv_output
    if (output.exists() or csv_output.exists()) and not args.allow_overwrite:
        raise FileExistsError(
            "refusing to overwrite existing ablation evidence; choose a fresh --out-dir "
            "or pass --allow-overwrite explicitly"
        )
    results = run_suite()
    write_outputs(
        results, output, csv_output, allow_overwrite=args.allow_overwrite
    )
    print(
        f"ABLATION_STATUS=complete output={output} csv={csv_output} "
        f"elapsed_seconds={results['suite_elapsed_seconds']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
