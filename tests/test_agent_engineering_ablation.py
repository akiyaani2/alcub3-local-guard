from __future__ import annotations

import threading
import unittest
from pathlib import Path
import os
import shutil
import random

from benchmarks.ablation_eval import (
    ARMS,
    _arm_orders,
    _call_arm,
    _flatten_csv,
    _snapshot,
    _throughput,
    uncertainty,
    write_outputs,
)
from benchmarks.fault_injection_eval import running_mock_server


class MatchedAblationTests(unittest.TestCase):
    runtime = Path(__file__).resolve().parents[1] / "tests" / ".ablation_runtime"

    @classmethod
    def setUpClass(cls) -> None:
        cls.runtime.mkdir(parents=True, exist_ok=True)
        os.environ["ALCUB3_LOCAL_GUARD_DIR"] = str(cls.runtime / "leases")
        (cls.runtime / "leases").mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.runtime, ignore_errors=True)

    def setUp(self) -> None:
        self.snapshot = _snapshot()

    def test_seeded_arm_orders_are_permutations_and_repeatable(self):
        first = _arm_orders(20261212, 5)
        self.assertEqual(first, _arm_orders(20261212, 5))
        self.assertTrue(all(set(order) == set(ARMS) for _seed, order in first))
        self.assertGreater(len({tuple(order) for _seed, order in first}), 1)

    def test_arm_a_does_not_probe_status(self):
        with running_mock_server(ps_mode="http_500") as (endpoint, stats, _lock):
            result = _call_arm("unguarded", self.snapshot, endpoint, self.runtime / "ablation-a.json", 2.0)
        self.assertEqual(result["outcome"], "admitted")
        self.assertEqual(stats["post_requests"], 1)
        self.assertEqual(stats["ps_requests"], 0)

    def test_arm_b_does_not_probe_or_poison_status(self):
        with running_mock_server(ps_mode="http_500") as (endpoint, stats, _lock):
            result = _call_arm("mutex_only", self.snapshot, endpoint, self.runtime / "ablation-b.json", 2.0)
        self.assertEqual(result["outcome"], "admitted")
        self.assertEqual(stats["post_requests"], 1)
        self.assertEqual(stats["ps_requests"], 0)

    def test_arm_c_performs_exactly_one_ps_check(self):
        with running_mock_server(ps_mode="http_500") as (endpoint, stats, _lock):
            result = _call_arm(
                "mutex_cleanup_single",
                self.snapshot,
                endpoint,
                self.runtime / "ablation-c.json",
                2.0,
            )
        self.assertEqual(result["outcome"], "rejected")
        self.assertEqual(result["failure_class"], "cleanup_unverified")
        self.assertEqual(stats["post_requests"], 1)
        self.assertEqual(stats["ps_requests"], 1)

    def test_arm_d_retries_one_transient_status_blip(self):
        with running_mock_server(ps_mode="http_500") as (endpoint, stats, lock):
            def recover_after_first_probe():
                while True:
                    with lock:
                        if stats["ps_requests"] >= 1:
                            stats["ps_mode"] = "empty"
                            return
                    threading.Event().wait(0.001)

            watcher = threading.Thread(target=recover_after_first_probe, daemon=True)
            watcher.start()
            result = _call_arm(
                "complete_local_guard",
                self.snapshot,
                endpoint,
                self.runtime / "ablation-d.json",
                2.0,
            )
            watcher.join(timeout=1.0)
        self.assertEqual(result["outcome"], "admitted")
        self.assertEqual(stats["post_requests"], 1)
        self.assertEqual(stats["ps_requests"], 2)

    def test_throughput_math_is_per_minute(self):
        self.assertEqual(
            _throughput(120, 60_000),
            {"completions_per_sec": 2.0, "completions_per_min": 120.0},
        )

    def test_uncertainty_is_deterministic_and_reports_iqr_and_ci(self):
        values = [1.0, 2.0, 3.0, 4.0, 100.0]
        first = uncertainty(values, random.Random(20261212), samples=100)
        second = uncertainty(values, random.Random(20261212), samples=100)
        self.assertEqual(first, second)
        self.assertEqual(first["iqr_ms"], [2.0, 4.0])
        self.assertEqual(len(first["bootstrap_95_ci_ms"]), 2)

    def test_write_outputs_refuses_existing_canonical_evidence(self):
        output = self.runtime / "canonical.json"
        csv_output = self.runtime / "canonical.csv"
        output.write_text("{}\n", encoding="utf-8")
        csv_output.write_text("arm\n", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            write_outputs({"workloads": {}}, output, csv_output)

    def test_csv_flattener_handles_each_workload(self):
        normal_arm = {
            "latency_ms": {"median_ms": 1, "mean_ms": 1, "sd_ms": 0, "p95_ms": 1},
            "admitted_count": 1,
            "rejected_count": 0,
            "completions_per_min": 60,
        }
        metric = {
            "median_ms": None,
            "mean_ms": None,
            "sd_ms": None,
            "p95_ms": None,
        }
        results = {
            "workloads": {
                "normal_sequential": {
                    "cases": [
                        {"seeds": 1, "mock_delay_ms": 0, "arms": {"unguarded": normal_arm}}
                    ]
                },
                "burst_waves": {
                    "label": "1 wave x 8",
                    "arms": {
                        "unguarded": {
                            "admitted_count": 8,
                            "rejected_count": 0,
                            "completed_latency_ms": metric,
                            "rejected_latency_ms": metric,
                        }
                    },
                },
                "sigkill_crash_recovery": {"arms": {"unguarded": {"incorrect_post_crash_admissions": 1, "probe_latency_ms": metric}}},
                "sticky_model_leak": {"arms": {"unguarded": {"incorrect_followup_admissions": 1, "block_latency_ms": metric}}},
                "transient_status_blip": {"arms": {"unguarded": {"unnecessary_denials_or_false_poisons": 0, "latency_ms": metric}}},
                "persistent_status_outage": {"arms": {"unguarded": {"unverified_followup_admissions": 1}}},
            }
        }
        rows = _flatten_csv(results)
        self.assertEqual({row["workload"] for row in rows}, set(results["workloads"]))


if __name__ == "__main__":
    unittest.main()
