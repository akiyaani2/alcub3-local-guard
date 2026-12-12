# alcub3-local-guard

**Fail-Closed Local Execution Guard, Contract Schema Layer, and Deterministic Multi-Lane Evaluation Harness for Production Agent Systems**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`alcub3-local-guard` is the standalone, zero-external-dependency MIT-licensed companion repository for the paper *"SoK: Beyond the Model Weights: Inside the Loops, Sandboxes, and Failure Modes of Production AI Agent Harnesses"* (Aaron Stark, ALCUB3 Labs, 2026). It implements:

1. **Machine-Wide Fail-Closed Local Model Guard (`products/agent_engineering/local_runner.py`)**:
   - **OS-kernel mutual exclusion with bounded waits:** `LocalExecutionGuard` resolves the state path once (so a symlinked alias shares the same lock), takes a process-local `threading.Lock` and an exclusive `fcntl.flock` on a sidecar `.lock` file (`<state_path>.lock`, opened `O_NOFOLLOW`), and re-opens the lock if the file at that path was unlinked or replaced while it waited. The flock is polled non-blocking against the caller's deadline, so no caller waits past `queue_timeout_seconds`. FIFO queue state is persisted via temp file -> `flush()` -> `os.fsync()` -> atomic `os.replace()`, and only when it changed.
   - **Per-process OS-kernel lease liveness and slot claims:** Each process holds an exclusive `flock` on a per-process lease file (`alcub3-local-ollama-process-<pid>-<uuid>.lease`) that also records which queue slots it currently owns. If an active owner dies (`SIGKILL`, `os._exit()`), the kernel releases the lease; the next caller detects `stale_active_owner`, poisons the queue, and refuses admission before any inference request is sent. If the queue state file is deleted or replaced while the owner is still running, the next transaction rebuilds the active ticket from the owner's lease claim instead of admitting a second caller. Forked children drop the inherited lease descriptor and cannot release or unlock the parent's slot. Ticket deadlines use the system-wide monotonic clock (`CLOCK_MONOTONIC`), so a wall-clock step cannot expire a live owner.
   - **Hard resource & deterministic request caps (`LocalGuardPolicy`):** `max_concurrency=1`, `max_queue_depth=2`, `max_context_tokens=8192`, `max_output_tokens=512`, `max_prompt_bytes=7680` (fail-closed rejection, never silent truncation), `max_request_timeout_seconds=60.0`, `queue_timeout_seconds=5.0` (bounds queue and lock waits), `cleanup_timeout_seconds=5.0`, `temperature=0`, `stream=false`, `keep_alive=0`.
   - **Synchronous post-call unload verification (`verify_model_unloaded`):** Inside `call_local_ollama()`'s `finally:` block (before releasing the queue slot), issues a bounded stdlib `GET /api/ps` check (100 KB response cap, canonical `:latest` tag normalization), repeated up to 3 times with 0.1 s / 0.2 s pauses inside the single `cleanup_timeout_seconds` budget so one transient failure or a model that is still unloading does not poison the lane. If the check still fails, a resident model (`cleanup_failed`) or an unreachable/HTTP-500/malformed `/api/ps` (`cleanup_unverified`) invokes `guard.poison()`, blocking all subsequent callers with `queue_poisoned`. Both the request and the cleanup check run under a wall-clock deadline (not only `urlopen`'s per-socket-operation timeout).
   - **Locked operator recovery (`reset`):** Poison never clears on its own. `python3 -m products.agent_engineering.local_runner reset --model <name>` re-checks `/api/ps` for the named model, takes the queue lock, refuses while any live process still owns the slot, then clears the poison record (or an unreadable state file) and removes lease and temp files left by killed processes. `--unverified` skips the `/api/ps` re-check when Ollama itself is gone. Do not delete the state file by hand: the refusal message printed to blocked callers names the recorded cause and this command.
   - **Pre-socket literal loopback enforcement (`validate_loopback_endpoint`):** Accepts only literal `http://127.0.0.1:<port>/api/generate` or `http://[::1]:<port>/api/generate`, rejecting DNS hostnames (including `localhost`), `https`, embedded credentials, query strings, fragments, non-`/api/generate` paths, and out-of-range/missing ports before opening any socket.

2. **13 JSON Schema 2020-12 Contract Specifications (`products/agent_engineering/schemas/`)**:
   - `TaskDescriptor`, `SourcePacket`, `BenchmarkSuite`, `ResultManifest`, `ReviewState`, `ApprovalRecord`, `ApprovalRequest`, `CredentialScope`, `ExecutionPlan`, `EpicPromotionPlan`, `ReleaseGateManifest`, `ReleaseGateReport`, and `EvidenceBundle`, enforced against Python contract definitions by `schema_inventory.py` and `contracts.py`.
   - Deliberately expired checked-in approval fixtures (`2026-07-08T00:00:00Z`) prove fail-closed expiry behavior out of the box without tracebacks.

3. **4-Lane Deterministic Offline Evaluation Harness (`products/physical_ai_research_evaluation_harness/harness.py`)**:
   - Zero-network, zero-credential harness compiling SHA-256 `SourcePacket` proofs and comparing three local adapters (`deterministic-script`, `codex-local-review`, `local-ollama-review`) across four synthetic, domain-neutral evaluation lanes:
     - `geotwin`: Geospatial physical-asset intelligence evaluation packet (unsupported-claim & missing-evidence checks).
     - `dla`: Organizational readiness digital twin review (Defense Logistics Agency-style synthetic readiness scenarios).
     - `nsf`: Source-to-claim evidence loop trace review (National Science Foundation-style research verification scenarios).
     - `don`: Commercial satellite imagery provider optimizer review (Department of the Navy-style synthetic multi-provider imagery selection scenarios).

4. **Reproducible Zero-Dependency Fault-Injection & Concurrency Benchmark Suite (`benchmarks/fault_injection_eval.py`)**:
   - Runs 7 controlled experiments (A–G) plus the full standalone unit test suite using only Python 3.9+ stdlib.
   - `benchmarks/ablation_eval.py` adds a seed-paired, randomized-arm-order A/B/C/D matched comparison using real OS worker processes, POSIX `fcntl.flock`, and `running_mock_server`. Arm D calls the unmodified `LocalExecutionGuard` and `call_local_ollama`.

---

## Quick Start (Zero Third-Party Dependencies)

Requires **Python 3.9+** (pure standard library).

```bash
# 1. Run all 137 standalone unit tests
python3 -m unittest discover -s tests -p "test_*.py" -v

# 2. Run the full fault-injection, concurrency, and offline harness evaluation suite (Exps A-G)
#    Writes benchmarks/results_local.json; dated results_YYYY-MM-DD.json evidence files are never overwritten without --overwrite.
python3 benchmarks/fault_injection_eval.py

# 2b. Run the adversarial stress suite (SIGKILL chaos, forged state, symlinks, fork, clock jumps, reset races)
python3 benchmarks/adversarial_stress.py --quick

# 2c. Reproduce the A/B/C/D ablation into a fresh, non-canonical directory.
#     Existing files are refused unless --allow-overwrite is explicit.
python3 benchmarks/ablation_eval.py --out-dir results/repro

# 3. Validate all 13 JSON schemas against Python contract definitions
python3 -m products.agent_engineering.schema_inventory

# 4. Replay deterministic local-runner snapshot (no network, no model, no credentials)
python3 -m products.agent_engineering.local_runner replay \
  products/agent_engineering/fixtures/local-runner/synthetic-local-review.snapshot.json

# 5. Run the 4-lane deterministic offline evaluation harness
python3 -m products.physical_ai_research_evaluation_harness.harness \
  --task products/agent_engineering/fixtures/tasks/geotwin-evaluation.task.json \
  --output tmp/physical-ai-evaluation \
  --provider deterministic-script \
  --provider codex-local-review \
  --provider local-ollama-review

# 6. Verify fail-closed live promotion boundary (must exit 0 with LIVE_BOUNDARY_STATUS=green)
python3 -m products.agent_engineering.live_boundary_smoke
```

> **Runtime directory configuration:** `local_runner.py` defaults to `/tmp` for queue state and per-process lease files (`SYSTEM_TEMP_ROOT`), matching production host-wide coordination. Set `ALCUB3_LOCAL_GUARD_DIR=/path/to/dir` to isolate queue state and lease files into a dedicated runtime directory (used automatically by `tests/` and `benchmarks/fault_injection_eval.py`).

---

## Verified December 3 and 12, 2026 Evaluation Summary

Executed on **Apple M3 Pro (12-core CPU, 18 GB unified RAM), macOS 27.2.1 (Build 26B131), CPython 3.9.6** (`benchmarks/results_2026-12-03.json`). The run recorded before the guard hardening is kept unchanged as `benchmarks/results_2026-12-02.json`; it measured the earlier guard, which made one `/api/ps` check and blocked on the lock without a deadline:

| Experiment | Scale / Workload | Primary Safety / Correctness Invariant | Latency (Median / Mean ± SD / p95 / Max) |
| :--- | :--- | :--- | :--- |
| **A. Happy-Path Guard Overhead** | `N = 50` sequential calls | `50/50` (`100%`) `cleanup_verified`, `0` residual slots | `3.530 / 3.889 ± 1.155 / 5.632 / 9.987 ms` |
| **B. Concurrent Burst & Mutual Exclusion** | `50` waves × `8` OS procs (`400` calls; `25 ms` service delay) | `max_simultaneous_active == 1` (`100%`); exact `150` admitted (`3/wave`), `250` `queue_full` (`5/wave`), `0` errors | Queued wait (`n=100`): `69.844 / 62.163 ± 22.454 / 91.626 / 138.559 ms`; Reject (`n=250`): `13.451 / 15.483 ± 11.532 / 24.005 / 93.612 ms` |
| **C. Mid-Flight `SIGKILL` Crash Injection** | `N = 50` killed holder procs | `50/50` (`100%`) `stale_active_owner -> queue_poisoned`, `0` `/api/generate` hits post-crash | Detection: `2.213 / 2.360 ± 0.503 / 3.179 / 3.311 ms` |
| **D. Sticky Model Leak in `/api/ps`** | `N = 50` trials + follow-up probe | `50/50` (`100%`) `cleanup_failed -> queue_poisoned` after `3` checks, `50/50` follow-up blocked (`0` leaks) | Detect (includes `0.1 s + 0.2 s` retry pauses): `323.244 / 323.327 ± 2.910 / 327.876 / 329.763 ms`; Follow-up block: `0.676 / 0.701 ± 0.141 / 0.953 / 0.980 ms` |
| **E. Unreachable / HTTP-500 `/api/ps`** | `N = 50` (`25` HTTP-500 + `25` TCP drop) | `50/50` (`100%`) `cleanup_unverified -> queue_poisoned` after `3` checks, `50/50` follow-up blocked (`0` leaks) | Detect (includes `0.1 s + 0.2 s` retry pauses): `323.205 / 323.881 ± 3.976 / 329.221 / 339.944 ms`; Follow-up block: `0.680 / 0.725 ± 0.169 / 1.019 / 1.262 ms` |
| **F. Adversarial Loopback Validation** | `10` attack vectors + `2` controls | `10/10` (`100%`) rejected pre-socket (`0` sockets opened); `2/2` (`100%`) literal loopback accepted | `0.0177 – 0.1263 ms` per vector |
| **G. 4-Lane Offline Harness + Tamper + Smoke** | `N = 20` runs (`4` lanes × `3` adapters) + `140` tamper checks + `20` live-boundary smokes | `0` network calls, `0` sockets, `0` external actions, `100%` identical digests, `140/140` (`100%`) tamper caught, `20/20` (`100%`) live boundary blocked (`0` tracebacks) | Harness: `39.831 / 40.240 ± 2.273 / 41.361 / 49.071 ms`; Smoke: `50.017 / 52.358 ± 7.683 / 61.282 / 82.014 ms` |
| **Unit Test Suite (`unittest`)** | `9` test modules | `128/128` (`100%`) PASSED (`0` failures, `0` errors) | `9,953.248 ms` total |

The frozen December 3 artifact remains `benchmarks/results_2026-12-03.json`; Experiment A's `3.530 ms` median (`5.632 ms` p95) is the whole guarded mocked call because that run had no unguarded control. The December 12 matched ablation is separately preserved as `benchmarks/ablation_results_2026-12-12.json` and `.csv`; its seed-paired `D - A` deltas isolate incremental guard latency. The ablation uses `20 waves x 8 OS worker processes` (160 calls per arm), never “400 simultaneous workers.” Results:

| Arm | Paired Δ vs A, 30 seeds @ 0 ms: median [95% CI] | Paired Δ vs A, 20 seeds @ 25 ms: median [95% CI] | Burst completions/min [95% wave-bootstrap CI] | Completed latency med [CI] / rejected latency med | Fault evidence |
| :--- | ---: | ---: | ---: | ---: | :--- |
| **A. unguarded** | baseline | baseline | 12,510.996 [12,375.558, 12,647.490] | 36.963 [36.617, 37.477] ms, `n=160` / `n=0` | 25 post-crash, sticky, and outage follow-up admissions; max active 8 |
| **B. mutex_only** | 0.288 [0.143, 0.397] ms | -0.754 [-1.707, 0.736] ms | 1,690.016 [1,675.558, 1,702.199] | 163.957 [158.234, 165.847] ms, `n=160` / `n=0` | same 25/25/25 incorrect admissions; all 160 queued without depth shedding; observed wave p95 tail 292.306 ms |
| **C. mutex_cleanup_single** | 0.957 [0.753, 1.159] ms | 0.598 [-0.021, 1.681] ms | 1,655.583 [1,643.669, 1,668.703] | 166.524 [160.435, 167.406] ms, `n=160` / `n=0` | 25 unnecessary transient-blip denials; all 160 queued; observed wave p95 tail 295.181 ms |
| **D. complete_local_guard** | 6.376 [6.028, 6.579] ms | 7.172 [5.200, 7.995] ms | 1,375.567 [1,341.927, 1,408.761] | 87.197 [86.271, 91.053] ms, `n=60` / 19.014 ms, `n=100` | 0 post-crash/sticky/outage admissions; 25 safe blocks; 0 transient denials or poisonings |

The JSON stores every `D - A` seed value under `paired_deltas_ms` (30 values at 0 ms and 20 at 25 ms), every wave under `per_wave_metrics`, and deterministic seeded bootstrap/IQR records. The historical run admitted **150/400**; the independent matched run admitted **60/160** and rejected **100/160 (62.5%)**. The median measured time for the reset and follow-up probe in Arm D after `SIGKILL` was **269.351 ms** through `reset --unverified`, and after persistent status outage was **116.678 ms** through `reset --model llama3.2:1b`.

The v1.1 staging run adds nine ablation tests and passes **137/137** stdlib `unittest` cases. The cleanroom validation below uses a scratch copy with `PYTHONDONTWRITEBYTECODE=1`.

## AI-Use & Provenance Disclosure

Aaron Stark defined the research questions, system invariants, and revision requirements, directed the experimental scope, and assumes authorship responsibility. AI coding, verification, and writing assistants were used during standalone software engineering, test scaffolding, primary-source commit extraction, controlled benchmark/ablation script execution, and copy-editing under founder direction. Final publication remains subject to Aaron Stark's personal verification and release approval.

The MIT `LICENSE` in this repository covers `alcub3-local-guard` original code, schemas, fixtures, tests, benchmark code, and documentation only. It is strictly separate from, and grants no rights in, private commercial runtime modules or unrelated repositories.

---

## Repository Layout

```text
.
├── LICENSE
├── CITATION.cff
├── README.md
├── .github/workflows/agent-engineering-release-gate.yml
├── products/
│   ├── agent_engineering/
│   │   ├── local_runner.py               # Fail-closed machine-wide execution guard
│   │   ├── contracts.py                  # Contract validators & fail-closed gates
│   │   ├── adapters.py                   # Provider adapter preflight & comparison
│   │   ├── schema_inventory.py           # 13-schema drift enforcement
│   │   ├── live_boundary_smoke.py        # Live external-action fail-closed smoke test
│   │   ├── schemas/                      # 13 JSON Schema 2020-12 definitions
│   │   ├── fixtures/                     # Synthetic public-safe fixtures & source docs
│   │   └── github_epics/                 # 8 local definition-ready epic specs
│   └── physical_ai_research_evaluation_harness/
│       └── harness.py                    # 4-lane deterministic offline harness
├── tests/                                # 135 pure-stdlib unittest tests (10 modules)
└── benchmarks/
    ├── fault_injection_eval.py           # Controlled fault-injection suite (Exps A-G)
    ├── ablation_eval.py                  # Seed-paired matched A/B/C/D evaluation
    ├── ablation_results_2026-12-12.json  # Machine-readable matched results
    ├── ablation_results_2026-12-12.csv   # Tabular matched results
    ├── results_2026-12-02.json           # Telemetry for the guard before hardening (frozen)
    └── results_2026-12-03.json           # Telemetry for the current guard
```

## License

MIT License — see [LICENSE](LICENSE).
