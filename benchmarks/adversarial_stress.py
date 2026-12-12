#!/usr/bin/env python3
"""Adversarial stress suite for ``LocalExecutionGuard`` and ``call_local_ollama``.

Pure-stdlib (Python 3.9+) companion to ``benchmarks/fault_injection_eval.py``.
Where that suite confirms the designed behaviour, this one tries to break it:

* Experiment 1  - SIGKILL chaos under >=20-process contention on ONE guard state
  file, with an independent O_APPEND evidence log and an O_EXCL occupancy token
  so mutual exclusion is judged without trusting the guard's own bookkeeping.
* Experiment 1b - small-pool transaction hammer to land SIGKILLs between the
  temp-file write and ``os.replace()``.
* Experiment 2  - poison semantics / self-DoS after ONE transient ``/api/ps``
  failure (timeout, HTTP 500, dropped connection).
* Experiment 3  - edge cases found by reading the code (PID reuse, forged and
  malformed state files, symlinks, deletion mid-run, wall-clock jumps, fork,
  re-entrancy, long paths, queue-slot leaks, signals, manual deletion and the
  locked ``reset`` command, forged lease claims ...).

The module under test is never patched or modified.  The only "fault knobs" are
real signals sent to processes this script spawned itself, files this script
created inside its own fresh scratch directory, an in-process loopback mock
server, and (for clock-jump cases) a shifted ``time.time`` inside a dedicated
helper process.

Usage:
    python benchmarks/adversarial_stress.py [--quick] [--output PATH]

The default output lives under the gitignored ``.bench_tmp/`` directory.  The
frozen ``benchmarks/results_2026-12-02.json`` is never written.
"""

from __future__ import annotations

import argparse
import bisect
import collections
import fcntl
import json
import math
import os
import platform
import queue as queue_mod
import random
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parents[1]
SELF = Path(__file__).resolve()
TASK_PATH = ROOT / "products/agent_engineering/fixtures/local-runner/synthetic-local-review.task.json"
DEFAULT_OUTPUT = ROOT / ".bench_tmp" / "adversarial_stress_results.json"
FROZEN_RESULTS = ROOT / "benchmarks" / "results_2026-12-02.json"
SCRATCH_PREFIX = "adversarial_stress-"
STATE_KEYS = {"schema_version", "next_sequence", "active", "queue", "poisoned"}


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------
def mono_ns() -> int:
    """Monotonic nanoseconds on a clock shared by ALL processes.

    ``time.monotonic_ns()`` is not usable for cross-process evidence on every
    interpreter: CPython 3.9 on macOS reports it relative to a per-process
    epoch.  ``CLOCK_MONOTONIC`` is system-wide on macOS and Linux.
    """
    try:
        return time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    except (AttributeError, OSError):
        return time.monotonic_ns()


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def summarize(values: list[float], digits: int = 3) -> dict[str, Any]:
    if not values:
        return {"n": 0}
    ordered = sorted(values)
    n = len(ordered)

    def nearest_rank(p: float) -> float:
        return ordered[max(0, min(n - 1, math.ceil(p * n) - 1))]

    return {
        "n": n,
        "min": round(ordered[0], digits),
        "median": round(statistics.median(ordered), digits),
        "mean": round(statistics.mean(ordered), digits),
        "p95": round(nearest_rank(0.95), digits),
        "p99": round(nearest_rank(0.99), digits),
        "max": round(ordered[-1], digits),
    }


def read_state(path: Path) -> Any:
    """Unlocked read of a guard state file: dict, None (missing) or 'CORRUPT'."""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"UNREADABLE:{type(exc).__name__}"
    try:
        return json.loads(raw)
    except ValueError:
        return "CORRUPT"


def lock_path_for(state: Path) -> Path:
    return state.with_suffix(f"{state.suffix}.lock")


def list_temp_files(state: Path) -> list[Path]:
    prefix = f".{state.name}."
    try:
        names = os.listdir(state.parent)
    except FileNotFoundError:
        return []
    return [state.parent / n for n in names if n.startswith(prefix) and n.endswith(".tmp")]


def describe_temp_files(paths: list[Path]) -> dict[str, Any]:
    empty = complete = partial = 0
    for path in paths:
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if not raw:
            empty += 1
            continue
        try:
            doc = json.loads(raw)
            complete += 1 if isinstance(doc, dict) and set(doc) == STATE_KEYS else 0
            partial += 0 if isinstance(doc, dict) and set(doc) == STATE_KEYS else 1
        except ValueError:
            partial += 1
    return {
        "count": len(paths),
        "empty_zero_bytes": empty,
        "complete_valid_state_json": complete,
        "partial_or_unparseable": partial,
    }


def make_ticket(pid: int, lease_path: str, expires_at: float, sequence: int = 1) -> dict[str, Any]:
    return {
        "id": uuid.uuid4().hex,
        "sequence": sequence,
        "pid": pid,
        "created_at": "2026-12-02T00:00:00Z",
        "expires_at": expires_at,
        "lease_path": str(lease_path),
    }


def guard_schema_version() -> str:
    """Schema the guard under test writes (v2 before the monotonic-deadline change)."""
    return getattr(_import_runner(), "QUEUE_SCHEMA_VERSION", "local-execution-queue-v2")


def guard_now() -> float:
    """'Now' on whichever clock the guard under test stamps ticket deadlines with."""
    clock = getattr(_import_runner(), "guard_clock", None)
    return clock() if clock is not None else time.time()


def make_state(active: Any = None, queue: Any = None, poisoned: Any = None, next_sequence: Any = 2) -> dict[str, Any]:
    return {
        "schema_version": guard_schema_version(),
        "next_sequence": next_sequence,
        "active": active,
        "queue": [] if queue is None else queue,
        "poisoned": poisoned,
    }


def filesystem_of(path: Path) -> str:
    try:
        out = subprocess.check_output(["mount"], text=True, stderr=subprocess.DEVNULL)
    except Exception:
        return "unknown"
    best = ("", "unknown")
    target = str(path)
    for line in out.splitlines():
        match = re.match(r"^(\S+) on (.+?) (?:type (\S+) )?\((.*)\)$", line)
        if not match:
            continue
        mount_point = match.group(2)
        fs = match.group(3) or match.group(4).split(",")[0].strip()
        if (target == mount_point or target.startswith(mount_point.rstrip("/") + "/")) and len(mount_point) > len(best[0]):
            best = (mount_point, fs)
    return best[1]


# ---------------------------------------------------------------------------
# Child-process registry: this script only ever signals processes it spawned.
# ---------------------------------------------------------------------------
_SPAWNED: list[subprocess.Popen] = []
_SPAWN_LOCK = threading.Lock()


def spawn_role(
    role: str,
    params: dict[str, Any],
    *,
    env: dict[str, str],
    stdout: Any = subprocess.DEVNULL,
    stderr: Any = subprocess.DEVNULL,
) -> subprocess.Popen:
    proc = subprocess.Popen(
        [sys.executable, str(SELF), "--role", role, "--params", json.dumps(params)],
        cwd=str(ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=stdout,
        stderr=stderr,
    )
    with _SPAWN_LOCK:
        _SPAWNED.append(proc)
    return proc


def kill_own(proc: subprocess.Popen) -> None:
    """SIGKILL one of our own, not-yet-reaped children (Popen guards against PID reuse)."""
    if proc.poll() is None:
        proc.kill()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        pass


def reap_all_children() -> int:
    with _SPAWN_LOCK:
        procs = list(_SPAWNED)
    still_running = 0
    for proc in procs:
        if proc.poll() is None:
            still_running += 1
            proc.kill()
    for proc in procs:
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            pass
    return still_running


class Helper:
    """A spawned helper whose stdout is a stream of ``TAG {json}`` lines."""

    def __init__(self, role: str, params: dict[str, Any], env: dict[str, str]) -> None:
        self.proc = spawn_role(role, params, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.pid = self.proc.pid
        self._lines: queue_mod.Queue = queue_mod.Queue()
        self.stdout_lines: list[str] = []
        self._stderr: list[str] = []
        self._threads = [
            threading.Thread(target=self._pump_out, daemon=True),
            threading.Thread(target=self._pump_err, daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def _pump_out(self) -> None:
        try:
            for raw in self.proc.stdout:  # type: ignore[union-attr]
                line = raw.decode("utf-8", "replace").rstrip("\n")
                self.stdout_lines.append(line)
                self._lines.put(line)
        except (ValueError, OSError):
            pass
        self._lines.put(None)

    def _pump_err(self) -> None:
        try:
            for raw in self.proc.stderr:  # type: ignore[union-attr]
                self._stderr.append(raw.decode("utf-8", "replace"))
        except (ValueError, OSError):
            pass

    def expect(self, timeout: float) -> tuple[str, dict[str, Any]] | None:
        try:
            line = self._lines.get(timeout=timeout)
        except queue_mod.Empty:
            return None
        if line is None:
            return None
        tag, _, rest = line.partition(" ")
        try:
            obj = json.loads(rest) if rest else {}
        except ValueError:
            obj = {"raw": rest}
        return tag, obj

    def alive(self) -> bool:
        return self.proc.poll() is None

    def kill(self) -> None:
        kill_own(self.proc)

    def signal(self, signum: int) -> None:
        self.proc.send_signal(signum)  # Popen.send_signal is a no-op once the child is reaped

    def wait(self, timeout: float) -> int | None:
        try:
            return self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return None

    def stderr_tail(self, limit: int = 400) -> str:
        return "".join(self._stderr)[-limit:]

    def close(self) -> None:
        self.kill()
        for thread in self._threads:
            thread.join(timeout=1.0)
        for stream in (self.proc.stdout, self.proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except (ValueError, OSError):
                pass


# ---------------------------------------------------------------------------
# Scripted loopback mock of the Ollama endpoints (POST /api/generate, GET /api/ps)
# ---------------------------------------------------------------------------
class ScriptedOllama:
    """Loopback mock with a per-request script for ``/api/ps``.

    ``ps_plan`` entries are consumed one per GET: ``"ok"``, ``"http_500"``,
    ``"drop"`` or ``("hang", seconds)``.  When the plan is empty the endpoint is
    healthy.  ``unload_latency`` keeps the model listed for that many seconds
    after the last POST finished; ``drip`` trickles the POST body.
    """

    def __init__(self, model: str) -> None:
        self.model = model
        self.lock = threading.Lock()
        self.ps_plan: collections.deque = collections.deque()
        self.post_requests = 0
        self.ps_requests = 0
        self.unload_latency = 0.0
        self.drip: tuple[float, float] | None = None
        self.last_post_done: float | None = None
        self.ps_gap_ms: list[float] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(length)
                with outer.lock:
                    outer.post_requests += 1
                    drip = outer.drip
                payload = json.dumps({"response": "Synthetic review: no unsupported claims."}).encode("utf-8")
                try:
                    if drip is None:
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(payload)
                    else:
                        total, interval = drip
                        pad = max(1, int(total / interval))
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(payload) + pad))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        for _ in range(pad):
                            self.wfile.write(b" ")
                            self.wfile.flush()
                            time.sleep(interval)
                        self.wfile.write(payload)
                    self.wfile.flush()
                except OSError:
                    pass
                finally:
                    with outer.lock:
                        outer.last_post_done = time.monotonic()

            def do_GET(self) -> None:  # noqa: N802
                now = time.monotonic()
                with outer.lock:
                    outer.ps_requests += 1
                    action = outer.ps_plan.popleft() if outer.ps_plan else "ok"
                    last_done = outer.last_post_done
                    latency = outer.unload_latency
                    if last_done is not None:
                        outer.ps_gap_ms.append((now - last_done) * 1000.0)
                try:
                    if action == "http_500":
                        body = b'{"error":"simulated transient internal error"}'
                        self.send_response(500)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    if action == "drop":
                        try:
                            self.connection.shutdown(socket.SHUT_RDWR)
                        except OSError:
                            pass
                        self.close_connection = True
                        return
                    if isinstance(action, tuple) and action[0] == "hang":
                        time.sleep(action[1])
                    still_loaded = latency > 0 and last_done is not None and now < last_done + latency
                    models = [{"name": outer.model}] if still_loaded else []
                    body = json.dumps({"models": models}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def endpoint(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}/api/generate"

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5.0)
        self.server.server_close()


# ===========================================================================
# CHILD ROLES (run in subprocesses spawned by the coordinator)
# ===========================================================================
def _import_runner() -> Any:
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    import products.agent_engineering.local_runner as local_runner

    return local_runner


def _policy(lr: Any, params: dict[str, Any]) -> Any:
    return lr.LocalGuardPolicy(
        queue_timeout_seconds=float(params.get("queue_timeout", 0.5)),
        max_request_timeout_seconds=float(params.get("req_timeout", 1.0)),
        cleanup_timeout_seconds=float(params.get("cleanup_timeout", 1.0)),
    )


def _emit(tag: str, obj: dict[str, Any]) -> None:
    sys.stdout.write(f"{tag} {json.dumps(obj)}\n")
    sys.stdout.flush()


def _detach_stdio() -> None:
    fd = os.open(os.devnull, os.O_RDWR)
    for target in (0, 1, 2):
        os.dup2(fd, target)


def _noop() -> None:
    return None


def role_chaos_worker(p: dict[str, Any]) -> int:
    """Contend for the slot forever, leaving independent evidence of every hold."""
    lr = _import_runner()
    guard = lr.LocalExecutionGuard(policy=_policy(lr, p), state_path=Path(p["state"]))
    pid = os.getpid()
    parent = int(p["parent"])
    rng = random.Random(int(p["seed"]) ^ pid)
    holds = list(p["holds"])
    spin = bool(p.get("spin"))
    poison_sleep = float(p.get("poison_sleep", 0.002))
    token = p["token"]
    stop = p["stop"]
    fd = os.open(p["evidence"], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)

    def log(kind: str, extra: str = "") -> None:
        line = f"{kind} {pid} {mono_ns()}"
        if extra:
            line += " " + extra
        os.write(fd, (line + "\n").encode("utf-8"))

    lr.LocalExecutionGuard._ensure_process_lease()
    log("H")
    counts: collections.Counter = collections.Counter()
    last_flush = time.monotonic()
    last_class: str | None = None
    iteration = 0
    while True:
        iteration += 1
        if iteration % 8 == 0 and (os.path.exists(stop) or os.getppid() != parent):
            break
        now = time.monotonic()
        if now - last_flush >= 0.5 and counts:
            log("C", json.dumps(counts, sort_keys=True, separators=(",", ":")))
            counts.clear()
            last_flush = now
        try:
            with guard.slot():
                log("B")
                created = False
                try:
                    os.close(os.open(token, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
                    created = True
                except FileExistsError:
                    log("V", "occupancy-token-already-present")
                hold = rng.choice(holds)
                if hold > 0:
                    time.sleep(hold)
                if created:
                    try:
                        os.unlink(token)
                    except FileNotFoundError:
                        log("T", "occupancy-token-vanished-while-held")
                log("E")
            log("R")
            counts["admitted"] += 1
            last_class = None
        except lr.LocalRunnerError as exc:
            failure_class = exc.failure_class
            counts[failure_class] += 1
            if failure_class != last_class:
                log("X", failure_class)
                last_class = failure_class
            if failure_class == "queue_poisoned":
                if poison_sleep > 0:
                    time.sleep(poison_sleep)
            elif not spin:
                time.sleep(rng.uniform(0.0, 0.004))
        except Exception as exc:  # surfaced in the evidence log, never swallowed silently
            counts["unexpected"] += 1
            log("U", f"{type(exc).__name__}:{str(exc)[:160]}".replace("\n", " "))
            last_class = None
            time.sleep(0.005)
    if counts:
        log("C", json.dumps(counts, sort_keys=True, separators=(",", ":")))
    log("Q")
    os.close(fd)
    return 0


def role_txn_hammer(p: dict[str, Any]) -> int:
    """Tight loop of full flock+load+prune+write transactions (no slot is taken)."""
    lr = _import_runner()
    guard = lr.LocalExecutionGuard(policy=_policy(lr, p), state_path=Path(p["state"]))
    parent = int(p["parent"])
    stop = p["stop"]
    guard.queue_depth  # noqa: B018 - warm up (creates lock/state) before announcing readiness
    if p.get("ready_dir"):
        (Path(p["ready_dir"]) / f"ready-{os.getpid()}").write_text("1", encoding="utf-8")
    _emit("READY", {"pid": os.getpid()})
    iteration = 0
    while True:
        iteration += 1
        if iteration % 32 == 0 and (os.path.exists(stop) or os.getppid() != parent):
            break
        try:
            guard.queue_depth  # noqa: B018 - property performs a full state transaction
        except lr.LocalRunnerError:
            time.sleep(0.001)
    return 0


def role_txn_holder(p: dict[str, Any]) -> int:
    """Sit INSIDE one state transaction (flock held) to emulate a stalled writer."""
    lr = _import_runner()
    guard = lr.LocalExecutionGuard(policy=_policy(lr, p), state_path=Path(p["state"]))
    deadline_hold = float(p["hold"])
    stop = p.get("stop_file")
    with guard._state_transaction():
        _emit("INTXN", {"pid": os.getpid()})
        deadline = time.monotonic() + deadline_hold
        while time.monotonic() < deadline and not (stop and os.path.exists(stop)):
            time.sleep(0.01)
    _emit("OUTTXN", {})
    return 0


def role_holder(p: dict[str, Any]) -> int:
    """Acquire the slot once, optionally fork in interesting ways, hold, release."""
    shift = float(p.get("time_shift", 0.0))
    if shift:
        real_time = time.time
        time.time = lambda: real_time() + shift  # clock-jump emulation in THIS helper process only
    lr = _import_runner()
    guard = lr.LocalExecutionGuard(policy=_policy(lr, p), state_path=Path(p["state"]))
    fork_mode = p.get("fork_mode", "none")
    stop_file = p.get("stop_file")
    linger = float(p.get("linger_seconds", 5.0))
    locked = False
    started = time.monotonic()

    if fork_mode == "pre_fork_exit":
        lr.LocalExecutionGuard._ensure_process_lease()
        sys.stdout.flush()
        child = os.fork()
        if child == 0:
            _detach_stdio()
            sys.exit(0)  # ordinary interpreter exit in the child: runs the inherited atexit handlers
        os.waitpid(child, 0)

    try:
        with guard.slot() as waited:
            locked = True
            if fork_mode in ("in_slot_unwind", "in_slot_os_exit", "linger"):
                sys.stdout.flush()
                child = os.fork()
                if child == 0:
                    _detach_stdio()
                    if fork_mode == "in_slot_os_exit":
                        os._exit(0)
                    if fork_mode == "linger":
                        deadline = time.monotonic() + linger
                        while time.monotonic() < deadline and not (stop_file and os.path.exists(stop_file)):
                            time.sleep(0.05)
                        os._exit(0)
                    sys.exit(0)  # unwinds through the ``with guard.slot()`` block inside the child
                if fork_mode != "linger":
                    os.waitpid(child, 0)
            elif fork_mode == "mp_fork":
                import multiprocessing

                worker = multiprocessing.get_context("fork").Process(target=_noop)
                worker.start()
                worker.join()
            elif fork_mode == "popen_exec":
                script = (
                    "import os,sys,time\n"
                    "d=time.monotonic()+float(sys.argv[2])\n"
                    "while time.monotonic()<d and not os.path.exists(sys.argv[1]): time.sleep(0.05)\n"
                )
                subprocess.Popen(
                    [sys.executable, "-c", script, str(stop_file), str(linger)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            _emit(
                "LOCKED",
                {
                    "pid": os.getpid(),
                    "lease": str(lr.LocalExecutionGuard._process_lease_path),
                    "waited_s": round(waited, 4),
                    "acquire_elapsed_s": round(time.monotonic() - started, 4),
                    "mono_ns": mono_ns(),
                },
            )
            deadline = time.monotonic() + float(p.get("hold", 0.0))
            while time.monotonic() < deadline and not (stop_file and os.path.exists(stop_file)):
                time.sleep(0.01)
        _emit("RELEASED", {"mono_ns": mono_ns()})
        return 0
    except lr.LocalRunnerError as exc:
        _emit(
            "RELEASE_ERROR" if locked else "FAILED",
            {
                "failure_class": exc.failure_class,
                "message": str(exc)[:200],
                "elapsed_s": round(time.monotonic() - started, 4),
            },
        )
        return 3
    except KeyboardInterrupt:
        _emit("INTERRUPTED", {"locked": locked})
        return 130
    except Exception as exc:
        _emit(
            "RELEASE_ERROR" if locked else "FAILED",
            {
                "failure_class": f"raw:{type(exc).__name__}",
                "message": str(exc)[:200],
                "elapsed_s": round(time.monotonic() - started, 4),
            },
        )
        return 4


ROLES: dict[str, Callable[[dict[str, Any]], int]] = {
    "chaos_worker": role_chaos_worker,
    "txn_hammer": role_txn_hammer,
    "txn_holder": role_txn_holder,
    "holder": role_holder,
}


# ===========================================================================
# COORDINATOR
# ===========================================================================
class Context:
    def __init__(self, scratch: Path, quick: bool, seed: int) -> None:
        self.scratch = scratch
        self.quick = quick
        self.seed = seed
        self.lease_dir = scratch / "leases"
        self.lease_dir.mkdir(parents=True, exist_ok=True)
        self.env = self.child_env(self.lease_dir)
        self.lr: Any = None

    def child_env(self, lease_dir: Path) -> dict[str, str]:
        env = os.environ.copy()
        env["ALCUB3_LOCAL_GUARD_DIR"] = str(lease_dir)
        env["TMPDIR"] = str(self.scratch / "tmp")
        env["PYTHONPYCACHEPREFIX"] = str(self.scratch / "pycache")
        env["PYTHONUNBUFFERED"] = "1"
        return env

    def probe(
        self,
        state: Path,
        *,
        queue_timeout: float = 0.3,
        req_timeout: float = 1.0,
        cleanup_timeout: float = 1.0,
        hold: float = 0.0,
    ) -> dict[str, Any]:
        """One in-process ``guard.slot()`` attempt from the coordinator."""
        lr = self.lr
        started = time.monotonic()
        try:
            policy = lr.LocalGuardPolicy(
                queue_timeout_seconds=queue_timeout,
                max_request_timeout_seconds=req_timeout,
                cleanup_timeout_seconds=cleanup_timeout,
            )
            guard = lr.LocalExecutionGuard(policy=policy, state_path=state)
            with guard.slot():
                if hold:
                    time.sleep(hold)
            result: dict[str, Any] = {"outcome": "admitted"}
        except lr.LocalRunnerError as exc:
            result = {"outcome": "refused", "failure_class": exc.failure_class, "message": str(exc)[:200]}
        except Exception as exc:
            result = {
                "outcome": "raw_exception",
                "exception_type": type(exc).__name__,
                "message": str(exc)[:200],
            }
        result["elapsed_ms"] = round((time.monotonic() - started) * 1000.0, 3)
        return result

    def holder(self, state: Path, *, env: dict[str, str] | None = None, **params: Any) -> Helper:
        params["state"] = str(state)
        return Helper("holder", params, env or self.env)


# ---------------------------------------------------------------------------
# Experiment 1: SIGKILL chaos under >=20-process contention
# ---------------------------------------------------------------------------
class _Worker:
    __slots__ = ("proc", "pid", "spawned_at", "ready", "killed", "accounted")

    def __init__(self, proc: subprocess.Popen) -> None:
        self.proc = proc
        self.pid = proc.pid
        self.spawned_at = time.monotonic()
        self.ready = False
        self.killed = False
        self.accounted = False


class ChaosExperiment:
    QUEUE_TIMEOUT = 0.25
    HOLDS = [0.0, 0.002, 0.010, 0.030, 0.060]

    def __init__(
        self,
        ctx: Context,
        *,
        pool: int,
        min_live: int,
        duration: float,
        observe: float,
        mean_kill_interval: float,
    ) -> None:
        self.ctx = ctx
        self.pool = pool
        self.min_live = min_live
        self.duration = duration
        self.observe = observe
        self.mean_kill_interval = mean_kill_interval
        self.dir = ctx.scratch / "exp1_chaos"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.state = self.dir / "guard.queue.json"
        self.lock_path = lock_path_for(self.state)
        self.evidence = self.dir / "evidence.log"
        self.token = self.dir / "critical-section.token"
        self.stop_file = self.dir / "STOP"
        self.stderr_path = self.dir / "worker-stderr.log"
        self.mu = threading.Lock()
        self.workers: list[_Worker] = []
        self.by_pid: dict[int, _Worker] = {}
        self.spawn_seq = 0
        self.kills: list[dict[str, Any]] = []
        self.kill_skips: collections.Counter = collections.Counter()
        self.resets: list[dict[str, Any]] = []
        self.unexpected_exits: list[dict[str, Any]] = []
        self.stalls: list[dict[str, Any]] = []
        self.aborted: str | None = None
        self.chaos_stop = threading.Event()
        self.monitor_stop = threading.Event()
        self.last_b_seen: float | None = None
        self._in_stall = False
        self._tail_buf = b""
        self.mon = {
            "unlocked_reads": 0,
            "parse_failures": 0,
            "bad_shape": 0,
            "missing_reads": 0,
            "max_queue_len": 0,
            "lock_missing": 0,
            "samples": [],
        }
        self.lock_inodes: set[int] = set()
        self.state_inodes: set[int] = set()
        self.live_samples: list[int] = []

    # -- process management -------------------------------------------------
    def _spawn_worker(self) -> None:
        idx = self.spawn_seq
        self.spawn_seq += 1
        params = {
            "state": str(self.state),
            "evidence": str(self.evidence),
            "token": str(self.token),
            "stop": str(self.stop_file),
            "parent": os.getpid(),
            "seed": self.ctx.seed + idx,
            "queue_timeout": self.QUEUE_TIMEOUT,
            "holds": self.HOLDS,
            "spin": idx % 3 == 0,
        }
        proc = spawn_role("chaos_worker", params, env=self.ctx.env, stderr=self.stderr_handle)
        worker = _Worker(proc)
        with self.mu:
            self.workers.append(worker)
            self.by_pid[worker.pid] = worker

    def _reap_and_respawn(self, respawn: bool) -> None:
        dead: list[_Worker] = []
        with self.mu:
            for worker in self.workers:
                if worker.proc.poll() is not None:
                    dead.append(worker)
            if dead:
                self.workers = [w for w in self.workers if w.proc.returncode is None]
        for worker in dead:
            if not worker.killed:
                self.unexpected_exits.append({"pid": worker.pid, "returncode": worker.proc.returncode})
        if respawn:
            while len(self.workers) < self.pool:
                self._spawn_worker()

    def _ready_live(self) -> list[_Worker]:
        return [w for w in self.workers if w.ready and not w.killed and w.proc.returncode is None]

    # -- evidence tail ------------------------------------------------------
    def _tail(self) -> None:
        chunk = self._tail_fh.read()
        if not chunk:
            return
        data = self._tail_buf + chunk
        lines = data.split(b"\n")
        self._tail_buf = lines.pop()
        now = time.monotonic()
        for raw in lines:
            if raw.startswith(b"B "):
                self.last_b_seen = now
            elif raw.startswith(b"H "):
                parts = raw.split(b" ")
                try:
                    pid = int(parts[1])
                except (IndexError, ValueError):
                    continue
                with self.mu:
                    worker = self.by_pid.get(pid)
                    if worker is not None:
                        worker.ready = True

    # -- operator reset (documented recovery: delete the state file) ---------
    def _operator_reset(self) -> None:
        with self.lock_path.open("a+", encoding="utf-8") as lock_handle:
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
            try:
                state = read_state(self.state)
                if not isinstance(state, dict) or state.get("poisoned") is None:
                    return
                token_present = self.token.exists()
                if token_present:
                    self.token.unlink()
                self.state.unlink()
                mark = mono_ns()
                os.write(self.evidence_fd, f"G 0 {mark} {len(self.resets) + 1}\n".encode("utf-8"))
                self.resets.append(
                    {
                        "t_mark": mark,
                        "poisoned": state["poisoned"],
                        "active_at_reset": state.get("active"),
                        "queue_len_at_reset": len(state.get("queue") or []),
                        "token_present": token_present,
                    }
                )
            finally:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)

    # -- chaos --------------------------------------------------------------
    def _kill(self, strategy: str, rng: random.Random) -> bool:
        target_pid = None
        if strategy in ("holder", "final_no_reset"):
            state = read_state(self.state)
            if isinstance(state, dict) and isinstance(state.get("active"), dict):
                target_pid = state["active"].get("pid")
            if target_pid is None:
                self.kill_skips["no_active_owner_visible"] += 1
                return False
            jitter = rng.choice([0.0, 0.0, 0.001, 0.003, 0.010]) if strategy == "holder" else 0.0
            if jitter:
                time.sleep(jitter)
        with self.mu:
            candidates = self._ready_live()
            count = rng.randint(2, 5) if strategy == "burst" else 1
            if len(candidates) - count < self.min_live:
                self.kill_skips["would_drop_below_min_live"] += 1
                return False
            if target_pid is not None:
                victims = [w for w in candidates if w.pid == target_pid]
                if not victims:
                    self.kill_skips["holder_not_a_ready_worker"] += 1
                    return False
            else:
                victims = rng.sample(candidates, count)
            for worker in victims:
                worker.killed = True
            live_before = len(candidates)
            self.live_samples.append(live_before)
        records = []
        for worker in victims:
            t0 = mono_ns()
            worker.proc.kill()  # SIGKILL to our own un-reaped child
            t1 = mono_ns()
            records.append(
                {"pid": worker.pid, "t_kill0": t0, "t_kill1": t1, "strategy": strategy, "live_before": live_before}
            )
        for worker, record in zip(victims, records):
            try:
                worker.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                record["reap_timeout"] = True
            record["t_reaped"] = mono_ns()
        with self.mu:
            self.kills.extend(records)
        return True

    def _chaos_loop(self) -> None:
        rng = random.Random(self.ctx.seed ^ 0xC4A05)
        while not self.chaos_stop.is_set():
            time.sleep(min(0.25, rng.expovariate(1.0 / self.mean_kill_interval)))
            if self.chaos_stop.is_set():
                break
            strategy = rng.choices(["random", "burst", "holder"], weights=[45, 25, 30])[0]
            self._kill(strategy, rng)

    # -- unlocked reader: atomicity, shape, inode stability ------------------
    def _monitor_loop(self) -> None:
        mon = self.mon
        while not self.monitor_stop.is_set():
            try:
                fd = os.open(self.state, os.O_RDONLY)
            except FileNotFoundError:
                mon["missing_reads"] += 1
            else:
                try:
                    self.state_inodes.add(os.fstat(fd).st_ino)
                    raw = b""
                    while True:
                        chunk = os.read(fd, 65536)
                        if not chunk:
                            break
                        raw += chunk
                finally:
                    os.close(fd)
                mon["unlocked_reads"] += 1
                try:
                    doc = json.loads(raw)
                except ValueError:
                    mon["parse_failures"] += 1
                    if len(mon["samples"]) < 3:
                        mon["samples"].append(raw[:200].decode("utf-8", "replace"))
                else:
                    if not isinstance(doc, dict) or set(doc) != STATE_KEYS or not isinstance(doc["queue"], list):
                        mon["bad_shape"] += 1
                    else:
                        mon["max_queue_len"] = max(mon["max_queue_len"], len(doc["queue"]))
            try:
                self.lock_inodes.add(os.stat(self.lock_path).st_ino)
            except FileNotFoundError:
                mon["lock_missing"] += 1
            time.sleep(0.001)

    def _watchdog(self, now: float) -> None:
        if self.last_b_seen is None:
            return
        gap = now - self.last_b_seen
        if gap > 2.0 and not self._in_stall:
            self._in_stall = True
            self.stalls.append(
                {
                    "t_rel_s": round(now - self.t_start, 3),
                    "gap_s_when_flagged": round(gap, 3),
                    "state_snapshot": read_state(self.state),
                    "ready_live_workers": len(self._ready_live()),
                }
            )
        elif gap <= 2.0:
            self._in_stall = False
        if gap > 8.0:
            self.aborted = f"no admission for {gap:.1f}s while workers were live (deadlock/livelock suspected)"

    # -- main ---------------------------------------------------------------
    def run(self) -> dict[str, Any]:
        self.stderr_handle = self.stderr_path.open("ab")
        self.evidence_fd = os.open(self.evidence, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        self._tail_fh = self.evidence.open("rb")
        leases_before = set(os.listdir(self.ctx.lease_dir))
        final_poison_seen_ns: int | None = None
        final_attempts = 0
        phase = "warmup"
        try:
            for _ in range(self.pool):
                self._spawn_worker()
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline:
                self._tail()
                with self.mu:
                    ready = sum(1 for w in self.workers if w.ready)
                if ready >= self.pool:
                    break
                time.sleep(0.01)
            else:
                raise RuntimeError("chaos workers did not become ready in 30s")

            self.t_start = time.monotonic()
            t_start_ns = mono_ns()
            t_chaos_end = self.t_start + self.duration
            self.last_b_seen = self.t_start
            monitor = threading.Thread(target=self._monitor_loop, daemon=True)
            chaos = threading.Thread(target=self._chaos_loop, daemon=True)
            monitor.start()
            chaos.start()
            phase = "chaos"
            final_rng = random.Random(self.ctx.seed ^ 0xF17A1)
            t_observe_end = 0.0
            final_deadline = 0.0
            while self.aborted is None:
                now = time.monotonic()
                self._tail()
                self._reap_and_respawn(respawn=True)
                state = read_state(self.state)
                poisoned = isinstance(state, dict) and state.get("poisoned") is not None
                if phase == "chaos":
                    if poisoned:
                        self._operator_reset()
                    self._watchdog(now)
                    if now >= t_chaos_end:
                        self.chaos_stop.set()
                        chaos.join(timeout=10.0)
                        phase = "final_kill"
                        final_deadline = now + 15.0
                elif phase == "final_kill":
                    # One last active-owner kill with the operator deliberately absent.
                    if poisoned and final_attempts == 0:
                        self._operator_reset()
                    elif poisoned:
                        final_poison_seen_ns = mono_ns()
                        t_observe_end = now + self.observe
                        phase = "observe"
                    elif now > final_deadline:
                        self.aborted = "could not land a final active-owner kill"
                    elif self._kill("final_no_reset", final_rng):
                        final_attempts += 1
                        time.sleep(0.02)
                elif phase == "observe":
                    if now >= t_observe_end:
                        break
                time.sleep(0.004)
            t_end_ns = mono_ns()
            live_at_end = len(self._ready_live())
        finally:
            self.chaos_stop.set()
            self.monitor_stop.set()
            self.stop_file.write_text("stop\n", encoding="utf-8")
            deadline = time.monotonic() + 4.0
            while time.monotonic() < deadline:
                with self.mu:
                    if all(w.proc.poll() is not None for w in self.workers):
                        break
                time.sleep(0.02)
            stragglers = 0
            with self.mu:
                for worker in self.workers:
                    if worker.proc.poll() is None:
                        stragglers += 1
                        worker.killed = True
                        kill_own(worker.proc)
            self._tail_fh.close()
            os.close(self.evidence_fd)
            self.stderr_handle.close()

        final_state_before_probe = read_state(self.state)
        leaked_leases = sorted(set(os.listdir(self.ctx.lease_dir)) - leases_before)
        own_lease = self.ctx.lr.LocalExecutionGuard._process_lease_path
        leaked_leases = [n for n in leaked_leases if own_lease is None or n != own_lease.name]
        final_probe = self.ctx.probe(self.state, queue_timeout=0.2)
        final_state_after_probe = read_state(self.state)
        leases_after_probe = [
            n
            for n in sorted(set(os.listdir(self.ctx.lease_dir)) - leases_before)
            if self.ctx.lr.LocalExecutionGuard._process_lease_path is None
            or n != self.ctx.lr.LocalExecutionGuard._process_lease_path.name
        ]
        temp_files = list_temp_files(self.state)
        stderr_text = self.stderr_path.read_text(encoding="utf-8", errors="replace")

        analysis = analyze_chaos_evidence(
            self.evidence,
            kills=self.kills,
            resets=self.resets,
            final_state=final_state_before_probe,
            final_poison_seen_ns=final_poison_seen_ns,
            t_start_ns=t_start_ns,
            t_end_ns=t_end_ns,
        )
        duration_s = (t_end_ns - t_start_ns) / 1e9
        return {
            "name": "Experiment 1: SIGKILL chaos under contention on one guard state file",
            "config": {
                "worker_pool_target": self.pool,
                "min_live_ready_workers_enforced_before_any_kill": self.min_live,
                "chaos_seconds": self.duration,
                "no_reset_observation_seconds": self.observe,
                "mean_kill_interval_ms": self.mean_kill_interval * 1000.0,
                "worker_queue_timeout_s": self.QUEUE_TIMEOUT,
                "worker_hold_choices_s": self.HOLDS,
                "kill_strategies": "45% uniform-random worker, 25% burst of 2-5 random workers, 30% targeted at state.active.pid (0-10 ms jitter)",
                "policy_max_concurrency": 1,
                "policy_max_queue_depth": 2,
            },
            "aborted": self.aborted,
            "wall_seconds": round(duration_s, 3),
            "processes_spawned": self.spawn_seq,
            "ready_live_workers_at_kill_time": summarize([float(v) for v in self.live_samples], 1),
            "ready_live_workers_at_end": live_at_end,
            "kill_attempts_skipped": dict(self.kill_skips),
            "workers_exited_without_being_killed": self.unexpected_exits[:10],
            "workers_exited_without_being_killed_count": len(self.unexpected_exits),
            "stragglers_killed_at_shutdown": stragglers,
            "worker_stderr_bytes": len(stderr_text),
            "worker_stderr_tail": stderr_text[-800:],
            "analysis": analysis,
            "state_file_integrity": {
                "unlocked_reads_by_monitor": self.mon["unlocked_reads"],
                "unparseable_or_truncated_reads": self.mon["parse_failures"],
                "wrong_shape_reads": self.mon["bad_shape"],
                "state_missing_reads_(expected_only_just_after_operator_reset)": self.mon["missing_reads"],
                "max_queue_length_seen": self.mon["max_queue_len"],
                "unparseable_samples": self.mon["samples"],
                "distinct_state_inodes_seen": len(self.state_inodes),
                "distinct_lock_file_inodes_seen": len(self.lock_inodes),
                "lock_file_missing_observations": self.mon["lock_missing"],
                "lock_inode_divergence": len(self.lock_inodes) > 1 or self.mon["lock_missing"] > 0,
            },
            "leftovers": {
                "temp_files_left_in_state_dir": describe_temp_files(temp_files),
                "temp_files_note": "each leftover is a SIGKILL that landed between the temp-file write and os.replace(); "
                "'complete' ones landed after flush (in fsync or just before replace)",
                "lease_files_of_dead_processes_before_final_probe": len(leaked_leases),
                "lease_files_of_dead_processes_after_final_probe": len(leases_after_probe),
            },
            "final_state": {
                "before_coordinator_probe": _state_brief(final_state_before_probe),
                "coordinator_probe": final_probe,
                "after_coordinator_probe": _state_brief(final_state_after_probe),
            },
            "stall_events_gap_over_2s_while_not_in_no_reset_phase": self.stalls,
        }


def _state_brief(state: Any) -> Any:
    if not isinstance(state, dict):
        return state
    return {
        "active_pid": state["active"]["pid"] if isinstance(state.get("active"), dict) else None,
        "queue_pids": [t.get("pid") for t in state.get("queue", []) if isinstance(t, dict)],
        "poisoned": state.get("poisoned"),
        "next_sequence": state.get("next_sequence"),
    }


def analyze_chaos_evidence(
    evidence: Path,
    *,
    kills: list[dict[str, Any]],
    resets: list[dict[str, Any]],
    final_state: Any,
    final_poison_seen_ns: int | None,
    t_start_ns: int,
    t_end_ns: int,
) -> dict[str, Any]:
    """Judge mutual exclusion and crash behaviour from the independent evidence log."""
    malformed = 0
    h_times: dict[int, list[int]] = collections.defaultdict(list)
    last_kind: dict[tuple[int, int], str] = {}
    open_hold: dict[tuple[int, int], int] = {}
    holds: list[tuple[int, int | None, tuple[int, int]]] = []
    b_times: list[int] = []
    gen_marks: list[int] = []
    poison_x: list[int] = []
    violations_token: list[dict[str, Any]] = []
    token_vanished = 0
    unexpected: list[str] = []
    release_failures: collections.Counter = collections.Counter()
    counters: collections.Counter = collections.Counter()
    counter_records: list[tuple[int, dict[str, int]]] = []
    double_begin = 0
    end_without_begin = 0
    x_by_class: collections.Counter = collections.Counter()
    last_end: dict[tuple[int, int], int] = {}
    release_latency_ms: list[float] = []
    hold_ms: list[float] = []

    with evidence.open("rb") as handle:
        for raw in handle:
            parts = raw.rstrip(b"\n").split(b" ", 3)
            if len(parts) < 3:
                malformed += 1
                continue
            try:
                kind = parts[0].decode("ascii")
                pid = int(parts[1])
                ts = int(parts[2])
            except (ValueError, UnicodeDecodeError):
                malformed += 1
                continue
            extra = parts[3].decode("utf-8", "replace") if len(parts) > 3 else ""
            if kind == "G":
                gen_marks.append(ts)
                continue
            if kind == "H":
                h_times[pid].append(ts)
            ident = (pid, len(h_times[pid]))
            if kind == "B":
                if ident in open_hold:
                    double_begin += 1
                open_hold[ident] = ts
                b_times.append(ts)
            elif kind == "E":
                begin = open_hold.pop(ident, None)
                if begin is None:
                    end_without_begin += 1
                else:
                    holds.append((begin, ts, ident))
                    hold_ms.append((ts - begin) / 1e6)
                    last_end[ident] = ts
            elif kind == "R":
                ended = last_end.pop(ident, None)
                if ended is not None:
                    release_latency_ms.append((ts - ended) / 1e6)
            elif kind == "V":
                violations_token.append({"pid": pid, "ts": ts})
            elif kind == "T":
                token_vanished += 1
            elif kind == "X":
                x_by_class[extra] += 1
                if extra == "queue_poisoned":
                    poison_x.append(ts)
                if last_kind.get(ident) == "E":
                    release_failures[extra] += 1
            elif kind == "U":
                if len(unexpected) < 10:
                    unexpected.append(extra)
                counters["unexpected_exception_records"] += 1
            elif kind == "C":
                try:
                    doc = json.loads(extra)
                except ValueError:
                    malformed += 1
                    doc = {}
                counter_records.append((ts, doc))
                for key, value in doc.items():
                    counters[key] += int(value)
            if kind in ("B", "E", "R", "X", "H", "U", "C", "Q"):
                last_kind[ident] = kind

    unterminated = [(begin, None, ident) for ident, begin in open_hold.items()]
    all_holds = holds + unterminated
    gen_marks.sort()
    b_times.sort()
    poison_x.sort()

    def ident_at(pid: int, ts: int) -> tuple[int, int]:
        return (pid, bisect.bisect_right(h_times.get(pid, []), ts))

    # ---- kill classification ------------------------------------------------
    kill_by_ident: dict[tuple[int, int], dict[str, Any]] = {}
    for kill in kills:
        ident = ident_at(kill["pid"], kill["t_kill0"])
        kill["ident"] = ident
        last = last_kind.get(ident, "?")
        kill["phase"] = (
            "critical_section" if last == "B" else "release" if last == "E" else "outside_or_acquiring"
        )
        kill["caused_poison"] = False
        kill_by_ident[ident] = kill

    # ---- poison attribution ---------------------------------------------------
    poison_events = [{"t_mark": r["t_mark"], "poisoned": r["poisoned"], "token_present": r["token_present"]} for r in resets]
    if isinstance(final_state, dict) and final_state.get("poisoned") is not None:
        poison_events.append({"t_mark": t_end_ns, "poisoned": final_state["poisoned"], "token_present": None, "final": True})
    poison_without_matching_kill: list[dict[str, Any]] = []
    poison_classes: collections.Counter = collections.Counter()
    for event in poison_events:
        record = event["poisoned"] or {}
        poison_classes[str(record.get("failure_class"))] += 1
        culprit_pid = record.get("pid")
        candidates = [k for k in kills if k["pid"] == culprit_pid and k["t_kill0"] < event["t_mark"] and not k["caused_poison"]]
        if not candidates:
            poison_without_matching_kill.append(record)
            continue
        culprit = max(candidates, key=lambda k: k["t_kill0"])
        culprit["caused_poison"] = True
        culprit["t_poison_mark"] = event["t_mark"]
        culprit["token_present_at_reset"] = event["token_present"]

    phase_table: dict[str, dict[str, int]] = {}
    for kill in kills:
        row = phase_table.setdefault(kill["phase"], {"kills": 0, "left_queue_poisoned": 0})
        row["kills"] += 1
        row["left_queue_poisoned"] += 1 if kill["caused_poison"] else 0
    cs_kills_without_poison = [
        {"pid": k["pid"], "strategy": k["strategy"]} for k in kills if k["phase"] == "critical_section" and not k["caused_poison"]
    ]
    strategy_table: dict[str, dict[str, int]] = {}
    for kill in kills:
        row = strategy_table.setdefault(kill["strategy"], {"kills": 0, "critical_section": 0, "release": 0, "outside_or_acquiring": 0})
        row["kills"] += 1
        row[kill["phase"]] += 1

    # ---- mutual exclusion sweep, per poison generation -----------------------
    by_gen: dict[int, list[tuple[int, int | None, tuple[int, int]]]] = collections.defaultdict(list)
    holds_spanning_reset = 0
    for begin, end, ident in all_holds:
        gen = bisect.bisect_right(gen_marks, begin)
        by_gen[gen].append((begin, end, ident))
        if end is not None and bisect.bisect_right(gen_marks, end) != gen:
            holds_spanning_reset += 1
    max_concurrent_overall = 0
    overlap_violations: list[dict[str, Any]] = []
    admissions_after_unreleased_holder = 0
    for gen, gen_holds in by_gen.items():
        # (timestamp, kind, ident, this_hold_never_ended); kind 0 (end) sorts before 1 (begin)
        events: list[tuple[int, int, tuple[int, int], bool]] = []
        for begin, end, ident in gen_holds:
            events.append((begin, 1, ident, end is None))
            if end is not None:
                events.append((end, 0, ident, False))
        events.sort()
        current = 0
        open_unterminated = 0
        for ts, kind, ident, never_ended in events:
            if kind == 1:
                if open_unterminated:
                    admissions_after_unreleased_holder += 1
                current += 1
                if never_ended:  # judged per HOLD: the same worker may have completed earlier holds
                    open_unterminated += 1
                if current > 1 and len(overlap_violations) < 10:
                    overlap_violations.append({"generation": gen, "ts": ts, "pid": ident[0], "concurrent": current})
            else:
                current -= 1
            max_concurrent_overall = max(max_concurrent_overall, current)
    unterminated_not_killed = [
        {"pid": ident[0]} for _b, _e, ident in unterminated if ident not in kill_by_ident
    ]

    # ---- recovery / latency ----------------------------------------------------
    detect_ms: list[float] = []
    reset_after_kill_ms: list[float] = []
    for kill in kills:
        if not kill["caused_poison"]:
            continue
        idx = bisect.bisect_right(poison_x, kill["t_kill0"])
        if idx < len(poison_x):
            detect_ms.append((poison_x[idx] - kill["t_kill0"]) / 1e6)
        if kill.get("t_poison_mark") and kill["t_poison_mark"] != t_end_ns:
            reset_after_kill_ms.append((kill["t_poison_mark"] - kill["t_kill0"]) / 1e6)
    next_admission_after_benign_kill_ms: list[float] = []
    for kill in kills:
        if kill["caused_poison"]:
            continue
        idx = bisect.bisect_right(b_times, kill["t_kill1"])
        if idx >= len(b_times):
            continue
        nxt = b_times[idx]
        if bisect.bisect_right(gen_marks, nxt) != bisect.bisect_right(gen_marks, kill["t_kill1"]):
            continue
        next_admission_after_benign_kill_ms.append((nxt - kill["t_kill1"]) / 1e6)
    first_admission_after_reset_ms: list[float] = []
    for mark in gen_marks:
        idx = bisect.bisect_right(b_times, mark)
        if idx < len(b_times):
            first_admission_after_reset_ms.append((b_times[idx] - mark) / 1e6)

    chaos_b = [t for t in b_times if t_start_ns <= t and (final_poison_seen_ns is None or t <= final_poison_seen_ns)]
    gaps_ms = [(b - a) / 1e6 for a, b in zip(chaos_b, chaos_b[1:])]

    # ---- final no-reset observation -------------------------------------------------
    no_reset: dict[str, Any] = {"performed": final_poison_seen_ns is not None}
    if final_poison_seen_ns is not None:
        final_kills = [k for k in kills if k["caused_poison"] and k.get("t_poison_mark") == t_end_ns]
        t_kill = final_kills[0]["t_kill0"] if final_kills else final_poison_seen_ns
        refusals = 0
        for ts, doc in counter_records:
            if ts >= final_poison_seen_ns:
                refusals += int(doc.get("queue_poisoned", 0))
        no_reset.update(
            {
                "culprit_kill_phase": final_kills[0]["phase"] if final_kills else None,
                "culprit_kill_strategy": final_kills[0]["strategy"] if final_kills else None,
                "window_seconds": round((t_end_ns - final_poison_seen_ns) / 1e9, 3),
                "admissions_after_owner_killed": sum(1 for t in b_times if t > t_kill),
                "admissions_after_poison_visible": sum(1 for t in b_times if t > final_poison_seen_ns),
                "queue_poisoned_refusals_counted_in_window_(lower_bound)": refusals,
                "survivors_recovered_without_operator": sum(1 for t in b_times if t > final_poison_seen_ns) > 0,
            }
        )

    total_kills = len(kills)
    return {
        "evidence_log_lines_malformed": malformed,
        "admissions_begin_records": len(b_times),
        "completed_holds": len(holds),
        "unterminated_holds_(holder_killed_inside_critical_section)": len(unterminated),
        "poison_generations_(operator_resets_performed)": len(gen_marks),
        "kills_total": total_kills,
        "kills_by_strategy": strategy_table,
        "kills_landed_inside_critical_section_(B_logged_E_never_logged)": sum(1 for k in kills if k["phase"] == "critical_section"),
        "kills_landed_in_release_window_(E_logged_R_never_logged)": sum(1 for k in kills if k["phase"] == "release"),
        "kills_landed_outside_or_while_acquiring": sum(1 for k in kills if k["phase"] == "outside_or_acquiring"),
        "critical_section_kills_confirmed_by_leftover_occupancy_token": sum(
            1 for k in kills if k["phase"] == "critical_section" and k.get("token_present_at_reset")
        ),
        "mutual_exclusion": {
            "max_concurrent_holders_from_evidence_log": max_concurrent_overall,
            "overlap_violations": len(overlap_violations) if max_concurrent_overall <= 1 else max(1, len(overlap_violations)),
            "overlap_violation_samples": overlap_violations,
            "admissions_after_an_unreleased_(killed)_holder_in_same_generation": admissions_after_unreleased_holder,
            "occupancy_token_O_EXCL_collisions_(V_records)": len(violations_token),
            "occupancy_token_vanished_while_held_(T_records)": token_vanished,
            "holds_spanning_an_operator_reset": holds_spanning_reset,
            "double_begin_records": double_begin,
            "end_without_begin_records": end_without_begin,
            "unterminated_holds_whose_owner_was_not_killed": unterminated_not_killed,
            "invariant_held": max_concurrent_overall <= 1
            and not violations_token
            and admissions_after_unreleased_holder == 0
            and holds_spanning_reset == 0,
        },
        "poisoning": {
            "poison_events_total": len(poison_events),
            "poison_failure_classes": dict(poison_classes),
            "kill_phase_vs_poison": phase_table,
            "critical_section_kills_that_did_NOT_poison": cs_kills_without_poison,
            "poison_events_naming_a_pid_we_did_not_kill_(false_stale_owner)": poison_without_matching_kill,
            "live_holder_release_failures_by_class": dict(release_failures),
        },
        "recovery": {
            "kill_to_first_survivor_queue_poisoned_ms": summarize(detect_ms),
            "kill_to_operator_reset_ms": summarize(reset_after_kill_ms),
            "operator_reset_to_first_admission_ms": summarize(first_admission_after_reset_ms),
            "benign_kill_to_next_admission_ms": summarize(next_admission_after_benign_kill_ms),
            "inter_admission_gap_ms": summarize(gaps_ms),
            "critical_section_hold_ms_(B_to_E)": summarize(hold_ms),
            "release_latency_ms_(E_logged_to_release_returned)": summarize(release_latency_ms),
            "admission_gaps_over_1000ms": sum(1 for g in gaps_ms if g > 1000.0),
            "final_no_reset_observation": no_reset,
        },
        "worker_outcome_counters": dict(counters),
        "worker_first_seen_failure_classes": dict(x_by_class),
        "unexpected_exception_samples": unexpected,
    }


def run_experiment_1(ctx: Context) -> dict[str, Any]:
    experiment = ChaosExperiment(
        ctx,
        pool=30 if ctx.quick else 36,
        min_live=20,
        duration=8.0 if ctx.quick else 50.0,
        observe=1.5 if ctx.quick else 3.0,
        mean_kill_interval=0.025,
    )
    result = experiment.run()
    result["detector_positive_control"] = detector_positive_control(ctx)
    return result


def detector_positive_control(ctx: Context) -> dict[str, Any]:
    """Feed the analyser synthetic evidence that DOES violate mutual exclusion.

    Guards against a vacuous pass: if the analyser could not see an overlap, a
    clean chaos result would mean nothing.
    """
    directory = ctx.scratch / "exp1_detector_control"
    directory.mkdir(parents=True, exist_ok=True)
    cases = {
        "two_holders_overlap": "H 11 100\nH 12 110\nB 11 1000\nB 12 1500\nE 11 2000\nE 12 2500\nR 11 2100\nR 12 2600\n",
        "admission_after_killed_holder": "H 11 100\nH 12 110\nB 11 1000\nB 12 5000\nE 12 6000\nR 12 6100\n",
        "occupancy_token_collision": "H 11 100\nH 12 110\nB 11 1000\nE 11 2000\nR 11 2100\nB 12 3000\nV 12 3001 x\nE 12 4000\nR 12 4100\n",
        "clean_serial_control": "H 11 100\nH 12 110\nB 11 1000\nE 11 2000\nR 11 2100\nB 12 3000\nE 12 4000\nR 12 4100\n",
        # worker 11 completes a hold, worker 12 holds, then 11 is re-admitted and killed inside: legal
        "clean_rehold_then_killed_control": "H 11 100\nH 12 110\nB 11 1000\nE 11 2000\nR 11 2100\nB 12 3000\nE 12 4000\nR 12 4100\nB 11 5000\n",
    }
    verdicts = {}
    for name, text in cases.items():
        path = directory / f"{name}.log"
        path.write_text(text, encoding="utf-8")
        kills = [{"pid": 11, "t_kill0": 1200, "t_kill1": 1201, "t_reaped": 1300, "strategy": "synthetic", "live_before": 2}]
        analysis = analyze_chaos_evidence(
            path,
            kills=(
                kills
                if name == "admission_after_killed_holder"
                else [dict(kills[0], t_kill0=5200, t_kill1=5201, t_reaped=5300)]
                if name == "clean_rehold_then_killed_control"
                else []
            ),
            resets=[],
            final_state=None,
            final_poison_seen_ns=None,
            t_start_ns=0,
            t_end_ns=10_000,
        )
        verdicts[name] = analysis["mutual_exclusion"]["invariant_held"]
    expected = {
        "two_holders_overlap": False,
        "admission_after_killed_holder": False,
        "occupancy_token_collision": False,
        "clean_serial_control": True,
        "clean_rehold_then_killed_control": True,
    }
    return {"invariant_held_by_case": verdicts, "analyser_flags_all_synthetic_violations": verdicts == expected}


# ---------------------------------------------------------------------------
# Experiment 1b: transaction hammer (kills between temp write and os.replace)
# ---------------------------------------------------------------------------
def run_experiment_1b(ctx: Context) -> dict[str, Any]:
    lr = ctx.lr
    directory = ctx.scratch / "exp1b_hammer"
    directory.mkdir(parents=True, exist_ok=True)
    ready_dir = directory / "ready"
    ready_dir.mkdir()
    state = directory / "hammer.queue.json"
    stop = directory / "STOP"
    duration = 3.0 if ctx.quick else 12.0
    procs = 4
    rng = random.Random(ctx.seed ^ 0xBADC0DE)
    guard = lr.LocalExecutionGuard(policy=lr.LocalGuardPolicy(queue_timeout_seconds=0.25), state_path=state)

    calibration = []
    for _ in range(200):
        t0 = time.perf_counter_ns()
        guard.queue_depth  # noqa: B018
        calibration.append((time.perf_counter_ns() - t0) / 1e6)

    params = {
        "state": str(state),
        "stop": str(stop),
        "parent": os.getpid(),
        "queue_timeout": 0.25,
        "ready_dir": str(ready_dir),
    }
    live: list[subprocess.Popen] = []

    def is_ready(proc: subprocess.Popen) -> bool:
        return (ready_dir / f"ready-{proc.pid}").exists()

    kills = 0
    kill_events = {"random_single": 0, "stop_gated_burst": 0, "stop_gated_gave_up": 0}
    known_leftovers: set[str] = set()
    stop_gated_landed = 0
    unreadable_after_kill = 0
    coordinator_txn_failures: list[str] = []
    coordinator_txn_ms: list[float] = []
    lock_inodes: set[int] = set()
    try:
        t_end = time.monotonic() + duration
        while time.monotonic() < t_end:
            live = [proc for proc in live if proc.poll() is None]
            while len(live) < procs:
                live.append(spawn_role("txn_hammer", params, env=ctx.env))
            ready_deadline = time.monotonic() + 5.0
            while time.monotonic() < ready_deadline and not all(is_ready(proc) for proc in live):
                time.sleep(0.002)
            time.sleep(rng.uniform(0.005, 0.040))
            if rng.random() < 0.5:
                # Unbiased sample: one random hammer at a random moment.
                mode = "random_single"
                victims = [rng.choice(live)]
            else:
                # Aimed shot: freeze every hammer, and only if one of them is frozen with its
                # temp file on disk (i.e. between NamedTemporaryFile() and os.replace()) kill them.
                mode = "stop_gated_burst"
                victims = []
                for _attempt in range(60):
                    for proc in live:
                        proc.send_signal(signal.SIGSTOP)
                    time.sleep(0.002)
                    in_window = {str(p) for p in list_temp_files(state)} - known_leftovers
                    if in_window:
                        victims = list(live)
                        known_leftovers |= in_window
                        stop_gated_landed += 1
                        break
                    for proc in live:
                        proc.send_signal(signal.SIGCONT)
                    time.sleep(rng.uniform(0.0005, 0.003))
                if not victims:
                    kill_events["stop_gated_gave_up"] += 1
                    continue
            for proc in victims:
                proc.kill()  # SIGKILL to our own un-reaped child (also terminates a stopped one)
            for proc in victims:
                proc.wait(timeout=5.0)
            kills += len(victims)
            kill_events[mode] += 1
            known_leftovers |= {str(p) for p in list_temp_files(state)}
            if not isinstance(read_state(state), dict):
                unreadable_after_kill += 1
            try:
                lock_inodes.add(os.stat(lock_path_for(state)).st_ino)
            except FileNotFoundError:
                lock_inodes.add(-1)
            if (kill_events["random_single"] + kill_events["stop_gated_burst"]) % 5 == 0:
                t0 = time.perf_counter_ns()
                try:
                    guard.queue_depth  # noqa: B018
                    coordinator_txn_ms.append((time.perf_counter_ns() - t0) / 1e6)
                except Exception as exc:
                    coordinator_txn_failures.append(f"{type(exc).__name__}:{exc}")
    finally:
        stop.write_text("stop\n", encoding="utf-8")
        for proc in live:
            proc.send_signal(signal.SIGCONT)
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and any(proc.poll() is None for proc in live):
            time.sleep(0.02)
        for proc in live:
            kill_own(proc)

    temp = describe_temp_files(list_temp_files(state))
    final = ctx.probe(state)
    return {
        "name": "Experiment 1b: SIGKILL into tight state transactions (4-process hammer)",
        "seconds": duration,
        "hammer_processes": procs,
        "uncontended_transaction_ms": summarize(calibration),
        "kill_events": kill_events,
        "kills": kills,
        "stop_gated_bursts_that_caught_a_process_holding_its_temp_file": stop_gated_landed,
        "kills_verifiably_between_tempfile_create_and_os_replace_(leftover_temp_files)": temp["count"],
        "of_which_after_flush_ie_complete_json_written_but_not_yet_replaced": temp["complete_valid_state_json"],
        "of_which_before_flush_ie_zero_byte_temp": temp["empty_zero_bytes"],
        "of_which_partial_json": temp["partial_or_unparseable"],
        "state_unreadable_or_unparseable_after_a_kill_event": unreadable_after_kill,
        "coordinator_transactions_after_kills_ms": summarize(coordinator_txn_ms),
        "coordinator_transaction_failures": coordinator_txn_failures,
        "distinct_lock_inodes": len(lock_inodes),
        "slot_usable_after_all_kills": final,
        "note": "no ticket is ever enqueued here, so none of these kills can poison; the point is state-file atomicity "
        "and that a SIGKILLed flock holder never wedges the lock",
    }


# ---------------------------------------------------------------------------
# Experiment 2: poison semantics / self-DoS
# ---------------------------------------------------------------------------
def _static_poison_scan() -> dict[str, Any]:
    source_path = ROOT / "products/agent_engineering/local_runner.py"
    lines = source_path.read_text(encoding="utf-8").splitlines()

    def grep(pattern: str) -> list[int]:
        rx = re.compile(pattern)
        return [i for i, line in enumerate(lines, start=1) if rx.search(line)]

    return {
        "lines_assigning_state_poisoned_to_a_record": grep(r'state\["poisoned"\]\s*=\s*\{'),
        "lines_assigning_state_poisoned_to_None": grep(r'state\["poisoned"\]\s*=\s*None'),
        "lines_initialising_poisoned_None_in_fresh_state": grep(r'"poisoned":\s*None'),
        "lines_defining_unpoison_reset_or_clear": grep(r"def\s+\w*(unpoison|reset|clear|recover)\w*\s*\("),
        "lines_mentioning_ttl_or_retry": grep(r"(?i)\b(ttl|retry|retries|backoff)\b"),
        "lines_calling_verify_model_unloaded": grep(r"verify_model_unloaded\("),
    }


def run_experiment_2(ctx: Context) -> dict[str, Any]:
    lr = ctx.lr
    directory = ctx.scratch / "exp2_poison"
    directory.mkdir(parents=True, exist_ok=True)
    task = lr.load_local_review_task(TASK_PATH)
    n_pre = 5
    n_post = 40 if ctx.quick else 200
    ttl_wait = 1.0 if ctx.quick else 3.0
    modes: dict[str, Any] = {}

    def call(snapshot: dict[str, Any], endpoint: str, guard: Any) -> dict[str, Any]:
        t0 = time.perf_counter_ns()
        try:
            lr.call_local_ollama(snapshot, endpoint, timeout_seconds=5.0, guard=guard)
            out: dict[str, Any] = {"outcome": "succeeded"}
        except lr.LocalRunnerError as exc:
            out = {
                "outcome": "refused",
                "failure_class": exc.failure_class,
                "cleanup_verified": exc.cleanup_verified,
                "message": str(exc)[:220],
            }
        out["elapsed_ms"] = round((time.perf_counter_ns() - t0) / 1e6, 3)
        return out

    for mode in ("timeout", "http_500", "dropped_connection"):
        cleanup_timeout = 1.0 if (ctx.quick and mode == "timeout") else 5.0
        policy = lr.LocalGuardPolicy(cleanup_timeout_seconds=cleanup_timeout)
        snapshot = lr.build_snapshot(task, policy)
        state = directory / f"{mode}.queue.json"
        guard = lr.LocalExecutionGuard(policy=policy, state_path=state)
        server = ScriptedOllama(task["model"])
        try:
            pre = [call(snapshot, server.endpoint, guard) for _ in range(n_pre)]
            ps0, post0 = server.ps_requests, server.post_requests
            server.ps_plan.append(
                {"timeout": ("hang", cleanup_timeout + 1.0), "http_500": "http_500", "dropped_connection": "drop"}[mode]
            )
            transient = call(snapshot, server.endpoint, guard)
            transient["api_ps_requests_made_by_guard_during_this_call"] = server.ps_requests - ps0
            transient["api_generate_served_during_this_call"] = server.post_requests - post0
            persisted = read_state(state)
            if mode == "timeout":
                time.sleep(1.2)  # let the hung mock handler finish before probing health
            with urlopen(server.endpoint.replace("/api/generate", "/api/ps"), timeout=5.0) as response:
                health = {"http_status": response.status, "body": response.read(200).decode("utf-8", "replace")}
            ps1, post1 = server.ps_requests, server.post_requests
            t_first = time.monotonic()
            after_classes: collections.Counter = collections.Counter()
            block_ms: list[float] = []
            sample_message = None
            for _ in range(n_post):
                result = call(snapshot, server.endpoint, guard)
                after_classes[result.get("failure_class") or result["outcome"]] += 1
                block_ms.append(result["elapsed_ms"])
                sample_message = sample_message or result.get("message")
            time.sleep(ttl_wait)
            after_wait = call(snapshot, server.endpoint, guard)
            fresh_guard = call(snapshot, server.endpoint, lr.LocalExecutionGuard(policy=policy, state_path=state))
            refused_span_s = time.monotonic() - t_first
            generate_hits_while_poisoned = server.post_requests - post1
            ps_hits_while_poisoned = server.ps_requests - ps1

            fresh_process = ctx.holder(state, queue_timeout=0.3)
            fresh_process_line = fresh_process.expect(15.0)
            fresh_process.close()
            ten_years = ctx.holder(state, queue_timeout=0.3, time_shift=10 * 365 * 86400.0)
            ten_years_line = ten_years.expect(15.0)
            ten_years.close()

            state.unlink()  # the documented manual recovery
            after_manual_reset = [call(snapshot, server.endpoint, guard) for _ in range(3)]
        finally:
            server.close()
        refused_after = sum(v for k, v in after_classes.items() if k != "succeeded")
        modes[mode] = {
            "cleanup_timeout_seconds": cleanup_timeout,
            "healthy_calls_before_fault": {"n": n_pre, "succeeded": sum(1 for r in pre if r["outcome"] == "succeeded")},
            "the_one_transient_failure": transient,
            "bounded_retry_before_poisoning": transient["api_ps_requests_made_by_guard_during_this_call"] > 1,
            "persisted_poison_record": persisted.get("poisoned") if isinstance(persisted, dict) else persisted,
            "persisted_poison_record_has_expiry_field": isinstance(persisted, dict)
            and isinstance(persisted.get("poisoned"), dict)
            and any("expir" in k or "ttl" in k or "until" in k for k in persisted["poisoned"]),
            "endpoint_health_after_fault": health,
            "healthy_calls_after_fault": {
                "n": n_post,
                "refused": refused_after,
                "succeeded": after_classes.get("succeeded", 0),
                "by_failure_class": dict(after_classes),
                "refusal_latency_ms": summarize(block_ms),
                "api_generate_requests_reaching_server": generate_hits_while_poisoned,
                "api_ps_requests_reaching_server_(guard_never_reprobes)": ps_hits_while_poisoned,
                "refusal_message": sample_message,
                "refusal_message_names_state_file_or_cause": bool(sample_message)
                and (str(state) in sample_message or "cleanup_unverified" in sample_message),
            },
            "still_refused_after_waiting_seconds": {"waited": ttl_wait, "result": after_wait},
            "still_refused_with_fresh_guard_object": fresh_guard,
            "still_refused_from_fresh_process": fresh_process_line,
            "still_refused_from_fresh_process_with_clock_10_years_ahead": ten_years_line,
            "observed_refusal_span_seconds": round(refused_span_s, 3),
            "after_manual_state_file_deletion": {
                "calls": len(after_manual_reset),
                "succeeded": sum(1 for r in after_manual_reset if r["outcome"] == "succeeded"),
            },
            "auto_unpoison_observed": after_classes.get("succeeded", 0) > 0
            or after_wait["outcome"] == "succeeded"
            or fresh_guard["outcome"] == "succeeded",
        }

    # Cross-check with the repository's own mock server (HTTP 500 and TCP drop).
    repo_mock: dict[str, Any] = {}
    try:
        from benchmarks.fault_injection_eval import running_mock_server

        policy = lr.LocalGuardPolicy()
        snapshot = lr.build_snapshot(task, policy)
        for ps_mode in ("http_500", "drop_connection"):
            state = directory / f"repo-mock-{ps_mode}.queue.json"
            guard = lr.LocalExecutionGuard(policy=policy, state_path=state)
            with running_mock_server(ps_mode="empty") as (endpoint, stats, stats_lock):
                pre = [call(snapshot, endpoint, guard)["outcome"] for _ in range(3)]
                with stats_lock:
                    stats["ps_mode"] = ps_mode
                fault = call(snapshot, endpoint, guard)
                with stats_lock:
                    stats["ps_mode"] = "empty"
                    posts_before = stats["post_requests"]
                after = [call(snapshot, endpoint, guard) for _ in range(20)]
                repo_mock[ps_mode] = {
                    "pre_fault_succeeded": pre.count("succeeded"),
                    "fault_failure_class": fault.get("failure_class"),
                    "healthy_calls_after_fault": 20,
                    "refused_queue_poisoned": sum(1 for r in after if r.get("failure_class") == "queue_poisoned"),
                    "api_generate_hits_after_fault": stats["post_requests"] - posts_before,
                }
    except Exception as exc:
        repo_mock = {"error": f"{type(exc).__name__}: {exc}"}

    # Unload-latency sweep: how long may the model stay listed after the POST returns?
    sweep: list[dict[str, Any]] = []
    policy = lr.LocalGuardPolicy()
    snapshot = lr.build_snapshot(task, policy)
    trials = 3 if ctx.quick else 10
    server = ScriptedOllama(task["model"])
    try:
        for latency_ms in (0.0, 0.2, 1.0, 5.0, 25.0, 100.0, 500.0):
            server.unload_latency = latency_ms / 1000.0
            poisoned = 0
            classes: collections.Counter = collections.Counter()
            server.ps_gap_ms.clear()
            for i in range(trials):
                state = directory / f"unload-{latency_ms}-{i}.queue.json"
                guard = lr.LocalExecutionGuard(policy=policy, state_path=state)
                result = call(snapshot, server.endpoint, guard)
                classes[result.get("failure_class") or result["outcome"]] += 1
                doc = read_state(state)
                if isinstance(doc, dict) and doc.get("poisoned") is not None:
                    poisoned += 1
            sweep.append(
                {
                    "model_still_listed_for_ms_after_generate_returns": latency_ms,
                    "trials": trials,
                    "queue_permanently_poisoned": poisoned,
                    "outcomes": dict(classes),
                    "gap_between_generate_done_and_ps_probe_ms": summarize(list(server.ps_gap_ms)),
                }
            )
    finally:
        server.close()

    return {
        "name": "Experiment 2: poison semantics after ONE transient /api/ps failure",
        "modes": modes,
        "repo_mock_server_cross_check": repo_mock,
        "unload_latency_sweep": sweep,
        "static_scan_of_local_runner": _static_poison_scan(),
    }


# ---------------------------------------------------------------------------
# Experiment 3: edge cases
# ---------------------------------------------------------------------------
def _case_dir(ctx: Context, name: str) -> Path:
    directory = ctx.scratch / "exp3" / name
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _expect_locked(helper: Helper, timeout: float = 15.0) -> dict[str, Any] | None:
    line = helper.expect(timeout)
    if line is None or line[0] != "LOCKED":
        return None
    return line[1]


def case_pid_reuse(ctx: Context) -> dict[str, Any]:
    """Liveness must not be fooled by a recycled PID (forged-ticket emulation)."""
    directory = _case_dir(ctx, "pid_reuse")
    base = directory / "base.queue.json"
    victim = ctx.holder(base, hold=30.0)
    locked = _expect_locked(victim)
    if locked is None:
        victim.close()
        return {"error": "holder failed to lock", "stderr": victim.stderr_tail()}
    victim.kill()
    victim.close()
    original = read_state(base)
    results: dict[str, Any] = {"dead_owner_pid": locked["pid"]}
    variants = {
        "control_dead_pid_unchanged": locked["pid"],
        "pid_recycled_to_the_probing_process_itself": os.getpid(),
        "pid_recycled_to_an_unrelated_live_process": os.getppid(),
    }
    for name, pid in variants.items():
        state = directory / f"{name}.queue.json"
        doc = json.loads(json.dumps(original))
        doc["active"]["pid"] = pid
        state.write_text(json.dumps(doc), encoding="utf-8")
        probe = ctx.probe(state)
        after = read_state(state)
        results[name] = {
            "ticket_pid": pid,
            "ticket_pid_is_alive_right_now": pid != locked["pid"],
            "probe": probe,
            "poison_record": after.get("poisoned") if isinstance(after, dict) else after,
            "dead_owner_correctly_detected": probe.get("failure_class") == "queue_poisoned",
        }
    results["dead_owner_looked_alive_due_to_pid_reuse"] = not all(
        results[name]["dead_owner_correctly_detected"] for name in variants
    )
    results["note"] = (
        "real PID wrap-around cannot be forced portably; the ticket's pid field was rewritten to a live PID instead. "
        "Liveness is decided by the per-process flock lease (uuid in the file name), not by the PID."
    )
    return results


def case_state_file_shapes(ctx: Context) -> dict[str, Any]:
    directory = _case_dir(ctx, "state_shapes")
    lease_ok = ctx.lease_dir / "alcub3-local-ollama-process-999999-deadbeef.lease"
    future = guard_now() + 30
    schema = guard_schema_version()
    variants: list[tuple[str, bytes]] = [
        ("control_valid_initial_state", json.dumps(make_state(next_sequence=1)).encode()),
        ("empty_file", b""),
        ("truncated_json", ('{"schema_version": "' + schema + '", "next_seq').encode()),
        ("json_null", b"null"),
        ("json_list", b"[]"),
        ("json_empty_object", b"{}"),
        ("wrong_schema_version", json.dumps({**make_state(), "schema_version": "local-execution-queue-v1"}).encode()),
        ("extra_top_level_key", json.dumps({**make_state(), "note": "x"}).encode()),
        ("next_sequence_is_true", json.dumps(make_state(next_sequence=True)).encode()),
        ("active_is_list", json.dumps(make_state(active=[])).encode()),
        ("queue_contains_int", json.dumps(make_state(queue=[42])).encode()),
        ("queue_contains_null", json.dumps(make_state(queue=[None])).encode()),
        ("queue_contains_string", json.dumps(make_state(queue=["abc"])).encode()),
        ("queue_contains_nested_list_of_dict", json.dumps(make_state(queue=[[{"a": 1}]])).encode()),
        ("poisoned_is_empty_object", json.dumps(make_state(poisoned={})).encode()),
        (
            "active_ticket_lease_outside_guard_dir",
            json.dumps(make_state(active=make_ticket(os.getppid(), "/etc/passwd", future))).encode(),
        ),
        (
            "active_ticket_expires_at_NaN",
            json.dumps(make_state(active=make_ticket(999999, str(lease_ok), float("nan")))).encode(),
        ),
        (
            "active_ticket_expires_at_Infinity",
            json.dumps(make_state(active=make_ticket(999999, str(lease_ok), float("inf")))).encode(),
        ),
        ("next_sequence_5000_digit_integer", ('{"schema_version": "' + schema + '", "next_sequence": ' + "9" * 5000 + ', "active": null, "queue": [], "poisoned": null}').encode()),
        (
            "active_ticket_deadline_an_hour_out_dead_owner",
            json.dumps(make_state(active=make_ticket(999999, str(lease_ok), guard_now() + 3600))).encode(),
        ),
        (
            "control_legacy_v2_idle_state_migrates",
            json.dumps({**make_state(next_sequence=1), "schema_version": "local-execution-queue-v2"}).encode(),
        ),
        ("oversized_state_file_1MiB", b" " * 1_048_576 + json.dumps(make_state()).encode()),
        ("deeply_nested_json_100k", b"[" * 100_000),
        ("invalid_utf8", b"\xff\xfe\x00{"),
        ("nul_bytes", b"\x00" * 64),
    ]
    rows = []
    for name, content in variants:
        state = directory / f"{name}.queue.json"
        state.write_bytes(content)
        first = ctx.probe(state)
        second = ctx.probe(state)
        try:
            unchanged = state.read_bytes() == content
        except OSError:
            unchanged = None
        rows.append(
            {
                "variant": name,
                "first_attempt": first,
                "second_attempt": second,
                "admitted": first["outcome"] == "admitted",
                "structured_error": first["outcome"] == "refused",
                "raw_exception_escaped": first["outcome"] == "raw_exception",
                "file_left_as_is_(no_self_heal)": unchanged,
            }
        )
    as_directory = directory / "state_is_a_directory.queue.json"
    as_directory.mkdir()
    rows.append({"variant": "state_path_is_a_directory", "first_attempt": ctx.probe(as_directory)})
    parent_file = directory / "parent-is-a-file"
    parent_file.write_text("x", encoding="utf-8")
    rows.append({"variant": "state_parent_is_a_regular_file", "first_attempt": ctx.probe(parent_file / "q.json")})
    return {
        "variants": rows,
        "admitted_despite_bad_state": [r["variant"] for r in rows if r.get("admitted") and not r["variant"].startswith("control_")],
        "raw_non_LocalRunnerError_exceptions": {
            r["variant"]: r["first_attempt"].get("exception_type")
            for r in rows
            if r["first_attempt"]["outcome"] == "raw_exception"
        },
        "note": "raw exceptions are still fail-closed (no admission) but bypass failure_class reporting and the CLI's 'no traceback' handler",
    }


def case_state_symlink(ctx: Context) -> dict[str, Any]:
    out: dict[str, Any] = {}

    # (a) file-level symlink, alias user goes first -> split brain
    d1 = _case_dir(ctx, "symlink_alias_first")
    real, alias = d1 / "real.queue.json", d1 / "alias.queue.json"
    os.symlink(real, alias)
    hb = ctx.holder(alias, hold=2.5)
    b_locked = _expect_locked(hb)
    ha = ctx.holder(real, hold=0.3, queue_timeout=0.4)
    a_line = ha.expect(10.0)
    both = b_locked is not None and a_line is not None and a_line[0] == "LOCKED" and hb.alive()
    b_released_before_a = any(line.startswith("RELEASED") for line in hb.stdout_lines)
    out["file_symlink_alias_acquires_first"] = {
        "alias_holder_locked": b_locked is not None,
        "real_path_holder_result": a_line,
        "both_in_critical_section_simultaneously": bool(both and not b_released_before_a),
        "alias_is_still_a_symlink_afterwards": os.path.islink(alias),
        "distinct_lock_files": sorted(p.name for p in d1.iterdir() if p.name.endswith(".lock")),
        "lock_inodes_differ": lock_path_for(real).exists()
        and lock_path_for(alias).exists()
        and os.stat(lock_path_for(real)).st_ino != os.stat(lock_path_for(alias)).st_ino,
    }
    ha.close()
    hb.close()

    # (b) file-level symlink, real-path user goes first -> alias keeps a frozen copy
    d2 = _case_dir(ctx, "symlink_real_first")
    real, alias = d2 / "real.queue.json", d2 / "alias.queue.json"
    ctx.probe(real)  # create an idle state file to point at
    os.symlink(real, alias)
    ha = ctx.holder(real, hold=1.0)
    _expect_locked(ha)
    via_alias_while_held = ctx.probe(alias, queue_timeout=0.3)
    ha.expect(5.0)  # RELEASED
    ha.wait(5.0)
    ha.close()
    via_real_after = ctx.probe(real)
    via_alias_after = ctx.probe(alias)
    alias_doc = read_state(alias)
    out["file_symlink_real_path_acquires_first"] = {
        "alias_probe_while_real_holder_active": via_alias_while_held,
        "alias_is_still_a_symlink_afterwards": os.path.islink(alias),
        "real_path_probe_after_clean_release": via_real_after,
        "alias_probe_after_clean_release": via_alias_after,
        "alias_state_poison_record": alias_doc.get("poisoned") if isinstance(alias_doc, dict) else alias_doc,
        "alias_falsely_poisoned_although_owner_released_cleanly": via_alias_after.get("failure_class") == "queue_poisoned",
    }

    # (c) directory-level symlink -> same lock inode, exclusion preserved
    d3 = _case_dir(ctx, "symlink_directory")
    real_dir = d3 / "realdir"
    real_dir.mkdir()
    link_dir = d3 / "linkdir"
    os.symlink(real_dir, link_dir)
    ha = ctx.holder(real_dir / "q.queue.json", hold=1.0)
    _expect_locked(ha)
    via_link = ctx.probe(link_dir / "q.queue.json", queue_timeout=0.3)
    same_inode = os.stat(lock_path_for(real_dir / "q.queue.json")).st_ino == os.stat(lock_path_for(link_dir / "q.queue.json")).st_ino
    ha.close()
    out["directory_symlink"] = {
        "probe_via_symlinked_directory_while_held": via_link,
        "same_lock_inode": same_inode,
        "exclusion_preserved": via_link.get("failure_class") == "queue_timeout",
    }
    return out


def case_state_deleted_mid_run(ctx: Context) -> dict[str, Any]:
    """Manual deletion or replacement of the state file while an owner is live."""
    out: dict[str, Any] = {}
    for variant in ("deleted", "replaced_with_fresh_initial_state"):
        directory = _case_dir(ctx, f"state_{variant}")
        state = directory / "q.queue.json"
        ha = ctx.holder(state, hold=2.0)
        a_locked = _expect_locked(ha)
        if variant == "deleted":
            state.unlink()
        else:
            tmp = directory / "fresh.json"
            tmp.write_text(json.dumps(make_state(next_sequence=1)), encoding="utf-8")
            os.replace(tmp, state)
        hb = ctx.holder(state, hold=0.3, queue_timeout=0.4)
        b_line = hb.expect(10.0)
        a_still_holding = ha.alive() and not any(l.startswith(("RELEASED", "RELEASE_ERROR")) for l in ha.stdout_lines)
        a_final = ha.expect(10.0)
        out[variant] = {
            "first_holder_locked": a_locked is not None,
            "second_caller_result": b_line,
            "second_caller_admitted_while_first_still_in_critical_section": bool(
                b_line and b_line[0] == "LOCKED" and a_still_holding
            ),
            "first_holder_release_result": a_final,
        }
        ha.close()
        hb.close()
    return out


def case_lock_file_unlinked_and_unbounded_flock_wait(ctx: Context) -> dict[str, Any]:
    out: dict[str, Any] = {}
    directory = _case_dir(ctx, "lock_unlinked")
    state = directory / "q.queue.json"
    ctx.probe(state)

    # (a) blocking flock has no timeout: a stalled transaction stalls every caller
    stall = 1.5
    t1 = Helper("txn_holder", {"state": str(state), "hold": stall}, ctx.env)
    t1.expect(15.0)
    blocked = ctx.probe(state, queue_timeout=0.3)
    t1.expect(5.0)
    t1.close()
    out["unbounded_flock_wait"] = {
        "a_peer_sat_inside_one_state_transaction_for_s": stall,
        "caller_queue_timeout_s": 0.3,
        "caller_result": blocked,
        "caller_blocked_longer_than_its_queue_timeout": blocked["elapsed_ms"] > 2 * 300.0,
    }

    # (b) lock file unlinked while a transaction is in flight -> two "exclusive" transactions
    t2 = Helper("txn_holder", {"state": str(state), "hold": 1.5}, ctx.env)
    t2.expect(15.0)
    lock = lock_path_for(state)
    inode_before = os.stat(lock).st_ino
    lock.unlink()
    hb = ctx.holder(state, hold=4.0, stop_file=str(directory / "STOP_B"))
    b_locked = _expect_locked(hb, timeout=10.0)
    t2_still_inside = not any(l.startswith("OUTTXN") for l in t2.stdout_lines)
    inode_after = os.stat(lock).st_ino if lock.exists() else None
    t2.expect(5.0)  # OUTTXN: writes its stale snapshot over B's admission
    t2.close()
    after_stale_write = _state_brief(read_state(state))
    hc = ctx.holder(state, hold=0.2, queue_timeout=0.4)
    c_line = hc.expect(10.0)
    b_still_holding = hb.alive() and not any(l.startswith(("RELEASED", "RELEASE_ERROR")) for l in hb.stdout_lines)
    (directory / "STOP_B").write_text("x", encoding="utf-8")
    b_final = hb.expect(10.0)
    out["lock_file_unlinked_mid_transaction"] = {
        "lock_inode_before": inode_before,
        "lock_inode_after_recreate": inode_after,
        "inode_divergence": inode_after is not None and inode_after != inode_before,
        "second_transaction_completed_while_first_still_inside": bool(b_locked is not None and t2_still_inside),
        "state_after_first_transaction_wrote_back": after_stale_write,
        "owner_B_admission_erased_by_stale_write": after_stale_write is not None
        and isinstance(after_stale_write, dict)
        and after_stale_write.get("active_pid") is None,
        "third_caller_result": c_line,
        "third_caller_admitted_while_B_still_in_critical_section": bool(
            c_line and c_line[0] == "LOCKED" and b_still_holding
        ),
        "owner_B_release_result": b_final,
        "note": "the guard itself never unlinks the .lock file; this is what an operator 'rm queue.json*' or a tmp reaper would cause",
    }
    hb.close()
    hc.close()
    return out


def case_sigstop_inside_transaction(ctx: Context) -> dict[str, Any]:
    """Real-signal version of the unbounded wait: SIGSTOP a peer that is mid-transaction."""
    directory = _case_dir(ctx, "sigstop")
    state = directory / "q.queue.json"
    stop = directory / "STOP"
    trials = 2 if ctx.quick else 4
    stop_seconds = 1.0
    hammer = Helper(
        "txn_hammer", {"state": str(state), "stop": str(stop), "parent": os.getpid(), "queue_timeout": 0.3}, ctx.env
    )
    hammer.expect(15.0)
    rng = random.Random(ctx.seed ^ 0x5709)
    rows = []
    try:
        for _ in range(trials):
            time.sleep(rng.uniform(0.05, 0.15))
            hammer.signal(signal.SIGSTOP)
            box: dict[str, Any] = {}
            thread = threading.Thread(target=lambda: box.update(ctx.probe(state, queue_timeout=0.3)))
            thread.start()
            time.sleep(stop_seconds)
            hammer.signal(signal.SIGCONT)
            thread.join(timeout=15.0)
            rows.append(
                {
                    "caller_elapsed_ms": box.get("elapsed_ms"),
                    "caller_outcome": box.get("failure_class") or box.get("outcome"),
                    "blocked_for_the_whole_stop": (box.get("elapsed_ms") or 0) >= stop_seconds * 1000.0 * 0.8,
                }
            )
    finally:
        hammer.signal(signal.SIGCONT)
        stop.write_text("x", encoding="utf-8")
        hammer.wait(3.0)
        hammer.close()
    return {
        "peer_stopped_for_s": stop_seconds,
        "caller_queue_timeout_s": 0.3,
        "trials": rows,
        "trials_where_caller_hung_past_its_timeout": sum(1 for r in rows if r["blocked_for_the_whole_stop"]),
    }


def case_wall_clock_jump(ctx: Context) -> dict[str, Any]:
    """A forward wall-clock step in one caller must not make a LIVE owner look stale."""
    directory = _case_dir(ctx, "clock_jump")
    state = directory / "q.queue.json"
    ha = ctx.holder(state, hold=2.0)
    a_locked = _expect_locked(ha)
    jumped = ctx.holder(state, queue_timeout=0.3, time_shift=3600.0)
    jumped_line = jumped.expect(15.0)
    jumped.close()
    doc = read_state(state)
    owner_alive = ha.alive()
    second = ctx.probe(state, queue_timeout=0.3)
    a_final = ha.expect(10.0)
    ha.close()
    poison = doc.get("poisoned") if isinstance(doc, dict) else None
    return {
        "owner_locked": a_locked is not None,
        "prober_with_clock_plus_3600s": jumped_line,
        "poison_record": poison,
        "owner_process_was_alive_and_inside_critical_section": owner_alive,
        "live_owner_declared_stale": bool(poison and a_locked and poison.get("pid") == a_locked["pid"] and owner_alive),
        "second_caller_admitted_concurrently": second["outcome"] == "admitted",
        "second_caller": second,
        "live_owner_release_result": a_final,
    }


def case_long_hold_exceeds_ticket_expiry(ctx: Context) -> dict[str, Any]:
    """No clock tricks: simply hold longer than request+cleanup+5s."""
    directory = _case_dir(ctx, "long_hold")
    state = directory / "q.queue.json"
    ha = ctx.holder(state, hold=8.2, req_timeout=1.0, cleanup_timeout=1.0)
    a_locked = _expect_locked(ha)
    t0 = time.monotonic()
    first_poison_at = None
    timeline = []
    while time.monotonic() - t0 < 8.0:
        time.sleep(0.5)
        probe = ctx.probe(state, queue_timeout=0.1)
        cls = probe.get("failure_class") or probe["outcome"]
        timeline.append([round(time.monotonic() - t0, 2), cls])
        if cls == "queue_poisoned" and first_poison_at is None:
            first_poison_at = round(time.monotonic() - t0, 2)
            owner_alive_at_poison = ha.alive()
            break
    else:
        owner_alive_at_poison = None
    a_final = ha.expect(12.0)
    ha.close()
    return {
        "policy_ticket_lifetime_s": 1.0 + 1.0 + 5.0,
        "owner_locked": a_locked is not None,
        "probe_timeline": timeline,
        "first_poison_seconds_after_lock": first_poison_at,
        "owner_alive_when_declared_stale": owner_alive_at_poison,
        "live_owner_release_result": a_final,
    }


def case_fork(ctx: Context) -> dict[str, Any]:
    out: dict[str, Any] = {}

    # (a) fork BEFORE acquire, child exits normally -> child's atexit unlocks+unlinks the parent's lease
    d = _case_dir(ctx, "fork_pre_exit")
    state = d / "q.queue.json"
    ha = ctx.holder(state, hold=1.5, fork_mode="pre_fork_exit")
    locked = _expect_locked(ha)
    lease_exists = bool(locked) and os.path.exists(locked["lease"])
    probe = ctx.probe(state, queue_timeout=0.3)
    alive = ha.alive()
    doc = read_state(state)
    a_final = ha.expect(10.0)
    ha.close()
    out["fork_before_acquire_child_exits_normally"] = {
        "parent_locked": locked is not None,
        "parent_lease_file_still_exists": lease_exists,
        "other_caller": probe,
        "parent_alive_and_in_critical_section": alive,
        "poison_record": doc.get("poisoned") if isinstance(doc, dict) else doc,
        "live_owner_declared_stale": probe.get("failure_class") == "queue_poisoned" and alive,
        "parent_release_result": a_final,
    }

    # (b) fork INSIDE the slot, child unwinds through the with-block -> child releases the parent's slot
    d = _case_dir(ctx, "fork_in_slot_unwind")
    state = d / "q.queue.json"
    ha = ctx.holder(state, hold=2.0, fork_mode="in_slot_unwind")
    locked = _expect_locked(ha)
    state_after_child_exit = _state_brief(read_state(state))
    hb = ctx.holder(state, hold=0.3, queue_timeout=0.4)
    b_line = hb.expect(10.0)
    a_holding = ha.alive() and not any(l.startswith(("RELEASED", "RELEASE_ERROR")) for l in ha.stdout_lines)
    a_final = ha.expect(10.0)
    ha.close()
    hb.close()
    out["fork_inside_slot_child_unwinds_with_block"] = {
        "parent_locked": locked is not None,
        "state_after_child_exit": state_after_child_exit,
        "slot_released_by_child_while_parent_holds": isinstance(state_after_child_exit, dict)
        and state_after_child_exit.get("active_pid") is None
        and state_after_child_exit.get("poisoned") is None,
        "second_caller_result": b_line,
        "second_caller_admitted_while_parent_still_in_critical_section": bool(
            b_line and b_line[0] == "LOCKED" and a_holding
        ),
        "parent_release_result": a_final,
    }

    # (c)/(d) controls: os._exit child, multiprocessing fork-context child
    for mode in ("in_slot_os_exit", "mp_fork"):
        d = _case_dir(ctx, f"fork_{mode}")
        state = d / "q.queue.json"
        ha = ctx.holder(state, hold=1.2, fork_mode=mode)
        locked = _expect_locked(ha)
        lease_exists = bool(locked) and os.path.exists(locked["lease"])
        probe = ctx.probe(state, queue_timeout=0.3)
        a_final = ha.expect(10.0)
        stderr_tail = ha.stderr_tail(200)
        ha.close()
        out[f"control_{mode}"] = {
            "parent_locked": locked is not None,
            "parent_lease_file_still_exists": lease_exists,
            "other_caller_while_parent_holds": probe,
            "exclusion_preserved": probe.get("failure_class") == "queue_timeout",
            "parent_release_result": a_final,
            "stderr_tail": stderr_tail,
        }

    # (e) control: exec'd child does not inherit the lease fd (CLOEXEC)
    d = _case_dir(ctx, "fork_popen_exec")
    state = d / "q.queue.json"
    stop = d / "STOP"
    ha = ctx.holder(state, hold=30.0, fork_mode="popen_exec", stop_file=str(stop), linger_seconds=3.0)
    locked = _expect_locked(ha)
    ha.kill()
    probe = ctx.probe(state, queue_timeout=0.3)
    stop.write_text("x", encoding="utf-8")
    ha.close()
    out["control_exec_child_outlives_killed_owner"] = {
        "owner_locked": locked is not None,
        "probe_right_after_owner_sigkill": probe,
        "dead_owner_detected_immediately": probe.get("failure_class") == "queue_poisoned",
    }
    return out


def case_fork_child_inherits_lease(ctx: Context) -> dict[str, Any]:
    """A bare-fork child keeps the lease fd open: the SIGKILLed owner keeps looking alive."""
    d = _case_dir(ctx, "fork_linger")
    state = d / "q.queue.json"
    stop = d / "STOP"
    full_wait = not ctx.quick
    ha = ctx.holder(
        state, hold=30.0, fork_mode="linger", stop_file=str(stop), linger_seconds=12.0, req_timeout=1.0, cleanup_timeout=1.0
    )
    locked = _expect_locked(ha)
    ha.kill()
    t0 = time.monotonic()
    timeline = []
    detected_at = None
    horizon = 9.0 if full_wait else 1.5
    while time.monotonic() - t0 < horizon:
        probe = ctx.probe(state, queue_timeout=0.15)
        cls = probe.get("failure_class") or probe["outcome"]
        timeline.append([round(time.monotonic() - t0, 2), cls])
        if cls == "queue_poisoned":
            detected_at = round(time.monotonic() - t0, 2)
            break
        time.sleep(0.35)
    stop.write_text("x", encoding="utf-8")
    after_child_exit = None
    if detected_at is None:
        time.sleep(0.4)
        after_child_exit = ctx.probe(state, queue_timeout=0.15)
    ha.close()
    return {
        "owner_locked": locked is not None,
        "ticket_lifetime_s": 7.0,
        "probe_timeline_after_owner_sigkill": timeline,
        "dead_owner_looked_alive_for_s": detected_at if detected_at is not None else f">{horizon}",
        "stale_owner_detected_after_s": detected_at,
        "probe_after_lingering_child_exited": after_child_exit,
        "waited_for_wall_clock_expiry": full_wait,
    }


def case_reentrancy(ctx: Context) -> dict[str, Any]:
    lr = ctx.lr
    directory = _case_dir(ctx, "reentrancy")
    state = directory / "q.queue.json"
    policy = lr.LocalGuardPolicy(queue_timeout_seconds=0.3, max_request_timeout_seconds=1.0, cleanup_timeout_seconds=1.0)
    guard = lr.LocalExecutionGuard(policy=policy, state_path=state)
    inner: dict[str, Any] = {}
    outer_error = None
    t0 = time.monotonic()
    try:
        with guard.slot():
            t1 = time.monotonic()
            try:
                with guard.slot():
                    inner = {"outcome": "admitted_twice"}
            except lr.LocalRunnerError as exc:
                inner = {"outcome": "refused", "failure_class": exc.failure_class}
            inner["elapsed_ms"] = round((time.monotonic() - t1) * 1000.0, 1)
            mid = _state_brief(read_state(state))
    except Exception as exc:
        outer_error = f"{type(exc).__name__}: {exc}"
    after = _state_brief(read_state(state))
    again = ctx.probe(state)
    return {
        "inner_acquire_from_same_thread": inner,
        "state_while_outer_held_after_inner_failed": mid,
        "outer_release_error": outer_error,
        "state_after": after,
        "usable_afterwards": again["outcome"] == "admitted",
        "total_ms": round((time.monotonic() - t0) * 1000.0, 1),
        "verdict": "not re-entrant; inner attempt self-blocks for queue_timeout then fails cleanly",
    }


def case_long_state_path(ctx: Context) -> dict[str, Any]:
    directory = _case_dir(ctx, "longpath")
    rows = []
    for n in (64, 200, 241, 242, 250, 251, 255, 256):
        name = "s" * (n - 5) + ".json"
        state = directory / name
        probe = ctx.probe(state)
        rows.append(
            {
                "state_file_name_bytes": n,
                "lock_file_name_bytes": n + 5,
                "temp_file_name_bytes": n + 14,
                "result": probe,
                "lock_file_left_behind": os.path.lexists(str(state) + ".lock") if n + 5 <= 255 else False,
            }
        )
    deep = directory
    for _ in range(6):
        deep = deep / ("d" * 200)
    deep_probe = ctx.probe(deep / "q.queue.json")
    return {
        "by_file_name_length": rows,
        "path_longer_than_PATH_MAX": {"path_chars": len(str(deep / "q.queue.json")), "result": deep_probe},
        "largest_usable_state_file_name_bytes": max(
            (r["state_file_name_bytes"] for r in rows if r["result"]["outcome"] == "admitted"), default=None
        ),
    }


def case_queue_slot_leak(ctx: Context) -> dict[str, Any]:
    directory = _case_dir(ctx, "queue_leak")
    state = directory / "q.queue.json"
    stop = directory / "STOP"

    def queue_pids() -> list[int]:
        doc = read_state(state)
        return [t["pid"] for t in doc["queue"]] if isinstance(doc, dict) else []

    def wait_for(predicate: Callable[[], bool], timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.01)
        return False

    ha = ctx.holder(state, hold=20.0, stop_file=str(stop))
    _expect_locked(ha)
    w1 = ctx.holder(state, hold=0.05, queue_timeout=8.0)
    w2 = ctx.holder(state, hold=0.05, queue_timeout=8.0)
    enqueued = wait_for(lambda: set(queue_pids()) == {w1.pid, w2.pid}, 10.0)
    overflow = ctx.probe(state, queue_timeout=0.2)
    w1.kill()
    w2.kill()
    stale_in_file = queue_pids()
    w3 = ctx.holder(state, hold=0.05, queue_timeout=8.0)
    w4 = ctx.holder(state, hold=0.05, queue_timeout=8.0)
    replaced = wait_for(lambda: set(queue_pids()) == {w3.pid, w4.pid}, 10.0)
    queue_after = queue_pids()
    stop.write_text("x", encoding="utf-8")
    ha.expect(10.0)
    lines = [w3.expect(10.0), w4.expect(10.0)]
    w3.wait(5.0)
    w4.wait(5.0)
    final = _state_brief(read_state(state))
    for helper in (ha, w1, w2, w3, w4):
        helper.close()
    return {
        "two_waiters_enqueued": enqueued,
        "third_waiter_while_queue_full": overflow,
        "queue_pids_in_file_right_after_killing_both_waiters": stale_in_file,
        "two_new_waiters_took_the_freed_slots": replaced,
        "queue_pids_after": queue_after,
        "new_waiter_results": lines,
        "final_state": final,
        "killed_waiter_leaks_queue_slot_forever": not replaced,
        "note": "dead waiters stay in the JSON until the next transaction by anyone, then are pruned via their lease",
    }


def case_lease_tampering(ctx: Context) -> dict[str, Any]:
    out: dict[str, Any] = {}

    # (a) lease unreadable (EACCES) -> open() fails -> treated as ALIVE
    d = _case_dir(ctx, "lease_chmod")
    state = d / "q.queue.json"
    ha = ctx.holder(state, hold=30.0, req_timeout=1.0, cleanup_timeout=1.0)
    locked = _expect_locked(ha)
    lease = Path(locked["lease"]) if locked else None
    if lease is not None:
        os.chmod(lease, 0)
    ha.kill()
    probe = ctx.probe(state, queue_timeout=0.3)
    if lease is not None:
        os.chmod(lease, 0o644)
    probe_after_chmod_back = ctx.probe(state, queue_timeout=0.3)
    ha.close()
    out["dead_owner_with_unopenable_lease_file"] = {
        "probe_after_owner_sigkill": probe,
        "dead_owner_looked_alive": probe.get("failure_class") == "queue_timeout",
        "probe_after_restoring_permissions": probe_after_chmod_back,
        "note": "models a lease this caller cannot open (EACCES): the ticket is honoured until its own deadline",
    }

    # (b) lease file unlinked under a LIVE owner (tmp reaper) -> owner looks dead
    d = _case_dir(ctx, "lease_unlinked")
    state = d / "q.queue.json"
    ha = ctx.holder(state, hold=1.5)
    locked = _expect_locked(ha)
    if locked:
        os.unlink(locked["lease"])
    probe = ctx.probe(state, queue_timeout=0.3)
    alive = ha.alive()
    a_final = ha.expect(10.0)
    ha.close()
    out["live_owner_whose_lease_file_was_unlinked"] = {
        "other_caller": probe,
        "owner_alive_and_in_critical_section": alive,
        "live_owner_declared_stale": probe.get("failure_class") == "queue_poisoned" and alive,
        "owner_release_result": a_final,
    }
    return out


def case_guard_dir_mismatch(ctx: Context) -> dict[str, Any]:
    d = _case_dir(ctx, "guard_dir_mismatch")
    state = d / "q.queue.json"
    other = d / "other-leases"
    other.mkdir()
    ha = ctx.holder(state, hold=1.0, env=ctx.child_env(other.resolve()))
    locked = _expect_locked(ha)
    while_held = ctx.probe(state, queue_timeout=0.3)
    ha.expect(10.0)
    ha.wait(5.0)
    ha.close()
    after = ctx.probe(state, queue_timeout=0.3)
    return {
        "owner_locked_with_other_ALCUB3_LOCAL_GUARD_DIR": locked is not None,
        "caller_with_different_guard_dir_while_held": while_held,
        "caller_after_owner_released": after,
    }


def case_request_timeout_is_per_socket_op(ctx: Context) -> dict[str, Any]:
    """A trickling /api/generate response outlives the 'request timeout' and the ticket."""
    lr = ctx.lr
    d = _case_dir(ctx, "slow_drip")
    state = d / "q.queue.json"
    drip_seconds = 3.0 if ctx.quick else 8.4
    policy = lr.LocalGuardPolicy(queue_timeout_seconds=0.3, max_request_timeout_seconds=1.0, cleanup_timeout_seconds=1.0)
    task = lr.load_local_review_task(TASK_PATH)
    snapshot = lr.build_snapshot(task, policy)
    guard = lr.LocalExecutionGuard(policy=policy, state_path=state)
    server = ScriptedOllama(task["model"])
    server.drip = (drip_seconds, 0.3)
    box: dict[str, Any] = {}

    def run_call() -> None:
        t0 = time.monotonic()
        try:
            lr.call_local_ollama(snapshot, server.endpoint, timeout_seconds=1.0, guard=guard)
            box["outcome"] = "succeeded"
        except lr.LocalRunnerError as exc:
            box["outcome"] = "refused"
            box["failure_class"] = exc.failure_class
            box["message"] = str(exc)[:200]
        box["elapsed_s"] = round(time.monotonic() - t0, 3)

    thread = threading.Thread(target=run_call)
    t0 = time.monotonic()
    thread.start()
    timeline = []
    first_poison = None
    try:
        while thread.is_alive():
            time.sleep(0.5)
            if not thread.is_alive():
                break
            probe_guard_state = ctx.probe(state, queue_timeout=0.1)
            cls = probe_guard_state.get("failure_class") or probe_guard_state["outcome"]
            timeline.append([round(time.monotonic() - t0, 2), cls])
            if cls == "queue_poisoned" and first_poison is None:
                first_poison = round(time.monotonic() - t0, 2)
        thread.join(timeout=30.0)
    finally:
        server.close()
    return {
        "configured_request_timeout_s": 1.0,
        "server_trickled_body_for_s": drip_seconds,
        "guarded_call": box,
        "call_outlived_its_timeout_by_factor": round(box.get("elapsed_s", 0.0) / 1.0, 1),
        "ticket_lifetime_s": 7.0,
        "concurrent_probe_timeline": timeline,
        "in_flight_call_declared_stale_and_queue_poisoned_at_s": first_poison,
    }


def case_lock_symlink_and_modes(ctx: Context) -> dict[str, Any]:
    d = _case_dir(ctx, "lock_symlink")
    state = d / "q.queue.json"
    victim = d / "victim-target.txt"
    os.symlink(victim, lock_path_for(state))
    probe = ctx.probe(state)
    lease = ctx.lr.LocalExecutionGuard._process_lease_path

    def mode(path: Path | None) -> str | None:
        if path is None or not path.exists():
            return None
        return oct(os.stat(path).st_mode & 0o777)

    modes = {"state_file": mode(state), "lock_target": mode(victim), "lease_file": mode(lease)}

    # What a second local user would hit (emulated by dropping our own permissions).
    d2 = _case_dir(ctx, "other_user_view")
    state2 = d2 / "q.queue.json"
    ctx.probe(state2)
    os.chmod(state2, 0)
    unreadable_state = ctx.probe(state2)
    os.chmod(state2, 0o600)
    os.chmod(lock_path_for(state2), 0o444)
    readonly_lock = ctx.probe(state2)
    os.chmod(lock_path_for(state2), 0o644)
    return {
        "lock_path_precreated_as_symlink_to_missing_file": True,
        "probe": probe,
        "symlink_target_was_created_by_guard": victim.exists(),
        "file_modes": modes,
        "caller_that_cannot_read_the_0600_state_file": unreadable_state,
        "caller_that_cannot_open_the_lock_file_for_append": readonly_lock,
        "note": "The permission cases emulate a second local user sharing the default /tmp state path.",
    }


def case_signals(ctx: Context) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, signum in (("SIGTERM", signal.SIGTERM), ("SIGHUP", signal.SIGHUP), ("SIGINT", signal.SIGINT), ("SIGKILL", signal.SIGKILL)):
        d = _case_dir(ctx, f"signal_{name}")
        state = d / "q.queue.json"
        ha = ctx.holder(state, hold=30.0)
        _expect_locked(ha)
        ha.signal(signum)
        rc = ha.wait(10.0)
        probe = ctx.probe(state, queue_timeout=0.3)
        ha.close()
        out[name] = {
            "holder_returncode": rc,
            "next_caller": probe.get("failure_class") or probe["outcome"],
            "left_queue_poisoned": probe.get("failure_class") == "queue_poisoned",
        }
    return out


def case_manual_reset_race(ctx: Context) -> dict[str, Any]:
    """Does deleting the state file by hand stick while guarded processes keep retrying?"""
    lr = ctx.lr
    trials = 12 if ctx.quick else 40
    workers = 4

    def run(label: str, poison_sleep: float) -> dict[str, Any]:
        d = _case_dir(ctx, f"manual_reset_race_{label}")
        state = d / "q.queue.json"
        stop = d / "STOP"
        guard = lr.LocalExecutionGuard(policy=lr.LocalGuardPolicy(queue_timeout_seconds=0.25), state_path=state)
        procs = [
            spawn_role(
                "chaos_worker",
                {
                    "state": str(state),
                    "evidence": str(d / "evidence.log"),
                    "token": str(d / "token"),
                    "stop": str(stop),
                    "parent": os.getpid(),
                    "seed": ctx.seed + 900 + i,
                    "queue_timeout": 0.25,
                    "holds": [0.0],
                    "spin": True,
                    "poison_sleep": poison_sleep,
                },
                env=ctx.env,
            )
            for i in range(workers)
        ]
        time.sleep(0.8)
        undone = took = missing = 0
        try:
            for _ in range(trials):
                guard.poison("adversarial_manual_reset_probe")
                time.sleep(0.02)
                try:
                    state.unlink()  # manual recovery, with callers still retrying
                except FileNotFoundError:
                    missing += 1
                    continue
                time.sleep(0.12)
                doc = read_state(state)
                if isinstance(doc, dict) and doc.get("poisoned") is not None:
                    undone += 1
                else:
                    took += 1
        finally:
            stop.write_text("x", encoding="utf-8")
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and any(p.poll() is None for p in procs):
                time.sleep(0.02)
            for proc in procs:
                kill_own(proc)
        attempted = trials - missing
        return {
            "retrying_processes": workers,
            "retry_interval_while_poisoned_s": poison_sleep,
            "manual_deletions_attempted": attempted,
            "deletions_silently_undone_(poison_written_back_by_in_flight_transaction)": undone,
            "deletions_that_took_effect": took,
            "undone_fraction": round(undone / max(1, attempted), 3),
        }

    return {
        "callers_retrying_in_a_tight_loop": run("spin", 0.0),
        "callers_retrying_every_50ms": run("polite", 0.05),
        "note": "a guard that rewrites the state at the end of every transaction puts the poison back after the "
        "unlink; see locked_reset_command for the supported recovery path",
    }


def case_locked_reset(ctx: Context) -> dict[str, Any]:
    """The supported recovery: ``LocalExecutionGuard.reset()`` under the queue lock."""
    lr = ctx.lr
    if not hasattr(lr.LocalExecutionGuard, "reset"):
        return {"skipped": "guard under test has no reset()"}
    out: dict[str, Any] = {}
    policy = lr.LocalGuardPolicy(queue_timeout_seconds=0.25)

    def attempt_reset(guard: Any) -> dict[str, Any]:
        try:
            report = guard.reset()
            return {"outcome": "reset", "cleared_poison": report.get("cleared_poison"), "state_was_invalid": report.get("state_was_invalid")}
        except lr.LocalRunnerError as exc:
            return {"outcome": "refused", "failure_class": exc.failure_class, "message": str(exc)[:160]}

    # 1. A live owner must survive a reset attempt, poisoned or not.
    d = _case_dir(ctx, "reset_live_owner")
    state = d / "q.queue.json"
    guard = lr.LocalExecutionGuard(policy=policy, state_path=state)
    ha = ctx.holder(state, hold=1.5)
    locked = _expect_locked(ha)
    plain = attempt_reset(guard)
    guard.poison("adversarial_reset_probe")
    poisoned = attempt_reset(guard)
    intruder = ctx.probe(state, queue_timeout=0.25)
    ha.expect(10.0)
    ha.close()
    after_exit = attempt_reset(guard)
    out["live_owner"] = {
        "owner_locked": locked is not None,
        "reset_while_owner_holds": plain,
        "reset_while_owner_holds_and_queue_poisoned": poisoned,
        "caller_after_refused_resets": intruder,
        "second_caller_admitted_while_owner_holds": intruder["outcome"] == "admitted",
        "reset_after_owner_released": after_exit,
        "usable_after_reset": ctx.probe(state)["outcome"] == "admitted",
    }

    # 2. Reset while other processes retry in a tight loop: does it stick?
    d = _case_dir(ctx, "reset_with_retriers")
    state = d / "q.queue.json"
    stop = d / "STOP"
    guard = lr.LocalExecutionGuard(policy=policy, state_path=state)
    trials = 12 if ctx.quick else 40
    procs = [
        spawn_role(
            "chaos_worker",
            {
                "state": str(state),
                "evidence": str(d / "evidence.log"),
                "token": str(d / "token"),
                "stop": str(stop),
                "parent": os.getpid(),
                "seed": ctx.seed + 950 + i,
                "queue_timeout": 0.25,
                "holds": [0.0],
                "spin": True,
                "poison_sleep": 0.0,
            },
            env=ctx.env,
        )
        for i in range(4)
    ]
    time.sleep(0.8)
    took = undone = refused = 0
    try:
        for _ in range(trials):
            guard.poison("adversarial_reset_probe")
            time.sleep(0.02)
            if attempt_reset(guard)["outcome"] != "reset":
                refused += 1
                continue
            time.sleep(0.12)
            doc = read_state(state)
            if isinstance(doc, dict) and doc.get("poisoned") is not None:
                undone += 1
            else:
                took += 1
    finally:
        stop.write_text("x", encoding="utf-8")
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and any(p.poll() is None for p in procs):
            time.sleep(0.02)
        for proc in procs:
            kill_own(proc)
    out["retriers_in_tight_loop"] = {
        "resets_attempted": trials,
        "resets_refused_because_a_retrier_held_the_slot": refused,
        "resets_that_took_effect": took,
        "resets_undone_by_an_in_flight_transaction": undone,
    }

    # 3. Reset is the way out of an unreadable state file.
    d = _case_dir(ctx, "reset_corrupt_state")
    state = d / "q.queue.json"
    state.write_bytes(b'{"schema_version": ')
    guard = lr.LocalExecutionGuard(policy=policy, state_path=state)
    out["corrupt_state"] = {
        "probe_before": ctx.probe(state),
        "reset": attempt_reset(guard),
        "probe_after": ctx.probe(state),
    }
    return out


def case_forged_lease_claim(ctx: Context) -> dict[str, Any]:
    """A same-user process that forges a lease claiming the slot (local DoS surface)."""
    lr = ctx.lr
    if not hasattr(lr.LocalExecutionGuard, "_find_live_claim"):
        return {"skipped": "guard under test does not record slot claims in lease files"}
    d = _case_dir(ctx, "forged_claim")
    state = d / "q.queue.json"
    key = os.path.realpath(state)
    forged = ctx.lease_dir / f"alcub3-local-ollama-process-{os.getppid()}-{uuid.uuid4().hex}.lease"
    fd = os.open(forged, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.write(fd, json.dumps({"pid": os.getppid(), "claims": {key: "f" * 32}}).encode() + b"\n")
        while_forged = ctx.probe(state, queue_timeout=0.25)
        doc = read_state(state)
    finally:
        os.close(fd)
        forged.unlink()
    after_forger_gone = ctx.probe(state, queue_timeout=0.25)
    return {
        "probe_while_forged_claim_is_flock_held": while_forged,
        "admitted_despite_claim": while_forged["outcome"] == "admitted",
        "state_shows_forged_owner": isinstance(doc, dict) and isinstance(doc.get("active"), dict),
        "probe_after_forger_released_its_lock": after_forger_gone,
        "note": "any process that can write the guard directory can also write poison into the state file, "
        "so this adds no privilege; it shows the claim is honoured and then fails closed",
    }


def run_experiment_3(ctx: Context) -> dict[str, Any]:
    slow: dict[str, Callable[[Context], dict[str, Any]]] = {
        "fork_child_inherits_lease_fd": case_fork_child_inherits_lease,
        "request_timeout_is_per_socket_op": case_request_timeout_is_per_socket_op,
    }
    if not ctx.quick:
        slow["long_hold_exceeds_ticket_expiry"] = case_long_hold_exceeds_ticket_expiry
    sequential: dict[str, Callable[[Context], dict[str, Any]]] = {
        "pid_reuse": case_pid_reuse,
        "state_file_shapes": case_state_file_shapes,
        "state_symlink": case_state_symlink,
        "state_deleted_or_replaced_mid_run": case_state_deleted_mid_run,
        "lock_unlinked_and_unbounded_flock_wait": case_lock_file_unlinked_and_unbounded_flock_wait,
        "sigstop_inside_transaction": case_sigstop_inside_transaction,
        "wall_clock_jump": case_wall_clock_jump,
        "fork_after_acquire": case_fork,
        "reentrancy": case_reentrancy,
        "long_state_path": case_long_state_path,
        "queue_slot_leak_after_killed_waiters": case_queue_slot_leak,
        "lease_tampering": case_lease_tampering,
        "guard_dir_mismatch": case_guard_dir_mismatch,
        "lock_symlink_and_file_modes": case_lock_symlink_and_modes,
        "signals_that_poison": case_signals,
        "manual_reset_race": case_manual_reset_race,
        "locked_reset_command": case_locked_reset,
        "forged_lease_claim": case_forged_lease_claim,
    }

    def guarded(name: str, fn: Callable[[Context], dict[str, Any]]) -> dict[str, Any]:
        t0 = time.monotonic()
        try:
            result = fn(ctx)
        except Exception:
            result = {"error": traceback.format_exc()[-1500:]}
        result["case_seconds"] = round(time.monotonic() - t0, 2)
        return result

    results: dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=max(1, len(slow))) as pool:
        futures = {name: pool.submit(guarded, name, fn) for name, fn in slow.items()}
        for name, fn in sequential.items():
            results[name] = guarded(name, fn)
        for name, future in futures.items():
            results[name] = future.result()
    if ctx.quick:
        results["long_hold_exceeds_ticket_expiry"] = {"skipped": "needs >7 s; run without --quick"}
    return {"name": "Experiment 3: edge cases found by reading the code", "cases": results}


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------
def other_stress_processes() -> list[str]:
    try:
        out = subprocess.run(["pgrep", "-fl", "adversarial_stress"], capture_output=True, text=True, check=False).stdout
    except OSError:
        return ["pgrep unavailable"]
    lines = []
    for line in out.splitlines():
        pid = line.split(" ", 1)[0]
        if pid.isdigit() and int(pid) != os.getpid():
            lines.append(line[:160])
    return lines


def headline(report: dict[str, Any]) -> dict[str, Any]:
    exps = report["experiments"]
    e1 = exps.get("experiment_1_sigkill_chaos", {})
    a = e1.get("analysis", {})
    e1b = exps.get("experiment_1b_transaction_hammer", {})
    e2 = exps.get("experiment_2_poison_semantics", {}).get("modes", {})
    return {
        "exp1_kills_total": a.get("kills_total"),
        "exp1_kills_inside_critical_section": a.get("kills_landed_inside_critical_section_(B_logged_E_never_logged)"),
        "exp1_kills_in_release_window": a.get("kills_landed_in_release_window_(E_logged_R_never_logged)"),
        "exp1_admissions": a.get("admissions_begin_records"),
        "exp1_poison_generations": a.get("poison_generations_(operator_resets_performed)"),
        "exp1_mutual_exclusion_held": a.get("mutual_exclusion", {}).get("invariant_held"),
        "exp1_max_concurrent_holders": a.get("mutual_exclusion", {}).get("max_concurrent_holders_from_evidence_log"),
        "exp1_unparseable_state_reads": e1.get("state_file_integrity", {}).get("unparseable_or_truncated_reads"),
        "exp1_lock_inode_divergence": e1.get("state_file_integrity", {}).get("lock_inode_divergence"),
        "exp1_leftover_temp_files": e1.get("leftovers", {}).get("temp_files_left_in_state_dir", {}).get("count"),
        "exp1_stall_events": len(e1.get("stall_events_gap_over_2s_while_not_in_no_reset_phase", [])),
        "exp1_aborted": e1.get("aborted"),
        "exp1b_kills": e1b.get("kills"),
        "exp1b_kills_between_temp_and_replace": e1b.get(
            "kills_verifiably_between_tempfile_create_and_os_replace_(leftover_temp_files)"
        ),
        "exp2_refused_after_one_transient_failure": {
            mode: f"{doc['healthy_calls_after_fault']['refused']}/{doc['healthy_calls_after_fault']['n']}"
            for mode, doc in e2.items()
        },
        "exp3_case_errors": [
            name
            for name, doc in exps.get("experiment_3_edge_cases", {}).get("cases", {}).items()
            if isinstance(doc, dict) and "error" in doc
        ],
    }


def coordinator_main(args: argparse.Namespace) -> int:
    output = Path(args.output).resolve()
    if output == FROZEN_RESULTS.resolve():
        print("refusing to overwrite the frozen results file", file=sys.stderr)
        return 2
    base = Path(args.scratch_base).resolve() if args.scratch_base else Path(tempfile.gettempdir()).resolve()
    base.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix=SCRATCH_PREFIX, dir=str(base))).resolve()
    (scratch / "tmp").mkdir()
    ctx = Context(scratch, quick=args.quick, seed=args.seed)

    # Bind the guard's lease directory BEFORE the module under test is imported, and keep
    # bytecode caches out of the repository.
    os.environ["ALCUB3_LOCAL_GUARD_DIR"] = str(ctx.lease_dir)
    sys.pycache_prefix = str(scratch / "pycache")
    ctx.lr = _import_runner()
    assert ctx.lr.SYSTEM_TEMP_ROOT == ctx.lease_dir, (ctx.lr.SYSTEM_TEMP_ROOT, ctx.lease_dir)

    selected = set(args.only.split(",")) if args.only else {"1", "1b", "2", "3"}
    report: dict[str, Any] = {
        "schema_version": "alcub3-local-guard-adversarial-stress-v1",
        "generated_at_utc": utc_now(),
        "mode": "quick" if args.quick else "full",
        "seed": args.seed,
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "scratch_filesystem": filesystem_of(scratch),
        },
        "experiments": {},
    }
    suite_t0 = time.monotonic()
    timings: dict[str, float] = {}
    try:
        plan: list[tuple[str, str, Callable[[Context], dict[str, Any]]]] = [
            ("1", "experiment_1_sigkill_chaos", run_experiment_1),
            ("1b", "experiment_1b_transaction_hammer", run_experiment_1b),
            ("2", "experiment_2_poison_semantics", run_experiment_2),
            ("3", "experiment_3_edge_cases", run_experiment_3),
        ]
        for key, name, fn in plan:
            if key not in selected:
                continue
            t0 = time.monotonic()
            try:
                report["experiments"][name] = fn(ctx)
            except Exception:
                report["experiments"][name] = {"error": traceback.format_exc()[-3000:]}
            timings[name] = round(time.monotonic() - t0, 2)
            print(f"[adversarial_stress] {name} done in {timings[name]}s", file=sys.stderr, flush=True)
    finally:
        still_running = reap_all_children()
        try:
            ctx.lr.LocalExecutionGuard._cleanup_process_lease()
        except Exception:
            pass
        # Grandchildren (fork cases) exit on their own stop files / deadlines; give them a moment.
        deadline = time.monotonic() + 6.0
        orphans = other_stress_processes()
        while orphans and time.monotonic() < deadline:
            time.sleep(0.25)
            orphans = other_stress_processes()
        shutil.rmtree(scratch, ignore_errors=True)

    report["suite_seconds"] = round(time.monotonic() - suite_t0, 2)
    report["experiment_seconds"] = timings
    report["process_hygiene"] = {
        "children_still_running_at_teardown_(killed)": still_running,
        "other_adversarial_stress_processes_after_teardown": orphans,
        "scratch_dir_removed": not scratch.exists(),
    }
    report["headline"] = headline(report)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=False, default=str) + "\n", encoding="utf-8")
    print(json.dumps({"status": "completed", "output": str(output), "suite_seconds": report["suite_seconds"], **report["headline"]}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Adversarial stress suite for the ALCUB3 local execution guard.")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="JSON results path (default: gitignored .bench_tmp/).")
    parser.add_argument("--quick", action="store_true", help="Short run (~1 min instead of ~2.5 min) with reduced durations and trial counts.")
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--scratch-base", type=Path, default=None, help="Parent for the fresh scratch dir (default: system temp).")
    parser.add_argument("--only", default=None, help="Comma-separated subset of experiments: 1,1b,2,3")
    parser.add_argument("--role", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--params", default="{}", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.role is not None:
        return ROLES[args.role](json.loads(args.params))
    return coordinator_main(args)


if __name__ == "__main__":
    raise SystemExit(main())
