from __future__ import annotations

import argparse
import atexit
import fcntl
import hashlib
import json
import math
import os
import stat
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from http.client import HTTPException
from pathlib import Path
from typing import Any, Iterator
from urllib.error import URLError
from urllib.parse import urlparse, urlunparse
from urllib.request import Request, urlopen

from .contracts import ContractValidationError, load_json, validate_approval_record
from .source_packets import ROOT


DEFAULT_APPROVAL = ROOT / "products/agent_engineering/fixtures/approvals/internal-dry-run.approval.json"
DEFAULT_ENDPOINT = "http://127.0.0.1:11434/api/generate"
DEFAULT_STATUS_DIR = ROOT / "artifacts/local-model-guard"
SYSTEM_TEMP_ROOT = Path(os.environ.get("ALCUB3_LOCAL_GUARD_DIR", "/tmp")).resolve()
DEFAULT_QUEUE_STATE = SYSTEM_TEMP_ROOT / "alcub3-local-ollama.queue.json"
RENEWAL_REQUEST = ROOT / "products/agent_engineering/fixtures/approval-requests/internal-dry-run-renewal.request.json"
MAX_RESPONSE_BYTES = 1_000_000
MAX_CLEANUP_RESPONSE_BYTES = 100_000
# How long a caller keeps waiting past an exchange's deadline, so that an
# ordinary socket timeout is reported as itself rather than as a deadline miss.
EXCHANGE_GRACE_SECONDS = 0.25
# Ollama unloads a model shortly after the response returns, so one immediate
# /api/ps check can see it still listed. The retries share the single
# cleanup_timeout_seconds budget; they never extend it.
CLEANUP_VERIFY_ATTEMPTS = 3
CLEANUP_RETRY_PAUSE_SECONDS = 0.1
LOCAL_REVIEW_ACTION = "run localhost-only Ollama review"


class LocalRunnerError(ValueError):
    """Raised when a local review cannot safely run."""

    def __init__(
        self,
        message: str,
        *,
        failure_class: str = "safety-policy",
        cleanup_verified: bool | None = None,
    ) -> None:
        super().__init__(message)
        self.failure_class = failure_class
        self.cleanup_verified = cleanup_verified


@dataclass(frozen=True)
class LocalGuardPolicy:
    max_concurrency: int = 1
    max_queue_depth: int = 2
    max_context_tokens: int = 8_192
    max_output_tokens: int = 512
    max_prompt_bytes: int = 7_680
    max_request_timeout_seconds: float = 60.0
    queue_timeout_seconds: float = 5.0
    cleanup_timeout_seconds: float = 5.0

    def __post_init__(self) -> None:
        integer_limits = {
            "max_concurrency": (self.max_concurrency, 1),
            "max_queue_depth": (self.max_queue_depth, 2),
            "max_context_tokens": (self.max_context_tokens, 8_192),
            "max_output_tokens": (self.max_output_tokens, 512),
            "max_prompt_bytes": (self.max_prompt_bytes, 7_680),
        }
        for name, (value, hard_maximum) in integer_limits.items():
            if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= hard_maximum:
                raise LocalRunnerError(
                    f"Local guard {name} must be an integer between 1 and {hard_maximum}",
                    failure_class="invalid_guard_policy",
                )
        duration_limits = {
            "max_request_timeout_seconds": (self.max_request_timeout_seconds, 60.0),
            "queue_timeout_seconds": (self.queue_timeout_seconds, 10.0),
            "cleanup_timeout_seconds": (self.cleanup_timeout_seconds, 5.0),
        }
        for name, (value, hard_maximum) in duration_limits.items():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= hard_maximum:
                raise LocalRunnerError(
                    f"Local guard {name} must be greater than 0 and at most {hard_maximum}",
                    failure_class="invalid_guard_policy",
                )
        if self.max_output_tokens >= self.max_context_tokens:
            raise LocalRunnerError(
                "Local guard output cap must be smaller than its context cap",
                failure_class="invalid_guard_policy",
            )
        if self.max_prompt_bytes > self.max_context_tokens - self.max_output_tokens:
            raise LocalRunnerError(
                "Local guard prompt byte cap must fit inside the context cap after output reservation",
                failure_class="invalid_guard_policy",
            )

    def to_dict(self) -> dict[str, int | float]:
        return asdict(self)


DEFAULT_GUARD_POLICY = LocalGuardPolicy()


QUEUE_SCHEMA_VERSION = "local-execution-queue-v3"
LEGACY_QUEUE_SCHEMA_VERSION = "local-execution-queue-v2"
LEASE_PREFIX = "alcub3-local-ollama-process-"
LEASE_SUFFIX = ".lease"
MAX_QUEUE_STATE_BYTES = 262_144
MAX_LEASE_RECORD_BYTES = 8_192
# Longest lifetime any ticket can legitimately be granted: the hard request,
# cleanup, and margin maxima enforced by LocalGuardPolicy.
MAX_TICKET_LIFETIME_SECONDS = 60.0 + 5.0 + 5.0
ORPHAN_MIN_AGE_SECONDS = 60.0
LOCK_POLL_MIN_SECONDS = 0.00005
LOCK_POLL_MAX_SECONDS = 0.001
LOCK_POLL_TIGHT_WINDOW_SECONDS = 0.1


def guard_clock() -> float:
    """Monotonic seconds that every process on this host reads identically.

    Ticket deadlines are compared across processes, so they cannot use
    ``time.time()`` (a clock step would expire a live owner) or
    ``time.monotonic()`` (its zero point is per-process on some builds).
    """
    try:
        return time.clock_gettime(time.CLOCK_MONOTONIC)
    except (AttributeError, OSError):
        return time.monotonic()


def _pid_exists(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


class LocalExecutionGuard:
    """Machine-wide FIFO admission guard for the local Ollama review lane.

    Three pieces of on-disk state cooperate:

    * ``<state>.lock`` serializes every read-modify-write of the queue state.
    * ``<state>`` (JSON) records the active ticket, the FIFO queue, and poison.
    * one lease file per process is flock-held for the life of the process and
      records which queue slots that process currently owns. The lease is what
      lets other processes tell a live owner from a dead one, and it lets the
      active ticket be rebuilt if the queue state is deleted or replaced while
      the owner is still running.
    """

    _thread_locks: dict[str, threading.Lock] = {}
    _thread_locks_guard = threading.Lock()
    _process_lease_guard = threading.Lock()
    _process_lease_handle: Any = None
    _process_lease_path: Path | None = None
    _process_lease_pid: int | None = None
    _process_claims: dict[str, str] = {}

    def __init__(
        self,
        policy: LocalGuardPolicy = DEFAULT_GUARD_POLICY,
        state_path: str | Path = DEFAULT_QUEUE_STATE,
    ) -> None:
        self.policy = policy
        # Resolve once so that two guards reaching the same queue through
        # different paths (a symlinked file or directory) share one lock file.
        self.state_path = Path(os.path.realpath(state_path))
        self.lock_path = self.state_path.with_suffix(f"{self.state_path.suffix}.lock")
        self._lock_key = str(self.state_path)

    @property
    def active_count(self) -> int:
        with self._state_transaction() as state:
            return 1 if state["active"] is not None else 0

    @property
    def queue_depth(self) -> int:
        with self._state_transaction() as state:
            return len(state["queue"])

    @staticmethod
    def _initial_state() -> dict[str, Any]:
        return {
            "schema_version": QUEUE_SCHEMA_VERSION,
            "next_sequence": 1,
            "active": None,
            "queue": [],
            "poisoned": None,
        }

    # ------------------------------------------------------------------
    # Per-process lease
    # ------------------------------------------------------------------

    @classmethod
    def _ensure_process_lease(cls) -> Path:
        pid = os.getpid()
        with cls._process_lease_guard:
            if (
                cls._process_lease_pid == pid
                and cls._process_lease_handle is not None
                and cls._process_lease_path is not None
            ):
                return cls._process_lease_path
            if cls._process_lease_handle is not None:
                # Inherited from a parent process: drop this copy of the
                # descriptor without unlocking the parent's lease.
                cls._process_lease_handle.close()
            cls._process_claims = {}
            SYSTEM_TEMP_ROOT.mkdir(parents=True, exist_ok=True)
            path = SYSTEM_TEMP_ROOT / f"{LEASE_PREFIX}{pid}-{uuid.uuid4().hex}{LEASE_SUFFIX}"
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            handle = os.fdopen(fd, "r+b", buffering=0)
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BaseException:
                handle.close()
                raise
            cls._process_lease_pid = pid
            cls._process_lease_path = path
            cls._process_lease_handle = handle
            cls._write_lease_record()
            return path

    @classmethod
    def _write_lease_record(cls) -> None:
        """Rewrite this process's lease record. Caller holds the lease guard."""
        record = json.dumps(
            {"pid": cls._process_lease_pid, "claims": cls._process_claims},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        fd = cls._process_lease_handle.fileno()
        # One positional write of the whole first line, then drop any tail left
        # by a longer previous record. Readers only parse the first line.
        os.pwrite(fd, record, 0)
        os.ftruncate(fd, len(record))

    @classmethod
    def _cleanup_process_lease(cls) -> None:
        with cls._process_lease_guard:
            handle = cls._process_lease_handle
            path = cls._process_lease_path
            # A forked child inherits these attributes. Unlocking or unlinking
            # there would release the parent's lease, so only the process that
            # created the lease may tear it down.
            owned = cls._process_lease_pid == os.getpid()
            if handle is not None:
                try:
                    if owned:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                finally:
                    handle.close()
            if owned and path is not None:
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
            cls._process_lease_handle = None
            cls._process_lease_path = None
            cls._process_lease_pid = None
            cls._process_claims = {}

    @classmethod
    def _after_fork_in_child(cls) -> None:
        """Detach a forked child from the parent's lease and lock objects."""
        handle = cls._process_lease_handle
        cls._thread_locks = {}
        cls._thread_locks_guard = threading.Lock()
        cls._process_lease_guard = threading.Lock()
        cls._process_lease_handle = None
        cls._process_lease_path = None
        cls._process_lease_pid = None
        cls._process_claims = {}
        if handle is not None:
            try:
                # Closes only the child's copy of the descriptor. Without this
                # the child would keep the parent's flock alive after the
                # parent died, hiding a dead owner until its ticket expired.
                handle.close()
            except OSError:
                pass

    def _set_claim(self, ticket_id: str) -> None:
        cls = type(self)
        cls._ensure_process_lease()
        with cls._process_lease_guard:
            cls._process_claims[self._lock_key] = ticket_id
            cls._write_lease_record()

    def _clear_claim(self, ticket_id: str) -> None:
        cls = type(self)
        with cls._process_lease_guard:
            if (
                cls._process_lease_pid != os.getpid()
                or cls._process_claims.get(self._lock_key) != ticket_id
            ):
                return
            del cls._process_claims[self._lock_key]
            if cls._process_lease_handle is not None:
                cls._write_lease_record()

    @staticmethod
    def _lease_pid(name: str) -> int | None:
        if not (name.startswith(LEASE_PREFIX) and name.endswith(LEASE_SUFFIX)):
            return None
        pid_text = name[len(LEASE_PREFIX):].split("-", 1)[0]
        return int(pid_text) if pid_text.isdigit() else None

    @staticmethod
    def _probe_lease(path: Path) -> tuple[bool | None, bytes]:
        """Report whether another process holds the lease, plus its first line.

        ``True``: a live process holds it. ``False``: the file is gone or no
        process holds it. ``None``: it exists but cannot be inspected.
        """
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return False, b""
        except OSError:
            return None, b""
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None, b""
            record = os.pread(fd, MAX_LEASE_RECORD_BYTES, 0).split(b"\n", 1)[0]
            try:
                # Shared, so concurrent probes never mistake each other for
                # the owner; the owner's exclusive lock still blocks it.
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                return True, record
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False, record
        except OSError:
            return None, b""
        finally:
            os.close(fd)

    @classmethod
    def _ticket_is_live(cls, ticket: dict[str, Any]) -> bool:
        remaining = ticket["expires_at"] - guard_clock()
        # A deadline further out than any ticket can be granted was not issued
        # during this boot (the monotonic clock restarted) or was forged.
        if remaining <= 0 or remaining > MAX_TICKET_LIFETIME_SECONDS + 1.0:
            return False
        try:
            lease_path = Path(ticket["lease_path"])
            valid = (
                lease_path.parent.resolve() == SYSTEM_TEMP_ROOT
                and cls._lease_pid(lease_path.name) is not None
            )
        except (OSError, ValueError, RuntimeError):
            valid = False
        if not valid:
            raise LocalRunnerError(
                "Local Ollama queue ticket has an invalid process lease path",
                failure_class="queue_state_invalid",
            )
        if ticket["pid"] == os.getpid() and lease_path == cls._ensure_process_lease():
            return True
        held, _record = cls._probe_lease(lease_path)
        if held is None:
            # Cannot be inspected: hold the slot until the ticket's own
            # deadline, which the lifetime ceiling above keeps short.
            return True
        if held:
            return True
        try:
            lease_path.unlink()
        except OSError:
            pass
        return False

    def _find_live_claim(self) -> tuple[int, str, Path] | None:
        """Find a live process whose lease says it owns this queue's slot."""
        cls = type(self)
        with cls._process_lease_guard:
            own_path = cls._process_lease_path if cls._process_lease_pid == os.getpid() else None
            own_ticket = cls._process_claims.get(self._lock_key) if own_path is not None else None
        if own_ticket is not None and own_path is not None:
            return os.getpid(), own_ticket, own_path
        try:
            names = [entry.name for entry in os.scandir(SYSTEM_TEMP_ROOT)]
        except OSError:
            return None
        for name in names:
            name_pid = cls._lease_pid(name)
            path = SYSTEM_TEMP_ROOT / name
            if name_pid is None or path == own_path:
                continue
            held, raw_record = cls._probe_lease(path)
            if held is False:
                if not _pid_exists(name_pid):
                    # Left behind by a killed process: nothing can claim it.
                    try:
                        path.unlink()
                    except OSError:
                        pass
                continue
            if not raw_record:
                continue
            try:
                record = json.loads(raw_record)
            except (ValueError, RecursionError):
                continue
            claims = record.get("claims") if isinstance(record, dict) else None
            ticket_id = claims.get(self._lock_key) if isinstance(claims, dict) else None
            if isinstance(ticket_id, str) and ticket_id:
                return name_pid, ticket_id, path
        return None

    def _restore_claimed_owner(self, state: dict[str, Any]) -> None:
        """Rebuild the active ticket if the state lost it but its owner is alive.

        Deleting or overwriting the queue state while a call is in flight would
        otherwise make the slot look free and admit a second caller.
        """
        if state["active"] is not None or state["poisoned"] is not None:
            return
        claim = self._find_live_claim()
        if claim is None:
            return
        pid, ticket_id, lease_path = claim
        self._remove_ticket(state, ticket_id)
        state["active"] = {
            "id": ticket_id,
            "sequence": 0,
            "pid": pid,
            "created_at": utc_now(),
            "expires_at": self._active_deadline(),
            "lease_path": str(lease_path),
        }

    # ------------------------------------------------------------------
    # Queue state
    # ------------------------------------------------------------------

    def _read_state(self) -> tuple[dict[str, Any], bool]:
        """Return the validated state and whether it must be written back."""
        try:
            fd = os.open(self.state_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return self._initial_state(), True
        except OSError as exc:
            raise LocalRunnerError(
                f"Local Ollama queue state is unreadable: {exc}",
                failure_class="queue_state_invalid",
            ) from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise LocalRunnerError(
                    "Local Ollama queue state is not a regular file",
                    failure_class="queue_state_invalid",
                )
            chunks: list[bytes] = []
            size = 0
            while size <= MAX_QUEUE_STATE_BYTES:
                chunk = os.read(fd, MAX_QUEUE_STATE_BYTES + 1 - size)
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
        except OSError as exc:
            raise LocalRunnerError(
                f"Local Ollama queue state is unreadable: {exc}",
                failure_class="queue_state_invalid",
            ) from exc
        finally:
            os.close(fd)
        if size > MAX_QUEUE_STATE_BYTES:
            raise LocalRunnerError(
                "Local Ollama queue state exceeds its size limit",
                failure_class="queue_state_invalid",
            )
        try:
            state = json.loads(b"".join(chunks).decode("utf-8"))
        except (ValueError, RecursionError) as exc:
            raise LocalRunnerError(
                f"Local Ollama queue state is unreadable: {exc}",
                failure_class="queue_state_invalid",
            ) from exc
        required = {"schema_version", "next_sequence", "active", "queue", "poisoned"}
        if (
            not isinstance(state, dict)
            or set(state) != required
            or state["schema_version"] not in (QUEUE_SCHEMA_VERSION, LEGACY_QUEUE_SCHEMA_VERSION)
            or isinstance(state["next_sequence"], bool)
            or not isinstance(state["next_sequence"], int)
            or not 1 <= state["next_sequence"] < 2**62
            or not isinstance(state["queue"], list)
            or (state["active"] is not None and not isinstance(state["active"], dict))
            or (state["poisoned"] is not None and not isinstance(state["poisoned"], dict))
        ):
            raise LocalRunnerError(
                "Local Ollama queue state does not match the supported schema",
                failure_class="queue_state_invalid",
            )
        tickets = [*state["queue"]]
        if state["active"] is not None:
            tickets.append(state["active"])
        if any(
            not isinstance(ticket, dict)
            or set(ticket) != {
                "id",
                "sequence",
                "pid",
                "created_at",
                "expires_at",
                "lease_path",
            }
            or not isinstance(ticket["id"], str)
            or isinstance(ticket["sequence"], bool)
            or not isinstance(ticket["sequence"], int)
            or isinstance(ticket["pid"], bool)
            or not isinstance(ticket["pid"], int)
            or not isinstance(ticket["created_at"], str)
            or isinstance(ticket["expires_at"], bool)
            or not isinstance(ticket["expires_at"], (int, float))
            or not math.isfinite(ticket["expires_at"])
            or not isinstance(ticket["lease_path"], str)
            for ticket in tickets
        ):
            raise LocalRunnerError(
                "Local Ollama queue contains an invalid ticket",
                failure_class="queue_state_invalid",
            )
        if state["schema_version"] == LEGACY_QUEUE_SCHEMA_VERSION:
            # v2 deadlines were wall-clock seconds; carry over the time each
            # ticket had left onto the shared monotonic clock.
            wall_now = time.time()
            for ticket in tickets:
                left = min(max(ticket["expires_at"] - wall_now, 0.0), MAX_TICKET_LIFETIME_SECONDS)
                ticket["expires_at"] = guard_clock() + left
            state["schema_version"] = QUEUE_SCHEMA_VERSION
            return state, True
        return state, False

    def _load_state(self) -> dict[str, Any]:
        return self._read_state()[0]

    def _write_state(self, state: dict[str, Any]) -> None:
        # Only the queue-lock holder writes, so one fixed temp name is enough,
        # and a writer killed mid-write leaves a single file the next writer
        # truncates and reuses instead of an ever-growing pile.
        temporary_path = self.state_path.with_name(f".{self.state_path.name}.tmp")
        try:
            fd = os.open(
                temporary_path,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                0o600,
            )
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(state, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_path, self.state_path)
        except OSError as exc:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass
            raise LocalRunnerError(
                f"Local Ollama queue state could not be persisted: {exc}",
                failure_class="queue_state_unavailable",
            ) from exc

    def _prune_stale_tickets(self, state: dict[str, Any]) -> None:
        state["queue"] = [
            ticket for ticket in state["queue"] if self._ticket_is_live(ticket)
        ]
        active = state["active"]
        if active is not None and not self._ticket_is_live(active):
            state["poisoned"] = {
                "failure_class": "stale_active_owner",
                "ticket_id": active["id"],
                "pid": active["pid"],
                "detected_at": utc_now(),
            }
            state["active"] = None

    def _sweep_orphans(self) -> dict[str, int]:
        """Remove files left behind by killed processes. Caller holds the queue lock."""
        removed = {"temp_files": 0, "lease_files": 0}
        cutoff = time.time() - ORPHAN_MIN_AGE_SECONDS
        temp_prefix = f".{self.state_path.name}."
        try:
            entries = list(os.scandir(self.state_path.parent))
        except OSError:
            entries = []
        for entry in entries:
            # State temp files only exist inside the queue lock, so any that
            # outlive the age floor belong to a writer that died mid-write
            # (including the randomly named ones written by older versions).
            if not (entry.name.startswith(temp_prefix) and entry.name.endswith(".tmp")):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISREG(info.st_mode) and info.st_mtime < cutoff:
                    os.unlink(entry.path)
                    removed["temp_files"] += 1
            except OSError:
                continue
        try:
            names = [entry.name for entry in os.scandir(SYSTEM_TEMP_ROOT)]
        except OSError:
            names = []
        for name in names:
            pid = self._lease_pid(name)
            if pid is None or pid == os.getpid() or _pid_exists(pid):
                continue
            path = SYSTEM_TEMP_ROOT / name
            held, _record = self._probe_lease(path)
            if held is False:
                try:
                    path.unlink()
                    removed["lease_files"] += 1
                except OSError:
                    continue
        return removed

    def _thread_lock(self) -> threading.Lock:
        cls = type(self)
        with cls._thread_locks_guard:
            return cls._thread_locks.setdefault(self._lock_key, threading.Lock())

    def _lock_wait_error(self, failure_class: str) -> LocalRunnerError:
        return LocalRunnerError(
            "Local Ollama queue lock wait exceeded its timeout",
            failure_class=failure_class,
        )

    def _open_queue_lock(self, deadline: float, failure_class: str) -> int:
        """Take the sidecar flock without ever blocking past ``deadline``.

        A blocking ``flock`` cannot be given a timeout, so this polls. Queue
        transactions last a millisecond or two, so the poll starts tight to
        keep hand-offs prompt and only backs off when a peer is clearly stuck.
        """
        waiting_since = time.monotonic()
        pause = LOCK_POLL_MIN_SECONDS
        while True:
            try:
                self.state_path.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
            except OSError as exc:
                raise LocalRunnerError(
                    f"Local Ollama queue state is unavailable: {exc}",
                    failure_class="queue_state_unavailable",
                ) from exc
            try:
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise self._lock_wait_error(failure_class) from None
                        time.sleep(pause)
                        if time.monotonic() - waiting_since > LOCK_POLL_TIGHT_WINDOW_SECONDS:
                            pause = min(pause * 2, LOCK_POLL_MAX_SECONDS)
                held = os.fstat(fd)
                try:
                    current = os.stat(self.lock_path, follow_symlinks=False)
                except FileNotFoundError:
                    current = None
                # If the lock file was unlinked or replaced while this process
                # waited, the flock it now holds excludes nobody: start over
                # on the file that is actually at the path.
                if current is not None and (current.st_dev, current.st_ino) == (held.st_dev, held.st_ino):
                    return fd
            except OSError as exc:
                os.close(fd)
                raise LocalRunnerError(
                    f"Local Ollama queue lock failed: {exc}",
                    failure_class="queue_state_unavailable",
                ) from exc
            except BaseException:
                os.close(fd)
                raise
            os.close(fd)
            if time.monotonic() >= deadline:
                raise self._lock_wait_error(failure_class)

    @contextmanager
    def _queue_lock(self, deadline: float | None, failure_class: str) -> Iterator[None]:
        if deadline is None:
            deadline = (
                time.monotonic()
                + self.policy.queue_timeout_seconds
                + self.policy.cleanup_timeout_seconds
            )
        thread_lock = self._thread_lock()
        if not thread_lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            raise self._lock_wait_error(failure_class)
        try:
            fd = self._open_queue_lock(deadline, failure_class)
            try:
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
        finally:
            thread_lock.release()

    @contextmanager
    def _state_transaction(
        self,
        deadline: float | None = None,
        failure_class: str = "queue_state_unavailable",
    ) -> Iterator[dict[str, Any]]:
        """Yield the queue state under the queue lock; persist it if it changed.

        ``deadline`` is a ``time.monotonic()`` instant after which waiting for
        the lock raises ``failure_class`` instead of blocking.
        """
        with self._queue_lock(deadline, failure_class):
            try:
                state, dirty = self._read_state()
                persisted = None if dirty else json.dumps(state, sort_keys=True)
                self._prune_stale_tickets(state)
                self._restore_claimed_owner(state)
                try:
                    yield state
                finally:
                    if json.dumps(state, sort_keys=True) != persisted:
                        self._write_state(state)
            except OSError as exc:
                raise LocalRunnerError(
                    f"Local Ollama queue lock failed: {exc}",
                    failure_class="queue_state_unavailable",
                ) from exc

    @staticmethod
    def _remove_ticket(state: dict[str, Any], ticket_id: str) -> None:
        state["queue"] = [
            ticket for ticket in state["queue"] if ticket["id"] != ticket_id
        ]

    def _reset_command(self) -> str:
        return (
            "python -m products.agent_engineering.local_runner reset "
            f"--state {self.state_path} --model <model>"
        )

    def _raise_if_poisoned(self, state: dict[str, Any]) -> None:
        record = state["poisoned"]
        if record is None:
            return
        cause = record.get("failure_class")
        detail = f"{cause if isinstance(cause, str) else 'unknown cause'}"
        if isinstance(record.get("detected_at"), str):
            detail += f", recorded {record['detected_at']}"
        if isinstance(record.get("pid"), int):
            detail += f" for pid {record['pid']}"
        raise LocalRunnerError(
            f"Local Ollama queue is poisoned ({detail}). Admission stays blocked until an "
            "operator confirms the guarded model is unloaded and runs: "
            f"{self._reset_command()}",
            failure_class="queue_poisoned",
            cleanup_verified=False,
        )

    def _active_deadline(self) -> float:
        return (
            guard_clock()
            + self.policy.max_request_timeout_seconds
            + self.policy.cleanup_timeout_seconds
            + 5.0
        )

    def _acquire(self) -> tuple[float, str]:
        started_at = time.monotonic()
        deadline = started_at + self.policy.queue_timeout_seconds
        ticket_id = uuid.uuid4().hex
        queued = False
        try:
            with self._state_transaction(deadline, "queue_timeout") as state:
                self._raise_if_poisoned(state)
                ticket = {
                    "id": ticket_id,
                    "sequence": state["next_sequence"],
                    "pid": os.getpid(),
                    "created_at": utc_now(),
                    "expires_at": guard_clock() + self.policy.queue_timeout_seconds,
                    "lease_path": str(self._ensure_process_lease()),
                }
                state["next_sequence"] += 1
                if state["active"] is None and not state["queue"]:
                    ticket["expires_at"] = self._active_deadline()
                    self._set_claim(ticket_id)
                    state["active"] = ticket
                    return 0.0, ticket_id
                if len(state["queue"]) >= self.policy.max_queue_depth:
                    raise LocalRunnerError(
                        "Local Ollama queue is full",
                        failure_class="queue_full",
                    )
                state["queue"].append(ticket)
                queued = True

            try:
                while True:
                    with self._state_transaction(deadline, "queue_timeout") as state:
                        self._raise_if_poisoned(state)
                        if (
                            state["active"] is None
                            and state["queue"]
                            and state["queue"][0]["id"] == ticket_id
                        ):
                            self._set_claim(ticket_id)
                            state["active"] = state["queue"].pop(0)
                            state["active"]["expires_at"] = self._active_deadline()
                            queued = False
                            return time.monotonic() - started_at, ticket_id
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise LocalRunnerError(
                            "Local Ollama queue wait exceeded its timeout",
                            failure_class="queue_timeout",
                        )
                    time.sleep(min(0.01, remaining))
            finally:
                if queued:
                    with self._state_transaction() as state:
                        self._remove_ticket(state, ticket_id)
        except BaseException:
            # Admission did not complete (or its state write failed): this
            # process must not keep advertising ownership of the slot.
            try:
                self._clear_claim(ticket_id)
            except OSError:
                pass
            raise

    def _release(self, ticket_id: str) -> None:
        try:
            with self._state_transaction() as state:
                active = state["active"]
                if (
                    active is not None
                    and active["id"] == ticket_id
                    and active["pid"] == os.getpid()
                ):
                    self._clear_claim(ticket_id)
                    state["active"] = None
                    return
                if state["poisoned"] is not None:
                    raise LocalRunnerError(
                        "Local Ollama lease was invalidated by a poisoned queue",
                        failure_class="queue_poisoned",
                        cleanup_verified=False,
                    )
                # The slot this caller held is recorded for someone else or for
                # nobody: exclusivity can no longer be vouched for, so fail
                # closed instead of quietly handing the slot back.
                state["poisoned"] = {
                    "failure_class": "lease_lost",
                    "ticket_id": ticket_id,
                    "pid": os.getpid(),
                    "detected_at": utc_now(),
                }
                raise LocalRunnerError(
                    "Local Ollama guard lost its active lease before release; the queue is now poisoned",
                    failure_class="lease_lost",
                    cleanup_verified=False,
                )
        finally:
            try:
                self._clear_claim(ticket_id)
            except OSError:
                pass

    def poison(self, failure_class: str) -> None:
        with self._state_transaction() as state:
            active = state["active"]
            state["poisoned"] = {
                "failure_class": failure_class,
                "ticket_id": active["id"] if active is not None else None,
                "pid": os.getpid(),
                "detected_at": utc_now(),
            }

    def reset(self) -> dict[str, Any]:
        """Clear poison (or an unreadable state) while holding the queue lock.

        This replaces deleting the state file by hand, which races with
        callers that are mid-transaction and discards the record of a live
        owner. The reset is refused while any live process still owns the
        slot: stop that process first.
        """
        with self._queue_lock(None, "queue_state_unavailable"):
            try:
                removed = self._sweep_orphans()
                state_was_invalid = False
                cleared: dict[str, Any] | None = None
                try:
                    state, _dirty = self._read_state()
                    self._prune_stale_tickets(state)
                    cleared = state["poisoned"]
                except LocalRunnerError as exc:
                    if exc.failure_class != "queue_state_invalid":
                        raise
                    state_was_invalid = True
                    state = self._initial_state()
                owner = state["active"]
                state["poisoned"] = None
                if owner is None:
                    self._restore_claimed_owner(state)
                    owner = state["active"]
                if owner is not None:
                    raise LocalRunnerError(
                        f"Local Ollama queue reset refused: pid {owner['pid']} still owns the slot. "
                        "Stop that process, then reset again.",
                        failure_class="reset_refused",
                    )
                self._write_state(state)
            except OSError as exc:
                raise LocalRunnerError(
                    f"Local Ollama queue lock failed: {exc}",
                    failure_class="queue_state_unavailable",
                ) from exc
        return {
            "status": "reset",
            "state_path": str(self.state_path),
            "cleared_poison": cleared,
            "state_was_invalid": state_was_invalid,
            "removed_orphans": removed,
        }

    @contextmanager
    def slot(self) -> Iterator[float]:
        queue_wait_seconds, ticket_id = self._acquire()
        owner_pid = os.getpid()
        try:
            yield queue_wait_seconds
        finally:
            # A child forked while the slot was held runs this block too. The
            # slot belongs to the parent, so only the parent may release it.
            if os.getpid() == owner_pid:
                self._release(ticket_id)


DEFAULT_EXECUTION_GUARD = LocalExecutionGuard()
atexit.register(LocalExecutionGuard._cleanup_process_lease)
if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=LocalExecutionGuard._after_fork_in_child)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def stable_digest(payload: Any) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def repo_path(path: str | Path) -> Path:
    candidate = Path(path)
    return candidate if candidate.is_absolute() else ROOT / candidate


def validate_loopback_endpoint(endpoint: str) -> str:
    parsed = urlparse(endpoint)
    if parsed.scheme != "http":
        raise LocalRunnerError("Local Ollama endpoint must use http")
    if parsed.hostname not in {"127.0.0.1", "::1"}:
        raise LocalRunnerError("Local Ollama endpoint must use a literal loopback address")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise LocalRunnerError("Local Ollama endpoint must not include credentials, query, or fragment")
    if parsed.path != "/api/generate":
        raise LocalRunnerError("Local Ollama endpoint must target /api/generate")
    try:
        port = parsed.port
    except ValueError as exc:
        raise LocalRunnerError("Local Ollama endpoint must include a valid port") from exc
    if port is None or not 1 <= port <= 65535:
        raise LocalRunnerError("Local Ollama endpoint must include a valid port")
    return endpoint


def load_local_review_task(path: str | Path) -> dict[str, Any]:
    task = load_json(repo_path(path))
    required = {
        "schema_version",
        "task_id",
        "model",
        "prompt",
        "data_classification",
        "external_actions_authorized",
        "credential_use",
    }
    missing = sorted(required - task.keys())
    if missing:
        raise LocalRunnerError(f"Local review task missing required keys: {', '.join(missing)}")
    if task["schema_version"] != "local-review-task-v1":
        raise LocalRunnerError("Local review task has an unsupported schema_version")
    if not all(isinstance(task[key], str) and task[key].strip() for key in ("task_id", "model", "prompt")):
        raise LocalRunnerError("Local review task task_id, model, and prompt must be non-empty strings")
    if task["data_classification"] != "synthetic-public-safe":
        raise LocalRunnerError("Local review task must use synthetic-public-safe data")
    if task["external_actions_authorized"] is not False or task["credential_use"] != "none":
        raise LocalRunnerError("Local review task must prohibit external actions and credentials")
    return task


def validate_prompt_budget(prompt: str, policy: LocalGuardPolicy) -> None:
    prompt_bytes = len(prompt.encode("utf-8"))
    if prompt_bytes > policy.max_prompt_bytes:
        raise LocalRunnerError(
            f"Local review prompt is {prompt_bytes} bytes; cap is {policy.max_prompt_bytes} bytes",
            failure_class="context_cap_exceeded",
        )


def build_snapshot(
    task: dict[str, Any],
    policy: LocalGuardPolicy = DEFAULT_GUARD_POLICY,
) -> dict[str, Any]:
    validate_prompt_budget(task["prompt"], policy)
    request = {
        "model": task["model"],
        "prompt": task["prompt"],
        "stream": False,
        "keep_alive": 0,
        "options": {
            "temperature": 0,
            "num_ctx": policy.max_context_tokens,
            "num_predict": policy.max_output_tokens,
        },
    }
    return {
        "schema_version": "local-review-snapshot-v2",
        "task_id": task["task_id"],
        "model": task["model"],
        "request": request,
        "request_digest": stable_digest(request),
        "guard_policy": policy.to_dict(),
        "data_classification": task["data_classification"],
        "external_actions_authorized": False,
        "credential_use": "none",
        "endpoint_policy": "loopback-only",
    }


def snapshot_guard_policy(snapshot: dict[str, Any]) -> LocalGuardPolicy:
    payload = snapshot.get("guard_policy")
    if not isinstance(payload, dict):
        raise LocalRunnerError(
            "Local review snapshot must include a guard policy",
            failure_class="invalid_guard_policy",
        )
    expected_keys = set(LocalGuardPolicy.__dataclass_fields__)
    if set(payload) != expected_keys:
        raise LocalRunnerError(
            "Local review snapshot guard policy keys do not match the supported policy",
            failure_class="invalid_guard_policy",
        )
    try:
        return LocalGuardPolicy(**payload)
    except TypeError as exc:
        raise LocalRunnerError(
            "Local review snapshot guard policy is invalid",
            failure_class="invalid_guard_policy",
        ) from exc


def validate_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    required = {
        "schema_version",
        "task_id",
        "model",
        "request",
        "request_digest",
        "guard_policy",
        "data_classification",
        "external_actions_authorized",
        "credential_use",
        "endpoint_policy",
    }
    missing = sorted(required - snapshot.keys())
    if missing:
        raise LocalRunnerError(f"Local review snapshot missing required keys: {', '.join(missing)}")
    if snapshot["schema_version"] != "local-review-snapshot-v2":
        raise LocalRunnerError("Local review snapshot has an unsupported schema_version")
    if snapshot["data_classification"] != "synthetic-public-safe":
        raise LocalRunnerError("Local review snapshot must use synthetic-public-safe data")
    if snapshot["external_actions_authorized"] is not False or snapshot["credential_use"] != "none":
        raise LocalRunnerError("Local review snapshot must prohibit external actions and credentials")
    if snapshot["endpoint_policy"] != "loopback-only":
        raise LocalRunnerError("Local review snapshot must retain the loopback-only policy")
    request = snapshot["request"]
    policy = snapshot_guard_policy(snapshot)
    if not isinstance(request, dict) or request.get("model") != snapshot["model"]:
        raise LocalRunnerError("Local review snapshot request must match its model")
    expected_options = {
        "temperature": 0,
        "num_ctx": policy.max_context_tokens,
        "num_predict": policy.max_output_tokens,
    }
    if (
        request.get("stream") is not False
        or request.get("keep_alive") != 0
        or request.get("options") != expected_options
    ):
        raise LocalRunnerError("Local review snapshot request must be deterministic")
    if not isinstance(request.get("prompt"), str) or not request["prompt"].strip():
        raise LocalRunnerError("Local review snapshot request must include a prompt")
    validate_prompt_budget(request["prompt"], policy)
    if snapshot["request_digest"] != stable_digest(request):
        raise LocalRunnerError("Local review snapshot request digest does not match")
    return snapshot


def replay_snapshot(path: str | Path) -> dict[str, Any]:
    snapshot = validate_snapshot(load_json(repo_path(path)))
    return {
        "status": "replayed",
        "task_id": snapshot["task_id"],
        "model": snapshot["model"],
        "request_digest": snapshot["request_digest"],
        "external_actions_authorized": False,
        "credential_use": "none",
        "endpoint_policy": "loopback-only",
    }


def require_active_internal_approval(approval_path: str | Path, task_id: str) -> dict[str, Any]:
    try:
        approval = validate_approval_record(load_json(repo_path(approval_path)))
    except ContractValidationError as exc:
        if "is expired" in str(exc):
            raise LocalRunnerError(
                f"Internal dry-run approval is expired; renewal is required: {RENEWAL_REQUEST.relative_to(ROOT)}"
            ) from exc
        raise LocalRunnerError(str(exc)) from exc
    if approval["task_id"] != task_id:
        raise LocalRunnerError("Internal dry-run approval task_id does not match local review task")
    if approval["decision"] != "approved-internal-dry-run":
        raise LocalRunnerError("Local Ollama review requires an approved-internal-dry-run approval")
    if approval["external_actions_authorized"] or approval["credential_use_authorized"] or approval["network_authorized"]:
        raise LocalRunnerError("Local Ollama review approval must not authorize network, credentials, or external actions")
    if LOCAL_REVIEW_ACTION not in approval["allowed_actions"]:
        raise LocalRunnerError("Internal dry-run approval does not authorize localhost-only Ollama review")
    return approval


def cleanup_endpoint(endpoint: str) -> str:
    parsed = urlparse(endpoint)
    return urlunparse(parsed._replace(path="/api/ps"))


def canonical_ollama_model_name(model: str) -> str:
    if "@" in model or ":" in model.rsplit("/", 1)[-1]:
        return model
    return f"{model}:latest"


def _read_bounded(response: Any, limit: int, deadline: float) -> bytes:
    read_some = getattr(response, "read1", None)
    if read_some is None:
        return response.read(limit)
    chunks: list[bytes] = []
    size = 0
    while size < limit:
        if time.monotonic() >= deadline:
            raise TimeoutError("response body was still arriving at the exchange deadline")
        chunk = read_some(min(65_536, limit - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


def _bounded_exchange(request: Request, timeout_seconds: float, limit: int) -> bytes:
    """Run one HTTP exchange under a wall-clock deadline and return its body.

    ``urlopen(timeout=...)`` bounds each socket operation, not the exchange: a
    peer that keeps sending a byte just inside the timeout can hold the caller
    many times longer than the limit. The exchange therefore runs on a worker
    thread, and the caller stops waiting for it at the deadline. An abandoned
    worker ends at its next socket timeout or deadline check.
    """
    deadline = time.monotonic() + timeout_seconds
    outcome: dict[str, Any] = {}

    def exchange() -> None:
        try:
            with urlopen(request, timeout=timeout_seconds) as response:
                outcome["body"] = _read_bounded(response, limit, deadline)
        except BaseException as exc:  # re-raised on the calling thread
            outcome["error"] = exc

    worker = threading.Thread(target=exchange, name="local-ollama-exchange", daemon=True)
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()) + EXCHANGE_GRACE_SECONDS)
    if worker.is_alive():
        raise TimeoutError("exchange exceeded its wall-clock deadline")
    if "error" in outcome:
        raise outcome["error"]
    return outcome["body"]


def verify_model_unloaded(
    endpoint: str,
    model: str,
    timeout_seconds: float,
    attempts: int = 1,
) -> None:
    """Confirm through ``/api/ps`` that ``model`` is no longer loaded.

    With ``attempts`` above one, a failed check is repeated after a short pause
    for as long as the ``timeout_seconds`` budget lasts.
    """
    deadline = time.monotonic() + timeout_seconds
    remaining = timeout_seconds
    for attempt in range(1, max(1, attempts) + 1):
        try:
            _verify_model_unloaded_once(endpoint, model, remaining)
            return
        except LocalRunnerError:
            pause = CLEANUP_RETRY_PAUSE_SECONDS * attempt
            remaining = deadline - time.monotonic() - pause
            if attempt >= attempts or remaining <= 0:
                raise
            time.sleep(pause)


def _verify_model_unloaded_once(
    endpoint: str,
    model: str,
    timeout_seconds: float,
) -> None:
    request = Request(cleanup_endpoint(endpoint), method="GET")
    try:
        body = _bounded_exchange(request, timeout_seconds, MAX_CLEANUP_RESPONSE_BYTES + 1)
    except (TimeoutError, URLError, OSError, HTTPException) as exc:
        reason = exc.reason if isinstance(exc, URLError) else str(exc)
        raise LocalRunnerError(
            f"Local Ollama cleanup check failed: {reason}",
            failure_class="cleanup_unverified",
            cleanup_verified=False,
        ) from exc
    if len(body) > MAX_CLEANUP_RESPONSE_BYTES:
        raise LocalRunnerError(
            "Local Ollama cleanup response exceeds the local response limit",
            failure_class="cleanup_unverified",
            cleanup_verified=False,
        )
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise LocalRunnerError(
            "Local Ollama cleanup response is not valid JSON",
            failure_class="cleanup_unverified",
            cleanup_verified=False,
        ) from exc
    models = payload.get("models") if isinstance(payload, dict) else None
    if not isinstance(models, list) or not all(isinstance(item, dict) for item in models):
        raise LocalRunnerError(
            "Local Ollama cleanup response must contain a models list",
            failure_class="cleanup_unverified",
            cleanup_verified=False,
        )
    loaded_names = set()
    for item in models:
        names = [
            name
            for name in (item.get("name"), item.get("model"))
            if isinstance(name, str) and name.strip()
        ]
        if not names:
            raise LocalRunnerError(
                "Local Ollama cleanup response contains a model without an identity",
                failure_class="cleanup_unverified",
                cleanup_verified=False,
            )
        loaded_names.update(canonical_ollama_model_name(name) for name in names)
    if canonical_ollama_model_name(model) in loaded_names:
        raise LocalRunnerError(
            f"Local Ollama model remained loaded after guarded call: {model}",
            failure_class="cleanup_failed",
            cleanup_verified=False,
        )


def call_local_ollama(
    snapshot: dict[str, Any],
    endpoint: str,
    timeout_seconds: float = 10.0,
    guard: LocalExecutionGuard = DEFAULT_EXECUTION_GUARD,
) -> dict[str, Any]:
    validate_snapshot(snapshot)
    endpoint = validate_loopback_endpoint(endpoint)
    policy = snapshot_guard_policy(snapshot)
    if guard.policy != policy:
        raise LocalRunnerError(
            "Local Ollama execution guard does not match the snapshot guard policy",
            failure_class="invalid_guard_policy",
        )
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not 0 < timeout_seconds <= policy.max_request_timeout_seconds
    ):
        raise LocalRunnerError(
            f"Local Ollama timeout must be greater than 0 and at most {policy.max_request_timeout_seconds}",
            failure_class="invalid_timeout",
        )
    request = Request(
        endpoint,
        data=json.dumps(snapshot["request"], sort_keys=True, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    body = b""
    call_error: LocalRunnerError | None = None
    with guard.slot() as queue_wait_seconds:
        try:
            body = _bounded_exchange(request, timeout_seconds, MAX_RESPONSE_BYTES + 1)
        except TimeoutError as exc:
            call_error = LocalRunnerError(
                "Local Ollama call exceeded its request timeout",
                failure_class="request_timeout",
            )
        except URLError as exc:
            failure_class = "request_timeout" if isinstance(exc.reason, TimeoutError) else "provider_unavailable"
            call_error = LocalRunnerError(
                f"Local Ollama call failed: {exc.reason}",
                failure_class=failure_class,
            )
        except (OSError, HTTPException) as exc:
            call_error = LocalRunnerError(
                f"Local Ollama transport failed: {exc}",
                failure_class="transport_error",
            )
        finally:
            try:
                verify_model_unloaded(
                    endpoint,
                    snapshot["model"],
                    policy.cleanup_timeout_seconds,
                    attempts=CLEANUP_VERIFY_ATTEMPTS,
                )
            except LocalRunnerError as cleanup_error:
                guard.poison(cleanup_error.failure_class)
                if call_error is not None:
                    raise LocalRunnerError(
                        f"{call_error}; cleanup could not be verified: {cleanup_error}",
                        failure_class=cleanup_error.failure_class,
                        cleanup_verified=False,
                    ) from cleanup_error
                raise
        if call_error is not None:
            call_error.cleanup_verified = True
            raise call_error

    if len(body) > MAX_RESPONSE_BYTES:
        raise LocalRunnerError(
            "Local Ollama response exceeds the local response limit",
            failure_class="response_too_large",
            cleanup_verified=True,
        )
    try:
        payload = json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise LocalRunnerError(
            "Local Ollama response is not valid JSON",
            failure_class="invalid_response",
            cleanup_verified=True,
        ) from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("response"), str):
        raise LocalRunnerError(
            "Local Ollama response must contain a string response",
            failure_class="invalid_response",
            cleanup_verified=True,
        )
    return {
        "status": "succeeded",
        "provider": "local-ollama-review",
        "task_id": snapshot["task_id"],
        "model": snapshot["model"],
        "endpoint": endpoint,
        "request_digest": snapshot["request_digest"],
        "response": payload["response"],
        "queue_wait_ms": round(queue_wait_seconds * 1000, 3),
        "cleanup_verified": True,
        "guard_policy": policy.to_dict(),
        "external_actions_authorized": False,
        "credential_use": "none",
        "network_scope": "loopback-only",
    }


def status_record(
    snapshot: dict[str, Any],
    *,
    result: dict[str, Any] | None = None,
    error: LocalRunnerError | None = None,
) -> dict[str, Any]:
    if (result is None) == (error is None):
        raise ValueError("Status record requires exactly one of result or error")
    record = {
        "schema_version": "local-review-status-v1",
        "generated_at": utc_now(),
        "status": "succeeded" if result is not None else "blocked",
        "provider": "local-ollama-review",
        "task_id": snapshot["task_id"],
        "model": snapshot["model"],
        "request_digest": snapshot["request_digest"],
        "guard_policy": snapshot["guard_policy"],
        "external_actions_authorized": False,
        "credential_use": "none",
        "network_scope": "loopback-only",
    }
    if result is not None:
        record.update(
            {
                "queue_wait_ms": result["queue_wait_ms"],
                "cleanup_verified": result["cleanup_verified"],
                "failure_class": None,
            }
        )
    else:
        record.update(
            {
                "queue_wait_ms": None,
                "cleanup_verified": error.cleanup_verified,
                "failure_class": error.failure_class,
                "error": str(error),
            }
        )
    return record


def write_status_record(
    snapshot: dict[str, Any],
    output_path: str | Path,
    *,
    result: dict[str, Any] | None = None,
    error: LocalRunnerError | None = None,
) -> Path:
    output = repo_path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=output.parent,
            prefix=f".{output.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            json.dump(status_record(snapshot, result=result, error=error), handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, output)
    except OSError as exc:
        raise LocalRunnerError(
            f"Could not persist local review status artifact: {exc}",
            failure_class="status_artifact_write_failed",
            cleanup_verified=result.get("cleanup_verified") if result else error.cleanup_verified if error else None,
        ) from exc
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()
    return output


def default_status_output(snapshot: dict[str, Any]) -> Path:
    digest = snapshot.get("request_digest") or stable_digest(
        {"task_id": snapshot["task_id"], "model": snapshot["model"]}
    )
    return DEFAULT_STATUS_DIR / (
        f"{time.time_ns()}-{digest[:12]}-{uuid.uuid4().hex[:8]}.json"
    )


def run_local_review(
    task_path: str | Path,
    approval_path: str | Path = DEFAULT_APPROVAL,
    endpoint: str = DEFAULT_ENDPOINT,
    timeout_seconds: float = 10.0,
    status_output: str | Path | None = None,
    guard: LocalExecutionGuard = DEFAULT_EXECUTION_GUARD,
) -> dict[str, Any]:
    task = load_local_review_task(task_path)
    preflight_snapshot = {
        "task_id": task["task_id"],
        "model": task["model"],
        "request_digest": None,
        "guard_policy": guard.policy.to_dict(),
    }
    try:
        snapshot = build_snapshot(task, guard.policy)
    except LocalRunnerError as exc:
        resolved_status_output = status_output or default_status_output(preflight_snapshot)
        write_status_record(preflight_snapshot, resolved_status_output, error=exc)
        raise
    resolved_status_output = status_output or default_status_output(snapshot)
    try:
        require_active_internal_approval(approval_path, task["task_id"])
        result = call_local_ollama(snapshot, endpoint, timeout_seconds, guard)
    except LocalRunnerError as exc:
        write_status_record(snapshot, resolved_status_output, error=exc)
        raise
    status_path = write_status_record(snapshot, resolved_status_output, result=result)
    result["status_artifact"] = str(status_path.relative_to(ROOT)) if status_path.is_relative_to(ROOT) else str(status_path)
    return result


def write_snapshot(task_path: str | Path, output_path: str | Path) -> dict[str, Any]:
    task = load_local_review_task(task_path)
    snapshot = build_snapshot(task)
    output = repo_path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return snapshot


def reset_local_queue(
    state_path: str | Path = DEFAULT_QUEUE_STATE,
    endpoint: str = DEFAULT_ENDPOINT,
    models: list[str] | tuple[str, ...] = (),
    unverified: bool = False,
    policy: LocalGuardPolicy = DEFAULT_GUARD_POLICY,
) -> dict[str, Any]:
    """Operator recovery for a poisoned or unreadable queue.

    Poison means a guarded call ended without proof that its model unloaded,
    so the reset repeats that proof for every named model before clearing it.
    ``unverified`` skips the check for the case where Ollama itself is gone.
    """
    if not models and not unverified:
        raise LocalRunnerError(
            "Queue reset needs --model <name> to re-check /api/ps, or --unverified to skip that check",
            failure_class="reset_refused",
        )
    endpoint = validate_loopback_endpoint(endpoint)
    for model in models:
        verify_model_unloaded(endpoint, model, policy.cleanup_timeout_seconds)
    report = LocalExecutionGuard(policy, state_path).reset()
    report["cleanup_verified_models"] = list(models)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run, snapshot, or replay a guarded localhost-only Ollama review.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    replay_parser = subparsers.add_parser("replay")
    replay_parser.add_argument("snapshot", type=Path)

    snapshot_parser = subparsers.add_parser("snapshot")
    snapshot_parser.add_argument("task", type=Path)
    snapshot_parser.add_argument("--output", required=True, type=Path)

    review_parser = subparsers.add_parser("review")
    review_parser.add_argument("task", type=Path)
    review_parser.add_argument("--approval", type=Path, default=DEFAULT_APPROVAL)
    review_parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    review_parser.add_argument("--timeout-seconds", type=float, default=10.0)
    review_parser.add_argument(
        "--status-output",
        type=Path,
        help="Optional proof path; defaults to a unique record under artifacts/local-model-guard.",
    )

    reset_parser = subparsers.add_parser(
        "reset",
        help="Clear a poisoned or unreadable queue under the queue lock (refused while a live owner holds the slot).",
    )
    reset_parser.add_argument("--state", type=Path, default=DEFAULT_QUEUE_STATE)
    reset_parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    reset_parser.add_argument(
        "--model",
        action="append",
        default=[],
        help="Model that must be absent from /api/ps before the reset proceeds; repeatable.",
    )
    reset_parser.add_argument(
        "--unverified",
        action="store_true",
        help="Reset without re-checking /api/ps.",
    )

    args = parser.parse_args()
    try:
        if args.command == "reset":
            report = reset_local_queue(args.state, args.endpoint, args.model, args.unverified)
            print("LOCAL_QUEUE_STATUS=reset")
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0
    except (LocalRunnerError, OSError) as exc:
        print("LOCAL_QUEUE_STATUS=reset-refused")
        print(f"error={exc}")
        return 1
    try:
        if args.command == "replay":
            report = replay_snapshot(args.snapshot)
            print("REPLAY_STATUS=replayed")
        elif args.command == "snapshot":
            report = write_snapshot(args.task, args.output)
            print("SNAPSHOT_STATUS=created")
        else:
            report = run_local_review(
                args.task,
                args.approval,
                args.endpoint,
                args.timeout_seconds,
                args.status_output,
            )
            print("LOCAL_REVIEW_STATUS=succeeded")
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    except (LocalRunnerError, OSError, json.JSONDecodeError) as exc:
        print("LOCAL_REVIEW_STATUS=blocked")
        print(f"error={exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
