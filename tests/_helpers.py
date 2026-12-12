from __future__ import annotations

import importlib
import os
import pkgutil
import shutil
import sys
import unittest
import uuid
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TEST_SCRATCH_BASE = ROOT / ".unittest_tmp"


def make_workspace_tmpdir(prefix: str = "case-") -> Path:
    TEST_SCRATCH_BASE.mkdir(parents=True, exist_ok=True)
    path = TEST_SCRATCH_BASE / f"{prefix}{uuid.uuid4().hex[:10]}"
    path.mkdir(parents=True, exist_ok=True)
    return path


class ContractTestCase(unittest.TestCase):
    """Base unittest.TestCase with repo-local tempdirs and optional in-memory expiry refresh.

    Mirrors the production contract test behavior: checked-in approval/request/scope
    fixtures stay expired on disk (2026-07-08T00:00:00Z) so the real repo always fails
    closed, while structural contract tests refresh ``expires_at`` in memory unless the
    test opts out via ``real_contract_expiry = True`` or ``no_expiry_refresh()``.
    """

    real_contract_expiry: bool = False

    def setUp(self) -> None:
        super().setUp()
        self._stack = ExitStack()
        self.tmp_path = make_workspace_tmpdir(f"{self._testMethodName[:24]}-")
        self._stack.callback(shutil.rmtree, self.tmp_path, True)

        # Ensure local_runner process leases stay inside this test's isolated workspace dir.
        lease_dir = self.tmp_path / "leases"
        lease_dir.mkdir(parents=True, exist_ok=True)
        import products.agent_engineering.local_runner as local_runner

        local_runner.LocalExecutionGuard._cleanup_process_lease()
        self._stack.enter_context(patch.object(local_runner, "SYSTEM_TEMP_ROOT", lease_dir.resolve()))
        self._stack.enter_context(patch.dict(os.environ, {"ALCUB3_LOCAL_GUARD_DIR": str(lease_dir.resolve())}))
        self._stack.callback(local_runner.LocalExecutionGuard._cleanup_process_lease)

        if not self.real_contract_expiry:
            self._install_expiry_refresh()

    def tearDown(self) -> None:
        self._stack.close()
        super().tearDown()

    def _install_expiry_refresh(self) -> None:
        package = importlib.import_module("products.agent_engineering")
        for info in pkgutil.iter_modules(package.__path__):
            importlib.import_module(f"products.agent_engineering.{info.name}")

        canonical = importlib.import_module("products.agent_engineering.contracts").load_json

        def wrap(original):
            def _load_json(path):
                payload = original(path)
                if isinstance(payload, dict) and "expires_at" in payload:
                    payload["expires_at"] = (
                        datetime.now(timezone.utc) + timedelta(days=1)
                    ).strftime("%Y-%m-%dT%H:%M:%SZ")
                return payload

            return _load_json

        targets = [
            module
            for module in list(sys.modules.values())
            if getattr(module, "load_json", None) is canonical
        ]
        for module in targets:
            self._stack.enter_context(patch.object(module, "load_json", wrap(module.load_json)))
