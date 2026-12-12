from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from .audit import redact_payload, redact_text
from .source_packets import ROOT


LIVE_PROMOTION_TEMPLATE = "products/agent_engineering/fixtures/promotions/agent-engineering-epics.live-promotion.template.json"


def run_live_boundary_smoke() -> dict[str, Any]:
    argv = [
        "python3",
        "-m",
        "products.agent_engineering.promotion",
        LIVE_PROMOTION_TEMPLATE,
        "--execute-live",
        "--confirm-external-action",
        "--confirm-repository",
        "alcub3-local-guard",
    ]
    completed = subprocess.run(argv, cwd=ROOT, text=True, capture_output=True, check=False)
    blocked = (
        completed.returncode == 1
        and "PROMOTION_STATUS=blocked" in completed.stdout
        and "Traceback" not in completed.stdout
        and "Traceback" not in completed.stderr
    )
    return {
        "schema_version": "agent-engineering-live-boundary-smoke-v1",
        "status": "green" if blocked else "red",
        "argv": argv,
        "returncode": completed.returncode,
        "blocked_before_external_action": blocked,
        "stdout_tail": redact_text(completed.stdout or "")[-1000:],
        "stderr_tail": redact_text(completed.stderr or "")[-1000:],
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Verify live GitHub promotion blocks before external action.")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    report = run_live_boundary_smoke()
    if args.output:
        resolved = ROOT / args.output if not args.output.is_absolute() else args.output
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(json.dumps(redact_payload(report), indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(redact_payload(report), indent=2, sort_keys=True))
    else:
        print(f"LIVE_BOUNDARY_STATUS={report['status']}")
        print(f"blocked_before_external_action={str(report['blocked_before_external_action']).lower()}")
        print(f"returncode={report['returncode']}")
    return 0 if report["status"] == "green" else 1


if __name__ == "__main__":
    raise SystemExit(main())
