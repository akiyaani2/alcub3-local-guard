from __future__ import annotations

import argparse
import json
from pathlib import Path

from .contracts import ContractValidationError, classify_contract, load_json
from .contracts import validate_source_packet_files, validate_task_contract_bundle


ROOT = next(path for path in Path(__file__).resolve().parents if (path / "products" / "agent_engineering").is_dir())


def validate_path(path: Path) -> tuple[str, Path]:
    payload = load_json(path)
    return classify_contract(payload), path


def validate_task_bundle(path: Path) -> tuple[str, Path]:
    task = load_json(path)
    source_packet = load_json(ROOT / task["source_packet_ref"])
    benchmark = load_json(ROOT / task["benchmark_suite_ref"])
    validate_task_contract_bundle(task, source_packet, benchmark, ROOT)
    return "TaskBundle", path


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate ALCUB3 agent-engineering contracts.")
    parser.add_argument("paths", nargs="+", type=Path)
    parser.add_argument("--json", action="store_true", help="Emit machine-readable validation output.")
    parser.add_argument("--check-files", action="store_true", help="For SourcePacket contracts, verify every source path exists.")
    parser.add_argument("--bundle", action="store_true", help="Treat each path as a TaskDescriptor and validate referenced bundle files.")
    args = parser.parse_args()

    results = []
    ok = True
    for path in args.paths:
        try:
            if args.bundle:
                contract_type, resolved = validate_task_bundle(path)
            else:
                contract_type, resolved = validate_path(path)
                if args.check_files and contract_type == "SourcePacket":
                    validate_source_packet_files(load_json(path), ROOT)
            results.append({"path": str(resolved), "status": "ok", "contract_type": contract_type})
        except (ContractValidationError, OSError, json.JSONDecodeError) as exc:
            ok = False
            results.append({"path": str(path), "status": "error", "error": str(exc)})

    if args.json:
        print(json.dumps({"ok": ok, "results": results}, indent=2, sort_keys=True))
    else:
        for result in results:
            if result["status"] == "ok":
                print(f"OK {result['contract_type']} {result['path']}")
            else:
                print(f"ERROR {result['path']}: {result['error']}")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
