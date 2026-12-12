from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .contracts import ContractValidationError, validate_source_packet_files


ROOT = next(path for path in Path(__file__).resolve().parents if (path / "products" / "agent_engineering").is_dir())


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def repo_path(path: str | Path, root: str | Path = ROOT) -> Path:
    candidate = Path(path)
    if candidate.is_absolute():
        return candidate
    return Path(root) / candidate


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path: str | Path) -> dict[str, Any]:
    with repo_path(path).open("r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if not isinstance(payload, dict):
        raise ContractValidationError(f"{path} must contain a JSON object")
    return payload


def source_file_proofs(source_packet: dict[str, Any], root: str | Path = ROOT) -> list[dict[str, Any]]:
    validate_source_packet_files(source_packet, root)
    proofs = []
    for source in source_packet["sources"]:
        path = repo_path(source["path"], root)
        stat = path.stat()
        proofs.append(
            {
                "ref": source["ref"],
                "path": source["path"],
                "source_type": source.get("source_type"),
                "sha256": sha256_file(path),
                "byte_size": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z"),
            }
        )
    return proofs


def compile_source_packet(source_packet: dict[str, Any], root: str | Path = ROOT) -> dict[str, Any]:
    proofs = source_file_proofs(source_packet, root)
    return {
        "compiled_at": utc_now(),
        "source_packet_id": source_packet["source_packet_id"],
        "source_count": len(proofs),
        "allowed_use": source_packet["allowed_use"],
        "classification": source_packet["classification"],
        "claim_boundaries": source_packet["claim_boundaries"],
        "red_lines": source_packet["red_lines"],
        "sources": proofs,
    }


def compile_source_packet_file(path: str | Path, output: str | Path | None = None) -> dict[str, Any]:
    packet = load_json(path)
    compiled = compile_source_packet(packet)
    if output:
        out = repo_path(output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(compiled, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return compiled


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Compile an ALCUB3 source packet into file proofs.")
    parser.add_argument("source_packet", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true", help="Emit the full compiled packet.")
    args = parser.parse_args()

    compiled = compile_source_packet_file(args.source_packet, args.output)
    if args.json:
        print(json.dumps(compiled, indent=2, sort_keys=True))
    else:
        print(
            json.dumps(
                {
                    "source_packet_id": compiled["source_packet_id"],
                    "source_count": compiled["source_count"],
                    "status": "compiled",
                },
                sort_keys=True,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
