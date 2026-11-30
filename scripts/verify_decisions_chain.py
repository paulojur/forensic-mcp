#!/usr/bin/env python3
"""Verify tamper-evident hash chain integrity in decisions.jsonl.

Validates:
1. Contiguous 1-based indexing (1, 2, 3, ...).
2. Correct prev_sha256 genesis value (64 zeros) and link to previous record_sha256.
3. Canonical recalculation of record_sha256 for each entry.

Exits with code 0 if fully integral; exits with code 1 indicating the record
index and violation reason if tampering or corruption is detected.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path
from typing import Any

GENESIS_PREV_HASH = "0" * 64


def compute_canonical_record_hash(record_dict: dict[str, Any]) -> str:
    """Calculate canonical SHA-256 for record excluding record_sha256."""
    copy_dict = {k: v for k, v in record_dict.items() if k != "record_sha256"}
    canonical_bytes = json.dumps(
        copy_dict,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def verify_chain(log_path: Path) -> tuple[bool, str, int]:
    """Verify integrity of the decisions log.

    Returns:
        (is_valid, message, failed_index)
    """
    if not log_path.exists():
        return False, f"File does not exist: {log_path}", 0

    lines = log_path.read_text(encoding="utf-8").strip().splitlines()
    if not lines:
        return True, "Decisions log is empty (0 records). Chain is trivially valid.", 0

    expected_prev = GENESIS_PREV_HASH

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue

        try:
            record = json.loads(stripped)
        except Exception as exc:
            return False, f"Invalid JSON on line {idx}: {exc}", idx

        # Check contiguous indexing
        rec_index = record.get("index")
        if rec_index != idx:
            return (
                False,
                f"Index sequence violation at line {idx}: expected index {idx}, got {rec_index}.",
                idx,
            )

        # Check prev_sha256 chaining
        rec_prev = record.get("prev_sha256")
        if not hmac.compare_digest(str(rec_prev), expected_prev):
            return (
                False,
                f"Broken hash chain at index {idx}: expected prev_sha256 '{expected_prev}', got '{rec_prev}'.",
                idx,
            )

        # Check record_sha256 integrity
        actual_hash = record.get("record_sha256")
        expected_hash = compute_canonical_record_hash(record)
        if not actual_hash or not hmac.compare_digest(str(actual_hash), expected_hash):
            return (
                False,
                f"Tampering detected at index {idx}: stored record_sha256 '{actual_hash}' does not match "
                f"recalculated canonical hash '{expected_hash}'.",
                idx,
            )

        anchor = (
            record.get("finding_id")
            or record.get("rpc_call_id")
            or record.get("session_id")
            or "unknown"
        )
        decision = record.get("decision", "unknown")
        print(
            f"  [OK] Registro {idx:03d} | Ancla: {anchor} | Decisión: {decision} | "
            f"Hash: {expected_hash[:16]}..."
        )

        expected_prev = expected_hash

    return True, f"Chain integrity verified: {len(lines)} records intact and unbroken.", 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify decisions.jsonl cryptographic chain integrity")
    parser.add_argument(
        "--file",
        help="Path to decisions.jsonl (overrides FORENSIC_MCP_DECISIONS_LOG)",
    )
    args = parser.parse_args()

    target_raw = args.file or os.environ.get("FORENSIC_MCP_DECISIONS_LOG", "decisions/decisions.jsonl")
    target_path = Path(target_raw).resolve()

    print(f"[*] Verifying cryptographic decisions chain: {target_path}")
    is_valid, message, failed_index = verify_chain(target_path)

    if is_valid:
        print(f"\n[+] RESUMEN: {message}")
        sys.exit(0)
    else:
        print(f"\n[-] VIOLACIÓN DETECTADA (Índice {failed_index}): {message}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

