"""Tests for decisions tamper-evident cryptographic hash chain."""

from __future__ import annotations

import json
from pathlib import Path

from forensic_mcp.ui_server import append_decision_record
from scripts.verify_decisions_chain import verify_chain


def test_decisions_chain_creation_and_tamper_detection(tmp_path: Path):
    """Writing 3 decisions produces a valid chain; modifying any record triggers violation at the exact index."""
    log_path = tmp_path / "decisions" / "decisions.jsonl"

    # 1. Record three decisions sequentially
    r1 = append_decision_record(log_path, "finding-001", "confirmado", "Integridad validada")
    r2 = append_decision_record(log_path, "finding-002", "descartado", "Falso positivo de fecha")
    r3 = append_decision_record(log_path, "finding-003", "confirmado", "Trojan detectado en Desktop")

    assert r1["index"] == 1
    assert r1["prev_sha256"] == "0" * 64
    assert r2["index"] == 2
    assert r2["prev_sha256"] == r1["record_sha256"]
    assert r3["index"] == 3
    assert r3["prev_sha256"] == r2["record_sha256"]

    # 2. Verify chain is currently intact
    is_valid, msg, failed_idx = verify_chain(log_path)
    assert is_valid is True
    assert failed_idx == 0
    assert "3 records intact" in msg

    # 3. Simulate tampering on record 2 (e.g. altering the decision or analyst note)
    lines = log_path.read_text(encoding="utf-8").splitlines()
    rec2 = json.loads(lines[1])
    rec2["decision"] = "confirmado"  # unauthorized tampering
    lines[1] = json.dumps(rec2, ensure_ascii=False)
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # 4. Verifier must detect tampering at record index 2
    is_valid_after, msg_after, failed_idx_after = verify_chain(log_path)
    assert is_valid_after is False
    assert failed_idx_after == 2
    assert "Tampering detected at index 2" in msg_after or "Broken hash chain at index" in msg_after


def test_decisions_chain_index_sequence_violation(tmp_path: Path):
    """Non-contiguous indices are immediately flagged."""
    log_path = tmp_path / "decisions" / "decisions.jsonl"
    append_decision_record(log_path, "finding-001", "confirmado", "Paso 1")

    # Inject line with index 5 instead of 2
    lines = log_path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["index"] = 5
    lines.append(json.dumps(rec))
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    is_valid, msg, failed_idx = verify_chain(log_path)
    assert is_valid is False
    assert failed_idx == 2
    assert "Index sequence violation at line 2" in msg

