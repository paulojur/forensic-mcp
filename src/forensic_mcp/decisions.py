"""Unified tamper-evident hash chain for human analyst decisions (UI and CLI agent).

Uses an in-process RLock combined with an inter-process advisory file lock
(fcntl.flock on POSIX/WSL). On Windows, where fcntl is unavailable, locking
degrades gracefully to the in-process RLock with explicit documentation.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any, Iterator, Literal

from forensic_mcp.models import utc_now_iso

try:
    import fcntl as _fcntl
except ImportError:  # Windows does not provide fcntl; degrade to in-process lock only.
    _fcntl = None  # type: ignore[assignment]

GENESIS_PREV_HASH = "0" * 64
_CHAIN_LOCK = threading.RLock()
VALID_DECISIONS = ("confirmado", "descartado")
HAS_INTERPROCESS_LOCK = _fcntl is not None


def get_decisions_log_path() -> Path:
    """Resolve target decisions.jsonl path from env or default."""
    raw = os.environ.get("FORENSIC_MCP_DECISIONS_LOG", "decisions/decisions.jsonl")
    return Path(raw).resolve()


def validate_decisions_log_location(log_path: Path, evidence_root: Path | None) -> None:
    """Ensure decisions log does not reside inside the evidence root."""
    if evidence_root is None:
        return
    resolved_root = evidence_root.resolve()
    resolved_log = log_path.resolve()
    try:
        resolved_log.relative_to(resolved_root)
        raise ValueError(
            f"SECURITY VIOLATION: decisions log '{resolved_log}' cannot reside "
            f"inside FORENSIC_MCP_EVIDENCE_ROOT '{resolved_root}'."
        )
    except ValueError as err:
        if "SECURITY VIOLATION" in str(err):
            raise
        # Not relative to evidence_root, which is valid.


def compute_canonical_record_hash(record_without_hash: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 over canonical UTF-8 JSON representation."""
    canonical_bytes = json.dumps(
        record_without_hash,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def read_decisions_chain(log_path: Path) -> list[dict[str, Any]]:
    """Read and parse all records in decisions.jsonl."""
    if not log_path.exists():
        return []
    records: list[dict[str, Any]] = []
    with log_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped:
                records.append(json.loads(stripped))
    return records


@contextlib.contextmanager
def _interprocess_lock(log_path: Path) -> Iterator[None]:
    """Acquire an advisory flock on a sibling lockfile on POSIX; no-op on Windows."""
    if _fcntl is None:
        yield
        return
    log_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = log_path.with_suffix(log_path.suffix + ".lock")
    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        _fcntl.flock(lock_fh.fileno(), _fcntl.LOCK_EX)
        try:
            yield
        finally:
            _fcntl.flock(lock_fh.fileno(), _fcntl.LOCK_UN)


def append_decision_record(
    log_path: Path,
    finding_id: str | None,
    decision: str,
    analyst_note: str,
    evidence_root: Path | None = None,
    *,
    rpc_call_id: str | None = None,
    session_id: str | None = None,
    source: Literal["ui", "agent"] | None = None,
) -> dict[str, Any]:
    """Append a new decision record to the hash chain under thread + file locks.

    UI panel records (called without rpc_call_id/session_id/source) preserve the
    exact 8-key v0.4.0 schema. Agent records may omit finding_id (None) and anchor
    on rpc_call_id + session_id + source="agent".

    Invariant: at least one of finding_id, rpc_call_id, or session_id must be non-empty.
    """
    if decision not in VALID_DECISIONS:
        raise ValueError(
            f"Invalid decision '{decision}'. Must be one of: {', '.join(VALID_DECISIONS)}."
        )

    clean_finding = finding_id.strip() if isinstance(finding_id, str) else None
    if clean_finding == "":
        clean_finding = None

    clean_rpc = rpc_call_id.strip() if isinstance(rpc_call_id, str) else None
    if clean_rpc == "":
        clean_rpc = None

    clean_session = session_id.strip() if isinstance(session_id, str) else None
    if clean_session == "":
        clean_session = None

    if not (clean_finding or clean_rpc or clean_session):
        raise ValueError(
            "Decision anchor invariant violated: at least one of "
            "'finding_id', 'rpc_call_id', or 'session_id' must be non-empty."
        )

    validate_decisions_log_location(log_path, evidence_root)

    with _CHAIN_LOCK, _interprocess_lock(log_path):
        records = read_decisions_chain(log_path)
        if not records:
            next_index = 1
            prev_sha256 = GENESIS_PREV_HASH
        else:
            last = records[-1]
            next_index = int(last["index"]) + 1
            prev_sha256 = str(last["record_sha256"])

        record_dict: dict[str, Any] = {
            "index": next_index,
            "decision_id": str(uuid.uuid4()),
            "finding_id": clean_finding,
            "decision": decision,
            "timestamp_utc": utc_now_iso(),
            "analyst_note": analyst_note.strip(),
            "prev_sha256": prev_sha256,
        }

        if source is not None or clean_rpc is not None or clean_session is not None:
            record_dict["source"] = source or "agent"
            record_dict["rpc_call_id"] = clean_rpc
            record_dict["session_id"] = clean_session

        record_sha256 = compute_canonical_record_hash(record_dict)
        record_dict["record_sha256"] = record_sha256

        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record_dict, ensure_ascii=False) + "\n")
            fh.flush()

        return record_dict
