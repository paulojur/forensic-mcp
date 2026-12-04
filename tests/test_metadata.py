"""Tests for metadata extraction and directory listing tools (RF2)."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from forensic_mcp.adapters.tsk import TSKAdapter
from forensic_mcp.server import create_server

_ENV_IMAGE = os.environ.get("FORENSIC_MCP_TEST_IMAGE")
REAL_IMAGE_PATH = Path(_ENV_IMAGE) if _ENV_IMAGE else None
REAL_SHA256 = "65e2002fed0b286f49541c7e97dcec0dda913d51a063ceeed86782bdacda2312"


def is_tsk_and_real_image_available() -> bool:
    """Return True only if mmls is installed and FORENSIC_MCP_TEST_IMAGE is defined and exists."""
    if shutil.which("mmls") is None or REAL_IMAGE_PATH is None:
        return False
    return REAL_IMAGE_PATH.exists()


@pytest.mark.skipif(
    not is_tsk_and_real_image_available(),
    reason="The Sleuth Kit or real hacking-case.dd image not present in test environment",
)
def test_real_image_get_file_metadata_detlog(
    tmp_path: Path,
    audit_log_path: Path,
) -> None:
    """Extract metadata for DETLOG.TXT (inode 128) from real hacking-case.dd with provenance."""
    evidence_dir = REAL_IMAGE_PATH.parent
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)

    call_result = asyncio.run(
        server.call_tool(
            "get_file_metadata",
            {
                "image_path": str(REAL_IMAGE_PATH),
                "case_id": "CFREDS-HACKING",
                "source_id": "SCHARDT-001",
                "inode": "128",
                "partition_offset": 63,
                "source_hash": f"sha256:{REAL_SHA256}",
            },
        )
    )

    assert call_result.is_error is False
    payload = call_result.structured_content
    assert payload is not None

    prov = payload["provenance"]
    assert prov["case_id"] == "CFREDS-HACKING"
    assert prov["source_id"] == "SCHARDT-001"
    assert prov["hash"] == f"sha256:{REAL_SHA256}"
    assert "inode:128" in prov["inodo_ruta"]
    assert prov["timestamp_utc"].endswith("Z")
    assert len(prov["rpc_call_id"]) > 0

    meta = payload["metadata"]
    assert meta["entry_number"] == 128
    assert "DETLOG.TXT" in meta["names"]
    assert meta["allocated"] is True
    assert meta["actual_size_bytes"] == 70936
    assert meta["parent_inode"] == 5

    # Check audit log contains matching rpc_call_id
    lines = audit_log_path.read_text(encoding="utf-8").strip().splitlines()
    records = [json.loads(line) for line in lines]
    record = next(r for r in records if r["tool"] == "get_file_metadata")
    assert record["rpc_call_id"] == prov["rpc_call_id"]
    assert record["status"] == "ok"


@pytest.mark.skipif(
    not is_tsk_and_real_image_available(),
    reason="The Sleuth Kit or real hacking-case.dd image not present in test environment",
)
def test_real_image_list_directory_paginated(
    tmp_path: Path,
    audit_log_path: Path,
) -> None:
    """List root directory of real image with deterministic pagination."""
    evidence_dir = REAL_IMAGE_PATH.parent
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)

    # Request first page of 10 items
    call_result = asyncio.run(
        server.call_tool(
            "list_directory",
            {
                "image_path": str(REAL_IMAGE_PATH),
                "case_id": "CFREDS-HACKING",
                "source_id": "SCHARDT-001",
                "limit": 10,
                "offset": 0,
                "source_hash": f"sha256:{REAL_SHA256}",
            },
        )
    )

    assert call_result.is_error is False
    payload = call_result.structured_content
    assert payload is not None

    prov = payload["provenance"]
    assert prov["case_id"] == "CFREDS-HACKING"
    assert prov["hash"] == f"sha256:{REAL_SHA256}"

    listing = payload["listing"]
    assert listing["limit"] == 10
    assert listing["offset"] == 0
    assert listing["has_more"] is True
    assert listing["next_offset"] == 10
    assert len(listing["entries"]) == 10
    assert listing["entries"][0]["name"] == "Documents and Settings"


def test_metadata_outside_evidence_root_rejected(
    tmp_path: Path,
    evidence_dir: Path,
    audit_log_path: Path,
) -> None:
    """Server must reject paths outside FORENSIC_MCP_EVIDENCE_ROOT with structured error."""
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)
    outside_file = tmp_path / "outside.dd"
    outside_file.write_bytes(b"\x00" * 1024)

    with pytest.raises(ToolError) as exc_info:
        asyncio.run(
            server.call_tool(
                "get_file_metadata",
                {
                    "image_path": str(outside_file),
                    "case_id": "CASE-TEST",
                    "source_id": "OUTSIDE",
                    "inode": "128",
                },
            )
        )

    raw_err = str(exc_info.value)
    prefix = "Error executing tool get_file_metadata: "
    assert raw_err.startswith(prefix)
    err_payload = json.loads(raw_err.removeprefix(prefix))
    assert err_payload["code"] == "PATH_OUTSIDE_EVIDENCE_ROOT"
    assert len(err_payload["rpc_call_id"]) > 0

    lines = audit_log_path.read_text(encoding="utf-8").strip().splitlines()
    # If evidence_dir is writable, there may be a startup warning record before the error record
    assert len(lines) >= 1
    record = json.loads(lines[-1])
    assert record["status"] == "error"
    assert record["rpc_call_id"] == err_payload["rpc_call_id"]


def test_hash_cache_invalidates_on_mtime_change(tmp_path: Path) -> None:
    """Modifying file mtime must invalidate composite cache key and trigger recomputation."""
    import os
    import time
    from forensic_mcp.tools.metadata import (
        _IMAGE_HASH_CACHE,
        clear_image_hash_cache,
        get_cached_or_compute_image_hash,
    )

    clear_image_hash_cache()
    test_file = tmp_path / "cache_mtime_test.bin"
    test_file.write_bytes(b"initial-payload-for-mtime-test")

    digest1 = get_cached_or_compute_image_hash(test_file)
    assert len(_IMAGE_HASH_CACHE) == 1
    key1 = next(iter(_IMAGE_HASH_CACHE.keys()))

    # Shift mtime by +10 seconds without modifying content or size
    new_mtime = time.time() + 10
    os.utime(test_file, (new_mtime, new_mtime))

    digest2 = get_cached_or_compute_image_hash(test_file)
    assert digest1 == digest2
    assert len(_IMAGE_HASH_CACHE) == 2
    key2 = [k for k in _IMAGE_HASH_CACHE if k != key1][0]
    assert key2[0] == key1[0]  # path is the same
    assert key2[1] == key1[1]  # size is the same
    assert key2[2] != key1[2]  # mtime_ns is different


def test_hash_cache_invalidates_on_size_change(tmp_path: Path) -> None:
    """Modifying file size must invalidate composite cache key and recalculate digest."""
    from forensic_mcp.tools.metadata import (
        _IMAGE_HASH_CACHE,
        clear_image_hash_cache,
        get_cached_or_compute_image_hash,
    )

    clear_image_hash_cache()
    test_file = tmp_path / "cache_size_test.bin"
    test_file.write_bytes(b"short")

    digest1 = get_cached_or_compute_image_hash(test_file)
    assert len(_IMAGE_HASH_CACHE) == 1
    key1 = next(iter(_IMAGE_HASH_CACHE.keys()))

    # Append data to increase size and change content
    with test_file.open("ab") as fh:
        fh.write(b"-extended-data-with-new-size")

    digest2 = get_cached_or_compute_image_hash(test_file)
    assert digest1 != digest2
    assert len(_IMAGE_HASH_CACHE) == 2
    key2 = [k for k in _IMAGE_HASH_CACHE if k != key1][0]
    assert key2[1] != key1[1]  # size is different


def test_startup_logs_warning_when_evidence_root_writable(
    tmp_path: Path,
    audit_log_path: Path,
) -> None:
    """Server initialization must log a warning record in audit.jsonl if evidence_root is writable."""
    writable_root = tmp_path / "writable_evidence"
    writable_root.mkdir()

    server = create_server(audit_log_path=audit_log_path, evidence_root=writable_root)
    assert server is not None

    lines = audit_log_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["tool"] == "server_startup"
    assert record["status"] == "ok"
    assert "warning" in record["outcome"]
    assert "writable" in record["outcome"]["warning"]


def test_list_directory_rejects_non_numeric_dir_inode_without_subprocess(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """dir_inode='NTLDR\\nid' (control char) must fail with INVALID_INPUT without spawning any TSK subprocess."""
    import subprocess

    def _forbid_run(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("subprocess.run must NOT be called for invalid dir_inode")

    monkeypatch.setattr(subprocess, "run", _forbid_run)

    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)
    with pytest.raises(ToolError) as exc_info:
        asyncio.run(
            server.call_tool(
                "list_directory",
                {
                    "image_path": str(small_dd_image),
                    "case_id": "CASE-VAL",
                    "source_id": "SRC-VAL",
                    "dir_inode": "NTLDR\nid",
                },
            )
        )

    raw_err = str(exc_info.value)
    payload = json.loads(raw_err[raw_err.index("{") :])
    assert payload["code"] == "INVALID_INPUT"
    assert "NTLDR" in payload["message"]
    assert "usage:" not in payload["message"].lower()


def test_list_directory_rejects_windows_path_dir_inode_without_subprocess(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """dir_inode='`C:\\Windows\\...`' must fail with INVALID_INPUT without spawning any subprocess."""
    import subprocess

    def _forbid_run(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("subprocess.run must NOT be called for path-like dir_inode")

    monkeypatch.setattr(subprocess, "run", _forbid_run)

    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)
    with pytest.raises(ToolError) as exc_info:
        asyncio.run(
            server.call_tool(
                "list_directory",
                {
                    "image_path": str(small_dd_image),
                    "case_id": "CASE-VAL",
                    "source_id": "SRC-VAL",
                    "dir_inode": "`C:\\Windows\\System32`",
                },
            )
        )

    raw_err = str(exc_info.value)
    payload = json.loads(raw_err[raw_err.index("{") :])
    assert payload["code"] == "INVALID_INPUT"
    assert "usage:" not in payload["message"].lower()


def test_get_file_metadata_accepts_ntfs_triplet_inode_and_proceeds_to_tsk(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """inode='3662-128-3' (NTFS triplet) passes validation and invokes istat."""
    import subprocess
    from types import SimpleNamespace

    fixture_path = Path(__file__).parent / "fixtures" / "tsk" / "istat_file_128_output.txt"
    istat_stdout = fixture_path.read_text(encoding="utf-8")
    captured_cmds: list[list[str]] = []

    monkeypatch.setattr(shutil, "which", lambda cmd: f"/usr/bin/{cmd}")

    def _fake_run(cmd_list: list[str], **_kwargs: Any) -> Any:
        captured_cmds.append(list(cmd_list))
        return SimpleNamespace(returncode=0, stdout=istat_stdout, stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)
    res = asyncio.run(
        server.call_tool(
            "get_file_metadata",
            {
                "image_path": str(small_dd_image),
                "case_id": "CASE-VAL",
                "source_id": "SRC-VAL",
                "inode": "3662-128-3",
                "partition_offset": 63,
            },
        )
    )

    assert res.is_error is False
    assert len(captured_cmds) == 1
    assert captured_cmds[0][0] == "istat"
    assert captured_cmds[0][-1] == "3662-128-3"
    assert res.structured_content is not None
    assert res.structured_content["metadata"]["inode"] == "3662-128-3"


def test_tsk_execution_error_strips_usage_help_text(
    small_dd_image: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TSK_EXECUTION_ERROR must keep only first error line + command, never 'usage:' help text."""
    import subprocess
    from types import SimpleNamespace

    from forensic_mcp.models import ForensicToolError

    huge_usage_stderr = (
        "Invalid address: 999999999\n"
        "usage: istat [-B num] [-f fstype] [-i imgtype] [-b dev_sector_size] "
        "[-o imgoffset] [-P pooltype] [-p poolvol] [-z zone] [-s seconds] "
        "[-vV] image [images] inum\n"
        + "\t-B num: force the display of NUM address of block pointers\n" * 25
    )
    assert len(huge_usage_stderr) > 1500

    monkeypatch.setattr(shutil, "which", lambda cmd: f"/usr/bin/{cmd}")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: SimpleNamespace(returncode=1, stdout="", stderr=huge_usage_stderr),
    )

    adapter = TSKAdapter()
    with pytest.raises(ForensicToolError) as exc_info:
        adapter.get_inode_metadata(
            small_dd_image,
            partition_offset=63,
            inode="999999999",
            rpc_call_id="call-err-test",
        )

    err = exc_info.value
    assert err.code == "TSK_EXECUTION_ERROR"
    assert "usage:" not in err.message.lower()
    assert "Invalid address: 999999999" in err.message
    assert "istat" in err.message
    assert len(err.message) < 400



