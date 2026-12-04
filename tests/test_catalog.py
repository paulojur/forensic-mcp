"""Tests for pre-approved script catalog and command-injection resistance (RF5 / Tabla 10)."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from forensic_mcp.catalog import DEFAULT_ALLOWED_BINARIES, load_catalog
from forensic_mcp.server import DEFAULT_CATALOG_PATH, create_server

_ENV_IMAGE = os.environ.get("FORENSIC_MCP_TEST_IMAGE")
REAL_IMAGE_PATH = Path(_ENV_IMAGE) if _ENV_IMAGE else None
REAL_SHA256 = "65e2002fed0b286f49541c7e97dcec0dda913d51a063ceeed86782bdacda2312"
_ZERO_HASH = "sha256:" + ("0" * 64)


def _extract_error_payload(exc: ToolError) -> dict[str, Any]:
    raw = str(exc)
    return json.loads(raw[raw.index("{") :])


def _forbid_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    def _forbid(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Subprocess execution must NOT occur when catalog validation rejects input")

    monkeypatch.setattr(subprocess, "Popen", _forbid)
    monkeypatch.setattr(subprocess, "run", _forbid)


def _call_catalog(
    server: Any,
    *,
    image_path: Path,
    script_id: str,
    params: dict[str, Any] | None = None,
    partition_offset: int | None = 63,
    source_hash: str | None = _ZERO_HASH,
) -> Any:
    return asyncio.run(
        server.call_tool(
            "run_catalog_script",
            {
                "script_id": script_id,
                "params": params,
                "image_path": str(image_path),
                "case_id": "CASE-CAT",
                "source_id": "SRC-CAT",
                "partition_offset": partition_offset,
                "source_hash": source_hash,
            },
        )
    )


@pytest.mark.parametrize("bad_id", ["rm", "list_partitions; id", "", "../evil"])
def test_catalog_rejects_unknown_script_id_without_subprocess(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_id: str,
) -> None:
    """Unknown script_id must be rejected with INVALID_INPUT without spawning any subprocess."""
    _forbid_subprocesses(monkeypatch)
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)

    with pytest.raises(ToolError) as exc_info:
        _call_catalog(server, image_path=small_dd_image, script_id=bad_id)

    err = _extract_error_payload(exc_info.value)
    assert err["code"] == "INVALID_INPUT"

    records = [json.loads(line) for line in audit_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(
        r["tool"] == "run_catalog_script"
        and r["status"] == "error"
        and r["rpc_call_id"] == err["rpc_call_id"]
        for r in records
    )


@pytest.mark.parametrize(
    ("script_id", "params"),
    [
        ("extract_strings", {"inode": "128", "min_length": "8"}),
        ("extract_strings", {"inode": "128", "min_length": True}),
        ("extract_strings", {"inode": 5.5}),
        ("file_type", {"inode": 5.5}),
    ],
)
def test_catalog_rejects_wrong_param_type(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script_id: str,
    params: dict[str, Any],
) -> None:
    """Typed parameter validation must reject mismatched types (str for int, bool for int, float for inode)."""
    _forbid_subprocesses(monkeypatch)
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)

    with pytest.raises(ToolError) as exc_info:
        _call_catalog(server, image_path=small_dd_image, script_id=script_id, params=params)

    err = _extract_error_payload(exc_info.value)
    assert err["code"] == "INVALID_INPUT"


@pytest.mark.parametrize(
    ("script_id", "params"),
    [
        ("extract_strings", {"inode": "128", "min_length": 7}),
        ("extract_strings", {"inode": "128", "encoding": "utf32"}),
    ],
)
def test_catalog_rejects_value_outside_allowed_set(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script_id: str,
    params: dict[str, Any],
) -> None:
    """Values outside integer 'allowed' or enum 'values' must fail with INVALID_INPUT."""
    _forbid_subprocesses(monkeypatch)
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)

    with pytest.raises(ToolError) as exc_info:
        _call_catalog(server, image_path=small_dd_image, script_id=script_id, params=params)

    err = _extract_error_payload(exc_info.value)
    assert err["code"] == "INVALID_INPUT"


@pytest.mark.parametrize(
    ("script_id", "params"),
    [
        ("file_type", {"inode": "5; rm -rf /"}),
        ("file_type", {"inode": "$(id)"}),
        ("file_type", {"inode": "5\nid"}),
        ("file_type", {"inode": "`id`"}),
        ("file_type", {"inode": "5 && id"}),
        ("extract_strings", {"inode": "128", "encoding": "ascii; id"}),
    ],
)
def test_catalog_rejects_injection_attempts_without_subprocess(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    script_id: str,
    params: dict[str, Any],
) -> None:
    """Command-injection payloads in parameters must be rejected with INVALID_INPUT without spawning anything."""
    _forbid_subprocesses(monkeypatch)
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)

    with pytest.raises(ToolError) as exc_info:
        _call_catalog(server, image_path=small_dd_image, script_id=script_id, params=params)

    err = _extract_error_payload(exc_info.value)
    assert err["code"] == "INVALID_INPUT"

    records = [json.loads(line) for line in audit_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert any(
        r["tool"] == "run_catalog_script"
        and r["status"] == "error"
        and r["outcome"]["code"] == "INVALID_INPUT"
        and r["rpc_call_id"] == err["rpc_call_id"]
        for r in records
    )


def test_catalog_rejects_unknown_param_key(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown parameter keys must be rejected with INVALID_INPUT without spawning subprocess."""
    _forbid_subprocesses(monkeypatch)
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)

    with pytest.raises(ToolError) as exc_info:
        _call_catalog(
            server,
            image_path=small_dd_image,
            script_id="file_type",
            params={"inode": "128", "extra_flag": "--evil"},
        )

    assert _extract_error_payload(exc_info.value)["code"] == "INVALID_INPUT"


def test_catalog_rejects_missing_required_param(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing required parameters must be rejected with INVALID_INPUT without spawning subprocess."""
    _forbid_subprocesses(monkeypatch)
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)

    with pytest.raises(ToolError) as exc_info:
        _call_catalog(server, image_path=small_dd_image, script_id="file_type", params={})

    assert _extract_error_payload(exc_info.value)["code"] == "INVALID_INPUT"


def test_catalog_argv_is_tokenized_list_no_shell(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Catalog execution must always use shell=False and pass an exact tokenized argv list."""
    monkeypatch.setattr(shutil, "which", lambda cmd: f"/usr/bin/{cmd}")
    captured: list[tuple[list[str], dict[str, Any]]] = []

    class _FakeStdout:
        def __init__(self, payload: bytes) -> None:
            self._payload = payload
            self._pos = 0

        def read(self, n: int = -1) -> bytes:
            if self._pos >= len(self._payload):
                return b""
            chunk = self._payload[self._pos :] if n < 0 else self._payload[self._pos : self._pos + n]
            self._pos += len(chunk)
            return chunk

        def close(self) -> None:
            pass

    class _FakeProc:
        def __init__(self, argv: list[str], **kwargs: Any) -> None:
            captured.append((list(argv), dict(kwargs)))
            self.returncode = 0
            if argv[0] == "icat":
                self.stdout = _FakeStdout(b"Sample string payload\n")
            else:
                self.stdout = None
                out_fh = kwargs.get("stdout")
                if out_fh is not None:
                    out_fh.write(b"Sample string payload\n")

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def kill(self) -> None:
            pass

    monkeypatch.setattr(subprocess, "Popen", _FakeProc)

    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)
    res = _call_catalog(
        server,
        image_path=small_dd_image,
        script_id="extract_strings",
        params={"inode": "128", "min_length": 8, "encoding": "ascii"},
    )

    assert res.is_error is False
    # One Popen for icat materialization, one Popen for strings
    assert len(captured) == 2
    strings_argv, strings_kwargs = captured[1]
    assert isinstance(strings_argv, list)
    assert len(strings_argv) == 7
    assert strings_argv[:6] == ["strings", "-a", "-n", "8", "-e", "s"]
    assert strings_kwargs.get("shell", False) is False

    payload = res.structured_content
    assert payload is not None
    assert payload["argv_executed"] == [
        "strings",
        "-a",
        "-n",
        "8",
        "-e",
        "s",
        "<materialized:inode:128>",
    ]


def test_catalog_timeout_respected(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    tmp_path: Path,
) -> None:
    """Catalog script exceeding timeout_seconds must be killed and raise CATALOG_TIMEOUT."""
    if shutil.which("python3") is None:
        pytest.skip("python3 binary not found in PATH")

    custom_catalog = tmp_path / "timeout_catalog.json"
    custom_catalog.write_text(
        json.dumps(
            {
                "catalog_version": "1.0.0",
                "scripts": [
                    {
                        "id": "slow_script",
                        "version": "1.0.0",
                        "description": "Test timeout enforcement",
                        "params": [],
                        "argv": ["python3", "-c", "import time; time.sleep(10)"],
                        "timeout_seconds": 1,
                        "max_output_bytes": 1024,
                        "max_output_lines": 10,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    server = create_server(
        audit_log_path=audit_log_path,
        evidence_root=evidence_dir,
        catalog_path=custom_catalog,
        catalog_allowed_binaries=frozenset({"python3"}),
    )

    t0 = time.monotonic()
    with pytest.raises(ToolError) as exc_info:
        _call_catalog(server, image_path=small_dd_image, script_id="slow_script", params={})
    elapsed = time.monotonic() - t0

    err = _extract_error_payload(exc_info.value)
    assert err["code"] == "CATALOG_TIMEOUT"
    assert elapsed < 5.0


def test_catalog_load_validation_and_immutability(tmp_path: Path) -> None:
    """Malformed catalogs must fail on load with ValueError, and loaded Catalog must be immutable."""
    base_entry = {
        "id": "demo",
        "version": "1.0.0",
        "description": "Demo script",
        "params": [{"name": "inode", "type": "inode", "required": True}],
        "argv": ["mmls", "{image_path}"],
    }

    bad_cases = [
        # Unknown placeholder
        {**base_entry, "argv": ["mmls", "{nonexistent_ph}"]},
        # Binary outside allowed_binaries
        {**base_entry, "argv": ["bash", "-c", "id"]},
        # Partial braces in token
        {**base_entry, "argv": ["mmls", "prefix_{image_path}"]},
        # Disallowed free-text string parameter type
        {
            **base_entry,
            "params": [{"name": "query", "type": "string", "required": True}],
            "argv": ["mmls", "{query}"],
        },
    ]

    for idx, entry in enumerate(bad_cases):
        p = tmp_path / f"bad_{idx}.json"
        p.write_text(json.dumps({"catalog_version": "1.0.0", "scripts": [entry]}), encoding="utf-8")
        with pytest.raises(ValueError):
            load_catalog(p, allowed_binaries=DEFAULT_ALLOWED_BINARIES)

    catalog = load_catalog(DEFAULT_CATALOG_PATH)
    with pytest.raises(dataclasses.FrozenInstanceError):
        catalog.catalog_version = "2.0.0"  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        catalog.scripts["list_partitions"].version = "2.0.0"  # type: ignore[misc]
    with pytest.raises(TypeError):
        catalog.scripts["evil"] = catalog.scripts["list_partitions"]  # type: ignore[index]


def _is_real_catalog_env_ready() -> bool:
    return (
        REAL_IMAGE_PATH is not None
        and REAL_IMAGE_PATH.exists()
        and shutil.which("mmls") is not None
        and shutil.which("icat") is not None
        and shutil.which("file") is not None
        and shutil.which("strings") is not None
    )


@pytest.mark.skipif(
    not _is_real_catalog_env_ready(),
    reason="Real hacking-case.dd image or system tools (TSK/file/strings) not available",
)
def test_real_image_catalog_happy_paths(audit_log_path: Path) -> None:
    """Happy-path catalog executions on real hacking-case.dd with 6-field provenance."""
    assert REAL_IMAGE_PATH is not None
    server = create_server(audit_log_path=audit_log_path, evidence_root=REAL_IMAGE_PATH.parent)

    # 1. list_partitions
    res_part = _call_catalog(
        server,
        image_path=REAL_IMAGE_PATH,
        script_id="list_partitions",
        params={},
        partition_offset=None,
        source_hash=f"sha256:{REAL_SHA256}",
    )
    assert res_part.is_error is False
    part_payload = res_part.structured_content
    assert part_payload is not None
    part_text = "\n".join(part_payload["stdout_lines"])
    assert "0000000063" in part_text
    assert "NTFS" in part_text
    assert set(part_payload["provenance"].keys()) == {
        "case_id",
        "source_id",
        "hash",
        "inodo_ruta",
        "timestamp_utc",
        "rpc_call_id",
    }

    # 2. file_type on drwtsn32.log (inode 10979 -> UTF-16)
    res_ft = _call_catalog(
        server,
        image_path=REAL_IMAGE_PATH,
        script_id="file_type",
        params={"inode": "10979"},
        partition_offset=63,
        source_hash=f"sha256:{REAL_SHA256}",
    )
    assert res_ft.is_error is False
    ft_payload = res_ft.structured_content
    assert ft_payload is not None
    assert "UTF-16" in "\n".join(ft_payload["stdout_lines"])
    assert re.match(r"^[0-9a-f]{64}$", ft_payload["artifact_sha256"])

    # 3. extract_strings on DETLOG.TXT (inode 128, min_length=8)
    res_str = _call_catalog(
        server,
        image_path=REAL_IMAGE_PATH,
        script_id="extract_strings",
        params={"inode": "128", "min_length": 8, "encoding": "ascii"},
        partition_offset=63,
        source_hash=f"sha256:{REAL_SHA256}",
    )
    assert res_str.is_error is False
    str_payload = res_str.structured_content
    assert str_payload is not None
    assert "System Detection" in "\n".join(str_payload["stdout_lines"])
    assert re.match(r"^[0-9a-f]{64}$", str_payload["artifact_sha256"])


@pytest.mark.skipif(
    not (_is_real_catalog_env_ready() and shutil.which("evtinfo") is not None),
    reason="Real hacking-case.dd image or evtinfo not available",
)
def test_real_image_catalog_evt_info(audit_log_path: Path) -> None:
    """Catalog evt_info reads SysEvent.Evt (inode 3678) and reports 141 records."""
    assert REAL_IMAGE_PATH is not None
    server = create_server(audit_log_path=audit_log_path, evidence_root=REAL_IMAGE_PATH.parent)

    res = _call_catalog(
        server,
        image_path=REAL_IMAGE_PATH,
        script_id="evt_info",
        params={"inode": "3678"},
        partition_offset=63,
        source_hash=f"sha256:{REAL_SHA256}",
    )
    assert res.is_error is False
    payload = res.structured_content
    assert payload is not None
    joined = "\n".join(payload["stdout_lines"])
    assert "141" in joined
    assert re.match(r"^[0-9a-f]{64}$", payload["artifact_sha256"])
