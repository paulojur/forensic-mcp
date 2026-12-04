"""Tests for bounded path normalization and session-cached inode resolution (P1.2)."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from forensic_mcp.models import ForensicToolError
from forensic_mcp.server import create_server
from forensic_mcp.tools.paths import normalize_image_path

_ENV_IMAGE = os.environ.get("FORENSIC_MCP_TEST_IMAGE")
REAL_IMAGE_PATH = Path(_ENV_IMAGE) if _ENV_IMAGE else None
REAL_SHA256 = "65e2002fed0b286f49541c7e97dcec0dda913d51a063ceeed86782bdacda2312"
_ZERO_HASH = "sha256:" + ("0" * 64)


def _extract_error(exc: ToolError) -> dict[str, Any]:
    raw = str(exc)
    return json.loads(raw[raw.index("{") :])


def test_normalize_image_path_valid_variants() -> None:
    """Windows drive prefixes, backslashes, bare filenames, and trailing slashes normalize cleanly."""
    assert normalize_image_path("/") == "/"
    assert normalize_image_path("C:\\") == "/"
    assert normalize_image_path("C:\\Windows\\System32") == "/Windows/System32"
    assert normalize_image_path("c:/WINDOWS/system32/") == "/WINDOWS/system32"
    assert normalize_image_path("NTLDR") == "/NTLDR"
    assert normalize_image_path("/WINDOWS//system32/config/SysEvent.Evt") == (
        "/WINDOWS/system32/config/SysEvent.Evt"
    )


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "/WINDOWS/../etc/passwd",
        "/WINDOWS/./system32",
        "/WINDOWS/system32\nid",
        "`/WINDOWS/system32`",
        "/WINDOWS/system32/*.dll",
        "/WINDOWS/file:ads",
        "/" + "/".join(f"d{i}" for i in range(33)),
        "/" + ("a" * 513),
    ],
)
def test_normalize_image_path_rejects_invalid_inputs_without_subprocess(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_path: str,
) -> None:
    """Invalid paths must raise INVALID_INPUT before any subprocess is launched."""
    with pytest.raises(ForensicToolError) as direct_exc:
        normalize_image_path(bad_path)
    assert direct_exc.value.code == "INVALID_INPUT"

    def _forbid_run(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("subprocess.run must NOT be called when path validation fails")

    monkeypatch.setattr(subprocess, "run", _forbid_run)
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)

    with pytest.raises(ToolError) as tool_exc:
        asyncio.run(
            server.call_tool(
                "list_directory",
                {
                    "image_path": str(small_dd_image),
                    "case_id": "CASE-PATH",
                    "source_id": "SRC-PATH",
                    "dir_inode": bad_path,
                },
            )
        )
    assert _extract_error(tool_exc.value)["code"] == "INVALID_INPUT"


def test_list_directory_root_slash_skips_ifind(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Passing dir_inode='/' maps directly to root listing (no ifind call, fls without inode)."""
    fls_root = (Path(__file__).parent / "fixtures" / "tsk" / "fls_root_output.txt").read_text(
        encoding="utf-8"
    )
    captured_cmds: list[list[str]] = []

    monkeypatch.setattr(shutil, "which", lambda cmd: f"/usr/bin/{cmd}")

    def _fake_run(cmd_list: list[str], **_kwargs: Any) -> Any:
        captured_cmds.append(list(cmd_list))
        return SimpleNamespace(returncode=0, stdout=fls_root, stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)
    res = asyncio.run(
        server.call_tool(
            "list_directory",
            {
                "image_path": str(small_dd_image),
                "case_id": "CASE-ROOT",
                "source_id": "SRC-ROOT",
                "dir_inode": "/",
                "partition_offset": 63,
                "source_hash": _ZERO_HASH,
            },
        )
    )
    assert res.is_error is False
    assert len(captured_cmds) == 1
    assert captured_cmds[0] == ["fls", "-o", "63", str(small_dd_image.resolve())]
    assert res.structured_content is not None
    assert res.structured_content["listing"]["dir_inode"] is None


def test_list_directory_path_resolves_via_ifind_and_caches_in_session(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """'/WINDOWS/system32' invokes ifind -> istat -> fls on first call, and skips ifind+istat on second."""
    istat_dir = (Path(__file__).parent / "fixtures" / "tsk" / "istat_dir_3671_output.txt").read_text(
        encoding="utf-8"
    )
    fls_dir = (Path(__file__).parent / "fixtures" / "tsk" / "fls_dir_3671_output.txt").read_text(
        encoding="utf-8"
    )
    captured_cmds: list[list[str]] = []

    monkeypatch.setattr(shutil, "which", lambda cmd: f"/usr/bin/{cmd}")

    def _fake_run(cmd_list: list[str], **_kwargs: Any) -> Any:
        captured_cmds.append(list(cmd_list))
        if cmd_list[0] == "ifind":
            return SimpleNamespace(returncode=0, stdout="459\n", stderr="")
        if cmd_list[0] == "istat":
            return SimpleNamespace(returncode=0, stdout=istat_dir, stderr="")
        if cmd_list[0] == "fls":
            return SimpleNamespace(returncode=0, stdout=fls_dir, stderr="")
        raise AssertionError(f"Unexpected command: {cmd_list}")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)
    for path_variant in ("/WINDOWS/system32", "C:\\windows\\SYSTEM32"):
        res = asyncio.run(
            server.call_tool(
                "list_directory",
                {
                    "image_path": str(small_dd_image),
                    "case_id": "CASE-CACHE",
                    "source_id": "SRC-CACHE",
                    "dir_inode": path_variant,
                    "partition_offset": 63,
                    "source_hash": _ZERO_HASH,
                },
            )
        )
        assert res.is_error is False
        assert res.structured_content is not None
        assert res.structured_content["listing"]["dir_inode"] == "459"

    # First call: ifind + istat + fls (3). Second call (case-insensitive cache hit): fls only (1) -> total 4.
    assert [c[0] for c in captured_cmds] == ["ifind", "istat", "fls", "fls"]
    assert captured_cmds[0] == [
        "ifind",
        "-o",
        "63",
        "-n",
        "/WINDOWS/system32",
        str(small_dd_image.resolve()),
    ]
    assert captured_cmds[2][-1] == "459"


def test_path_not_found_and_not_a_directory_errors(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ifind 'File not found' yields PATH_NOT_FOUND; regular file in list_directory yields NOT_A_DIRECTORY."""
    istat_file = (Path(__file__).parent / "fixtures" / "tsk" / "istat_file_128_output.txt").read_text(
        encoding="utf-8"
    )
    monkeypatch.setattr(shutil, "which", lambda cmd: f"/usr/bin/{cmd}")

    def _fake_run(cmd_list: list[str], **_kwargs: Any) -> Any:
        if cmd_list[0] == "ifind":
            target_path = cmd_list[cmd_list.index("-n") + 1]
            if target_path == "/dev/sda1":
                return SimpleNamespace(returncode=0, stdout="File not found\n", stderr="")
            return SimpleNamespace(returncode=0, stdout="128\n", stderr="")
        if cmd_list[0] == "istat":
            return SimpleNamespace(returncode=0, stdout=istat_file, stderr="")
        raise AssertionError(f"Unexpected command: {cmd_list}")

    monkeypatch.setattr(subprocess, "run", _fake_run)
    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)

    with pytest.raises(ToolError) as nf_exc:
        asyncio.run(
            server.call_tool(
                "list_directory",
                {
                    "image_path": str(small_dd_image),
                    "case_id": "CASE-ERR",
                    "source_id": "SRC-ERR",
                    "dir_inode": "/dev/sda1",
                    "partition_offset": 63,
                    "source_hash": _ZERO_HASH,
                },
            )
        )
    assert _extract_error(nf_exc.value)["code"] == "PATH_NOT_FOUND"

    with pytest.raises(ToolError) as nad_exc:
        asyncio.run(
            server.call_tool(
                "list_directory",
                {
                    "image_path": str(small_dd_image),
                    "case_id": "CASE-ERR",
                    "source_id": "SRC-ERR",
                    "dir_inode": "/DETLOG.TXT",
                    "partition_offset": 63,
                    "source_hash": _ZERO_HASH,
                },
            )
        )
    assert _extract_error(nad_exc.value)["code"] == "NOT_A_DIRECTORY"


def _is_real_path_env_ready() -> bool:
    return (
        REAL_IMAGE_PATH is not None
        and REAL_IMAGE_PATH.exists()
        and shutil.which("fls") is not None
        and shutil.which("ifind") is not None
        and shutil.which("istat") is not None
    )


@pytest.mark.skipif(
    not _is_real_path_env_ready(),
    reason="Real hacking-case.dd image or TSK tools (fls/ifind/istat) not available",
)
def test_real_image_path_resolution_in_list_directory_and_metadata(audit_log_path: Path) -> None:
    """Real image verification for '/', '/WINDOWS/system32', 'C:\\Windows\\System32', '/NTLDR', and '/dev/sda1'."""
    assert REAL_IMAGE_PATH is not None
    server = create_server(audit_log_path=audit_log_path, evidence_root=REAL_IMAGE_PATH.parent)
    common = {
        "image_path": str(REAL_IMAGE_PATH),
        "case_id": "CFREDS-PATHS",
        "source_id": "SCHARDT-001",
        "partition_offset": 63,
        "source_hash": f"sha256:{REAL_SHA256}",
    }

    res_none = asyncio.run(server.call_tool("list_directory", {**common, "dir_inode": None}))
    res_slash = asyncio.run(server.call_tool("list_directory", {**common, "dir_inode": "/"}))
    assert res_none.structured_content is not None and res_slash.structured_content is not None
    assert (
        res_slash.structured_content["listing"]["total_entries"]
        == res_none.structured_content["listing"]["total_entries"]
    )

    res_sys32 = asyncio.run(
        server.call_tool("list_directory", {**common, "dir_inode": "/WINDOWS/system32"})
    )
    res_win_sys32 = asyncio.run(
        server.call_tool("list_directory", {**common, "dir_inode": "C:\\Windows\\System32"})
    )
    assert res_sys32.structured_content is not None and res_win_sys32.structured_content is not None
    assert res_sys32.structured_content["listing"]["dir_inode"] == "459"
    assert res_win_sys32.structured_content["listing"]["dir_inode"] == "459"
    assert len(res_sys32.structured_content["listing"]["entries"]) > 0

    res_ntldr = asyncio.run(server.call_tool("get_file_metadata", {**common, "inode": "/NTLDR"}))
    assert res_ntldr.structured_content is not None
    meta = res_ntldr.structured_content["metadata"]
    assert meta["inode"] == "3662"
    assert any(name.lower() == "ntldr" for name in meta["names"])

    with pytest.raises(ToolError) as sda_exc:
        asyncio.run(server.call_tool("list_directory", {**common, "dir_inode": "/dev/sda1"}))
    assert _extract_error(sda_exc.value)["code"] == "PATH_NOT_FOUND"
