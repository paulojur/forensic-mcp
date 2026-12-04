"""Tests for structured text activity log parsing and closed format registry (RF4 Nivel 1)."""

from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import shutil
from pathlib import Path
from typing import Any

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from forensic_mcp.models import ForensicToolError
from forensic_mcp.server import create_server
from forensic_mcp.tools.activity_log import (
    decode_text_log,
    parse_brndlog,
    parse_drwatson,
    parse_evtexport_lines,
    parse_install_plain,
)

_ENV_IMAGE = os.environ.get("FORENSIC_MCP_TEST_IMAGE")
REAL_IMAGE_PATH = Path(_ENV_IMAGE) if _ENV_IMAGE else None
REAL_SHA256 = "65e2002fed0b286f49541c7e97dcec0dda913d51a063ceeed86782bdacda2312"
_ZERO_HASH = "sha256:" + ("0" * 64)
_FIXTURES_DIR = Path(__file__).parent / "fixtures" / "logs"


def _extract_error(exc: ToolError) -> dict[str, Any]:
    raw = str(exc)
    return json.loads(raw[raw.index("{") :])


def test_parsers_normalize_synthetic_fixtures() -> None:
    """Pure parsers for drwatson (UTF-16LE BOM), brndlog, and install_plain yield normalized entries."""
    drw_raw = (_FIXTURES_DIR / "drwatson_sample.log").read_bytes()
    drw_text, drw_enc = decode_text_log(drw_raw)
    assert drw_enc == "utf-16-le"
    drw_entries = parse_drwatson(drw_text, source_inode="100")
    assert len(drw_entries) == 1
    e0 = drw_entries[0]
    assert e0.timestamp == "2004-08-20T10:25:46.165"
    assert e0.timestamp_kind == "local_naive"
    assert e0.event_type == "application_exception"
    assert e0.fields["app"].endswith("sample.exe")
    assert e0.fields["pid"] == "1024"
    assert e0.fields["exception_code"] == "c0000005"
    assert e0.fields["exception_description"] == "access violation"
    assert e0.fields["computer_name"] == "TEST-HOST-01"
    assert e0.fields["user_name"] == "TestUser"
    assert e0.source_inode == "100"

    brnd_raw = (_FIXTURES_DIR / "brndlog_sample.txt").read_bytes()
    brnd_text, brnd_enc = decode_text_log(brnd_raw)
    assert brnd_enc == "utf-8"
    brnd_entries = parse_brndlog(brnd_text, source_inode="200")
    assert len(brnd_entries) == 4
    assert brnd_entries[0].timestamp == "2004-08-19T18:04:56"
    assert brnd_entries[0].event_type == "brndlog_message"
    assert brnd_entries[0].fields == {"message": "NoClear flag is specified.", "indent": "0"}
    assert brnd_entries[1].fields["indent"] == "3"
    assert brnd_entries[3].event_type == "untimed_line"
    assert brnd_entries[3].timestamp is None

    inst_raw = (_FIXTURES_DIR / "install_plain_sample.txt").read_bytes()
    inst_text, _ = decode_text_log(inst_raw)
    inst_entries = parse_install_plain(inst_text, source_inode="300")
    assert len(inst_entries) == 6
    assert inst_entries[0].event_type == "section_header"
    assert inst_entries[0].timestamp == "2004-08-18T16:47:01"
    assert inst_entries[1].event_type == "log_start"
    assert inst_entries[1].timestamp == "2004-08-20T16:13:55"
    assert inst_entries[2].event_type == "cleanup"
    assert inst_entries[2].fields["time"] == "16:13:57"
    assert inst_entries[3].event_type == "timed_line"
    assert inst_entries[3].timestamp == "2004-08-21T09:00:01"
    assert inst_entries[4].event_type == "firstrunscreens"
    assert inst_entries[5].event_type == "line"


@pytest.mark.parametrize("bad_fmt", ["syslog", "drwatson; id", "", "json", "evtx"])
def test_activity_log_rejects_unknown_format_without_subprocess(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_fmt: str,
) -> None:
    """Unknown log_format must fail immediately with INVALID_INPUT without spawning any subprocess."""
    def _forbid(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Subprocess must NOT be spawned when log_format is invalid")

    monkeypatch.setattr(subprocess, "Popen", _forbid)
    monkeypatch.setattr(subprocess, "run", _forbid)

    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)
    with pytest.raises(ToolError) as exc_info:
        asyncio.run(
            server.call_tool(
                "parse_activity_log",
                {
                    "log_path": "10979",
                    "log_format": bad_fmt,
                    "image_path": str(small_dd_image),
                    "case_id": "CASE-LOG",
                    "source_id": "SRC-LOG",
                },
            )
        )
    err = _extract_error(exc_info.value)
    assert err["code"] == "INVALID_INPUT"


def test_activity_log_rejects_binary_file_and_format_mismatch() -> None:
    """Binary content fails with NOT_TEXT_FILE; wrong format signature fails with LOG_FORMAT_MISMATCH."""
    with pytest.raises(ForensicToolError) as bin_exc:
        decode_text_log(b"LfLe\x00\x01\x02\x03binary-evt-header")
    assert bin_exc.value.code == "NOT_TEXT_FILE"

    brnd_text = (_FIXTURES_DIR / "brndlog_sample.txt").read_text(encoding="utf-8")
    with pytest.raises(ForensicToolError) as mm_exc:
        parse_drwatson(brnd_text, source_inode="200")
    assert mm_exc.value.code == "LOG_FORMAT_MISMATCH"


def _is_real_log_env_ready() -> bool:
    return (
        REAL_IMAGE_PATH is not None
        and REAL_IMAGE_PATH.exists()
        and shutil.which("icat") is not None
        and shutil.which("ifind") is not None
    )


@pytest.mark.skipif(
    not _is_real_log_env_ready(),
    reason="Real hacking-case.dd image or TSK tools (icat/ifind) not available",
)
def test_real_image_drwatson_brndlog_and_binary_rejection(audit_log_path: Path) -> None:
    """Real image parsing of drwtsn32.log (by path and inode 10979), brndlog (9795), and binary rejection."""
    assert REAL_IMAGE_PATH is not None
    server = create_server(audit_log_path=audit_log_path, evidence_root=REAL_IMAGE_PATH.parent)
    common = {
        "image_path": str(REAL_IMAGE_PATH),
        "case_id": "CFREDS-LOGS",
        "source_id": "SCHARDT-001",
        "partition_offset": 63,
        "source_hash": f"sha256:{REAL_SHA256}",
    }

    drw_path = "/Documents and Settings/All Users/Application Data/Microsoft/Dr Watson/drwtsn32.log"
    for target in (drw_path, "10979"):
        res = asyncio.run(
            server.call_tool(
                "parse_activity_log",
                {**common, "log_path": target, "log_format": "drwatson"},
            )
        )
        assert res.is_error is False
        payload = res.structured_content
        assert payload is not None
        assert payload["total_entries"] == 1
        assert payload["source_inode"] == "10979"
        assert payload["encoding_detected"] == "utf-16-le"
        entry = payload["entries"][0]
        assert "iexplore.exe" in entry["fields"]["app"]
        assert entry["fields"]["pid"] == "1140"
        assert entry["timestamp"] == "2004-08-20T10:25:46.165"
        assert entry["fields"]["exception_code"] == "c0000005"
        assert entry["source_inode"] == "10979"
        assert set(payload["provenance"].keys()) == {
            "case_id",
            "source_id",
            "hash",
            "inodo_ruta",
            "timestamp_utc",
            "rpc_call_id",
        }

    # brndlog.txt (Mr. Evil, inode 9795)
    res_brnd = asyncio.run(
        server.call_tool(
            "parse_activity_log",
            {**common, "log_path": "9795", "log_format": "brndlog"},
        )
    )
    assert res_brnd.is_error is False
    brnd_payload = res_brnd.structured_content
    assert brnd_payload is not None
    assert brnd_payload["total_entries"] > 0
    assert brnd_payload["entries"][0]["timestamp"] == "2004-08-19T18:04:56"

    # Binary AppEvent.Evt (inode 3676) passed as text 'install_plain' -> NOT_TEXT_FILE
    with pytest.raises(ToolError) as bin_tool_exc:
        asyncio.run(
            server.call_tool(
                "parse_activity_log",
                {**common, "log_path": "3676", "log_format": "install_plain"},
            )
        )
    assert _extract_error(bin_tool_exc.value)["code"] == "NOT_TEXT_FILE"


def test_parse_evtexport_lines_synthetic_fixture() -> None:
    """evtexport text normalizer parses UTC timestamps, joined strings, multiline strings, and empty exports."""
    lines = (_FIXTURES_DIR / "evtexport_sample.txt").read_text(encoding="utf-8").splitlines()
    entries = parse_evtexport_lines(lines, source_inode="3678")
    assert len(entries) == 2

    first = entries[0]
    assert first.timestamp == "2004-08-19T16:58:52Z"
    assert first.timestamp_kind == "utc"
    assert first.event_type == "evt_record"
    assert first.fields["event_number"] == "1"
    assert first.fields["source_name"] == "Serial"
    assert first.fields["computer_name"] == "DEMOHOST"
    assert first.fields["written_time_utc"] == "2004-08-19T16:59:22Z"
    assert first.fields["strings"] == r"\Device\Serial0 | \Device\Serial0"
    assert first.source_inode == "3678"

    second = entries[1]
    assert second.timestamp == "2004-08-27T15:10:02Z"
    assert second.fields["user_sid"] == "S-1-5-18"
    assert "Total disk space:" in second.fields["strings"]
    assert "Free space on volume:" in second.fields["strings"]

    empty_entries = parse_evtexport_lines(["evtexport 20200926", "", "No records to export."], source_inode="3677")
    assert empty_entries == []


@pytest.mark.skipif(
    not (
        _is_real_log_env_ready()
        and shutil.which("evtinfo") is not None
        and shutil.which("evtexport") is not None
    ),
    reason="Real hacking-case.dd image or libevt-utils (evtinfo/evtexport) not available",
)
def test_real_image_evt_backend_matches_evtinfo_count(audit_log_path: Path) -> None:
    """SysEvent.Evt (3678) total_entries in parse_activity_log('evt') must match evt_info record count."""
    assert REAL_IMAGE_PATH is not None
    server = create_server(audit_log_path=audit_log_path, evidence_root=REAL_IMAGE_PATH.parent)
    common = {
        "image_path": str(REAL_IMAGE_PATH),
        "case_id": "CFREDS-EVT",
        "source_id": "SCHARDT-001",
        "partition_offset": 63,
        "source_hash": f"sha256:{REAL_SHA256}",
    }

    res_info = asyncio.run(
        server.call_tool(
            "run_catalog_script",
            {**common, "script_id": "evt_info", "params": {"inode": "3678"}},
        )
    )
    assert res_info.structured_content is not None
    info_text = "\n".join(res_info.structured_content["stdout_lines"])
    m = re.search(r"Number of records\s*:\s*(\d+)", info_text)
    assert m is not None
    evtinfo_count = int(m.group(1))

    res_evt = asyncio.run(
        server.call_tool(
            "parse_activity_log",
            {**common, "log_path": "3678", "log_format": "evt", "limit": 10},
        )
    )
    assert res_evt.is_error is False
    evt_payload = res_evt.structured_content
    assert evt_payload is not None
    assert evt_payload["total_entries"] == evtinfo_count == 141
    assert evt_payload["encoding_detected"] == "binary-evt"
    assert len(evt_payload["entries"]) == 10
    assert evt_payload["entries"][0]["timestamp_kind"] == "utc"
    assert evt_payload["entries"][0]["timestamp"].endswith("Z")
    assert evt_payload["entries"][0]["event_type"] == "evt_record"

    # Empty SecEvent.Evt (3677) yields 0 entries cleanly
    res_sec = asyncio.run(
        server.call_tool(
            "parse_activity_log",
            {**common, "log_path": "3677", "log_format": "evt"},
        )
    )
    assert res_sec.structured_content is not None
    assert res_sec.structured_content["total_entries"] == 0
    assert res_sec.structured_content["entries"] == []

    # Plain text DETLOG.TXT (128) passed as 'evt' -> LOG_FORMAT_MISMATCH (missing LfLe)
    with pytest.raises(ToolError) as mm_exc:
        asyncio.run(
            server.call_tool(
                "parse_activity_log",
                {**common, "log_path": "128", "log_format": "evt"},
            )
        )
    assert _extract_error(mm_exc.value)["code"] == "LOG_FORMAT_MISMATCH"
