"""Tests for standard MCP stdio client, runtime schema projection, and TimelineResult provenance."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
from pathlib import Path

import pytest

from forensic_mcp.mcp_client import (
    ForensicMCPStdioClient,
    ToolDescriptor,
    inject_session_constants,
    project_tools_for_ollama,
)
from forensic_mcp.tools.timeline import parse_and_filter_bodyfile_stream

_ENV_IMAGE = os.environ.get("FORENSIC_MCP_TEST_IMAGE")
REAL_IMAGE_PATH = Path(_ENV_IMAGE) if _ENV_IMAGE else None
REAL_SHA256 = "65e2002fed0b286f49541c7e97dcec0dda913d51a063ceeed86782bdacda2312"


def _is_tsk_and_real_image_available() -> bool:
    return shutil.which("fls") is not None and REAL_IMAGE_PATH is not None and REAL_IMAGE_PATH.exists()


def test_project_tools_for_ollama_dynamic_and_compact() -> None:
    """Projection derives compact Ollama schemas dynamically and strips session-bound constants."""
    tools = [
        ToolDescriptor(
            name="custom_future_tool",
            description="Dynamic test tool",
            input_schema={
                "type": "object",
                "properties": {
                    "image_path": {"title": "Image Path", "type": "string"},
                    "case_id": {"title": "Case Id", "type": "string"},
                    "source_id": {"title": "Source Id", "type": "string"},
                    "filter_expr": {
                        "anyOf": [{"type": "string"}, {"type": "null"}],
                        "default": None,
                        "title": "Filter Expr",
                    },
                    "limit": {"default": 10, "title": "Limit", "type": "integer"},
                },
                "required": ["image_path", "case_id", "source_id"],
            },
        )
    ]

    projected = project_tools_for_ollama(tools, bind_session_constants=True)
    assert len(projected) == 1
    fn = projected[0]["function"]
    assert fn["name"] == "custom_future_tool"
    params = fn["parameters"]
    assert set(params["properties"].keys()) == {"filter_expr", "limit"}
    assert params["properties"]["filter_expr"] == {"type": "string"}
    assert params["properties"]["limit"] == {"type": "integer"}
    assert params["required"] == []

    # Session constants overwrite any model-supplied path attempt
    merged = inject_session_constants(
        tools[0].input_schema,
        {"image_path": "/etc/passwd", "limit": 5},
        image_path="/safe/image.dd",
        case_id="CASE-1",
        source_id="SRC-1",
    )
    assert merged["image_path"] == "/safe/image.dd"
    assert merged["case_id"] == "CASE-1"
    assert merged["source_id"] == "SRC-1"
    assert merged["limit"] == 5


def test_empty_timeline_populates_root_provenance_and_rpc_call_id() -> None:
    """Negative evidence (0 matching timeline events) must still carry 6-field provenance and rpc_call_id."""
    result = parse_and_filter_bodyfile_stream(
        lines=[],
        case_id="CASE-NEG",
        source_id="SRC-NEG",
        partition_offset=63,
        image_digest=f"sha256:{'a' * 64}",
        rpc_call_id="call-neg-001",
    )
    assert result.total_matching == 0
    assert result.events == []
    assert result.rpc_call_id == "call-neg-001"
    assert result.provenance is not None
    assert result.provenance.case_id == "CASE-NEG"
    assert result.provenance.source_id == "SRC-NEG"
    assert result.provenance.hash == f"sha256:{'a' * 64}"
    assert result.provenance.inodo_ruta == "offset:63:timeline:paged[0:100]"
    assert result.provenance.timestamp_utc.endswith("Z")
    assert result.provenance.rpc_call_id == "call-neg-001"


def test_mcp_stdio_client_subprocess_integration(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    tmp_path: Path,
) -> None:
    """Connect to forensic_mcp.server as a real subprocess over stdio, list tools, and invoke hashing."""

    async def _run() -> None:
        async with ForensicMCPStdioClient(
            evidence_root=evidence_dir,
            audit_log_path=audit_log_path,
        ) as client:
            assert client.server_name == "forensic-mcp"
            tools = await client.list_tools()
            names = {t.name for t in tools}
            assert names == {
                "hash_evidence_file",
                "get_file_metadata",
                "list_directory",
                "build_timeline",
                "run_catalog_script",
                "parse_activity_log",
            }

            # 1. Valid read-only tool call over stdio
            outcome = await client.call_tool(
                "hash_evidence_file",
                {
                    "file_path": str(small_dd_image),
                    "case_id": "STDIO-CASE",
                    "source_id": "STDIO-SRC",
                },
            )
            assert outcome.status == "ok"
            assert outcome.rpc_call_id is not None
            assert outcome.provenance is not None
            assert set(outcome.provenance.keys()) == {
                "case_id",
                "source_id",
                "hash",
                "inodo_ruta",
                "timestamp_utc",
                "rpc_call_id",
            }
            assert outcome.provenance["rpc_call_id"] == outcome.rpc_call_id

            # 2. Out-of-root path returns structured error with rpc_call_id
            outside = tmp_path / "outside.dd"
            outside.write_bytes(b"\x00" * 64)
            err_outcome = await client.call_tool(
                "hash_evidence_file",
                {
                    "file_path": str(outside),
                    "case_id": "STDIO-CASE",
                    "source_id": "STDIO-SRC",
                },
            )
            assert err_outcome.status == "error"
            assert err_outcome.error_code == "PATH_OUTSIDE_EVIDENCE_ROOT"
            assert err_outcome.rpc_call_id is not None

        # Verify both rpc_call_ids exist in audit.jsonl written by the server subprocess
        lines = audit_log_path.read_text(encoding="utf-8").strip().splitlines()
        records = [json.loads(line) for line in lines]
        logged_ids = {r["rpc_call_id"] for r in records}
        assert outcome.rpc_call_id in logged_ids
        assert err_outcome.rpc_call_id in logged_ids

    asyncio.run(_run())


@pytest.mark.skipif(
    not _is_tsk_and_real_image_available(),
    reason="The Sleuth Kit or FORENSIC_MCP_TEST_IMAGE not available",
)
def test_mcp_stdio_real_image_empty_timeline_traceability(audit_log_path: Path) -> None:
    """Empty build_timeline over stdio on real image yields root provenance and matching audit rpc_call_id."""
    assert REAL_IMAGE_PATH is not None

    async def _run() -> None:
        async with ForensicMCPStdioClient(
            evidence_root=REAL_IMAGE_PATH.parent,
            audit_log_path=audit_log_path,
        ) as client:
            outcome = await client.call_tool(
                "build_timeline",
                {
                    "image_path": str(REAL_IMAGE_PATH),
                    "case_id": "CFREDS-STDIO",
                    "source_id": "SCHARDT-001",
                    "start_time_utc": "1999-01-01T00:00:00Z",
                    "end_time_utc": "1999-01-02T00:00:00Z",
                    "limit": 5,
                    "source_hash": f"sha256:{REAL_SHA256}",
                },
            )
            assert outcome.status == "ok"
            assert outcome.payload["total_matching"] == 0
            assert outcome.payload["events"] == []
            assert outcome.rpc_call_id is not None
            assert outcome.provenance is not None
            assert outcome.provenance["rpc_call_id"] == outcome.rpc_call_id

        records = [json.loads(line) for line in audit_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert any(r["rpc_call_id"] == outcome.rpc_call_id and r["tool"] == "build_timeline" for r in records)

    asyncio.run(_run())
