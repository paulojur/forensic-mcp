"""Regression tests for scripts/export_findings.py against current MCP tool schemas."""

from __future__ import annotations

import asyncio
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from forensic_mcp.server import create_server


def _load_export_findings_module() -> Any:
    script_path = Path(__file__).resolve().parent.parent / "scripts" / "export_findings.py"
    spec = importlib.util.spec_from_file_location("export_findings", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_export_all_findings_uses_valid_list_directory_params(
    monkeypatch: pytest.MonkeyPatch,
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    tmp_path: Path,
) -> None:
    """Verify export_all_findings exports 13 findings and passes dir_inode (never inode/path)."""
    export_mod = _load_export_findings_module()

    real_server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_dir)
    tools = asyncio.run(real_server.list_tools())
    schema_props_by_tool = {
        tool.name: set(tool.input_schema.get("properties", {}).keys()) for tool in tools
    }

    recorded_calls: list[tuple[str, dict[str, Any]]] = []

    class _StubServer:
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> SimpleNamespace:
            recorded_calls.append((name, dict(arguments)))
            allowed_props = schema_props_by_tool[name]
            unexpected = set(arguments.keys()) - allowed_props
            assert not unexpected, f"{name} received invalid schema keys: {unexpected}"

            prov = {
                "case_id": arguments["case_id"],
                "source_id": arguments["source_id"],
                "hash": "sha256:" + "a" * 64,
                "inodo_ruta": str(arguments.get("dir_inode") or arguments.get("inode") or "/"),
                "timestamp_utc": "2026-12-09T00:00:00Z",
                "rpc_call_id": f"rpc-{len(recorded_calls):03d}",
            }
            payload: dict[str, Any] = {"provenance": prov}
            if name == "hash_evidence_file":
                payload["md5"] = export_mod.OFFICIAL_MD5
                payload["sha256"] = export_mod.KNOWN_SHA256
            return SimpleNamespace(structured_content=payload)

    monkeypatch.setattr(
        export_mod,
        "create_server",
        lambda audit_log_path, evidence_root: _StubServer(),
    )

    out_path = tmp_path / "web" / "findings.json"
    exit_code = asyncio.run(
        export_mod.export_all_findings(
            image_path=small_dd_image,
            evidence_root=evidence_dir,
            audit_log_path=audit_log_path,
            case_id="CASE-TEST",
            source_id="SRC-TEST",
            output_path=out_path,
        )
    )

    assert exit_code == 0
    assert len(recorded_calls) == 13
    tool_counts = {
        tool: sum(1 for name, _ in recorded_calls if name == tool)
        for tool in ("hash_evidence_file", "get_file_metadata", "list_directory", "build_timeline")
    }
    assert tool_counts == {
        "hash_evidence_file": 1,
        "get_file_metadata": 4,
        "list_directory": 4,
        "build_timeline": 4,
    }

    list_calls = [args for name, args in recorded_calls if name == "list_directory"]
    assert all("inode" not in args and "path" not in args for args in list_calls)
    assert [args.get("dir_inode") for args in list_calls] == [
        None,
        "3671",
        "/WINDOWS",
        "/Documents and Settings/Mr. Evil",
    ]

    exported = json.loads(out_path.read_text(encoding="utf-8"))
    assert exported["total_findings"] == 13
    assert exported["complete_provenance_count"] == 13
    assert len(exported["findings"]) == 13
