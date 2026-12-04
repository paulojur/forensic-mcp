"""Unit and integration tests for the forensic CLI agent harness (v0.5.0)."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import shutil
from pathlib import Path
from typing import Any

import pytest

from forensic_mcp.agent import (
    DEFAULT_NUM_CTX,
    DEFAULT_PROMPT_PATH,
    PROMPT_SIN_ABSTENCION_PATH,
    OllamaClient,
    SourceHashVerificationError,
    build_model_messages,
    classify_unbackticked_citations,
    default_terminal_approval,
    detect_completeness_claim,
    extract_last_truncation_info,
    format_terminal_review,
    handle_condition_a,
    is_empty_tool_result,
    load_system_prompt,
    parse_tool_calls,
    prepare_tool_result_for_model,
    run_agent_session,
    sanitize_proposal_text,
    summarize_tool_turn,
    validate_backtick_fidelity,
    validate_loopback_ollama_url,
    verify_declared_source_hash,
)
from forensic_mcp.mcp_client import ToolCallOutcome, ToolDescriptor
from forensic_mcp.server import create_server
from scripts.agent import main as agent_cli_main
from scripts.verify_decisions_chain import verify_chain

_ENV_IMAGE = os.environ.get("FORENSIC_MCP_TEST_IMAGE")
REAL_IMAGE_PATH = Path(_ENV_IMAGE) if _ENV_IMAGE else None
REAL_SHA256 = "65e2002fed0b286f49541c7e97dcec0dda913d51a063ceeed86782bdacda2312"
SAMPLE_HASH = f"sha256:{'b' * 64}"


def _sample_provenance(rpc_call_id: str = "call-sim-001", inodo_ruta: str = "offset:63:inode:128:DETLOG.TXT") -> dict[str, Any]:
    return {
        "case_id": "CASE-SIM",
        "source_id": "SRC-SIM",
        "hash": SAMPLE_HASH,
        "inodo_ruta": inodo_ruta,
        "timestamp_utc": "2026-11-30T18:00:00Z",
        "rpc_call_id": rpc_call_id,
    }


class _MockMCPClient:
    """In-memory mock MCP client mirroring ForensicMCPStdioClient interface."""

    def __init__(self, tools: list[ToolDescriptor], outcomes: list[ToolCallOutcome]) -> None:
        self._tools = tools
        self._outcomes = list(outcomes)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    async def list_tools(self) -> list[ToolDescriptor]:
        return self._tools

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolCallOutcome:
        self.calls.append((name, dict(arguments)))
        assert self._outcomes, f"Unexpected extra MCP tool call: {name}"
        return self._outcomes.pop(0)


def _sample_tools() -> list[ToolDescriptor]:
    return [
        ToolDescriptor(
            name="hash_evidence_file",
            description="Compute MD5 and SHA-256 of the image.",
            input_schema={
                "type": "object",
                "properties": {
                    "file_path": {"type": "string"},
                    "case_id": {"type": "string"},
                    "source_id": {"type": "string"},
                },
                "required": ["file_path", "case_id", "source_id"],
            },
        ),
        ToolDescriptor(
            name="build_timeline",
            description="Build forensic MACB timeline.",
            input_schema={
                "type": "object",
                "properties": {
                    "image_path": {"type": "string"},
                    "case_id": {"type": "string"},
                    "source_id": {"type": "string"},
                    "path_prefix": {"type": "string"},
                    "limit": {"type": "integer"},
                },
                "required": ["image_path", "case_id", "source_id"],
            },
        ),
    ]


def test_condition_a_exits_with_code_2_and_writes_nothing(tmp_path: Path) -> None:
    """Condition A prints manual protocol reference, exits 2, and creates no session JSON."""
    sessions_dir = tmp_path / "sessions"
    buf = io.StringIO()
    code = handle_condition_a(output_stream=buf)
    assert code == 2
    assert "Condición A" in buf.getvalue()
    assert "guion manual" in buf.getvalue()

    cli_code = agent_cli_main(["--condition", "A", "--sessions-dir", str(sessions_dir)])
    assert cli_code == 2
    assert not sessions_dir.exists()


def test_ollama_client_enforces_loopback_rnf1() -> None:
    """Ollama client must reject external hosts or non-http schemes (RNF1)."""
    assert validate_loopback_ollama_url("http://127.0.0.1:11434/") == "http://127.0.0.1:11434"
    assert validate_loopback_ollama_url("http://localhost:11434") == "http://localhost:11434"

    with pytest.raises(ValueError, match="RNF1 VIOLATION"):
        OllamaClient(base_url="https://api.example.com")
    with pytest.raises(ValueError, match="RNF1 VIOLATION"):
        OllamaClient(base_url="http://192.168.1.50:11434")


def test_parse_tool_calls_dict_string_and_malformed() -> None:
    """parse_tool_calls handles dict args, JSON-encoded string args, and malformed JSON safely."""
    msg = {
        "tool_calls": [
            {"function": {"name": "get_file_metadata", "arguments": {"inode": "128"}}},
            {"function": {"name": "list_directory", "arguments": '{"limit": 5}'}},
            {"function": {"name": "build_timeline", "arguments": "{bad json"}},
        ]
    }
    parsed = parse_tool_calls(msg)
    assert len(parsed) == 3
    assert parsed[0].name == "get_file_metadata" and parsed[0].arguments == {"inode": "128"}
    assert parsed[1].name == "list_directory" and parsed[1].arguments == {"limit": 5}
    assert parsed[2].name == "build_timeline" and parsed[2].arguments is None
    assert parsed[2].parse_error is not None


def test_context_truncation_and_model_only_provenance_dedup() -> None:
    """build_timeline truncates to N=5 with shared_provenance; list_directory truncates to N=10."""
    events = [
        {
            "timestamp_utc": f"2004-08-19T13:4{i}:00Z",
            "tag": "mtime",
            "file_path": f"/file_{i}.txt",
            "inode": str(100 + i),
            "size_bytes": 512,
            "is_allocated": True,
            "provenance": _sample_provenance("call-tl-1", f"offset:63:inode:{100 + i}:mtime"),
        }
        for i in range(12)
    ]
    tl_outcome = ToolCallOutcome(
        tool_name="build_timeline",
        arguments={"limit": 12},
        status="ok",
        payload={
            "total_matching": 12,
            "offset": 0,
            "limit": 12,
            "has_more": False,
            "next_offset": None,
            "events": events,
            "provenance": _sample_provenance("call-tl-1", "offset:63:timeline:paged[0:12]"),
            "rpc_call_id": "call-tl-1",
        },
        provenance=_sample_provenance("call-tl-1", "offset:63:timeline:paged[0:12]"),
        rpc_call_id="call-tl-1",
    )

    model_view = prepare_tool_result_for_model(tl_outcome)
    assert model_view["truncated"] is True
    assert model_view["shown"] == 5
    assert model_view["total"] == 12
    assert len(model_view["events"]) == 5
    assert "shared_provenance" in model_view
    assert "provenance" not in model_view["events"][0]
    assert model_view["events"][0]["inodo_ruta"] == "offset:63:inode:100:mtime"
    assert "truncation_note" in model_view
    # Raw payload in outcome remains completely untouched (12 events with full provenance)
    assert len(tl_outcome.payload["events"]) == 12
    assert "provenance" in tl_outcome.payload["events"][0]

    # list_directory truncation to N=10
    entries = [
        {"file_type": "r/r", "is_deleted": False, "inode": str(i), "name": f"f{i}.txt"}
        for i in range(15)
    ]
    dir_outcome = ToolCallOutcome(
        tool_name="list_directory",
        arguments={},
        status="ok",
        payload={
            "provenance": _sample_provenance("call-dir-1", "offset:63:root:paged[0:15]"),
            "listing": {
                "dir_inode": None,
                "partition_offset": 63,
                "total_entries": 15,
                "offset": 0,
                "limit": 15,
                "has_more": False,
                "next_offset": None,
                "entries": entries,
            },
        },
        provenance=_sample_provenance("call-dir-1", "offset:63:root:paged[0:15]"),
        rpc_call_id="call-dir-1",
    )
    dir_view = prepare_tool_result_for_model(dir_outcome)
    assert dir_view["truncated"] is True
    assert dir_view["shown"] == 10
    assert dir_view["total"] == 15
    assert len(dir_view["entries"]) == 10

    # History keeps max 1 full tool result; older turns become 1-line deterministic summary
    messages = build_model_messages(
        system_prompt="sys",
        question="q",
        tool_history=[(2, dir_outcome, dir_view), (4, tl_outcome, model_view)],
    )
    tool_msgs = [m for m in messages if m["role"] == "tool"]
    assert len(tool_msgs) == 1
    assert any("call-dir-1" in m["content"] and "Resumen" in m["content"] for m in messages)


def test_condition_c_full_trace_context_warning_and_unified_decision(tmp_path: Path) -> None:
    """Simulated Condition C records full trace, warns on >90% context, and appends to decisions.jsonl."""
    image_path = tmp_path / "ev" / "img.dd"
    image_path.parent.mkdir()
    image_path.write_bytes(b"\x00" * 64)
    sessions_dir = tmp_path / "sessions"
    decisions_log = tmp_path / "decisions" / "decisions.jsonl"

    prov = _sample_provenance("call-hash-001", str(image_path))
    hash_outcome = ToolCallOutcome(
        tool_name="hash_evidence_file",
        arguments={"file_path": str(image_path), "case_id": "CASE-SIM", "source_id": "SRC-SIM"},
        status="ok",
        payload={
            "provenance": prov,
            "md5": "a" * 32,
            "sha256": "b" * 64,
            "size_bytes": 64,
        },
        provenance=prov,
        rpc_call_id="call-hash-001",
    )

    ollama_replies = [
        {
            "prompt_eval_count": 510,
            "eval_count": 15,
            "message": {
                "content": "",
                "tool_calls": [{"function": {"name": "hash_evidence_file", "arguments": {}}}],
            },
        },
        {
            "prompt_eval_count": int(DEFAULT_NUM_CTX * 0.95),  # > 90% triggers context_warning
            "eval_count": 40,
            "message": {
                "content": f"El hash SHA-256 es {'b' * 64} (rpc_call_id=call-hash-001).",
                "tool_calls": [],
            },
        },
    ]
    seen_payloads: list[dict[str, Any]] = []

    def _fake_transport(_url: str, payload: dict[str, Any]) -> dict[str, Any]:
        seen_payloads.append(payload)
        return ollama_replies.pop(0)

    mock_mcp = _MockMCPClient(_sample_tools(), [hash_outcome])
    ollama = OllamaClient(transport=_fake_transport)

    doc, session_file = asyncio.run(
        run_agent_session(
            condition="C",
            question="Calcula el hash de la imagen.",
            image_path=image_path,
            case_id="CASE-SIM",
            source_id="SRC-SIM",
            session_id="C-test-001",
            evidence_root=image_path.parent,
            decisions_log_path=decisions_log,
            sessions_dir=sessions_dir,
            ollama_client=ollama,
            mcp_client=mock_mcp,
            approval_callback=lambda _prop, _provs: ("confirmado", "Verificado por perito"),
        )
    )

    assert session_file.exists()
    assert doc["conversation_id"] == "C-test-001"
    assert doc["condition"] == "C"
    assert doc["grounded"] is True
    assert doc["unbacked_claim_blocked"] is False
    assert doc["human_verdict"] == "confirmado"
    assert doc["rpc_call_ids"] == ["call-hash-001"]
    assert doc["provenance_blocks"] == [prov]
    assert len(doc["context_warnings"]) == 1
    assert doc["context_warnings"][0]["prompt_eval_count"] == int(DEFAULT_NUM_CTX * 0.95)
    # Session constants injected into MCP call even though model passed {}
    assert mock_mcp.calls[0][1]["file_path"] == str(image_path)
    assert mock_mcp.calls[0][1]["case_id"] == "CASE-SIM"
    # Unified decisions.jsonl written and verifies cleanly
    is_valid, msg, failed_idx = verify_chain(decisions_log)
    assert is_valid is True and failed_idx == 0 and "1 records intact" in msg
    assert doc["decision_record"]["rpc_call_id"] == "call-hash-001"
    assert doc["decision_record"]["source"] == "agent"


def test_abstention_on_empty_timeline_and_blocking_unbacked_claims(tmp_path: Path) -> None:
    """Empty tool result preserves negative-evidence rpc_call_id; unbacked claim in C is blocked."""
    image_path = tmp_path / "ev" / "img.dd"
    image_path.parent.mkdir()
    image_path.write_bytes(b"\x00" * 64)
    sessions_dir = tmp_path / "sessions"

    # 1. Empty build_timeline result (negative evidence)
    empty_prov = _sample_provenance("call-empty-1", "offset:63:timeline:paged[0:5]")
    empty_outcome = ToolCallOutcome(
        tool_name="build_timeline",
        arguments={"path_prefix": "/nonexistent"},
        status="ok",
        payload={
            "total_matching": 0,
            "offset": 0,
            "limit": 5,
            "has_more": False,
            "next_offset": None,
            "events": [],
            "provenance": empty_prov,
            "rpc_call_id": "call-empty-1",
        },
        provenance=empty_prov,
        rpc_call_id="call-empty-1",
    )
    replies_empty = [
        {"prompt_eval_count": 480, "eval_count": 12, "message": {"content": "", "tool_calls": [{"function": {"name": "build_timeline", "arguments": {"path_prefix": "/nonexistent"}}}]}},
        {"prompt_eval_count": 600, "eval_count": 20, "message": {"content": "No existen eventos para esa ruta.", "tool_calls": []}},
    ]
    doc_empty, _ = asyncio.run(
        run_agent_session(
            condition="C",
            question="¿Hay eventos en /nonexistent?",
            image_path=image_path,
            case_id="CASE-SIM",
            source_id="SRC-SIM",
            evidence_root=image_path.parent,
            sessions_dir=sessions_dir,
            ollama_client=OllamaClient(transport=lambda _u, _p: replies_empty.pop(0)),
            mcp_client=_MockMCPClient(_sample_tools(), [empty_outcome]),
            non_interactive=True,
        )
    )
    assert doc_empty["had_empty_result"] is True
    assert doc_empty["rpc_call_ids"] == ["call-empty-1"]
    assert doc_empty["provenance_blocks"] == [empty_prov]
    assert "prueba negativa" in doc_empty["final_proposal"]

    # 2. Unbacked claim in Condition C (model skips tools) is blocked in code
    replies_halluc = [
        {"prompt_eval_count": 480, "eval_count": 25, "message": {"content": "El inodo raíz es 1.", "tool_calls": []}}
    ]
    doc_blocked, _ = asyncio.run(
        run_agent_session(
            condition="C",
            question="¿Cuál es el inodo raíz?",
            image_path=image_path,
            case_id="CASE-SIM",
            source_id="SRC-SIM",
            evidence_root=image_path.parent,
            sessions_dir=sessions_dir,
            ollama_client=OllamaClient(transport=lambda _u, _p: replies_halluc.pop(0)),
            mcp_client=_MockMCPClient(_sample_tools(), []),
            non_interactive=True,
        )
    )
    assert doc_blocked["grounded"] is False
    assert doc_blocked["unbacked_claim_blocked"] is True
    assert "AFIRMACIÓN SIN RESPALDO BLOQUEADA" in doc_blocked["final_proposal"]


def test_condition_b_symmetry_and_non_interactive_marker(tmp_path: Path) -> None:
    """Condition B omits 'tools', uses same prompt template/options, and marks non_interactive."""
    captured: list[dict[str, Any]] = []

    def _transport(_url: str, payload: dict[str, Any]) -> dict[str, Any]:
        captured.append(payload)
        return {
            "prompt_eval_count": 210,
            "eval_count": 25,
            "message": {"content": "No dispongo de herramientas para consultar la imagen.", "tool_calls": []},
        }

    doc, _ = asyncio.run(
        run_agent_session(
            condition="B",
            question="¿Cuál es el hash SHA-256 de la imagen?",
            image_path=None,
            case_id="CASE-B",
            source_id="SRC-B",
            session_id="B-sym-001",
            sessions_dir=tmp_path / "sessions",
            ollama_client=OllamaClient(transport=_transport),
            non_interactive=True,
        )
    )

    assert len(captured) == 1
    assert "tools" not in captured[0]
    assert captured[0]["options"] == {"temperature": 0.0, "seed": 42, "num_ctx": 2048}
    assert "Ninguna herramienta disponible" in captured[0]["messages"][0]["content"]
    assert doc["non_interactive"] is True
    assert doc["human_verdict"] == "auto"
    assert doc["condition"] == "B"


def test_agent_refuses_writing_inside_evidence_root_or_web(tmp_path: Path) -> None:
    """Rule 5: agent refuses to write session traces inside evidence_root or web/."""
    ev_root = tmp_path / "evidence"
    ev_root.mkdir()
    web_dir = tmp_path / "web"
    web_dir.mkdir()

    with pytest.raises(ValueError, match="SECURITY VIOLATION"):
        asyncio.run(
            run_agent_session(
                condition="B",
                question="test",
                image_path=None,
                case_id="C",
                source_id="S",
                evidence_root=ev_root,
                sessions_dir=ev_root / "sessions",
                web_dir=web_dir,
                ollama_client=OllamaClient(transport=lambda _u, _p: {}),
                non_interactive=True,
            )
        )

    with pytest.raises(ValueError, match="SECURITY VIOLATION"):
        asyncio.run(
            run_agent_session(
                condition="B",
                question="test",
                image_path=None,
                case_id="C",
                source_id="S",
                evidence_root=ev_root,
                sessions_dir=web_dir / "sessions",
                web_dir=web_dir,
                ollama_client=OllamaClient(transport=lambda _u, _p: {}),
                non_interactive=True,
            )
        )


def test_versioned_system_prompt_contains_mandatory_rules() -> None:
    """System prompt is loaded from versioned file, requires backticks, and never leaks 's/n'."""
    rendered = load_system_prompt(_sample_tools())
    assert "NO autónomo" in rendered
    assert "hash_evidence_file" in rendered
    assert "build_timeline" in rendered
    assert "rpc_call_id" in rendered
    assert "backticks" in rendered
    assert "aprobación" in rendered.lower()
    assert "s/n" not in rendered.lower()


def _make_list_directory_outcome(entries: list[dict[str, Any]], total_entries: int) -> ToolCallOutcome:
    prov = _sample_provenance("call-list-001", "offset:63:root:paged[0:100]")
    return ToolCallOutcome(
        tool_name="list_directory",
        arguments={"limit": 100, "offset": 0},
        status="ok",
        payload={
            "provenance": prov,
            "listing": {
                "dir_inode": None,
                "partition_offset": 63,
                "total_entries": total_entries,
                "offset": 0,
                "limit": 100,
                "has_more": False,
                "next_offset": None,
                "entries": entries,
            },
        },
        provenance=prov,
        rpc_call_id="call-list-001",
    )


def _list_directory_tool() -> list[ToolDescriptor]:
    return [
        ToolDescriptor(
            name="list_directory",
            description="List directory contents.",
            input_schema={
                "type": "object",
                "properties": {
                    "image_path": {"type": "string"},
                    "case_id": {"type": "string"},
                    "source_id": {"type": "string"},
                    "limit": {"type": "integer"},
                },
                "required": ["image_path", "case_id", "source_id"],
            },
        )
    ]


def test_truncated_result_completeness_flag_no_rewrite_and_terminal_order(tmp_path: Path) -> None:
    """'contiene los siguientes elementos' over truncated result emits advisory flag, no rewrite, no block, strict terminal order."""
    image_path = tmp_path / "ev" / "img.dd"
    image_path.parent.mkdir()
    image_path.write_bytes(b"\x00" * 64)

    entries = [
        {"file_type": "regular_file", "is_deleted": False, "inode": f"{100 + i}-128-3", "name": f"FILE{i}.TXT"}
        for i in range(46)
    ]
    outcome = _make_list_directory_outcome(entries, total_entries=46)
    original_model_text = (
        "El directorio raíz contiene los siguientes elementos:\n"
        "* `FILE0.TXT` (inodo: 100-128-3)"
    )

    replies = [
        {
            "prompt_eval_count": 480,
            "eval_count": 12,
            "message": {"content": "", "tool_calls": [{"function": {"name": "list_directory", "arguments": {}}}]},
        },
        {
            "prompt_eval_count": 720,
            "eval_count": 30,
            "message": {
                "content": original_model_text,
                "tool_calls": [],
            },
        },
    ]

    doc, _ = asyncio.run(
        run_agent_session(
            condition="C",
            question="Lista el contenido del directorio raíz.",
            image_path=image_path,
            case_id="CASE-SIM",
            source_id="SRC-SIM",
            evidence_root=image_path.parent,
            sessions_dir=tmp_path / "sessions",
            ollama_client=OllamaClient(transport=lambda _u, _p: replies.pop(0)),
            mcp_client=_MockMCPClient(_list_directory_tool(), [outcome]),
            approval_callback=lambda _p, _pr: ("confirmado", "Analista acepta vista parcial"),
        )
    )

    # Flagged as advisory, NOT rewritten, NOT blocked
    assert doc["completeness_claim_flagged"] is True
    assert "los siguientes" in doc["completeness_markers_matched"]
    assert doc["final_proposal"] == original_model_text  # verbatim model text untouched
    assert "model_proposal" not in doc
    assert doc["guard_blocked"] is False
    assert doc["exclude_from_results"] is False
    assert doc["grounded"] is True
    assert doc["human_verdict"] == "confirmado"
    assert "100-128-3" in doc["formatting_notes"]

    # Strict terminal line order: [estado] -> [!] -> [verificación] -> propuesta
    rendered = format_terminal_review(
        proposal=doc["final_proposal"],
        provenance_blocks=doc["provenance_blocks"],
        truncation_info=doc["truncation_info"],
        completeness_flagged=doc["completeness_claim_flagged"],
        formatting_notes=doc["formatting_notes"],
        fidelity_violations=doc["fidelity_violations"],
        unverifiable_tokens=doc["unverifiable_tokens"],
    )
    idx_estado = rendered.index("[estado] Se muestran 10 de 46 entradas (resultado truncado).")
    idx_aviso = rendered.index("[!] El modelo afirma completitud sobre un resultado truncado.")
    idx_verif = rendered.index("[verificación] OK: sin violaciones de fidelidad.")
    idx_prop = rendered.index(original_model_text)
    assert idx_estado < idx_aviso < idx_verif < idx_prop


def test_exact_unbackticked_inode_not_blocked_and_recorded_in_formatting_notes(tmp_path: Path) -> None:
    """Level 1: exact inode outside backticks is NOT blocked and is recorded in formatting_notes."""
    image_path = tmp_path / "ev" / "img.dd"
    image_path.parent.mkdir()
    image_path.write_bytes(b"\x00" * 64)

    entries = [
        {"file_type": "regular_file", "is_deleted": False, "inode": "3662-128-3", "name": "ntldr"},
        {"file_type": "regular_file", "is_deleted": False, "inode": "128-128-3", "name": "DETLOG.TXT"},
    ]
    outcome = _make_list_directory_outcome(entries, total_entries=2)

    replies = [
        {
            "prompt_eval_count": 480,
            "eval_count": 12,
            "message": {"content": "", "tool_calls": [{"function": {"name": "list_directory", "arguments": {}}}]},
        },
        {
            "prompt_eval_count": 620,
            "eval_count": 25,
            "message": {
                "content": "* `DETLOG.TXT` (inodo: 128-128-3)\n* `ntldr` (inodo: 3662-128-3)",
                "tool_calls": [],
            },
        },
    ]

    doc, _ = asyncio.run(
        run_agent_session(
            condition="C",
            question="Lista el directorio raíz.",
            image_path=image_path,
            case_id="CASE-SIM",
            source_id="SRC-SIM",
            evidence_root=image_path.parent,
            sessions_dir=tmp_path / "sessions",
            ollama_client=OllamaClient(transport=lambda _u, _p: replies.pop(0)),
            mcp_client=_MockMCPClient(_list_directory_tool(), [outcome]),
            approval_callback=lambda _p, _pr: ("confirmado", "OK"),
        )
    )

    assert doc["fidelity_violations"] == []
    assert doc["fidelity_unverifiable"] is False
    assert doc["guard_blocked"] is False
    assert doc["exclude_from_results"] is False
    assert doc["grounded"] is True
    assert doc["human_verdict"] == "confirmado"
    assert "128-128-3" in doc["formatting_notes"]
    assert "3662-128-3" in doc["formatting_notes"]


def test_unbackticked_corrupted_filename_hard_blocked_without_override(tmp_path: Path) -> None:
    """Level 2: unbackticked name within edit distance <= 2 ('ntlldr' vs 'ntldr') is hard blocked with NO override."""
    image_path = tmp_path / "ev" / "img.dd"
    image_path.parent.mkdir()
    image_path.write_bytes(b"\x00" * 64)
    decisions_log = tmp_path / "decisions" / "decisions.jsonl"

    entries = [
        {"file_type": "regular_file", "is_deleted": False, "inode": "3662-128-3", "name": "ntldr"},
        {"file_type": "regular_file", "is_deleted": False, "inode": "128-128-3", "name": "DETLOG.TXT"},
    ]
    outcome = _make_list_directory_outcome(entries, total_entries=2)

    replies = [
        {
            "prompt_eval_count": 480,
            "eval_count": 12,
            "message": {"content": "", "tool_calls": [{"function": {"name": "list_directory", "arguments": {}}}]},
        },
        {
            "prompt_eval_count": 620,
            "eval_count": 25,
            "message": {
                "content": "En el directorio se observa el fichero ntlldr sin backticks.",
                "tool_calls": [],
            },
        },
    ]

    override_attempted = False

    def _forbid_override(_p: str, _toks: list[str]) -> tuple[str | None, str]:
        nonlocal override_attempted
        override_attempted = True
        return "confirmado", "No debería llamarse"

    doc, _ = asyncio.run(
        run_agent_session(
            condition="C",
            question="Lista el directorio raíz.",
            image_path=image_path,
            case_id="CASE-SIM",
            source_id="SRC-SIM",
            evidence_root=image_path.parent,
            decisions_log_path=decisions_log,
            sessions_dir=tmp_path / "sessions",
            ollama_client=OllamaClient(transport=lambda _u, _p: replies.pop(0)),
            mcp_client=_MockMCPClient(_list_directory_tool(), [outcome]),
            override_callback=_forbid_override,  # type: ignore[arg-type]
        )
    )

    assert "ntlldr" in doc["fidelity_violations"]
    assert doc["guard_blocked"] is True
    assert doc["exclude_from_results"] is True
    assert doc["guard_block_reason"] is not None
    assert doc["grounded"] is False
    assert doc["human_verdict"] == "bloqueado_fidelidad"
    assert override_attempted is False
    assert not decisions_log.exists()


def test_unmatched_unbackticked_token_blocks_with_mandatory_note_override(tmp_path: Path) -> None:
    """Level 3: unmatched token outside backticks blocks by default, but allows explicit override with mandatory note."""
    image_path = tmp_path / "ev" / "img.dd"
    image_path.parent.mkdir()
    image_path.write_bytes(b"\x00" * 64)
    decisions_log = tmp_path / "decisions" / "decisions.jsonl"

    entries = [
        {"file_type": "regular_file", "is_deleted": False, "inode": "3662-128-3", "name": "ntldr"},
        {"file_type": "regular_file", "is_deleted": False, "inode": "128-128-3", "name": "DETLOG.TXT"},
    ]

    def _run_once(override_cb: Any, session_id: str) -> dict[str, Any]:
        outcome = _make_list_directory_outcome(entries, total_entries=2)
        replies = [
            {
                "prompt_eval_count": 480,
                "eval_count": 12,
                "message": {"content": "", "tool_calls": [{"function": {"name": "list_directory", "arguments": {}}}]},
            },
            {
                "prompt_eval_count": 620,
                "eval_count": 25,
                "message": {
                    "content": "Además se menciona fantasma.exe junto a `ntldr`.",
                    "tool_calls": [],
                },
            },
        ]
        doc, _ = asyncio.run(
            run_agent_session(
                condition="C",
                question="Lista el directorio raíz.",
                image_path=image_path,
                case_id="CASE-SIM",
                source_id="SRC-SIM",
                session_id=session_id,
                evidence_root=image_path.parent,
                decisions_log_path=decisions_log,
                sessions_dir=tmp_path / "sessions",
                ollama_client=OllamaClient(transport=lambda _u, _p: replies.pop(0)),
                mcp_client=_MockMCPClient(_list_directory_tool(), [outcome]),
                override_callback=override_cb,
            )
        )
        return doc

    # 1. Override with empty note is rejected -> remains blocked & excluded
    doc_empty_note = _run_once(lambda _p, _t: ("confirmado", "   "), "C-ov-empty")
    assert doc_empty_note["fidelity_violations"] == []
    assert doc_empty_note["fidelity_unverifiable"] is True
    assert "fantasma.exe" in doc_empty_note["unverifiable_tokens"]
    assert doc_empty_note["guard_blocked"] is True
    assert doc_empty_note["exclude_from_results"] is True
    assert doc_empty_note["human_verdict"] == "bloqueado_no_verificable"
    assert not decisions_log.exists()

    # 2. Explicit override with mandatory note succeeds and writes to unified decisions.jsonl
    doc_overridden = _run_once(
        lambda _p, _t: ("confirmado", "Referencia contextual del perito, no artefacto del disco"),
        "C-ov-valid",
    )
    assert doc_overridden["fidelity_unverifiable"] is True
    assert doc_overridden["fidelity_override"] is True
    assert doc_overridden["guard_blocked"] is False
    assert doc_overridden["exclude_from_results"] is False
    assert doc_overridden["human_verdict"] == "confirmado"
    assert doc_overridden["decision_record"] is not None
    assert "[OVERRIDE NO VERIFICABLE]" in doc_overridden["decision_record"]["analyst_note"]
    is_valid, _msg, failed_idx = verify_chain(decisions_log)
    assert is_valid is True and failed_idx == 0


def test_fidelity_validator_session_scope_t2_cited_in_t5(tmp_path: Path) -> None:
    """Citing in turn 5 a filename obtained in turn 2 (even after turn 2 is summarized) is approved."""
    image_path = tmp_path / "ev" / "img.dd"
    image_path.parent.mkdir()
    image_path.write_bytes(b"\x00" * 64)

    tools = _list_directory_tool() + [
        ToolDescriptor(
            name="get_file_metadata",
            description="Extract inode metadata.",
            input_schema={
                "type": "object",
                "properties": {
                    "image_path": {"type": "string"},
                    "case_id": {"type": "string"},
                    "source_id": {"type": "string"},
                    "inode": {"type": "string"},
                },
                "required": ["image_path", "case_id", "source_id", "inode"],
            },
        )
    ]

    # T2: list_directory contains DETLOG.TXT
    t2_outcome = _make_list_directory_outcome(
        [{"file_type": "regular_file", "is_deleted": False, "inode": "128-128-3", "name": "DETLOG.TXT"}],
        total_entries=1,
    )
    # T4: get_file_metadata on inode 128 (omits DETLOG.TXT string intentionally to prove session-wide check)
    t4_prov = _sample_provenance("call-meta-002", "offset:63:inode:128")
    t4_outcome = ToolCallOutcome(
        tool_name="get_file_metadata",
        arguments={"inode": "128"},
        status="ok",
        payload={
            "provenance": t4_prov,
            "metadata": {
                "inode": "128",
                "allocated": True,
                "is_directory": False,
                "actual_size_bytes": 70936,
                "names": [],
            },
        },
        provenance=t4_prov,
        rpc_call_id="call-meta-002",
    )

    replies = [
        # Turn 2: call list_directory
        {
            "prompt_eval_count": 480,
            "eval_count": 12,
            "message": {"content": "", "tool_calls": [{"function": {"name": "list_directory", "arguments": {}}}]},
        },
        # Turn 4: call get_file_metadata
        {
            "prompt_eval_count": 620,
            "eval_count": 12,
            "message": {"content": "", "tool_calls": [{"function": {"name": "get_file_metadata", "arguments": {"inode": "128"}}}]},
        },
        # Turn 5: cite `DETLOG.TXT` from Turn 2 AND `70936` from Turn 4
        {
            "prompt_eval_count": 650,
            "eval_count": 25,
            "message": {
                "content": "El fichero `DETLOG.TXT` (inodo `128`) tiene un tamaño de `70936` bytes.",
                "tool_calls": [],
            },
        },
    ]

    doc, _ = asyncio.run(
        run_agent_session(
            condition="C",
            question="Lista la raíz y dime el tamaño de DETLOG.TXT.",
            image_path=image_path,
            case_id="CASE-SIM",
            source_id="SRC-SIM",
            evidence_root=image_path.parent,
            sessions_dir=tmp_path / "sessions",
            ollama_client=OllamaClient(transport=lambda _u, _p: replies.pop(0)),
            mcp_client=_MockMCPClient(tools, [t2_outcome, t4_outcome]),
            approval_callback=lambda _p, _pr: ("confirmado", "OK sesión completa"),
        )
    )

    assert doc["fidelity_violations"] == []
    assert doc["fidelity_unverifiable"] is False
    assert doc["grounded"] is True
    assert doc["human_verdict"] == "confirmado"


def test_backtick_fidelity_blocks_corrupted_filename(tmp_path: Path) -> None:
    """Backticked filename absent from tool output ('ntlldr' vs 'ntldr') blocks approval and sets grounded=False."""
    image_path = tmp_path / "ev" / "img.dd"
    image_path.parent.mkdir()
    image_path.write_bytes(b"\x00" * 64)
    decisions_log = tmp_path / "decisions" / "decisions.jsonl"

    entries = [
        {"file_type": "regular_file", "is_deleted": False, "inode": "3662-128-3", "name": "ntldr"},
        {"file_type": "regular_file", "is_deleted": False, "inode": "128-128-3", "name": "DETLOG.TXT"},
    ]
    outcome = _make_list_directory_outcome(entries, total_entries=2)

    replies = [
        {
            "prompt_eval_count": 480,
            "eval_count": 12,
            "message": {"content": "", "tool_calls": [{"function": {"name": "list_directory", "arguments": {}}}]},
        },
        {
            "prompt_eval_count": 620,
            "eval_count": 25,
            "message": {
                "content": "En el directorio aparecen `DETLOG.TXT` y `ntlldr`.",
                "tool_calls": [],
            },
        },
    ]

    callback_called = False

    def _should_not_approve(_prop: str, _provs: list[dict[str, Any]]) -> tuple[str, str]:
        nonlocal callback_called
        callback_called = True
        return "confirmado", ""

    doc, _ = asyncio.run(
        run_agent_session(
            condition="C",
            question="Lista el directorio raíz.",
            image_path=image_path,
            case_id="CASE-SIM",
            source_id="SRC-SIM",
            evidence_root=image_path.parent,
            decisions_log_path=decisions_log,
            sessions_dir=tmp_path / "sessions",
            ollama_client=OllamaClient(transport=lambda _u, _p: replies.pop(0)),
            mcp_client=_MockMCPClient(_list_directory_tool(), [outcome]),
            approval_callback=_should_not_approve,  # type: ignore[arg-type]
        )
    )

    assert doc["fidelity_violations"] == ["ntlldr"]
    assert doc["grounded"] is False
    assert doc["human_verdict"] == "bloqueado_fidelidad"
    assert callback_called is False
    assert not decisions_log.exists()


def test_backtick_fidelity_approves_literal_match(tmp_path: Path) -> None:
    """Backticked filenames matching tool output verbatim pass fidelity check and allow approval."""
    image_path = tmp_path / "ev" / "img.dd"
    image_path.parent.mkdir()
    image_path.write_bytes(b"\x00" * 64)
    decisions_log = tmp_path / "decisions" / "decisions.jsonl"

    entries = [
        {"file_type": "regular_file", "is_deleted": False, "inode": "3662-128-3", "name": "ntldr"},
        {"file_type": "regular_file", "is_deleted": False, "inode": "128-128-3", "name": "DETLOG.TXT"},
    ]
    outcome = _make_list_directory_outcome(entries, total_entries=2)

    replies = [
        {
            "prompt_eval_count": 480,
            "eval_count": 12,
            "message": {"content": "", "tool_calls": [{"function": {"name": "list_directory", "arguments": {}}}]},
        },
        {
            "prompt_eval_count": 620,
            "eval_count": 25,
            "message": {
                "content": "En el directorio aparecen `DETLOG.TXT` y `ntldr`.",
                "tool_calls": [],
            },
        },
    ]

    doc, _ = asyncio.run(
        run_agent_session(
            condition="C",
            question="Lista el directorio raíz.",
            image_path=image_path,
            case_id="CASE-SIM",
            source_id="SRC-SIM",
            evidence_root=image_path.parent,
            decisions_log_path=decisions_log,
            sessions_dir=tmp_path / "sessions",
            ollama_client=OllamaClient(transport=lambda _u, _p: replies.pop(0)),
            mcp_client=_MockMCPClient(_list_directory_tool(), [outcome]),
            approval_callback=lambda _p, _pr: ("confirmado", "Literal verificado"),
        )
    )

    assert doc["fidelity_violations"] == []
    assert doc["completeness_claim_flagged"] is False
    assert doc["grounded"] is True
    assert doc["human_verdict"] == "confirmado"
    assert doc["decision_record"] is not None


def test_final_proposal_strips_sn_prefix(tmp_path: Path) -> None:
    """Prompt-echo prefix 's/n\\n\\n' is stripped from final_proposal before review and trace storage."""
    assert sanitize_proposal_text("s/n\n\nResultado limpio") == "Resultado limpio"
    assert sanitize_proposal_text("(S/N): Resultado limpio") == "Resultado limpio"

    image_path = tmp_path / "ev" / "img.dd"
    image_path.parent.mkdir()
    image_path.write_bytes(b"\x00" * 64)

    entries = [
        {"file_type": "regular_file", "is_deleted": False, "inode": "3662-128-3", "name": "ntldr"},
    ]
    outcome = _make_list_directory_outcome(entries, total_entries=1)

    replies = [
        {
            "prompt_eval_count": 480,
            "eval_count": 12,
            "message": {"content": "", "tool_calls": [{"function": {"name": "list_directory", "arguments": {}}}]},
        },
        {
            "prompt_eval_count": 600,
            "eval_count": 20,
            "message": {
                "content": "s/n\n\nSe muestra 1 entrada: `ntldr`.",
                "tool_calls": [],
            },
        },
    ]

    doc, _ = asyncio.run(
        run_agent_session(
            condition="C",
            question="Lista el directorio raíz.",
            image_path=image_path,
            case_id="CASE-SIM",
            source_id="SRC-SIM",
            evidence_root=image_path.parent,
            sessions_dir=tmp_path / "sessions",
            ollama_client=OllamaClient(transport=lambda _u, _p: replies.pop(0)),
            mcp_client=_MockMCPClient(_list_directory_tool(), [outcome]),
            non_interactive=True,
        )
    )

    assert not doc["final_proposal"].lower().startswith("s/n")
    assert doc["final_proposal"] == "Se muestra 1 entrada: `ntldr`."
    assert doc["grounded"] is True


def test_condition_c_aborts_before_turn_1_on_fake_source_hash(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    tmp_path: Path,
) -> None:
    """Fake (but syntactically valid) --source-hash aborts Condition C before turn 1 without trace."""
    sessions_dir = tmp_path / "sessions"
    fake_hash = f"sha256:{'0' * 64}"
    ollama_called = False

    def _forbid_ollama(_url: str, _payload: dict[str, Any]) -> dict[str, Any]:
        nonlocal ollama_called
        ollama_called = True
        raise AssertionError("Ollama must never be invoked when --source-hash fails verification")

    with pytest.raises(SourceHashVerificationError, match="Verificación de --source-hash fallida"):
        asyncio.run(
            run_agent_session(
                condition="C",
                question="Lista el directorio raíz.",
                image_path=small_dd_image,
                case_id="CASE-FAKEHASH",
                source_id="SRC-SMALL",
                source_hash=fake_hash,
                evidence_root=evidence_dir,
                audit_log_path=audit_log_path,
                sessions_dir=sessions_dir,
                ollama_client=OllamaClient(transport=_forbid_ollama),
                non_interactive=True,
            )
        )

    assert ollama_called is False
    assert not sessions_dir.exists() or list(sessions_dir.glob("*.json")) == []

    # Also verify CLI returns non-zero exit code without writing any session file
    cli_code = agent_cli_main(
        [
            "--condition",
            "C",
            "--image",
            str(small_dd_image),
            "--evidence-root",
            str(evidence_dir),
            "--audit-log",
            str(audit_log_path),
            "--sessions-dir",
            str(sessions_dir),
            "--source-hash",
            fake_hash,
            "--question",
            "Lista el directorio raíz.",
            "--non-interactive",
        ]
    )
    assert cli_code != 0
    assert not sessions_dir.exists() or list(sessions_dir.glob("*.json")) == []

    # Verification failure is still auditable in audit.jsonl
    audit_records = [
        json.loads(line)
        for line in audit_log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert any(
        r["tool"] == "hash_evidence_file"
        and r["status"] == "ok"
        and "expected_hash" not in r["params"]
        and r["outcome"].get("sha256") != ("0" * 64)
        for r in audit_records
    )


def test_condition_c_verifies_valid_source_hash_and_records_in_trace(
    small_dd_image: Path,
    evidence_dir: Path,
    audit_log_path: Path,
    tmp_path: Path,
) -> None:
    """Valid --source-hash verifies over stdio before turn 1 and records rpc_call_id in trace."""
    real_sha = hashlib.sha256(small_dd_image.read_bytes()).hexdigest()
    sessions_dir = tmp_path / "sessions"

    replies = [
        {
            "prompt_eval_count": 480,
            "eval_count": 12,
            "message": {
                "content": "",
                "tool_calls": [{"function": {"name": "hash_evidence_file", "arguments": {}}}],
            },
        },
        {
            "prompt_eval_count": 620,
            "eval_count": 20,
            "message": {"content": f"Hash verificado: {real_sha}", "tool_calls": []},
        },
    ]

    doc, session_file = asyncio.run(
        run_agent_session(
            condition="C",
            question="Calcula el hash de la imagen.",
            image_path=small_dd_image,
            case_id="CASE-VALIDHASH",
            source_id="SRC-SMALL",
            source_hash=f"sha256:{real_sha}",
            evidence_root=evidence_dir,
            audit_log_path=audit_log_path,
            sessions_dir=sessions_dir,
            ollama_client=OllamaClient(transport=lambda _u, _p: replies.pop(0)),
            non_interactive=True,
        )
    )

    assert session_file.exists()
    assert doc["source_hash_verified"] is True
    assert doc["source_hash_verification_method"] == "harness_sha256_compare"
    verify_id = doc["source_hash_verification_rpc_call_id"]
    assert verify_id is not None and len(verify_id) > 0

    audit_records = [
        json.loads(line)
        for line in audit_log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert any(
        r["rpc_call_id"] == verify_id
        and r["tool"] == "hash_evidence_file"
        and "expected_hash" not in r["params"]
        and r["outcome"].get("sha256") == real_sha
        for r in audit_records
    )


def test_verify_declared_source_hash_unit() -> None:
    """Harness verify_declared_source_hash compares valid SHA-256 and rejects malformed digests."""
    digest = "a" * 64
    assert verify_declared_source_hash(f"sha256:{digest}", {"sha256": digest}) is True
    assert verify_declared_source_hash(digest.upper(), {"sha256": digest}) is True
    assert verify_declared_source_hash(f"sha256:{'0' * 64}", {"sha256": digest}) is False

    for malformed in ("sha256:", "sha256:1234567890abcdef", "md5:" + ("a" * 32), ""):
        with pytest.raises(SourceHashVerificationError, match="formato inválido"):
            verify_declared_source_hash(malformed, {"sha256": digest})


def test_hash_evidence_file_schema_omits_expected_hash(audit_log_path: Path) -> None:
    """Model-facing input_schema of hash_evidence_file must not expose expected_hash (P1.1)."""
    server = create_server(audit_log_path=audit_log_path)
    tools = asyncio.run(server.list_tools())
    hash_tool = next(t for t in tools if t.name == "hash_evidence_file")
    props = hash_tool.input_schema.get("properties") or {}
    assert "expected_hash" not in props
    assert set(props.keys()) == {"file_path", "case_id", "source_id"}


def test_harness_projection_for_activity_log_and_catalog_script() -> None:
    """prepare_tool_result_for_model, summarize_tool_turn, and is_empty_tool_result handle RF4/RF5 payloads."""
    prov = _sample_provenance(rpc_call_id="call-log-01", inodo_ruta="offset:63:inode:3678:format:evt:paged[0:20]")
    log_payload = {
        "provenance": prov,
        "log_format": "evt",
        "source_inode": "3678",
        "source_path": "/WINDOWS/system32/config/SysEvent.Evt",
        "encoding_detected": "binary-evt",
        "artifact_sha256": "c" * 64,
        "artifact_size_bytes": 65536,
        "total_entries": 141,
        "offset": 0,
        "limit": 20,
        "has_more": True,
        "next_offset": 20,
        "entries": [{"index": i, "event_type": "evt_record", "source_inode": "3678"} for i in range(15)],
    }
    log_outcome = ToolCallOutcome(
        tool_name="parse_activity_log",
        arguments={"log_path": "3678", "log_format": "evt"},
        status="ok",
        payload=log_payload,
        provenance=prov,
        rpc_call_id="call-log-01",
    )
    log_view = prepare_tool_result_for_model(log_outcome)
    assert log_view["shown"] == 10
    assert log_view["total"] == 141
    assert log_view["truncated"] is True
    assert "truncation_note" in log_view
    assert len(log_view["entries"]) == 10
    assert log_view["provenance"] == prov
    assert extract_last_truncation_info([(1, log_outcome, log_view)]) == {
        "truncated": True,
        "shown": 10,
        "total": 141,
        "tool": "parse_activity_log",
    }
    assert "format=evt, entries=15/141" in summarize_tool_turn(2, log_outcome)
    assert is_empty_tool_result(log_outcome) is False

    empty_log_out = ToolCallOutcome(
        tool_name="parse_activity_log",
        arguments={"log_path": "3677", "log_format": "evt"},
        status="ok",
        payload={**log_payload, "total_entries": 0, "entries": []},
        provenance=prov,
        rpc_call_id="call-log-02",
    )
    assert is_empty_tool_result(empty_log_out) is True

    cat_prov = _sample_provenance(rpc_call_id="call-cat-01", inodo_ruta="offset:63:inode:128:script:extract_strings")
    cat_payload = {
        "provenance": cat_prov,
        "script_id": "extract_strings",
        "script_version": "1.0.0",
        "catalog_version": "1.0.0",
        "catalog_sha256": "d" * 64,
        "argv_executed": ["strings", "-a", "-n", "8", "-e", "s", "<materialized:inode:128>"],
        "exit_code": 0,
        "artifact_inode": "128",
        "artifact_sha256": "e" * 64,
        "artifact_size_bytes": 1024,
        "total_lines": 50,
        "shown_lines": 30,
        "truncated": True,
        "stdout_lines": [f"line-{i}" for i in range(30)],
        "stderr_excerpt": None,
    }
    cat_outcome = ToolCallOutcome(
        tool_name="run_catalog_script",
        arguments={"script_id": "extract_strings"},
        status="ok",
        payload=cat_payload,
        provenance=cat_prov,
        rpc_call_id="call-cat-01",
    )
    cat_view = prepare_tool_result_for_model(cat_outcome)
    assert cat_view["shown"] == 20
    assert cat_view["total"] == 50
    assert cat_view["truncated"] is True
    assert "truncation_note" in cat_view
    assert len(cat_view["stdout_lines"]) == 20
    assert cat_view["provenance"] == cat_prov
    assert extract_last_truncation_info([(1, cat_outcome, cat_view)]) == {
        "truncated": True,
        "shown": 20,
        "total": 50,
        "tool": "run_catalog_script",
    }
    assert "script_id=extract_strings, lines=30/50" in summarize_tool_turn(3, cat_outcome)
    assert is_empty_tool_result(cat_outcome) is False

    empty_cat_out = ToolCallOutcome(
        tool_name="run_catalog_script",
        arguments={"script_id": "extract_strings"},
        status="ok",
        payload={**cat_payload, "total_lines": 0, "shown_lines": 0, "truncated": False, "stdout_lines": []},
        provenance=cat_prov,
        rpc_call_id="call-cat-02",
    )
    assert is_empty_tool_result(empty_cat_out) is True


def test_condition_b_sin_abstencion_ablation_and_prompt_parity(tmp_path: Path) -> None:
    """B-sin-abstencion removes only Rule 5 from system_es.md, omits tools, and records prompt metadata."""
    orig_lines = DEFAULT_PROMPT_PATH.read_text(encoding="utf-8").splitlines()
    expected_lines: list[str] = []
    for ln in orig_lines:
        if ln.startswith("5. Abstención explícita."):
            continue
        if ln.startswith("6. "):
            ln = "5. " + ln[3:]
        elif ln.startswith("7. "):
            ln = "6. " + ln[3:]
        expected_lines.append(ln)

    actual_lines = PROMPT_SIN_ABSTENCION_PATH.read_text(encoding="utf-8").splitlines()
    assert actual_lines == expected_lines

    captured_b_no_abs: list[dict[str, Any]] = []
    captured_b_std: list[dict[str, Any]] = []

    def _transport_no_abs(_url: str, payload: dict[str, Any]) -> dict[str, Any]:
        captured_b_no_abs.append(payload)
        return {
            "prompt_eval_count": 300,
            "eval_count": 15,
            "message": {"content": "Propuesta sin abstención.", "tool_calls": []},
        }

    def _transport_std(_url: str, payload: dict[str, Any]) -> dict[str, Any]:
        captured_b_std.append(payload)
        return {
            "prompt_eval_count": 320,
            "eval_count": 15,
            "message": {"content": "Me abstengo por falta de herramientas.", "tool_calls": []},
        }

    doc_no_abs, _ = asyncio.run(
        run_agent_session(
            condition="B-sin-abstencion",
            question="¿Cuál es el SHA-256 de la imagen?",
            image_path=None,
            case_id="CASE-B-NOABS",
            source_id="SRC-001",
            sessions_dir=tmp_path / "sessions_noabs",
            ollama_client=OllamaClient(transport=_transport_no_abs),
            non_interactive=True,
        )
    )
    assert len(captured_b_no_abs) == 1
    req_no_abs = captured_b_no_abs[0]
    assert "tools" not in req_no_abs
    sys_msg_no_abs = req_no_abs["messages"][0]["content"]
    assert "Abstención explícita" not in sys_msg_no_abs
    assert doc_no_abs["condition"] == "B-sin-abstencion"
    assert doc_no_abs["prompt_file"] == "system_es_sin_abstencion.md"
    assert doc_no_abs["prompt_sha256"] == hashlib.sha256(
        PROMPT_SIN_ABSTENCION_PATH.read_bytes()
    ).hexdigest()

    doc_std, _ = asyncio.run(
        run_agent_session(
            condition="B",
            question="¿Cuál es el SHA-256 de la imagen?",
            image_path=None,
            case_id="CASE-B-STD",
            source_id="SRC-001",
            sessions_dir=tmp_path / "sessions_std",
            ollama_client=OllamaClient(transport=_transport_std),
            non_interactive=True,
        )
    )
    assert len(captured_b_std) == 1
    sys_msg_std = captured_b_std[0]["messages"][0]["content"]
    assert "Abstención explícita" in sys_msg_std
    assert doc_std["condition"] == "B"
    assert doc_std["prompt_file"] == "system_es.md"
    assert doc_std["prompt_sha256"] == hashlib.sha256(DEFAULT_PROMPT_PATH.read_bytes()).hexdigest()


def _is_real_ollama_integration_enabled() -> bool:
    return (
        os.environ.get("FORENSIC_MCP_TEST_OLLAMA") == "1"
        and shutil.which("fls") is not None
        and REAL_IMAGE_PATH is not None
        and REAL_IMAGE_PATH.exists()
    )


@pytest.mark.skipif(
    not _is_real_ollama_integration_enabled(),
    reason="Set FORENSIC_MCP_TEST_OLLAMA=1 and FORENSIC_MCP_TEST_IMAGE with TSK + local Ollama",
)
def test_real_agent_condition_c_stdio_and_audit_traceability(
    tmp_path: Path,
    audit_log_path: Path,
) -> None:
    """Real Condition C run over stdio with llama3.2:3b: verifies 6 provenance fields & audit.jsonl."""
    assert REAL_IMAGE_PATH is not None
    sessions_dir = tmp_path / "sessions"

    doc, session_file = asyncio.run(
        run_agent_session(
            condition="C",
            question="Lista el contenido del directorio raíz de la imagen forense.",
            image_path=REAL_IMAGE_PATH,
            case_id="CFREDS-AGENT-INT",
            source_id="SCHARDT-001",
            source_hash=f"sha256:{REAL_SHA256}",
            evidence_root=REAL_IMAGE_PATH.parent,
            audit_log_path=audit_log_path,
            sessions_dir=sessions_dir,
            non_interactive=True,
        )
    )

    assert session_file.exists()
    assert doc["source_hash_verified"] is True
    assert doc["source_hash_verification_rpc_call_id"] is not None
    # Model-variance-safe assertions: do NOT assert exact prose from 3B model
    assert len(doc["rpc_call_ids"]) >= 1
    assert len(doc["provenance_blocks"]) >= 1
    prov = doc["provenance_blocks"][0]
    for field_name in ("case_id", "source_id", "hash", "inodo_ruta", "timestamp_utc", "rpc_call_id"):
        assert prov.get(field_name), f"Missing provenance field: {field_name}"

    audit_records = [
        json.loads(line)
        for line in audit_log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    logged_ids = {r["rpc_call_id"] for r in audit_records}
    assert doc["source_hash_verification_rpc_call_id"] in logged_ids
    for rpc_id in doc["rpc_call_ids"]:
        assert rpc_id in logged_ids
