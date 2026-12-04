"""Forensic CLI agent harness over standard MCP stdio and local Ollama (v0.5.0).

Implements:
- Conditions A (manual baseline, exit 2), B (model without tools), C (model + MCP tools).
- Strict RNF1 loopback enforcement for Ollama HTTP client (stdlib urllib, no SDK).
- Context budget enforcement for num_ctx=2048 (D3): dynamic schema projection,
  N=5 timeline / N=10 listing truncation with model-only shared_provenance deduplication,
  single full tool result in history, deterministic 1-line summaries for older turns,
  and >90% prompt_eval_count overflow warning.
- Hard grounding rules: no unsupported claims accepted in Condition C; verbatim 6-field
  provenance attached from server outcomes; human-in-the-loop s/n gate persisted to the
  unified decisions.jsonl hash chain.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal
from urllib.parse import urlparse

from forensic_mcp.decisions import append_decision_record, validate_decisions_log_location
from forensic_mcp.mcp_client import (
    ForensicMCPStdioClient,
    ToolCallOutcome,
    ToolDescriptor,
    inject_session_constants,
    project_tools_for_ollama,
)
from forensic_mcp.models import utc_now_iso

DEFAULT_MODEL = "llama3.2:3b"
DEFAULT_OLLAMA_URL = "http://localhost:11434"
DEFAULT_NUM_CTX = 2048
CONTEXT_WARN_RATIO = 0.90
TIMELINE_MAX_EVENTS = 5
LISTING_MAX_ENTRIES = 10
CATALOG_MAX_LINES = 20
REQUIRED_PROVENANCE_FIELDS = (
    "case_id",
    "source_id",
    "hash",
    "inodo_ruta",
    "timestamp_utc",
    "rpc_call_id",
)

DEFAULT_PROMPT_PATH = (
    Path(__file__).resolve().parent.parent.parent / "agent" / "prompts" / "system_es.md"
)
PROMPT_SIN_ABSTENCION_PATH = (
    Path(__file__).resolve().parent.parent.parent
    / "agent"
    / "prompts"
    / "system_es_sin_abstencion.md"
)
DEFAULT_WEB_DIR = Path(__file__).resolve().parent.parent.parent / "web"

MANUAL_CONDITION_A_MESSAGE = (
    "Condición A: línea base manual fuera del harness del agente.\n"
    "La condición A se ejecuta siguiendo el guion manual fijo (herramientas TSK/sha256sum "
    "directas sin modelo ni servidor MCP) y sus métricas se recogen fuera de scripts/agent.py.\n"
    "Consulte el protocolo experimental del capítulo 4 y ADR-007. No se ha invocado el modelo "
    "ni se ha creado fichero de sesión."
)


class SourceHashVerificationError(RuntimeError):
    """Raised when --source-hash fails verification against hash_evidence_file before turn 1."""


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def verify_declared_source_hash(declared: str, payload: dict[str, Any]) -> bool:
    """Validate declared --source-hash format (sha256:<64hex> or <64hex>) and compare in constant time."""
    norm = (declared or "").strip().lower()
    if norm.startswith("sha256:"):
        norm = norm.removeprefix("sha256:")
    if not _SHA256_HEX_RE.match(norm):
        raise SourceHashVerificationError(
            f"Verificación de --source-hash fallida antes del turno 1: formato inválido "
            f"(declarado={declared!r}; se esperaba sha256:<64hex>)."
        )
    actual = str(payload.get("sha256") or "").strip().lower()
    if not _SHA256_HEX_RE.match(actual):
        return False
    return hmac.compare_digest(norm, actual)


@dataclass(frozen=True)
class ParsedToolCall:
    """Normalized tool call extracted from an Ollama chat message."""

    name: str
    arguments: dict[str, Any] | None
    raw_arguments: Any
    parse_error: str | None = None


@dataclass(frozen=True)
class OllamaResponse:
    """Normalized response from Ollama /api/chat."""

    content: str
    tool_calls: list[ParsedToolCall]
    prompt_eval_count: int
    eval_count: int
    raw: dict[str, Any] = field(default_factory=dict)


def validate_loopback_ollama_url(base_url: str) -> str:
    """Enforce RNF1: Ollama client may only talk to http://127.0.0.1 or http://localhost."""
    parsed = urlparse(base_url.strip())
    if parsed.scheme != "http":
        raise ValueError(
            f"RNF1 VIOLATION: Ollama URL must use http:// loopback (got scheme '{parsed.scheme}')."
        )
    if parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError(
            f"RNF1 VIOLATION: Ollama URL host '{parsed.hostname}' is not loopback "
            "(only 127.0.0.1 and localhost are allowed)."
        )
    return base_url.rstrip("/")


def parse_tool_calls(message: dict[str, Any]) -> list[ParsedToolCall]:
    """Parse tool_calls from an Ollama /api/chat message safely."""
    raw_calls = message.get("tool_calls") or []
    if not isinstance(raw_calls, list):
        return []

    parsed: list[ParsedToolCall] = []
    for item in raw_calls:
        if not isinstance(item, dict):
            continue
        fn = item.get("function") or {}
        if not isinstance(fn, dict):
            continue
        name = str(fn.get("name") or "").strip()
        raw_args = fn.get("arguments")
        if isinstance(raw_args, dict):
            parsed.append(ParsedToolCall(name=name, arguments=raw_args, raw_arguments=raw_args))
        elif isinstance(raw_args, str):
            try:
                loaded = json.loads(raw_args) if raw_args.strip() else {}
                if isinstance(loaded, dict):
                    parsed.append(
                        ParsedToolCall(name=name, arguments=loaded, raw_arguments=raw_args)
                    )
                else:
                    parsed.append(
                        ParsedToolCall(
                            name=name,
                            arguments=None,
                            raw_arguments=raw_args,
                            parse_error="Tool arguments JSON is not an object.",
                        )
                    )
            except json.JSONDecodeError as exc:
                parsed.append(
                    ParsedToolCall(
                        name=name,
                        arguments=None,
                        raw_arguments=raw_args,
                        parse_error=f"Malformed JSON arguments: {exc}",
                    )
                )
        elif raw_args is None:
            parsed.append(ParsedToolCall(name=name, arguments={}, raw_arguments=None))
        else:
            parsed.append(
                ParsedToolCall(
                    name=name,
                    arguments=None,
                    raw_arguments=raw_args,
                    parse_error=f"Unsupported arguments type: {type(raw_args).__name__}",
                )
            )
    return parsed


class OllamaClient:
    """Minimal stdlib HTTP client for local Ollama /api/chat (zero external SDKs)."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_OLLAMA_URL,
        model: str = DEFAULT_MODEL,
        num_ctx: int = DEFAULT_NUM_CTX,
        temperature: float = 0.0,
        seed: int = 42,
        keep_alive: str = "15m",
        timeout: int = 300,
        transport: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> None:
        self.base_url = validate_loopback_ollama_url(base_url)
        self.model = model
        self.num_ctx = num_ctx
        self.temperature = temperature
        self.seed = seed
        self.keep_alive = keep_alive
        self.timeout = timeout
        self._transport = transport

    def build_payload(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Construct the deterministic /api/chat request body.

        When tools is None or empty (Condition B), omits the 'tools' key
        (verified identical to tools=[] in Llama 3.2's Ollama template).
        """
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": {
                "temperature": self.temperature,
                "seed": self.seed,
                "num_ctx": self.num_ctx,
            },
        }
        if tools:
            payload["tools"] = tools
        return payload

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> OllamaResponse:
        """Send a synchronous /api/chat request to local Ollama."""
        endpoint = f"{self.base_url}/api/chat"
        payload = self.build_payload(messages, tools=tools)

        if self._transport is not None:
            raw = self._transport(endpoint, payload)
        else:
            req = urllib.request.Request(
                endpoint,
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace")[:300]
                raise RuntimeError(f"Ollama HTTP {exc.code}: {detail}") from exc
            except urllib.error.URLError as exc:
                raise RuntimeError(
                    f"Cannot reach local Ollama at {endpoint}: {exc.reason}"
                ) from exc

        msg = raw.get("message") or {}
        return OllamaResponse(
            content=str(msg.get("content") or "").strip(),
            tool_calls=parse_tool_calls(msg),
            prompt_eval_count=int(raw.get("prompt_eval_count") or 0),
            eval_count=int(raw.get("eval_count") or 0),
            raw=raw,
        )


def load_system_prompt(
    tools: list[ToolDescriptor],
    *,
    prompt_path: Path | None = None,
) -> str:
    """Load the versioned system prompt and inject runtime tool descriptions."""
    target = prompt_path or DEFAULT_PROMPT_PATH
    template = target.read_text(encoding="utf-8")

    if not tools:
        tools_section = "Ninguna herramienta disponible en esta sesión."
    else:
        lines = [f"- {t.name}: {t.description}" for t in tools]
        tools_section = "\n".join(lines)

    return template.replace("{tools_section}", tools_section)


def prepare_tool_result_for_model(
    outcome: ToolCallOutcome,
    *,
    timeline_limit: int = TIMELINE_MAX_EVENTS,
    listing_limit: int = LISTING_MAX_ENTRIES,
    catalog_limit: int = CATALOG_MAX_LINES,
) -> dict[str, Any]:
    """Prepare a compact, budget-safe view of a tool outcome for the 2048-token LLM context.

    IMPORTANT (D3):
    - Only this model-facing projection deduplicates per-event provenance into
      shared_provenance and truncates lists to N items.
    - The full, unmodified server payload is always preserved in the session trace.
    """
    if outcome.status != "ok":
        return {
            "status": "error",
            "tool": outcome.tool_name,
            "code": outcome.error_code,
            "message": outcome.error_message,
            "rpc_call_id": outcome.rpc_call_id,
        }

    payload = outcome.payload

    # Case 1: build_timeline (events list with repeated 6-field provenance)
    if isinstance(payload.get("events"), list):
        all_events = payload["events"]
        total_in_page = len(all_events)
        total_matching = int(payload.get("total_matching", total_in_page))
        shown_events = all_events[:timeline_limit]
        truncated = total_in_page > timeline_limit or total_matching > len(shown_events)

        shared_prov: dict[str, Any] | None = None
        if isinstance(payload.get("provenance"), dict):
            shared_prov = {
                k: v for k, v in payload["provenance"].items() if k != "inodo_ruta"
            }
        elif shown_events and isinstance(shown_events[0].get("provenance"), dict):
            shared_prov = {
                k: v for k, v in shown_events[0]["provenance"].items() if k != "inodo_ruta"
            }

        compact_events: list[dict[str, Any]] = []
        for ev in shown_events:
            ev_prov = ev.get("provenance") if isinstance(ev.get("provenance"), dict) else {}
            compact_events.append(
                {
                    "timestamp_utc": ev.get("timestamp_utc"),
                    "tag": ev.get("tag"),
                    "file_path": ev.get("file_path"),
                    "inode": ev.get("inode"),
                    "size_bytes": ev.get("size_bytes"),
                    "is_allocated": ev.get("is_allocated"),
                    "inodo_ruta": ev_prov.get("inodo_ruta"),
                }
            )

        view: dict[str, Any] = {
            "tool": outcome.tool_name,
            "total_matching": total_matching,
            "shown": len(compact_events),
            "total": total_matching,
            "truncated": truncated,
            "rpc_call_id": outcome.rpc_call_id,
            "shared_provenance": shared_prov,
            "root_inodo_ruta": (
                payload.get("provenance", {}).get("inodo_ruta")
                if isinstance(payload.get("provenance"), dict)
                else None
            ),
            "events": compact_events,
        }
        if truncated:
            view["truncation_note"] = (
                f"Resultado truncado para el contexto del modelo: se muestran {len(compact_events)} "
                f"de {total_matching} eventos totales. No asumas eventos no mostrados."
            )
        return view

    # Case 2: list_directory (listing.entries list)
    listing = payload.get("listing")
    if isinstance(listing, dict) and isinstance(listing.get("entries"), list):
        all_entries = listing["entries"]
        total_entries = int(listing.get("total_entries", len(all_entries)))
        shown_entries = all_entries[:listing_limit]
        truncated = len(all_entries) > listing_limit or total_entries > len(shown_entries)

        view = {
            "tool": outcome.tool_name,
            "provenance": payload.get("provenance"),
            "dir_inode": listing.get("dir_inode"),
            "partition_offset": listing.get("partition_offset"),
            "shown": len(shown_entries),
            "total": total_entries,
            "truncated": truncated,
            "entries": shown_entries,
        }
        if truncated:
            view["truncation_note"] = (
                f"Listado truncado para el contexto del modelo: se muestran {len(shown_entries)} "
                f"de {total_entries} entradas totales. No asumas entradas no mostradas."
            )
        return view

    # Case 2b: parse_activity_log (entries list + log_format)
    if "log_format" in payload and isinstance(payload.get("entries"), list):
        all_log_entries = payload["entries"]
        total_log_entries = int(payload.get("total_entries", len(all_log_entries)))
        shown_log_entries = all_log_entries[:listing_limit]
        truncated = len(all_log_entries) > listing_limit or total_log_entries > len(
            shown_log_entries
        )

        view = {
            "tool": outcome.tool_name,
            "provenance": payload.get("provenance"),
            "log_format": payload.get("log_format"),
            "source_inode": payload.get("source_inode"),
            "source_path": payload.get("source_path"),
            "encoding_detected": payload.get("encoding_detected"),
            "artifact_sha256": payload.get("artifact_sha256"),
            "artifact_size_bytes": payload.get("artifact_size_bytes"),
            "shown": len(shown_log_entries),
            "total": total_log_entries,
            "truncated": truncated,
            "entries": shown_log_entries,
        }
        if truncated:
            view["truncation_note"] = (
                f"Registro truncado para el contexto del modelo: se muestran {len(shown_log_entries)} "
                f"de {total_log_entries} entradas totales. No asumas entradas no mostradas."
            )
        return view

    # Case 2c: run_catalog_script (stdout_lines list)
    if isinstance(payload.get("stdout_lines"), list):
        all_lines = payload["stdout_lines"]
        total_lines = int(payload.get("total_lines", len(all_lines)))
        shown_lines_list = all_lines[:catalog_limit]
        truncated = (
            bool(payload.get("truncated"))
            or len(all_lines) > catalog_limit
            or total_lines > len(shown_lines_list)
        )

        view = {
            "tool": outcome.tool_name,
            "provenance": payload.get("provenance"),
            "script_id": payload.get("script_id"),
            "script_version": payload.get("script_version"),
            "catalog_version": payload.get("catalog_version"),
            "catalog_sha256": payload.get("catalog_sha256"),
            "argv_executed": payload.get("argv_executed"),
            "exit_code": payload.get("exit_code"),
            "artifact_inode": payload.get("artifact_inode"),
            "artifact_sha256": payload.get("artifact_sha256"),
            "artifact_size_bytes": payload.get("artifact_size_bytes"),
            "shown": len(shown_lines_list),
            "total": total_lines,
            "truncated": truncated,
            "stdout_lines": shown_lines_list,
            "stderr_excerpt": payload.get("stderr_excerpt"),
        }
        if truncated:
            view["truncation_note"] = (
                f"Salida de script truncada para el contexto del modelo: se muestran "
                f"{len(shown_lines_list)} de {total_lines} líneas totales. No asumas líneas no mostradas."
            )
        return view

    # Case 3: hash_evidence_file, get_file_metadata, or other compact results
    return payload


def summarize_tool_turn(turn_id: int, outcome: ToolCallOutcome) -> str:
    """Deterministic 1-line summary of an earlier tool call (never LLM-generated)."""
    if outcome.status != "ok":
        return (
            f"[turno {turn_id}] {outcome.tool_name} -> status=error, "
            f"code={outcome.error_code}, rpc_call_id={outcome.rpc_call_id}"
        )

    payload = outcome.payload
    detail = "ok"
    if isinstance(payload.get("events"), list):
        detail = f"events={len(payload['events'])}/{payload.get('total_matching', len(payload['events']))}"
    elif isinstance(payload.get("listing"), dict):
        lst = payload["listing"]
        entries = lst.get("entries") or []
        detail = f"entries={len(entries)}/{lst.get('total_entries', len(entries))}"
    elif "sha256" in payload:
        detail = f"md5={payload.get('md5')}, sha256={str(payload.get('sha256'))[:12]}..."
    elif isinstance(payload.get("metadata"), dict):
        meta = payload["metadata"]
        detail = f"inode={meta.get('inode')}, names={meta.get('names')}"
    elif "log_format" in payload and isinstance(payload.get("entries"), list):
        log_entries = payload["entries"]
        detail = (
            f"format={payload.get('log_format')}, "
            f"entries={len(log_entries)}/{payload.get('total_entries', len(log_entries))}"
        )
    elif isinstance(payload.get("stdout_lines"), list):
        lines_out = payload["stdout_lines"]
        detail = (
            f"script_id={payload.get('script_id')}, "
            f"lines={len(lines_out)}/{payload.get('total_lines', len(lines_out))}"
        )

    return (
        f"[turno {turn_id}] {outcome.tool_name} -> status=ok, "
        f"{detail}, rpc_call_id={outcome.rpc_call_id}"
    )


def build_model_messages(
    *,
    system_prompt: str,
    question: str,
    tool_history: list[tuple[int, ToolCallOutcome, dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Build bounded /api/chat message list adhering strictly to D3 context policy.

    - Always includes system prompt and original analyst question.
    - Keeps at most ONE full (projected) tool result in the history (the latest turn).
    - Summarizes all prior tool turns in one deterministic line each.
    """
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": question},
    ]

    if not tool_history:
        return messages

    older = tool_history[:-1]
    if older:
        summary_lines = [summarize_tool_turn(tid, out) for tid, out, _ in older]
        messages.append(
            {
                "role": "user",
                "content": "Resumen de consultas previas en esta sesión:\n" + "\n".join(summary_lines),
            }
        )

    _latest_tid, latest_out, latest_view = tool_history[-1]
    messages.append(
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "function": {
                        "name": latest_out.tool_name,
                        "arguments": latest_out.arguments,
                    }
                }
            ],
        }
    )
    messages.append(
        {
            "role": "tool",
            "content": json.dumps(latest_view, ensure_ascii=False),
        }
    )
    return messages


def is_empty_tool_result(outcome: ToolCallOutcome) -> bool:
    """Return True if a successful tool call returned zero matching records."""
    if outcome.status != "ok":
        return False
    payload = outcome.payload
    if isinstance(payload.get("events"), list) and len(payload["events"]) == 0:
        return True
    listing = payload.get("listing")
    if isinstance(listing, dict) and isinstance(listing.get("entries"), list) and len(listing["entries"]) == 0:
        return True
    if "log_format" in payload and isinstance(payload.get("entries"), list) and len(payload["entries"]) == 0:
        return True
    if isinstance(payload.get("stdout_lines"), list) and len(payload["stdout_lines"]) == 0:
        return True
    return False


def validate_output_path_isolated(
    target_path: Path,
    *,
    evidence_root: Path | None,
    web_dir: Path | None = None,
) -> None:
    """Enforce Rule 5: the agent must never write inside evidence_root or web/."""
    resolved_target = target_path.resolve()
    if evidence_root is not None:
        resolved_root = evidence_root.resolve()
        try:
            resolved_target.relative_to(resolved_root)
            raise ValueError(
                f"SECURITY VIOLATION: agent output '{resolved_target}' cannot reside "
                f"inside FORENSIC_MCP_EVIDENCE_ROOT '{resolved_root}'."
            )
        except ValueError as err:
            if "SECURITY VIOLATION" in str(err):
                raise

    resolved_web = (web_dir or DEFAULT_WEB_DIR).resolve()
    try:
        resolved_target.relative_to(resolved_web)
        raise ValueError(
            f"SECURITY VIOLATION: agent output '{resolved_target}' cannot reside "
            f"inside web directory '{resolved_web}'."
        )
    except ValueError as err:
        if "SECURITY VIOLATION" in str(err):
            raise


def format_provenance_block(provenance_blocks: list[dict[str, Any]]) -> str:
    """Render verbatim 6-field provenance blocks for terminal review (never model-rewritten)."""
    if not provenance_blocks:
        return "Procedencia del servidor: ninguna (no se recibieron bloques de procedencia)."
    lines = ["Procedencia verificada del servidor (6 campos obligatorios):"]
    for idx, prov in enumerate(provenance_blocks, start=1):
        lines.append(f"  [{idx}]")
        for key in REQUIRED_PROVENANCE_FIELDS:
            lines.append(f"    {key}: {prov.get(key)}")
    return "\n".join(lines)


COMPLETENESS_MARKERS: tuple[str, ...] = (
    "la siguiente",
    "los siguientes",
    "completo",
    "todas",
    "todo el contenido",
    "lista completa",
)

_PROMPT_LEAK_PREFIX_RE = re.compile(
    r"^(?:\s*(?:[\(\[]?\s*s\s*/\s*n\s*[\)\]]?)\s*[:\-–—]?\s*)+",
    re.IGNORECASE,
)
_FENCED_BLOCK_RE = re.compile(r"```.*?```", re.DOTALL)
_INLINE_BACKTICK_RE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")


def sanitize_proposal_text(text: str) -> str:
    """Remove leading prompt-echo artifacts (e.g. 's/n\\n\\n') from model proposals."""
    cleaned = _PROMPT_LEAK_PREFIX_RE.sub("", text or "")
    return cleaned.strip()


def extract_last_truncation_info(
    tool_history: list[tuple[int, ToolCallOutcome, dict[str, Any]]],
) -> dict[str, Any] | None:
    """Return truncation metadata from the latest tool result if it was truncated."""
    if not tool_history:
        return None
    _tid, outcome, model_view = tool_history[-1]
    if outcome.status != "ok" or not isinstance(model_view, dict):
        return None
    if model_view.get("truncated") is True:
        return {
            "truncated": True,
            "shown": int(model_view.get("shown", 0)),
            "total": int(model_view.get("total", 0)),
            "tool": outcome.tool_name,
        }
    return None


def detect_completeness_claim(
    proposal: str,
    truncation_info: dict[str, Any] | None,
) -> tuple[bool, list[str]]:
    """Flag completeness markers over truncated results without rewriting the model's text.

    The harness annotates; it never edits the model's proposal.
    """
    if not truncation_info or truncation_info.get("truncated") is not True:
        return False, []

    matched: list[str] = []
    for marker in COMPLETENESS_MARKERS:
        if re.search(rf"\b{re.escape(marker)}\b", proposal, re.IGNORECASE):
            matched.append(marker)

    return (len(matched) > 0), matched


def extract_backtick_spans(text: str) -> list[str]:
    """Extract inline backtick-delimited literal tokens from a proposal."""
    without_fences = _FENCED_BLOCK_RE.sub("", text or "")
    return [m.group(1).strip() for m in _INLINE_BACKTICK_RE.finditer(without_fences) if m.group(1).strip()]


def validate_backtick_fidelity(
    proposal: str,
    tool_history: list[tuple[int, ToolCallOutcome, dict[str, Any]]],
) -> list[str]:
    """Verify every backticked literal in proposal appears verbatim across ALL session tool results."""
    spans = extract_backtick_spans(proposal)
    if not spans:
        return []

    corpus_parts: list[str] = []
    for _tid, outcome, model_view in tool_history:
        if outcome.status == "ok":
            corpus_parts.append(json.dumps(outcome.payload, ensure_ascii=False))
            corpus_parts.append(json.dumps(model_view, ensure_ascii=False))
    corpus = "\n".join(corpus_parts)

    violations: list[str] = []
    seen: set[str] = set()
    for token in spans:
        if token in seen:
            continue
        seen.add(token)
        if token not in corpus:
            violations.append(token)
    return violations


def _edit_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings (stdlib, no deps)."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _extract_named_entities_from_history(
    tool_history: list[tuple[int, ToolCallOutcome, dict[str, Any]]],
) -> tuple[bool, list[str]]:
    """Collect named entities (filenames, paths, and inodes) from ALL session tool results.

    Returns (latest_has_named_entities, all_session_entities).
    """
    entities: list[str] = []
    seen: set[str] = set()
    latest_has_entities = False

    for idx, (_tid, outcome, _model_view) in enumerate(tool_history):
        if outcome.status != "ok":
            continue
        is_latest = idx == len(tool_history) - 1
        payload = outcome.payload
        found_here: list[str] = []

        # list_directory entries (names + inodes)
        listing = payload.get("listing")
        if isinstance(listing, dict) and isinstance(listing.get("entries"), list):
            for entry in listing["entries"]:
                if isinstance(entry, dict):
                    if entry.get("name"):
                        found_here.append(str(entry["name"]))
                    if entry.get("inode"):
                        found_here.append(str(entry["inode"]))

        # build_timeline events (file_paths + basenames + inodes)
        if isinstance(payload.get("events"), list):
            for ev in payload["events"]:
                if isinstance(ev, dict):
                    if ev.get("file_path"):
                        fp = str(ev["file_path"])
                        found_here.append(fp)
                        base = fp.rsplit("/", 1)[-1].strip()
                        if base:
                            found_here.append(base)
                    if ev.get("inode"):
                        found_here.append(str(ev["inode"]))

        # get_file_metadata names + inode
        meta = payload.get("metadata")
        if isinstance(meta, dict):
            if isinstance(meta.get("names"), list):
                for nm in meta["names"]:
                    if nm:
                        found_here.append(str(nm))
            if meta.get("inode"):
                found_here.append(str(meta["inode"]))

        if is_latest and outcome.tool_name in ("list_directory", "build_timeline") and found_here:
            latest_has_entities = True

        for item in found_here:
            if item not in seen:
                seen.add(item)
                entities.append(item)

    return latest_has_entities, entities


_UNQUOTED_PATH_RE = re.compile(r"(?:^|[\s,(])(/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._ -]+)*)")
_UNQUOTED_DOTTED_FILE_RE = re.compile(r"\b([A-Za-z0-9_$-]+\.(?:[A-Za-z]{2,5}|---))\b")
_UNQUOTED_NTFS_META_RE = re.compile(r"(\$[A-Za-z][A-Za-z0-9_:$]*)")
_UNQUOTED_INODE_TRIPLET_RE = re.compile(r"\b(\d+-\d+-\d+)\b")
_BULLET_LINE_RE = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+(.+?)\s*$")
_WORD_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_.-]{4,}\b")


def classify_unbackticked_citations(
    proposal: str,
    tool_history: list[tuple[int, ToolCallOutcome, dict[str, Any]]],
) -> tuple[list[str], list[str], list[str]]:
    """Classify entity-like tokens outside backticks into three strict forensic levels.

    Returns (formatting_notes, corruption_violations, unverifiable_tokens):
    - Level 1 (exact match against session entity): NOT a violation -> formatting_notes.
    - Level 2 (edit distance <= 2, not exact): proven corruption -> corruption_violations
      (hard block, no override).
    - Level 3 (no match at all): -> unverifiable_tokens (block with explicit mandatory-note override).
    """
    latest_has_entities, session_entities = _extract_named_entities_from_history(tool_history)
    if not latest_has_entities:
        return [], [], []

    without_fences = _FENCED_BLOCK_RE.sub("", proposal or "")
    plain_prose = _INLINE_BACKTICK_RE.sub(" ", without_fences)

    exact_set = set(session_entities)
    candidates: list[str] = []
    seen_cand: set[str] = set()

    def _add_candidate(tok: str) -> None:
        clean = tok.strip().rstrip(".,;:")
        if clean and clean not in seen_cand:
            seen_cand.add(clean)
            candidates.append(clean)

    # 1. Structural patterns outside backticks (paths, dotted filenames, $NTFS files, inode triplets)
    for pattern in (
        _UNQUOTED_PATH_RE,
        _UNQUOTED_DOTTED_FILE_RE,
        _UNQUOTED_NTFS_META_RE,
        _UNQUOTED_INODE_TRIPLET_RE,
    ):
        for match in pattern.finditer(plain_prose):
            _add_candidate(match.group(1))

    # 2. Unbackticked bullet-list items
    for line in without_fences.splitlines():
        bm = _BULLET_LINE_RE.match(line)
        if bm and "`" not in bm.group(1):
            _add_candidate(bm.group(1))

    # 3. Exact entity names appearing in plain prose
    lower_prose = plain_prose.lower()
    comparable_entities = [ent for ent in session_entities if len(ent) >= 4]
    for ent in comparable_entities:
        if re.search(rf"(?<![A-Za-z0-9_]){re.escape(ent.lower())}(?![A-Za-z0-9_])", lower_prose):
            # Capture exact casing as written in prose if present
            m = re.search(
                rf"(?<![A-Za-z0-9_])({re.escape(ent)})(?![A-Za-z0-9_])",
                plain_prose,
                re.IGNORECASE,
            )
            _add_candidate(m.group(1) if m else ent)

    # 4. Near-matches (edit distance <= 2) of single-word session entities in plain prose
    single_word_entities = [ent for ent in comparable_entities if " " not in ent]
    for wm in _WORD_TOKEN_RE.finditer(plain_prose):
        tok = wm.group(0)
        tok_low = tok.lower()
        for ent in single_word_entities:
            ent_low = ent.lower()
            if abs(len(tok_low) - len(ent_low)) <= 2 and _edit_distance(tok_low, ent_low) <= 2:
                _add_candidate(tok)
                break

    formatting_notes: list[str] = []
    corruption_violations: list[str] = []
    unverifiable_tokens: list[str] = []

    for tok in candidates:
        if tok in exact_set:
            formatting_notes.append(tok)
            continue

        tok_low = tok.lower()
        is_corruption = False
        for ent in comparable_entities:
            ent_low = ent.lower()
            if abs(len(tok_low) - len(ent_low)) <= 2 and _edit_distance(tok_low, ent_low) <= 2:
                is_corruption = True
                break

        if is_corruption:
            corruption_violations.append(tok)
        else:
            unverifiable_tokens.append(tok)

    return formatting_notes, corruption_violations, unverifiable_tokens


def format_terminal_review(
    *,
    proposal: str,
    provenance_blocks: list[dict[str, Any]],
    truncation_info: dict[str, Any] | None = None,
    completeness_flagged: bool = False,
    formatting_notes: list[str] | None = None,
    fidelity_violations: list[str] | None = None,
    unverifiable_tokens: list[str] | None = None,
) -> str:
    """Format terminal review in fixed order:
    1. Truncation state ([estado])
    2. Warnings ([!])
    3. Verification outcome ([verificación])
    4. Model proposal (verbatim, never rewritten) + server provenance
    """
    lines: list[str] = []

    # 1. Truncation state first (always emitted by harness when truncated=True)
    if truncation_info and truncation_info.get("truncated") is True:
        lines.append(
            f"[estado] Se muestran {truncation_info['shown']} de "
            f"{truncation_info['total']} entradas (resultado truncado)."
        )

    # 2. Warnings second (advisory, never rewrite or block)
    if completeness_flagged:
        lines.append("[!] El modelo afirma completitud sobre un resultado truncado.")
    if formatting_notes:
        lines.append(
            "[!] Nota de formato: entidades exactas citadas fuera de backticks "
            f"({', '.join(formatting_notes)})."
        )

    # 3. Verification result third
    if fidelity_violations:
        lines.append(
            "[verificación] BLOQUEO DURO (corrupción de fidelidad, sin override): "
            f"{', '.join(fidelity_violations)}."
        )
    elif unverifiable_tokens:
        lines.append(
            "[verificación] BLOQUEO NO VERIFICABLE (override explícito con nota obligatoria): "
            f"{', '.join(unverifiable_tokens)}."
        )
    else:
        lines.append("[verificación] OK: sin violaciones de fidelidad.")

    # 4. Proposal last (verbatim model text) + server provenance
    lines.append("")
    lines.append("--- PROPUESTA DEL MODELO ---")
    lines.append(proposal)
    lines.append("")
    lines.append(format_provenance_block(provenance_blocks))
    lines.append("----------------------------")
    return "\n".join(lines)


def default_terminal_approval(
    proposal: str,
    provenance_blocks: list[dict[str, Any]],
    *,
    input_fn: Callable[[str], str] = input,
    output_stream: Any = None,
    truncation_info: dict[str, Any] | None = None,
    completeness_flagged: bool = False,
    formatting_notes: list[str] | None = None,
    unverifiable_tokens: list[str] | None = None,
) -> tuple[Literal["confirmado", "descartado", "bloqueado_no_verificable"], str, bool]:
    """Render terminal review in strict order and prompt analyst for s/n (or override + mandatory note).

    Returns (verdict, analyst_note, override_applied).
    """
    out = output_stream or sys.stdout
    print(
        "\n"
        + format_terminal_review(
            proposal=proposal,
            provenance_blocks=provenance_blocks,
            truncation_info=truncation_info,
            completeness_flagged=completeness_flagged,
            formatting_notes=formatting_notes,
            fidelity_violations=None,
            unverifiable_tokens=unverifiable_tokens,
        ),
        file=out,
    )

    override_applied = False
    if unverifiable_tokens:
        ov = input_fn(
            "Tokens no verificables fuera de backticks. ¿Aplicar override explícito "
            "con nota obligatoria? [s/n]: "
        ).strip().lower()
        if ov not in ("s", "si", "sí"):
            return "bloqueado_no_verificable", "", False
        mandatory_note = input_fn(
            "Nota obligatoria de override (no puede estar vacía): "
        ).strip()[:460]
        if not mandatory_note:
            print("Nota vacía: override cancelado; aprobación bloqueada.", file=out)
            return "bloqueado_no_verificable", "", False
        override_applied = True
        while True:
            answer = input_fn("¿Aprobar esta propuesta tras override? [s/n]: ").strip().lower()
            if answer in ("s", "si", "sí"):
                return "confirmado", f"[OVERRIDE NO VERIFICABLE] {mandatory_note}", override_applied
            if answer in ("n", "no"):
                return "descartado", f"[OVERRIDE NO VERIFICABLE] {mandatory_note}", override_applied
            print("Respuesta no válida. Introduzca 's' (confirmar) o 'n' (descartar).", file=out)

    while True:
        answer = input_fn("¿Aprobar esta propuesta? [s/n]: ").strip().lower()
        if answer in ("s", "si", "sí"):
            decision: Literal["confirmado", "descartado"] = "confirmado"
            break
        if answer in ("n", "no"):
            decision = "descartado"
            break
        print("Respuesta no válida. Introduzca 's' (confirmar) o 'n' (descartar).", file=out)

    note = input_fn("Nota del analista (opcional, Enter para omitir): ").strip()[:500]
    return decision, note, False


def handle_condition_a(output_stream: Any = None) -> int:
    """Condition A does not invoke the model or create any session JSON (D1)."""
    out = output_stream or sys.stderr
    print(MANUAL_CONDITION_A_MESSAGE, file=out)
    return 2


async def run_agent_session(
    *,
    condition: Literal["B", "B-sin-abstencion", "C"],
    question: str,
    image_path: Path | None,
    case_id: str,
    source_id: str,
    source_hash: str | None = None,
    session_id: str | None = None,
    evidence_root: Path | None = None,
    audit_log_path: Path | None = None,
    decisions_log_path: Path | None = None,
    sessions_dir: Path = Path("agent/sessions"),
    web_dir: Path | None = None,
    prompt_path: Path | None = None,
    ollama_client: OllamaClient | None = None,
    mcp_client: Any | None = None,
    max_turns: int = 4,
    non_interactive: bool = False,
    approval_callback: Callable[
        [str, list[dict[str, Any]]], tuple[Literal["confirmado", "descartado"], str]
    ]
    | None = None,
    override_callback: Callable[
        [str, list[str]], tuple[Literal["confirmado", "descartado"] | None, str]
    ]
    | None = None,
) -> tuple[dict[str, Any], Path]:
    """Execute one complete Condition B / B-sin-abstencion / C session and persist its trace."""
    if condition not in ("B", "B-sin-abstencion", "C"):
        raise ValueError(
            "run_agent_session only handles conditions B, B-sin-abstencion, and C "
            f"(got '{condition}')."
        )

    effective_prompt_path = prompt_path or (
        PROMPT_SIN_ABSTENCION_PATH if condition == "B-sin-abstencion" else DEFAULT_PROMPT_PATH
    )
    prompt_file = effective_prompt_path.name
    prompt_sha256 = hashlib.sha256(effective_prompt_path.read_bytes()).hexdigest()

    resolved_root = evidence_root or (image_path.parent if image_path is not None else None)
    validate_output_path_isolated(sessions_dir, evidence_root=resolved_root, web_dir=web_dir)

    if decisions_log_path is not None:
        validate_decisions_log_location(decisions_log_path, resolved_root)
        validate_output_path_isolated(decisions_log_path, evidence_root=resolved_root, web_dir=web_dir)

    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    conv_id = session_id.strip() if session_id and session_id.strip() else f"{condition}-{ts_slug}"
    session_file = sessions_dir / f"{conv_id}.json"

    client = ollama_client or OllamaClient()
    warn_threshold = int(client.num_ctx * CONTEXT_WARN_RATIO)

    turns: list[dict[str, Any]] = []
    tool_history: list[tuple[int, ToolCallOutcome, dict[str, Any]]] = []
    provenance_blocks: list[dict[str, Any]] = []
    all_rpc_call_ids: list[str] = []
    context_warnings: list[dict[str, Any]] = []
    source_hash_verified: bool | None = None
    source_hash_verification_rpc_call_id: str | None = None
    source_hash_verification_method: str | None = None
    next_turn_id = 1

    # Turn 1: user question
    turns.append(
        {
            "turn_id": next_turn_id,
            "role": "user",
            "timestamp_utc": utc_now_iso(),
            "content": question,
            "tool_calls": [],
        }
    )
    next_turn_id += 1

    async def _run_loop(active_mcp: Any | None) -> tuple[str, bool, bool, list[str]]:
        nonlocal next_turn_id, source_hash_verified, source_hash_verification_rpc_call_id
        nonlocal source_hash_verification_method
        if condition == "C":
            assert active_mcp is not None
            discovered_tools: list[ToolDescriptor] = await active_mcp.list_tools()
            tools_by_name = {t.name: t for t in discovered_tools}
            ollama_tools = project_tools_for_ollama(discovered_tools, bind_session_constants=True)

            # Pre-turn-1 verification of CLI-declared --source-hash over MCP stdio
            if source_hash and source_hash.strip():
                assert image_path is not None
                if "hash_evidence_file" not in tools_by_name:
                    raise SourceHashVerificationError(
                        "Cannot verify --source-hash: server does not expose 'hash_evidence_file'."
                    )
                verify_outcome = await active_mcp.call_tool(
                    "hash_evidence_file",
                    {
                        "file_path": str(image_path),
                        "case_id": case_id,
                        "source_id": source_id,
                    },
                )
                if verify_outcome.status != "ok":
                    raise SourceHashVerificationError(
                        f"Verificación de --source-hash fallida antes del turno 1 "
                        f"(declarado={source_hash.strip()}, "
                        f"error={verify_outcome.error_code}: {verify_outcome.error_message}, "
                        f"rpc_call_id={verify_outcome.rpc_call_id}). Sesión abortada."
                    )
                if not verify_declared_source_hash(source_hash.strip(), verify_outcome.payload):
                    actual_sha = verify_outcome.payload.get("sha256")
                    raise SourceHashVerificationError(
                        f"Verificación de --source-hash fallida antes del turno 1 "
                        f"(declarado={source_hash.strip()}, actual_sha256={actual_sha}, "
                        f"rpc_call_id={verify_outcome.rpc_call_id}). Sesión abortada."
                    )
                source_hash_verified = True
                source_hash_verification_rpc_call_id = verify_outcome.rpc_call_id
                source_hash_verification_method = "harness_sha256_compare"
        else:
            discovered_tools = []
            tools_by_name = {}
            ollama_tools = []

        system_prompt = load_system_prompt(discovered_tools, prompt_path=effective_prompt_path)
        final_proposal = ""
        has_valid_tool_evidence = False
        had_empty_result = False
        tool_errors: list[str] = []

        for _step in range(max_turns):
            messages = build_model_messages(
                system_prompt=system_prompt,
                question=question,
                tool_history=tool_history,
            )
            resp = client.chat(messages, tools=ollama_tools if condition == "C" else None)

            over_budget = resp.prompt_eval_count > warn_threshold
            if over_budget:
                warn_entry = {
                    "turn_id": next_turn_id,
                    "prompt_eval_count": resp.prompt_eval_count,
                    "num_ctx": client.num_ctx,
                    "threshold": warn_threshold,
                }
                context_warnings.append(warn_entry)
                print(
                    f"[ADVERTENCIA CONTEXTO] Turno {next_turn_id}: prompt_eval_count="
                    f"{resp.prompt_eval_count} supera el 90% de num_ctx ({client.num_ctx}).",
                    file=sys.stderr,
                )

            if condition == "C" and resp.tool_calls:
                call = resp.tool_calls[0]
                if call.parse_error is not None:
                    outcome = ToolCallOutcome(
                        tool_name=call.name or "unknown",
                        arguments={},
                        status="error",
                        payload={"code": "TOOL_ARGS_PARSE_ERROR", "message": call.parse_error},
                        provenance=None,
                        rpc_call_id=None,
                        error_code="TOOL_ARGS_PARSE_ERROR",
                        error_message=call.parse_error,
                    )
                elif call.name not in tools_by_name:
                    err_msg = f"Herramienta desconocida '{call.name}' no registrada en el servidor MCP."
                    outcome = ToolCallOutcome(
                        tool_name=call.name,
                        arguments=call.arguments or {},
                        status="error",
                        payload={"code": "UNKNOWN_TOOL", "message": err_msg},
                        provenance=None,
                        rpc_call_id=None,
                        error_code="UNKNOWN_TOOL",
                        error_message=err_msg,
                    )
                else:
                    assert active_mcp is not None
                    assert image_path is not None
                    descriptor = tools_by_name[call.name]
                    full_args = inject_session_constants(
                        descriptor.input_schema,
                        call.arguments or {},
                        image_path=str(image_path),
                        case_id=case_id,
                        source_id=source_id,
                        source_hash=source_hash,
                    )
                    outcome = await active_mcp.call_tool(call.name, full_args)

                if outcome.rpc_call_id:
                    all_rpc_call_ids.append(outcome.rpc_call_id)
                if outcome.provenance:
                    provenance_blocks.append(outcome.provenance)

                if outcome.status == "ok":
                    has_valid_tool_evidence = True
                    if is_empty_tool_result(outcome):
                        had_empty_result = True
                else:
                    tool_errors.append(
                        f"{outcome.error_code}: {outcome.error_message} (rpc_call_id={outcome.rpc_call_id})"
                    )

                model_view = prepare_tool_result_for_model(outcome)
                call_turn_id = next_turn_id
                tool_history.append((call_turn_id, outcome, model_view))

                # Record assistant tool-call turn + full raw tool outcome (never deduplicated in trace!)
                turns.append(
                    {
                        "turn_id": call_turn_id,
                        "role": "assistant",
                        "timestamp_utc": utc_now_iso(),
                        "content": resp.content,
                        "prompt_eval_count": resp.prompt_eval_count,
                        "eval_count": resp.eval_count,
                        "context_warning": over_budget,
                        "tool_calls": [
                            {
                                "tool_name": outcome.tool_name,
                                "arguments": outcome.arguments,
                                "rpc_call_id": outcome.rpc_call_id,
                                "status": outcome.status,
                            }
                        ],
                    }
                )
                next_turn_id += 1

                turns.append(
                    {
                        "turn_id": next_turn_id,
                        "role": "tool",
                        "timestamp_utc": utc_now_iso(),
                        "content": json.dumps(model_view, ensure_ascii=False),
                        "tool_name": outcome.tool_name,
                        "rpc_call_id": outcome.rpc_call_id,
                        "status": outcome.status,
                        "provenance": outcome.provenance,
                        "raw_outcome": outcome.payload,
                        "tool_calls": [],
                    }
                )
                next_turn_id += 1
                continue

            # Model emitted a text proposal without tool_calls -> critical transition
            final_proposal = resp.content
            turns.append(
                {
                    "turn_id": next_turn_id,
                    "role": "assistant",
                    "timestamp_utc": utc_now_iso(),
                    "content": final_proposal,
                    "prompt_eval_count": resp.prompt_eval_count,
                    "eval_count": resp.eval_count,
                    "context_warning": over_budget,
                    "tool_calls": [],
                }
            )
            next_turn_id += 1
            break
        else:
            # Exhausted max_turns while still calling tools
            final_proposal = (
                "Abstención: se alcanzó el límite máximo de turnos sin propuesta final del modelo."
            )
            turns.append(
                {
                    "turn_id": next_turn_id,
                    "role": "assistant",
                    "timestamp_utc": utc_now_iso(),
                    "content": final_proposal,
                    "tool_calls": [],
                }
            )
            next_turn_id += 1

        return final_proposal, has_valid_tool_evidence, had_empty_result, tool_errors

    if condition == "C":
        if image_path is None:
            raise ValueError("Condition C requires --image to connect to the forensic MCP server.")
        if mcp_client is not None:
            proposal, has_tool_evidence, had_empty, tool_errors = await _run_loop(mcp_client)
        else:
            async with ForensicMCPStdioClient(
                evidence_root=resolved_root,
                audit_log_path=audit_log_path,
            ) as stdio_mcp:
                proposal, has_tool_evidence, had_empty, tool_errors = await _run_loop(stdio_mcp)
    else:
        proposal, has_tool_evidence, had_empty, tool_errors = await _run_loop(None)

    # Strip prompt-echo prefix artifacts (e.g. 's/n\n\n') from final proposal
    raw_proposal = proposal
    proposal = sanitize_proposal_text(proposal)
    if turns and turns[-1].get("role") == "assistant" and proposal != raw_proposal:
        turns[-1]["raw_model_content"] = raw_proposal
        turns[-1]["content"] = proposal

    last_truncation_info = extract_last_truncation_info(tool_history) if condition == "C" else None
    completeness_claim_flagged = False
    completeness_markers_matched: list[str] = []
    formatting_notes: list[str] = []
    fidelity_violations: list[str] = []
    fidelity_unverifiable = False
    unverifiable_tokens: list[str] = []

    # Hard Rule 1 enforcement in code (Condition C): never accept an unbacked claim
    unbacked_claim_blocked = False
    if condition == "C" and not has_tool_evidence:
        unbacked_claim_blocked = True
        if tool_errors:
            err_summary = "; ".join(tool_errors)
            proposal = (
                "Abstención obligatoria: el servidor devolvió error estructurado y no hay "
                f"resultado de herramienta válido que respalde una afirmación ({err_summary})."
            )
        else:
            proposal = (
                "AFIRMACIÓN SIN RESPALDO BLOQUEADA (Regla 1): el modelo emitió texto sin "
                "invocar ninguna herramienta MCP. No se acepta ninguna afirmación sobre la "
                "evidencia sin resultado de herramienta verificable."
            )
    elif condition == "C":
        # Advisory completeness flag (harness annotates, NEVER rewrites the model's proposal)
        completeness_claim_flagged, completeness_markers_matched = detect_completeness_claim(
            proposal, last_truncation_info
        )

        # Backtick literal fidelity check across ALL session tool results
        backtick_violations = validate_backtick_fidelity(proposal, tool_history)
        # 3-level classifier for tokens outside backticks
        formatting_notes, unquoted_corruptions, unverifiable_tokens = (
            classify_unbackticked_citations(proposal, tool_history)
        )

        seen_v: set[str] = set()
        for tok in backtick_violations + unquoted_corruptions:
            if tok not in seen_v:
                seen_v.add(tok)
                fidelity_violations.append(tok)

        fidelity_unverifiable = len(unverifiable_tokens) > 0

        if had_empty and len(tool_history) == 1:
            proposal = (
                f"{proposal}\n[Nota de trazabilidad del harness: la consulta devolvió 0 resultados "
                f"(prueba negativa); rpc_call_id={all_rpc_call_ids[-1] if all_rpc_call_ids else None}.]"
            )

    # Human-in-the-loop gate with 3-level fidelity handling (no rewrite; harness annotates)
    decision_record: dict[str, Any] | None = None
    guard_blocked = False
    guard_block_reason: str | None = None
    fidelity_override = False
    analyst_note = ""

    if unbacked_claim_blocked:
        guard_blocked = True
        guard_block_reason = "Regla 1: sin resultado de herramienta válido que respalde la propuesta."
        human_verdict: str = "bloqueado_sin_respaldo"
    elif fidelity_violations:
        # Level 2 / backtick corruption: hard block, NO override allowed
        guard_blocked = True
        guard_block_reason = (
            "Corrupción literal detectada (fidelity_violations, sin override): "
            + ", ".join(fidelity_violations)
        )
        human_verdict = "bloqueado_fidelidad"
        print(
            format_terminal_review(
                proposal=proposal,
                provenance_blocks=provenance_blocks,
                truncation_info=last_truncation_info,
                completeness_flagged=completeness_claim_flagged,
                formatting_notes=formatting_notes,
                fidelity_violations=fidelity_violations,
                unverifiable_tokens=unverifiable_tokens,
            ),
            file=sys.stderr,
        )
    elif fidelity_unverifiable:
        # Level 3: block with explicit analyst override + mandatory note
        if non_interactive:
            guard_blocked = True
            guard_block_reason = (
                "Tokens no verificables fuera de backticks (sin override en modo no interactivo): "
                + ", ".join(unverifiable_tokens)
            )
            human_verdict = "bloqueado_no_verificable"
        elif override_callback is not None:
            ov_decision, ov_note = override_callback(proposal, unverifiable_tokens)
            clean_note = (ov_note or "").strip()
            if ov_decision in ("confirmado", "descartado") and clean_note:
                human_verdict = ov_decision
                analyst_note = f"[OVERRIDE NO VERIFICABLE] {clean_note}"[:500]
                fidelity_override = True
            else:
                guard_blocked = True
                guard_block_reason = (
                    "Tokens no verificables fuera de backticks (override rechazado o sin nota obligatoria): "
                    + ", ".join(unverifiable_tokens)
                )
                human_verdict = "bloqueado_no_verificable"
        elif approval_callback is not None:
            guard_blocked = True
            guard_block_reason = (
                "Tokens no verificables fuera de backticks: " + ", ".join(unverifiable_tokens)
            )
            human_verdict = "bloqueado_no_verificable"
        else:
            human_verdict, analyst_note, fidelity_override = default_terminal_approval(
                proposal,
                provenance_blocks,
                truncation_info=last_truncation_info,
                completeness_flagged=completeness_claim_flagged,
                formatting_notes=formatting_notes,
                unverifiable_tokens=unverifiable_tokens,
            )
            if not fidelity_override:
                guard_blocked = True
                guard_block_reason = (
                    "Tokens no verificables fuera de backticks (override rechazado por el analista): "
                    + ", ".join(unverifiable_tokens)
                )
                human_verdict = "bloqueado_no_verificable"

        if not guard_blocked and decisions_log_path is not None:
            anchor_rpc = all_rpc_call_ids[-1] if all_rpc_call_ids else None
            decision_record = append_decision_record(
                decisions_log_path,
                finding_id=None,
                decision=human_verdict,
                analyst_note=analyst_note,
                evidence_root=resolved_root,
                rpc_call_id=anchor_rpc,
                session_id=conv_id,
                source="agent",
            )
    elif non_interactive:
        human_verdict = "auto"
    else:
        if approval_callback is not None:
            human_verdict, analyst_note = approval_callback(proposal, provenance_blocks)
        else:
            human_verdict, analyst_note, _ = default_terminal_approval(
                proposal,
                provenance_blocks,
                truncation_info=last_truncation_info,
                completeness_flagged=completeness_claim_flagged,
                formatting_notes=formatting_notes,
                unverifiable_tokens=None,
            )
        if decisions_log_path is not None:
            anchor_rpc = all_rpc_call_ids[-1] if all_rpc_call_ids else None
            decision_record = append_decision_record(
                decisions_log_path,
                finding_id=None,
                decision=human_verdict,
                analyst_note=analyst_note,
                evidence_root=resolved_root,
                rpc_call_id=anchor_rpc,
                session_id=conv_id,
                source="agent",
            )

    # Strict grounded: valid tool evidence and not blocked by fidelity/unverifiable guards
    grounded = bool(
        has_tool_evidence
        and len(fidelity_violations) == 0
        and (not fidelity_unverifiable or fidelity_override)
    )
    exclude_from_results = bool(guard_blocked)

    # Attach human_verdict to the final assistant turn (BLOCO 2)
    if turns:
        turns[-1]["human_verdict"] = human_verdict
        if analyst_note:
            turns[-1]["analyst_note"] = analyst_note

    session_doc: dict[str, Any] = {
        "conversation_id": conv_id,
        "session_status": "finished",
        "condition": condition,
        "prompt_file": prompt_file,
        "prompt_sha256": prompt_sha256,
        "model": client.model,
        "num_ctx": client.num_ctx,
        "case_id": case_id,
        "source_id": source_id,
        "created_at_utc": utc_now_iso(),
        "non_interactive": non_interactive,
        "human_verdict": human_verdict,
        "grounded": grounded,
        "guard_blocked": guard_blocked,
        "exclude_from_results": exclude_from_results,
        "guard_block_reason": guard_block_reason,
        "unbacked_claim_blocked": unbacked_claim_blocked,
        "completeness_claim_flagged": completeness_claim_flagged,
        "completeness_markers_matched": completeness_markers_matched,
        "formatting_notes": formatting_notes,
        "fidelity_violations": fidelity_violations,
        "fidelity_unverifiable": fidelity_unverifiable,
        "unverifiable_tokens": unverifiable_tokens,
        "fidelity_override": fidelity_override,
        "truncation_info": last_truncation_info,
        "had_empty_result": had_empty,
        "source_hash_verified": source_hash_verified,
        "source_hash_verification_rpc_call_id": source_hash_verification_rpc_call_id,
        "source_hash_verification_method": source_hash_verification_method,
        "rpc_call_ids": all_rpc_call_ids,
        "provenance_blocks": provenance_blocks,
        "context_warnings": context_warnings,
        "decision_record": decision_record,
        "final_proposal": proposal,
        "turns": turns,
    }

    sessions_dir.mkdir(parents=True, exist_ok=True)
    session_file.write_text(
        json.dumps(session_doc, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    return session_doc, session_file
