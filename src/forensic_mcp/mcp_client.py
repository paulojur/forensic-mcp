"""Standard MCP stdio client and runtime schema projection utilities (v0.5.0).

Launches the forensic MCP server as an isolated subprocess communicating strictly
over stdio pipes (Section 2.1). The agent never opens evidence files directly;
all evidence reads happen inside the server subprocess.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SESSION_BOUND_PARAMS: frozenset[str] = frozenset(
    {"image_path", "file_path", "case_id", "source_id", "source_hash", "partition_offset"}
)


@dataclass(frozen=True)
class ToolDescriptor:
    """Runtime tool metadata discovered via MCP list_tools()."""

    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True)
class ToolCallOutcome:
    """Normalized outcome of an MCP tools/call invocation."""

    tool_name: str
    arguments: dict[str, Any]
    status: str  # "ok" | "error"
    payload: dict[str, Any]
    provenance: dict[str, Any] | None
    rpc_call_id: str | None
    error_code: str | None = None
    error_message: str | None = None


def _simplify_property_schema(spec: dict[str, Any]) -> dict[str, Any]:
    """Strip Pydantic JSON-Schema boilerplate (anyOf/title/default) for compact 2048-ctx prompts."""
    prop_type = spec.get("type")
    if not prop_type and "anyOf" in spec:
        non_null = [
            branch.get("type")
            for branch in spec["anyOf"]
            if isinstance(branch, dict) and branch.get("type") != "null"
        ]
        prop_type = non_null[0] if non_null else "string"

    compact: dict[str, Any] = {"type": prop_type or "string"}
    if "description" in spec and spec["description"]:
        compact["description"] = spec["description"]
    if "enum" in spec:
        compact["enum"] = spec["enum"]
    return compact


def project_tools_for_ollama(
    tools: list[ToolDescriptor],
    *,
    bind_session_constants: bool = True,
) -> list[dict[str, Any]]:
    """Project runtime MCP tool descriptors into compact Ollama /api/chat tool definitions.

    Never hardcodes tool names: adapts dynamically to whatever list_tools() returns.
    When bind_session_constants is True, omits session-fixed parameters
    (image_path/file_path/case_id/source_id/source_hash) from the model-facing schema
    so the harness injects them deterministically before calling the MCP server.
    """
    projected: list[dict[str, Any]] = []
    for tool in tools:
        raw_schema = tool.input_schema or {}
        raw_props = raw_schema.get("properties") or {}
        raw_required = raw_schema.get("required") or []

        props: dict[str, Any] = {}
        for param_name, spec in raw_props.items():
            if bind_session_constants and param_name in SESSION_BOUND_PARAMS:
                continue
            if isinstance(spec, dict):
                props[param_name] = _simplify_property_schema(spec)

        required = [
            req
            for req in raw_required
            if not (bind_session_constants and req in SESSION_BOUND_PARAMS)
        ]

        projected.append(
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": {
                        "type": "object",
                        "properties": props,
                        "required": required,
                    },
                },
            }
        )
    return projected


def inject_session_constants(
    raw_schema: dict[str, Any],
    model_args: dict[str, Any],
    *,
    image_path: str,
    case_id: str,
    source_id: str,
    source_hash: str | None = None,
    partition_offset: int | None = None,
) -> dict[str, Any]:
    """Bind session-level constants onto model-supplied arguments using the tool's runtime schema.

    Session constants always take precedence over any value the model might attempt to pass,
    preventing path fabrication, partition_offset guessing, or scope escape from the active image.
    Optional parameters emitted as empty/null sentinels ("", "null", None) by small LLMs
    are omitted so the server applies its defaults; non-empty invalid values are never
    rewritten and remain validated by the server.
    """
    props = (raw_schema or {}).get("properties") or {}
    required = set((raw_schema or {}).get("required") or [])

    merged: dict[str, Any] = {}
    for key, val in model_args.items():
        if key in SESSION_BOUND_PARAMS:
            continue
        if key not in required:
            if val is None:
                continue
            if isinstance(val, str) and val.strip().lower() in ("", "null", "none"):
                continue
        merged[key] = val

    if "image_path" in props:
        merged["image_path"] = image_path
    if "file_path" in props:
        merged["file_path"] = image_path
    if "case_id" in props:
        merged["case_id"] = case_id
    if "source_id" in props:
        merged["source_id"] = source_id
    if "source_hash" in props and source_hash is not None:
        merged["source_hash"] = source_hash
    if "partition_offset" in props and partition_offset is not None:
        merged["partition_offset"] = partition_offset

    return merged


def extract_provenance_and_rpc_id(
    payload: dict[str, Any],
) -> tuple[dict[str, Any] | None, str | None]:
    """Extract the 6-field provenance block and rpc_call_id from any server payload."""
    prov = payload.get("provenance")
    if not isinstance(prov, dict):
        events = payload.get("events")
        if isinstance(events, list) and events and isinstance(events[0], dict):
            ev_prov = events[0].get("provenance")
            if isinstance(ev_prov, dict):
                prov = ev_prov

    rpc_id = payload.get("rpc_call_id")
    if not rpc_id and isinstance(prov, dict):
        rpc_id = prov.get("rpc_call_id")

    return (prov if isinstance(prov, dict) else None), (str(rpc_id) if rpc_id else None)


def _parse_error_text(raw_text: str) -> dict[str, Any]:
    """Parse structured JSON error emitted by MCPServer ToolError."""
    text = raw_text.strip()
    if not text:
        return {"code": "UNKNOWN_ERROR", "message": "Empty error from MCP server", "rpc_call_id": None}

    # Try full JSON first, then strip MCP SDK 'Error executing tool <name>: ' prefix.
    candidates = [text]
    if "{" in text:
        candidates.append(text[text.index("{") :])

    for cand in candidates:
        try:
            parsed = json.loads(cand)
            if isinstance(parsed, dict) and ("code" in parsed or "message" in parsed):
                return parsed
        except json.JSONDecodeError:
            continue

    return {"code": "MCP_TOOL_ERROR", "message": text, "rpc_call_id": None}


class ForensicMCPStdioClient:
    """Async context manager connecting to forensic_mcp.server over standard MCP stdio."""

    def __init__(
        self,
        *,
        evidence_root: Path | None = None,
        audit_log_path: Path | None = None,
        python_executable: str | None = None,
        server_module: str = "forensic_mcp.server",
    ) -> None:
        self.evidence_root = evidence_root
        self.audit_log_path = audit_log_path
        self.python_executable = python_executable or sys.executable
        self.server_module = server_module
        self._stack: contextlib.AsyncExitStack | None = None
        self._session: ClientSession | None = None
        self.server_name: str = ""
        self.server_version: str = ""

    def _build_env(self) -> dict[str, str]:
        env = dict(os.environ)
        if self.evidence_root is not None:
            env["FORENSIC_MCP_EVIDENCE_ROOT"] = str(self.evidence_root.resolve())
        if self.audit_log_path is not None:
            env["FORENSIC_MCP_AUDIT_LOG"] = str(self.audit_log_path.resolve())
        return env

    async def __aenter__(self) -> ForensicMCPStdioClient:
        stack = contextlib.AsyncExitStack()
        params = StdioServerParameters(
            command=self.python_executable,
            args=["-m", self.server_module],
            env=self._build_env(),
        )
        try:
            read_stream, write_stream = await stack.enter_async_context(stdio_client(params))
            session = await stack.enter_async_context(ClientSession(read_stream, write_stream))
            init_res = await session.initialize()
            info = getattr(init_res, "server_info", None) or getattr(init_res, "serverInfo", None)
            if info is not None:
                self.server_name = str(getattr(info, "name", ""))
                self.server_version = str(getattr(info, "version", ""))
            self._stack = stack
            self._session = session
            return self
        except Exception:
            await stack.aclose()
            raise

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._stack is not None:
            await self._stack.aclose()
        self._stack = None
        self._session = None

    @property
    def session(self) -> ClientSession:
        if self._session is None:
            raise RuntimeError("ForensicMCPStdioClient is not connected; use 'async with'.")
        return self._session

    async def list_tools(self) -> list[ToolDescriptor]:
        """Discover registered tools dynamically from the MCP server."""
        result = await self.session.list_tools()
        descriptors: list[ToolDescriptor] = []
        for tool in result.tools:
            schema = getattr(tool, "input_schema", None) or getattr(tool, "inputSchema", None) or {}
            descriptors.append(
                ToolDescriptor(
                    name=str(tool.name),
                    description=str(tool.description or ""),
                    input_schema=dict(schema),
                )
            )
        return descriptors

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolCallOutcome:
        """Invoke a tool over stdio and normalize both success payloads and structured errors."""
        res = await self.session.call_tool(name, arguments)
        is_error = bool(getattr(res, "is_error", False) or getattr(res, "isError", False))
        structured = getattr(res, "structured_content", None)
        if structured is None:
            structured = getattr(res, "structuredContent", None)

        text_chunks: list[str] = []
        for block in getattr(res, "content", None) or []:
            text = getattr(block, "text", None)
            if isinstance(text, str):
                text_chunks.append(text)
        joined_text = "\n".join(text_chunks).strip()

        if is_error:
            err = _parse_error_text(joined_text)
            rpc_id = err.get("rpc_call_id")
            return ToolCallOutcome(
                tool_name=name,
                arguments=dict(arguments),
                status="error",
                payload=err,
                provenance=None,
                rpc_call_id=str(rpc_id) if rpc_id else None,
                error_code=str(err.get("code", "MCP_TOOL_ERROR")),
                error_message=str(err.get("message", joined_text)),
            )

        payload: dict[str, Any]
        if isinstance(structured, dict):
            payload = structured
        elif joined_text:
            try:
                parsed = json.loads(joined_text)
                payload = parsed if isinstance(parsed, dict) else {"raw": parsed}
            except json.JSONDecodeError:
                payload = {"raw": joined_text}
        else:
            payload = {}

        prov, rpc_id = extract_provenance_and_rpc_id(payload)
        return ToolCallOutcome(
            tool_name=name,
            arguments=dict(arguments),
            status="ok",
            payload=payload,
            provenance=prov,
            rpc_call_id=rpc_id,
        )


@contextlib.asynccontextmanager
async def connect_forensic_mcp(
    *,
    evidence_root: Path | None = None,
    audit_log_path: Path | None = None,
) -> AsyncIterator[ForensicMCPStdioClient]:
    """Convenience async context manager for stdio MCP connections."""
    async with ForensicMCPStdioClient(
        evidence_root=evidence_root,
        audit_log_path=audit_log_path,
    ) as client:
        yield client
