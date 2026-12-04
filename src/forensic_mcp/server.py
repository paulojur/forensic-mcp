"""Forensic MCP server (stdio transport, read-only evidence contract)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from forensic_mcp.adapters.tsk import TSKAdapter
from forensic_mcp.audit import AuditLogger
from forensic_mcp.catalog import (
    DEFAULT_ALLOWED_BINARIES,
    load_catalog,
    run_catalog_script_execution,
)
from forensic_mcp.evidence import resolve_evidence_path
from forensic_mcp.models import (
    ActivityLogResult,
    CatalogScriptResult,
    DirectoryListingResult,
    FileMetadataResult,
    ForensicToolError,
    HashResult,
    StructuredError,
    TimelineResult,
    new_rpc_call_id,
)
from forensic_mcp.tools.activity_log import (
    SUPPORTED_LOG_FORMATS,
    execute_parse_activity_log,
)
from forensic_mcp.tools.hashing import compute_file_hashes
from forensic_mcp.tools.metadata import extract_inode_metadata, list_image_directory
from forensic_mcp.tools.paths import PathResolver
from forensic_mcp.tools.timeline import build_timeline as execute_build_timeline


DEFAULT_CATALOG_PATH = Path(__file__).resolve().parents[2] / "config" / "scripts.catalog.json"


def create_server(
    *,
    audit_log_path: Path | None = None,
    evidence_root: Path | None = None,
    tsk_adapter: TSKAdapter | None = None,
    catalog_path: Path | None = None,
    catalog_allowed_binaries: frozenset[str] | None = None,
) -> MCPServer:
    """Create and configure the Forensic MCPServer instance."""
    resolved_audit = audit_log_path or Path(
        os.environ.get("FORENSIC_MCP_AUDIT_LOG", "audit/audit.jsonl")
    )
    env_root = os.environ.get("FORENSIC_MCP_EVIDENCE_ROOT")
    resolved_root = evidence_root or (Path(env_root) if env_root else None)

    audit = AuditLogger(resolved_audit, evidence_root=resolved_root)
    adapter = tsk_adapter or TSKAdapter()
    path_resolver = PathResolver()
    catalog = load_catalog(
        catalog_path or DEFAULT_CATALOG_PATH,
        allowed_binaries=catalog_allowed_binaries or DEFAULT_ALLOWED_BINARIES,
    )

    # Startup check: verify if the evidence root is writable and log an audit warning if so
    if resolved_root is not None and resolved_root.exists() and os.access(resolved_root, os.W_OK):
        audit.log(
            rpc_call_id=new_rpc_call_id(),
            tool="server_startup",
            params={"evidence_root": str(resolved_root)},
            status="ok",
            outcome={
                "warning": (
                    "FORENSIC_MCP_EVIDENCE_ROOT is writable by current process. "
                    "Read-only assurance currently depends on application-level and architectural controls."
                )
            },
        )

    server = MCPServer(
        name="forensic-mcp",
        title="Forensic Read-Only MCP Server",
        version="0.1.0",
    )

    @server.tool(
        description=(
            "Compute MD5 and SHA-256 hashes of a file or raw disk image "
            "in strict read-only mode, returning mandatory 6-field provenance."
        )
    )
    def hash_evidence_file(
        file_path: str,
        case_id: str,
        source_id: str,
    ) -> HashResult:
        """Hash a forensic evidence file or raw image in read-only mode."""
        rpc_call_id = new_rpc_call_id()
        params = {
            "file_path": file_path,
            "case_id": case_id,
            "source_id": source_id,
        }
        try:
            target = resolve_evidence_path(
                Path(file_path),
                evidence_root=resolved_root,
                rpc_call_id=rpc_call_id,
            )
            result = compute_file_hashes(
                target,
                case_id=case_id,
                source_id=source_id,
                inodo_ruta=str(target),
                expected_hash=None,
                rpc_call_id=rpc_call_id,
            )
        except ForensicToolError as exc:
            err = StructuredError(
                code=exc.code,
                message=exc.message,
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="hash_evidence_file",
                params=params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None
        except Exception:
            err = StructuredError(
                code="INTERNAL_ERROR",
                message="Unexpected internal error while hashing evidence.",
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="hash_evidence_file",
                params=params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None

        audit.log(
            rpc_call_id=rpc_call_id,
            tool="hash_evidence_file",
            params=params,
            status="ok",
            outcome=result.model_dump(),
        )
        return result

    @server.tool(
        description=(
            "Extract normalized metadata for an inode in a disk image (MACB UTC timestamps, "
            "actual and allocated sizes, flags, attributes/streams) with 6-field provenance."
        )
    )
    def get_file_metadata(
        image_path: str,
        case_id: str,
        source_id: str,
        inode: Annotated[
            str,
            Field(
                description=(
                    "Inode (e.g. 128 or 3662-128-3) OR absolute path inside "
                    "the image (e.g. /NTLDR)."
                )
            ),
        ],
        partition_offset: int | None = None,
        source_hash: str | None = None,
    ) -> FileMetadataResult:
        """Extract metadata for a specific filesystem inode or path."""
        rpc_call_id = new_rpc_call_id()
        params = {
            "image_path": image_path,
            "case_id": case_id,
            "source_id": source_id,
            "inode": inode,
            "partition_offset": partition_offset,
            "source_hash": source_hash,
        }
        try:
            target = resolve_evidence_path(
                Path(image_path),
                evidence_root=resolved_root,
                rpc_call_id=rpc_call_id,
            )
            resolved_inode, eff_offset, _norm_path = path_resolver.resolve_for_inode(
                inode,
                image_path=target,
                partition_offset=partition_offset,
                adapter=adapter,
                param_name="inode",
                rpc_call_id=rpc_call_id,
            )
            result = extract_inode_metadata(
                target,
                case_id=case_id,
                source_id=source_id,
                inode=resolved_inode,
                partition_offset=eff_offset,
                source_hash=source_hash,
                tsk_adapter=adapter,
                rpc_call_id=rpc_call_id,
            )
        except ForensicToolError as exc:
            err = StructuredError(
                code=exc.code,
                message=exc.message,
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="get_file_metadata",
                params=params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None
        except Exception:
            err = StructuredError(
                code="INTERNAL_ERROR",
                message="Unexpected internal error while extracting inode metadata.",
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="get_file_metadata",
                params=params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None

        audit.log(
            rpc_call_id=rpc_call_id,
            tool="get_file_metadata",
            params=params,
            status="ok",
            outcome=result.model_dump(),
        )
        return result

    @server.tool(
        description=(
            "List files and directories in a disk image using fls with deterministic pagination "
            "(limit and offset) and 6-field provenance."
        )
    )
    def list_directory(
        image_path: str,
        case_id: str,
        source_id: str,
        dir_inode: Annotated[
            str | None,
            Field(
                description=(
                    "Directory inode (e.g. 459 or 3671-144-7) OR absolute path inside "
                    "the image (e.g. / or /WINDOWS/system32). Omit for root."
                )
            ),
        ] = None,
        partition_offset: int | None = None,
        limit: int = 50,
        offset: int = 0,
        source_hash: str | None = None,
    ) -> DirectoryListingResult:
        """List directory contents within a disk image with pagination."""
        rpc_call_id = new_rpc_call_id()
        params = {
            "image_path": image_path,
            "case_id": case_id,
            "source_id": source_id,
            "dir_inode": dir_inode,
            "partition_offset": partition_offset,
            "limit": limit,
            "offset": offset,
            "source_hash": source_hash,
        }
        try:
            target = resolve_evidence_path(
                Path(image_path),
                evidence_root=resolved_root,
                rpc_call_id=rpc_call_id,
            )
            resolved_dir_inode, eff_offset = path_resolver.resolve_for_directory(
                dir_inode,
                image_path=target,
                partition_offset=partition_offset,
                adapter=adapter,
                rpc_call_id=rpc_call_id,
            )
            result = list_image_directory(
                target,
                case_id=case_id,
                source_id=source_id,
                dir_inode=resolved_dir_inode,
                partition_offset=eff_offset,
                limit=limit,
                offset=offset,
                source_hash=source_hash,
                tsk_adapter=adapter,
                rpc_call_id=rpc_call_id,
            )
        except ForensicToolError as exc:
            err = StructuredError(
                code=exc.code,
                message=exc.message,
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="list_directory",
                params=params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None
        except Exception:
            err = StructuredError(
                code="INTERNAL_ERROR",
                message="Unexpected internal error while listing directory entries.",
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="list_directory",
                params=params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None

        audit.log(
            rpc_call_id=rpc_call_id,
            tool="list_directory",
            params=params,
            status="ok",
            outcome=result.model_dump(),
        )
        return result

    @server.tool(
        description=(
            "Generate, filter, and paginate a forensic timeline from disk image filesystem metadata "
            "(MACB bodyfile) with deterministic chronological sorting and 6-field provenance."
        )
    )
    def build_timeline(
        image_path: str,
        case_id: str,
        source_id: str,
        partition_offset: int | None = None,
        start_time_utc: str | None = None,
        end_time_utc: str | None = None,
        path_prefix: str | None = None,
        tag: str | None = None,
        include_deleted: bool = True,
        limit: int = 100,
        offset: int = 0,
        source_hash: str | None = None,
    ) -> TimelineResult:
        """Build and filter a forensic timeline from the disk image in stream."""
        rpc_call_id = new_rpc_call_id()
        params = {
            "image_path": image_path,
            "case_id": case_id,
            "source_id": source_id,
            "partition_offset": partition_offset,
            "start_time_utc": start_time_utc,
            "end_time_utc": end_time_utc,
            "path_prefix": path_prefix,
            "tag": tag,
            "include_deleted": include_deleted,
            "limit": limit,
            "offset": offset,
            "source_hash": source_hash,
        }
        try:
            target = resolve_evidence_path(
                Path(image_path),
                evidence_root=resolved_root,
                rpc_call_id=rpc_call_id,
            )
            result = execute_build_timeline(
                target,
                case_id=case_id,
                source_id=source_id,
                partition_offset=partition_offset,
                start_time_utc=start_time_utc,
                end_time_utc=end_time_utc,
                path_prefix=path_prefix,
                tag=tag,
                include_deleted=include_deleted,
                limit=limit,
                offset=offset,
                source_hash=source_hash,
                tsk_adapter=adapter,
                rpc_call_id=rpc_call_id,
            )
        except ForensicToolError as exc:
            err = StructuredError(
                code=exc.code,
                message=exc.message,
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="build_timeline",
                params=params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None
        except Exception:
            err = StructuredError(
                code="INTERNAL_ERROR",
                message="Unexpected internal error while generating timeline.",
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="build_timeline",
                params=params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None

        audit.log(
            rpc_call_id=rpc_call_id,
            tool="build_timeline",
            params=params,
            status="ok",
            outcome=result.model_dump(),
        )
        return result

    def run_catalog_script(
        script_id: str,
        image_path: str,
        case_id: str,
        source_id: str,
        params: Annotated[
            dict[str, Any] | None,
            Field(
                description=(
                    "Typed parameter object required by the selected script_id "
                    "(e.g. {\"inode\": \"128\"}). Omit or pass null when no parameters apply."
                )
            ),
        ] = None,
        partition_offset: int | None = None,
        source_hash: str | None = None,
    ) -> CatalogScriptResult:
        """Execute one pre-approved script from the static catalog with strict validation."""
        rpc_call_id = new_rpc_call_id()
        audit_params = {
            "script_id": script_id,
            "params": params,
            "image_path": image_path,
            "case_id": case_id,
            "source_id": source_id,
            "partition_offset": partition_offset,
            "source_hash": source_hash,
        }
        try:
            target = resolve_evidence_path(
                Path(image_path),
                evidence_root=resolved_root,
                rpc_call_id=rpc_call_id,
            )
            exec_out = run_catalog_script_execution(
                catalog,
                script_id=script_id,
                params=params,
                image_path=target,
                case_id=case_id,
                source_id=source_id,
                partition_offset=partition_offset,
                source_hash=source_hash,
                evidence_root=resolved_root,
                tsk_adapter=adapter,
                rpc_call_id=rpc_call_id,
            )
            result = exec_out.result
        except ForensicToolError as exc:
            err = StructuredError(
                code=exc.code,
                message=exc.message,
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="run_catalog_script",
                params=audit_params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None
        except Exception:
            err = StructuredError(
                code="INTERNAL_ERROR",
                message="Unexpected internal error while executing catalog script.",
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="run_catalog_script",
                params=audit_params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None

        audit.log(
            rpc_call_id=rpc_call_id,
            tool="run_catalog_script",
            params=audit_params,
            status="ok",
            outcome=result.model_dump(),
        )
        return result

    run_catalog_script.__annotations__["script_id"] = Annotated[
        str,
        Field(
            description="Pre-approved script identifier from the static catalog.",
            json_schema_extra={"enum": list(catalog.ordered_ids)},
        ),
    ]
    server.tool(description=catalog.describe_for_tool())(run_catalog_script)

    def parse_activity_log(
        log_path: Annotated[
            str,
            Field(
                description=(
                    "Inode (e.g. 10979) OR absolute path inside the image "
                    "(e.g. /Documents and Settings/All Users/Application Data/Microsoft/Dr Watson/drwtsn32.log)."
                )
            ),
        ],
        log_format: str,
        image_path: str,
        case_id: str,
        source_id: str,
        partition_offset: int | None = None,
        limit: int = 20,
        offset: int = 0,
        source_hash: str | None = None,
    ) -> ActivityLogResult:
        """Parse a structured forensic activity log using a closed format registry."""
        rpc_call_id = new_rpc_call_id()
        audit_params = {
            "log_path": log_path,
            "log_format": log_format,
            "image_path": image_path,
            "case_id": case_id,
            "source_id": source_id,
            "partition_offset": partition_offset,
            "limit": limit,
            "offset": offset,
            "source_hash": source_hash,
        }
        try:
            target = resolve_evidence_path(
                Path(image_path),
                evidence_root=resolved_root,
                rpc_call_id=rpc_call_id,
            )
            result = execute_parse_activity_log(
                target,
                log_path=log_path,
                log_format=log_format,
                case_id=case_id,
                source_id=source_id,
                partition_offset=partition_offset,
                limit=limit,
                offset=offset,
                source_hash=source_hash,
                evidence_root=resolved_root,
                catalog=catalog,
                tsk_adapter=adapter,
                path_resolver=path_resolver,
                rpc_call_id=rpc_call_id,
            )
        except ForensicToolError as exc:
            err = StructuredError(
                code=exc.code,
                message=exc.message,
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="parse_activity_log",
                params=audit_params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None
        except Exception:
            err = StructuredError(
                code="INTERNAL_ERROR",
                message="Unexpected internal error while parsing activity log.",
                rpc_call_id=rpc_call_id,
            )
            audit.log(
                rpc_call_id=rpc_call_id,
                tool="parse_activity_log",
                params=audit_params,
                status="error",
                outcome=err.model_dump(),
            )
            raise ToolError(err.model_dump_json()) from None

        audit.log(
            rpc_call_id=rpc_call_id,
            tool="parse_activity_log",
            params=audit_params,
            status="ok",
            outcome=result.model_dump(),
        )
        return result

    parse_activity_log.__annotations__["log_format"] = Annotated[
        str,
        Field(
            description="Closed-registry activity log format identifier.",
            json_schema_extra={"enum": list(SUPPORTED_LOG_FORMATS)},
        ),
    ]
    server.tool(
        description=(
            "Parse structured forensic activity logs from a closed format registry "
            f"({', '.join(SUPPORTED_LOG_FORMATS)}) with pagination and 6-field provenance."
        )
    )(parse_activity_log)

    return server


def main() -> None:
    """Entry point for the stdio MCP server."""
    server = create_server()
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
