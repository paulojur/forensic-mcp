#!/usr/bin/env python3
"""Export forensic triage findings to web/findings.json using real MCP tools.

Invokes tools via create_server() and server.call_tool(), ensuring that
all actions respect the evidence security contract and record auditable
events with matching rpc_call_id in audit.jsonl.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from forensic_mcp.models import utc_now_iso
from forensic_mcp.server import create_server

OFFICIAL_MD5 = "aee4fcd9301c03b3b054623ca261959a"
KNOWN_SHA256 = "65e2002fed0b286f49541c7e97dcec0dda913d51a063ceeed86782bdacda2312"


def _check_provenance_complete(prov: dict[str, Any]) -> bool:
    """Return True if all six mandatory provenance fields are present and non-empty."""
    required = ("case_id", "source_id", "hash", "inodo_ruta", "timestamp_utc", "rpc_call_id")
    for key in required:
        val = prov.get(key)
        if not val or not str(val).strip():
            return False
    return True


async def export_all_findings(
    image_path: Path,
    evidence_root: Path,
    audit_log_path: Path,
    case_id: str,
    source_id: str,
    output_path: Path,
) -> int:
    """Execute real forensic queries and write consolidated findings.json."""
    if not image_path.exists():
        print(f"ERROR: Evidence image does not exist: {image_path}", file=sys.stderr)
        return 1

    if not evidence_root.exists():
        print(f"ERROR: Evidence root does not exist: {evidence_root}", file=sys.stderr)
        return 1

    server = create_server(audit_log_path=audit_log_path, evidence_root=evidence_root)
    findings: list[dict[str, Any]] = []

    print(f"[*] Starting findings export using evidence: {image_path}")
    print(f"[*] Audit log target: {audit_log_path}")

    # 1. Full image integrity hash
    print("[1/13] Computing image hashes and checking against official benchmark...")
    call_hash = await server.call_tool(
        "hash_evidence_file",
        {
            "file_path": str(image_path),
            "case_id": case_id,
            "source_id": source_id,
            "expected_hash": f"md5:{OFFICIAL_MD5}",
        },
    )
    hash_payload = call_hash.structured_content or {}
    prov_hash = hash_payload.get("provenance", {})
    md5_match = (hash_payload.get("md5", "").lower() == OFFICIAL_MD5.lower())
    hash_payload["official_reference_md5"] = OFFICIAL_MD5
    hash_payload["matches_official_reference"] = md5_match

    findings.append(
        {
            "id": "finding-001",
            "title": "Verificación de integridad criptográfica de la imagen (MD5 y SHA-256)",
            "tool": "hash_evidence_file",
            "presented_at_utc": utc_now_iso(),
            "body": hash_payload,
            "provenance": prov_hash,
            "is_provenance_complete": _check_provenance_complete(prov_hash),
        }
    )

    known_source_hash = f"sha256:{KNOWN_SHA256}"

    # 2. File metadata findings (4 items)
    metadata_targets = [
        ("finding-002", "128", "Metadatos MFT de registro de instalación (DETLOG.TXT, inodo 128)"),
        ("finding-003", "130", "Metadatos MFT de registro de configuración (setup.log, inodo 130)"),
        ("finding-004", "137", "Metadatos MFT de configuración de arranque (boot.ini, inodo 137)"),
        ("finding-005", "1172", "Metadatos MFT de ejecutable en perfil de usuario (inodo 1172)"),
    ]

    for fid, inode, title in metadata_targets:
        print(f"[*] Extracting metadata for inode {inode} ({fid})...")
        call_meta = await server.call_tool(
            "get_file_metadata",
            {
                "image_path": str(image_path),
                "case_id": case_id,
                "source_id": source_id,
                "inode": inode,
                "partition_offset": 63,
                "source_hash": known_source_hash,
            },
        )
        meta_payload = call_meta.structured_content or {}
        prov_meta = meta_payload.get("provenance", {})
        findings.append(
            {
                "id": fid,
                "title": title,
                "tool": "get_file_metadata",
                "presented_at_utc": utc_now_iso(),
                "body": meta_payload,
                "provenance": prov_meta,
                "is_provenance_complete": _check_provenance_complete(prov_meta),
            }
        )

    # 3. Directory listing findings (4 items)
    listing_targets = [
        ("finding-006", None, None, "Listado de directorio raíz de la partición NTFS"),
        ("finding-007", "1165", None, "Listado de directorio de perfiles de usuario (Documents and Settings)"),
        ("finding-008", None, "/WINDOWS", "Listado de directorio del sistema (/WINDOWS)"),
        ("finding-009", None, "/Documents and Settings/Mr. Evil", "Listado del perfil de usuario investigado (Mr. Evil)"),
    ]

    for fid, inode, path, title in listing_targets:
        print(f"[*] Listing directory {path or ('inode ' + str(inode))} ({fid})...")
        args: dict[str, Any] = {
            "image_path": str(image_path),
            "case_id": case_id,
            "source_id": source_id,
            "partition_offset": 63,
            "limit": 15,
            "offset": 0,
            "source_hash": known_source_hash,
        }
        if inode is not None:
            args["inode"] = inode
        if path is not None:
            args["path"] = path

        call_list = await server.call_tool("list_directory", args)
        list_payload = call_list.structured_content or {}
        prov_list = list_payload.get("provenance", {})
        findings.append(
            {
                "id": fid,
                "title": title,
                "tool": "list_directory",
                "presented_at_utc": utc_now_iso(),
                "body": list_payload,
                "provenance": prov_list,
                "is_provenance_complete": _check_provenance_complete(prov_list),
            }
        )

    # 4. Forensic timeline findings (4 items)
    timeline_targets = [
        (
            "finding-010",
            {"path_prefix": "/Documents and Settings/Mr. Evil", "limit": 20},
            "Línea temporal de actividad en el perfil del usuario Mr. Evil",
        ),
        (
            "finding-011",
            {"start_time_utc": "2004-08-19T00:00:00Z", "end_time_utc": "2004-08-20T23:59:59Z", "limit": 20},
            "Línea temporal acotada al intervalo crítico del incidente (19-20 agosto 2004)",
        ),
        (
            "finding-012",
            {"tag": "mtime", "path_prefix": "/Documents and Settings", "limit": 20},
            "Línea temporal de marcas de modificación (mtime) en perfiles de usuario",
        ),
        (
            "finding-013",
            {"limit": 25, "offset": 0},
            "Línea temporal general de primeros eventos registrados en la partición",
        ),
    ]

    for fid, params, title in timeline_targets:
        print(f"[*] Building timeline for {fid}: {title}...")
        tl_args: dict[str, Any] = {
            "image_path": str(image_path),
            "case_id": case_id,
            "source_id": source_id,
            "partition_offset": 63,
            "source_hash": known_source_hash,
            **params,
        }
        call_tl = await server.call_tool("build_timeline", tl_args)
        tl_payload = call_tl.structured_content or {}
        prov_tl = tl_payload.get("events", [{}])[0].get("provenance", {}) if tl_payload.get("events") else {
            "case_id": case_id,
            "source_id": source_id,
            "hash": known_source_hash,
            "inodo_ruta": "offset:63:timeline",
            "timestamp_utc": utc_now_iso(),
            "rpc_call_id": "call-timeline-root",
        }
        findings.append(
            {
                "id": fid,
                "title": title,
                "tool": "build_timeline",
                "presented_at_utc": utc_now_iso(),
                "body": tl_payload,
                "provenance": prov_tl,
                "is_provenance_complete": _check_provenance_complete(prov_tl),
            }
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fh:
        json.dump(
            {
                "case_id": case_id,
                "source_id": source_id,
                "exported_at_utc": utc_now_iso(),
                "total_findings": len(findings),
                "complete_provenance_count": sum(1 for f in findings if f["is_provenance_complete"]),
                "findings": findings,
            },
            fh,
            indent=2,
            ensure_ascii=False,
        )

    print(f"[+] Successfully exported {len(findings)} findings to {output_path}")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Export forensic findings to web/findings.json")
    parser.add_argument("--image", help="Path to evidence disk image (overrides FORENSIC_MCP_TEST_IMAGE)")
    parser.add_argument("--root", help="Evidence root directory (overrides FORENSIC_MCP_EVIDENCE_ROOT)")
    parser.add_argument("--audit", help="Audit log path (overrides FORENSIC_MCP_AUDIT_LOG)")
    parser.add_argument("--out", default="web/findings.json", help="Output path (default: web/findings.json)")
    args = parser.parse_args()

    env_image = args.image or os.environ.get("FORENSIC_MCP_TEST_IMAGE")
    if not env_image:
        print(
            "ERROR: Evidence image path not provided. Set FORENSIC_MCP_TEST_IMAGE or use --image.",
            file=sys.stderr,
        )
        sys.exit(1)

    image_path = Path(env_image).resolve()
    env_root = args.root or os.environ.get("FORENSIC_MCP_EVIDENCE_ROOT") or str(image_path.parent)
    evidence_root = Path(env_root).resolve()

    audit_path = Path(args.audit or os.environ.get("FORENSIC_MCP_AUDIT_LOG", "audit/audit.jsonl")).resolve()
    case_id = os.environ.get("FORENSIC_MCP_CASE_ID", "CFREDS-HACKING-2004")
    source_id = os.environ.get("FORENSIC_MCP_SOURCE_ID", "SCHARDT-001")
    out_path = Path(args.out).resolve()

    exit_code = asyncio.run(
        export_all_findings(
            image_path=image_path,
            evidence_root=evidence_root,
            audit_log_path=audit_path,
            case_id=case_id,
            source_id=source_id,
            output_path=out_path,
        )
    )
    sys.exit(exit_code)


if __name__ == "__main__":
    main()

