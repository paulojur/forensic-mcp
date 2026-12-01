#!/usr/bin/env python3
"""Forensic CLI agent over standard MCP stdio and local Ollama (v0.5.0).

Usage examples:
  Condition A (manual baseline; prints protocol reference and exits with code 2):
    python3 scripts/agent.py --condition A

  Condition B (llama3.2:3b without tools, symmetric harness):
    python3 scripts/agent.py --condition B --question "¿Cuál es el SHA-256 de la imagen?"

  Condition C (llama3.2:3b + forensic MCP server over stdio):
    python3 scripts/agent.py --condition C \\
      --image "/ruta/a/hacking-case.dd" \\
      --question "Lista el contenido del directorio raíz de la imagen."
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path
from typing import Literal

from forensic_mcp.agent import (
    DEFAULT_MODEL,
    DEFAULT_NUM_CTX,
    DEFAULT_OLLAMA_URL,
    OllamaClient,
    SourceHashVerificationError,
    format_provenance_block,
    handle_condition_a,
    run_agent_session,
)
from forensic_mcp.decisions import get_decisions_log_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Agente forense CLI sobre servidor MCP (stdio) y Ollama local (v0.5.0)"
    )
    parser.add_argument(
        "--condition",
        required=True,
        choices=["A", "B", "C"],
        help="Condición experimental: A (guion manual, salida 2), B (sin herramientas), C (con MCP)",
    )
    parser.add_argument(
        "--image",
        help="Ruta a la imagen forense (obligatoria en condición C; puede usar FORENSIC_MCP_TEST_IMAGE)",
    )
    parser.add_argument(
        "--question",
        help="Pregunta pericial en castellano (obligatoria en condiciones B y C)",
    )
    parser.add_argument(
        "--session-id",
        default=None,
        help="Identificador de sesión (por defecto <condicion>-<timestamp>)",
    )
    parser.add_argument(
        "--case-id",
        default=os.environ.get("FORENSIC_MCP_CASE_ID", "CFREDS-HACKING-2004"),
        help="Identificador del caso pericial",
    )
    parser.add_argument(
        "--source-id",
        default=os.environ.get("FORENSIC_MCP_SOURCE_ID", "SCHARDT-001"),
        help="Identificador de la fuente de evidencia",
    )
    parser.add_argument(
        "--source-hash",
        default=os.environ.get("FORENSIC_MCP_SOURCE_HASH"),
        help="Hash sha256:<hex> precalculado opcional para evitar recalcular sobre 4,87 GB",
    )
    parser.add_argument(
        "--evidence-root",
        default=os.environ.get("FORENSIC_MCP_EVIDENCE_ROOT"),
        help="Raíz confinada de evidencias (por defecto el directorio padre de --image)",
    )
    parser.add_argument(
        "--audit-log",
        default=os.environ.get("FORENSIC_MCP_AUDIT_LOG", "audit/audit.jsonl"),
        help="Ruta del fichero audit.jsonl del servidor MCP",
    )
    parser.add_argument(
        "--decisions-log",
        default=None,
        help="Ruta de decisions.jsonl (por defecto FORENSIC_MCP_DECISIONS_LOG o decisions/decisions.jsonl)",
    )
    parser.add_argument(
        "--sessions-dir",
        default="agent/sessions",
        help="Directorio de salida para las trazas JSON de sesión (por defecto agent/sessions)",
    )
    parser.add_argument(
        "--ollama-url",
        default=os.environ.get("FORENSIC_MCP_OLLAMA_URL", DEFAULT_OLLAMA_URL),
        help="URL loopback de Ollama (solo 127.0.0.1 o localhost)",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("FORENSIC_MCP_MODEL", DEFAULT_MODEL),
        help=f"Modelo local en Ollama (por defecto {DEFAULT_MODEL})",
    )
    parser.add_argument(
        "--max-turns",
        type=int,
        default=4,
        help="Número máximo de vueltas del bucle del agente (por defecto 4)",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Modo sin puerta s/n (solo pruebas/automatización; marca non_interactive=true y human_verdict=auto)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.condition == "A":
        return handle_condition_a(output_stream=sys.stderr)

    if not args.question or not args.question.strip():
        print("ERROR: --question es obligatorio en condiciones B y C.", file=sys.stderr)
        return 1

    image_raw = args.image or os.environ.get("FORENSIC_MCP_TEST_IMAGE")
    image_path: Path | None = Path(image_raw).resolve() if image_raw else None
    if args.condition == "C":
        if image_path is None:
            print(
                "ERROR: la condición C requiere --image (o FORENSIC_MCP_TEST_IMAGE).",
                file=sys.stderr,
            )
            return 1
        if not image_path.exists():
            print(f"ERROR: la imagen de evidencia no existe: {image_path}", file=sys.stderr)
            return 1

    evidence_root = (
        Path(args.evidence_root).resolve()
        if args.evidence_root
        else (image_path.parent if image_path is not None else None)
    )
    audit_log_path = Path(args.audit_log).resolve()
    decisions_log_path = (
        Path(args.decisions_log).resolve()
        if args.decisions_log
        else get_decisions_log_path()
    )
    sessions_dir = Path(args.sessions_dir).resolve()

    ollama_client = OllamaClient(
        base_url=args.ollama_url,
        model=args.model,
        num_ctx=DEFAULT_NUM_CTX,
    )

    condition: Literal["B", "C"] = args.condition
    try:
        session_doc, session_file = asyncio.run(
            run_agent_session(
                condition=condition,
                question=args.question.strip(),
                image_path=image_path,
                case_id=args.case_id,
                source_id=args.source_id,
                source_hash=args.source_hash,
                session_id=args.session_id,
                evidence_root=evidence_root,
                audit_log_path=audit_log_path,
                decisions_log_path=decisions_log_path,
                sessions_dir=sessions_dir,
                ollama_client=ollama_client,
                max_turns=args.max_turns,
                non_interactive=args.non_interactive,
            )
        )
    except SourceHashVerificationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.non_interactive or session_doc["human_verdict"] in (
        "bloqueado_fidelidad",
        "bloqueado_no_verificable",
    ):
        tinfo = session_doc.get("truncation_info")
        if isinstance(tinfo, dict) and tinfo.get("truncated") is True:
            print(
                f"[!] Resultado truncado: se muestran {tinfo['shown']} de {tinfo['total']} entradas."
            )
        if session_doc.get("completeness_claim_guarded") and session_doc.get("model_proposal"):
            print("\n[TEXTO ORIGINAL DEL MODELO]")
            print(session_doc["model_proposal"])
            print("\n[TEXTO REESCRITO POR EL HARNESS]")
            print(session_doc["final_proposal"])
        else:
            print(session_doc["final_proposal"])
        print("\n" + format_provenance_block(session_doc["provenance_blocks"]))

    print(f"\n[*] Sesión guardada en: {session_file}")
    print(f"[*] Veredicto humano: {session_doc['human_verdict']}")
    if session_doc.get("decision_record"):
        rec = session_doc["decision_record"]
        print(
            f"[*] Decisión registrada en cadena (índice {rec['index']}, "
            f"sha256={rec['record_sha256'][:16]}...)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
