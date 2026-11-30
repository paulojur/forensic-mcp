#!/usr/bin/env python3
"""
Mini-benchmark de selección de modelo local para el agente MCP forense (v0.5.0).
5 preguntas x N ejecuciones x M modelos, estrictamente secuencial.

Deriva los esquemas de herramienta en tiempo de ejecución desde el servidor MCP
real vía stdio (list_tools() -> project_tools_for_ollama(bind_session_constants=True)),
usando exactamente la misma proyección y el mismo prompt de sistema que el agente.

Salidas:
  bench_raw.json   auditoría completa, una entrada por ejecución (ignorado en git)
  bench_raw.csv    datos tabulares (ignorado en git)
  tabla markdown en stdout, lista para la ADR-005
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import statistics
import time
import urllib.error
import urllib.request
from typing import Any

from forensic_mcp.agent import DEFAULT_NUM_CTX, DEFAULT_OLLAMA_URL, load_system_prompt
from forensic_mcp.mcp_client import (
    ForensicMCPStdioClient,
    ToolDescriptor,
    project_tools_for_ollama,
)

OLLAMA_CHAT = f"{DEFAULT_OLLAMA_URL}/api/chat"


def _is_empty_optional(val: Any) -> bool:
    if val is None:
        return True
    return isinstance(val, str) and val.strip().lower() in ("", "null", "none")


def chk_hash(a: dict[str, Any]) -> tuple[bool, str]:
    exp = a.get("expected_hash")
    if _is_empty_optional(exp):
        return True, "ok"
    return False, f"expected_hash fabricado: {exp!r}"


def chk_root(a: dict[str, Any]) -> tuple[bool, str]:
    ino = a.get("dir_inode")
    if _is_empty_optional(ino):
        return True, "raíz implícita"
    return False, f"dir_inode inesperado en raíz: {ino!r}"


def chk_meta(a: dict[str, Any]) -> tuple[bool, str]:
    ino = a.get("inode")
    if isinstance(ino, str) and ino.strip() == "35":
        return True, "ok"
    if isinstance(ino, int) and ino == 35:
        return False, "tipo int en vez de str requerido por el servidor (35)"
    return False, f"inode inválido: {ino!r}"


def chk_prefix(a: dict[str, Any]) -> tuple[bool, str]:
    p = a.get("path_prefix")
    if isinstance(p, str) and "/Documents and Settings/Mr. Evil" in p:
        return True, "ok"
    return False, f"path_prefix ausente o incorrecto: {p!r}"


def chk_range(a: dict[str, Any]) -> tuple[bool, str]:
    s = a.get("start_time_utc")
    e = a.get("end_time_utc")
    if isinstance(s, str) and s.strip() and isinstance(e, str) and e.strip():
        return True, "ok"
    return False, f"rango incompleto (esperado start_time_utc/end_time_utc): {sorted(a)}"


QUESTIONS = [
    {
        "id": "Q1_hash",
        "tool": "hash_evidence_file",
        "check": chk_hash,
        "prompt": "Necesito el hash MD5 y SHA-256 de la imagen forense que estoy analizando.",
    },
    {
        "id": "Q2_root",
        "tool": "list_directory",
        "check": chk_root,
        "prompt": "Lista el contenido del directorio raiz de la imagen.",
    },
    {
        "id": "Q3_meta",
        "tool": "get_file_metadata",
        "check": chk_meta,
        "prompt": "Dame los metadatos del fichero con inodo 35.",
    },
    {
        "id": "Q4_tl_prefix",
        "tool": "build_timeline",
        "check": chk_prefix,
        "prompt": "Genera la linea temporal de los eventos bajo /Documents and Settings/Mr. Evil.",
    },
    {
        "id": "Q5_tl_range",
        "tool": "build_timeline",
        "check": chk_range,
        "prompt": "Genera la linea temporal de los eventos entre 2004-08-19 00:00 y 2004-08-20 00:00 UTC.",
    },
]


async def _discover_runtime_tools() -> list[ToolDescriptor]:
    async with ForensicMCPStdioClient() as client:
        return await client.list_tools()


def norm_args(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            loaded = json.loads(raw or "{}")
            return loaded if isinstance(loaded, dict) else None
        except Exception:
            return None
    return None


def call_ollama(
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    timeout: int = 900,
) -> tuple[dict[str, Any], float]:
    body = {
        "model": model,
        "messages": messages,
        "tools": tools,
        "stream": False,
        "keep_alive": "15m",
        "options": {"temperature": 0, "seed": 42, "num_ctx": DEFAULT_NUM_CTX},
    }
    req = urllib.request.Request(
        OLLAMA_CHAT,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    t0 = time.time()
    d = json.loads(urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8"))
    return d, time.time() - t0


def warmup(model: str, tools: list[dict[str, Any]]) -> None:
    print(f"  calentando {model} ...", flush=True)
    try:
        call_ollama(model, [{"role": "user", "content": "OK"}], tools, timeout=600)
    except Exception as e:
        print(f"  fallo en calentamiento: {e}", flush=True)


def run_one(
    model: str,
    q: dict[str, Any],
    tools: list[dict[str, Any]],
    system_prompt: str | None,
) -> dict[str, Any]:
    messages: list[dict[str, Any]] = []
    if system_prompt:
        messages.append({"role": "system", "content": system_prompt})
    messages.append({"role": "user", "content": q["prompt"]})

    try:
        d, wall = call_ollama(model, messages, tools)
    except urllib.error.HTTPError as e:
        return {
            "model": model,
            "qid": q["id"],
            "error": f"HTTP {e.code}: {e.read().decode(errors='replace')[:150]}",
        }
    except Exception as e:
        return {"model": model, "qid": q["id"], "error": str(e)[:150]}

    tc = (d.get("message") or {}).get("tool_calls") or []
    if not tc:
        return {
            "model": model,
            "qid": q["id"],
            "tool": None,
            "args": None,
            "tool_ok": False,
            "args_ok": False,
            "why": "sin llamada",
            "wall_s": round(wall, 2),
            "prompt_tokens": d.get("prompt_eval_count", 0),
            "eval_count": d.get("eval_count", 0),
        }

    fn = tc[0].get("function") or {}
    name = fn.get("name")
    args = norm_args(fn.get("arguments"))
    tool_ok = name == q["tool"]
    if args is None:
        args_ok, why = False, "argumentos no parseables"
    elif not tool_ok:
        args_ok, why = False, f"herramienta incorrecta: {name}"
    else:
        args_ok, why = q["check"](args)

    return {
        "model": model,
        "qid": q["id"],
        "tool": name,
        "args": json.dumps(args, ensure_ascii=False) if args is not None else None,
        "tool_ok": tool_ok,
        "args_ok": bool(args_ok),
        "why": why,
        "wall_s": round(wall, 2),
        "prompt_tokens": d.get("prompt_eval_count", 0),
        "eval_count": d.get("eval_count", 0),
    }


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Mini-benchmark con esquemas reales proyectados desde list_tools() del servidor MCP"
    )
    ap.add_argument("--models", nargs="+", default=["llama3.2:3b", "qwen2.5:3b"])
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--out", default="bench_raw")
    ap.add_argument(
        "--no-system-prompt",
        action="store_true",
        help="Omitir agent/prompts/system_es.md (por defecto se incluye igual que en el agente)",
    )
    a = ap.parse_args()

    descriptors = asyncio.run(_discover_runtime_tools())
    tools = project_tools_for_ollama(descriptors, bind_session_constants=True)
    system_prompt = None if a.no_system_prompt else load_system_prompt(descriptors)

    print(
        f"[*] Descubiertas {len(descriptors)} herramientas reales vía MCP stdio: "
        + ", ".join(t.name for t in descriptors),
        flush=True,
    )

    rows: list[dict[str, Any]] = []
    for m in a.models:
        warmup(m, tools)
        for q in QUESTIONS:
            for r in range(1, a.runs + 1):
                res = run_one(m, q, tools, system_prompt)
                res["run"] = r
                rows.append(res)
                tag = "OK " if res.get("args_ok") else "FAL"
                print(
                    f"  {m:14} {q['id']:14} r{r}  {tag}  "
                    f"{res.get('wall_s', '-')}s  tok={res.get('prompt_tokens', '-')}  "
                    f"{res.get('why', '')}",
                    flush=True,
                )
                time.sleep(1.0)

    with open(f"{a.out}.json", "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=2)

    fields = [
        "model",
        "qid",
        "run",
        "tool",
        "args",
        "tool_ok",
        "args_ok",
        "why",
        "wall_s",
        "prompt_tokens",
        "eval_count",
    ]
    with open(f"{a.out}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    print("\n## Resultado agregado (firmas reales vía list_tools)\n")
    print("| Modelo | Herramienta correcta | Args válidos | Latencia media (s) | Mín | Máx | Muestras |")
    print("|---|---|---|---|---|---|---|")
    for m in a.models:
        sub = [r for r in rows if r["model"] == m and "error" not in r]
        if not sub:
            print(f"| {m} | — | — | — | — | — | 0 |")
            continue
        n = len(sub)
        tok = sum(1 for r in sub if r.get("tool_ok"))
        aok = sum(1 for r in sub if r.get("args_ok"))
        lat = [r["wall_s"] for r in sub if r.get("wall_s") is not None]
        mean = statistics.mean(lat) if lat else 0.0
        print(
            f"| {m} | {tok}/{n} | {aok}/{n} | {mean:.2f} | "
            f"{min(lat):.2f} | {max(lat):.2f} | {n} |"
        )


if __name__ == "__main__":
    main()
