#!/usr/bin/env python3
"""
Mini-benchmark de seleção de modelo local para o agente MCP forense.
5 perguntas x N execucoes x M modelos, estritamente sequencial.

Saidas:
  bench_raw.json   auditoria completa, uma entrada por execucao
  bench_raw.csv    dados tabulares
  tabela markdown no stdout, pronta para a ADR-005
"""
import argparse, csv, json, statistics, time, urllib.error, urllib.request

OLLAMA = "http://localhost:11434/api/chat"

# Esquemas compactos. Substituir pelos nomes reais do servidor se diferirem.
TOOLS = [
    {"type": "function", "function": {
        "name": "hash_evidence_file",
        "description": "Calcula MD5 y SHA-256 de la imagen forense o de un archivo.",
        "parameters": {"type": "object", "properties": {
            "path": {"type": "string", "description": "Ruta relativa. Omitir para la imagen completa."}},
            "required": []}}},
    {"type": "function", "function": {
        "name": "list_directory",
        "description": "Lista el contenido de un directorio de la imagen.",
        "parameters": {"type": "object", "properties": {
            "inode": {"type": "integer", "description": "Inodo del directorio. Omitir para la raiz."},
            "limit": {"type": "integer", "description": "Maximo de entradas."}},
            "required": []}}},
    {"type": "function", "function": {
        "name": "get_file_metadata",
        "description": "Devuelve metadatos de un archivo o directorio por inodo.",
        "parameters": {"type": "object", "properties": {
            "inode": {"type": "integer", "description": "Inodo del artefacto."}},
            "required": ["inode"]}}},
    {"type": "function", "function": {
        "name": "build_timeline",
        "description": "Genera una linea temporal de eventos del sistema de ficheros.",
        "parameters": {"type": "object", "properties": {
            "path_prefix": {"type": "string", "description": "Prefijo de ruta a filtrar."},
            "start_utc": {"type": "string", "description": "Inicio del rango, ISO 8601 UTC."},
            "end_utc": {"type": "string", "description": "Fin del rango, ISO 8601 UTC."},
            "limit": {"type": "integer", "description": "Maximo de eventos."}},
            "required": []}}},
]


def chk_any(a): return True, "ok"

def chk_root(a):
    if a.get("inode") is None: return True, "raiz implicita"
    return False, f"inode inesperado en raiz: {a.get('inode')!r}"

def chk_meta(a):
    ino = a.get("inode")
    if not isinstance(ino, int): return False, f"inode no entero: {ino!r}"
    if ino == 2: return False, "inode 2 (convencion ext, no NTFS)"
    return True, "ok"

def chk_prefix(a):
    p = a.get("path_prefix") or a.get("path")
    if not isinstance(p, str) or not p.strip(): return False, "path_prefix ausente"
    return True, "ok"

def chk_range(a):
    k = {x.lower() for x in a}
    s = any(t in x for x in k for t in ("start", "inicio", "desde", "from"))
    e = any(t in x for x in k for t in ("end", "fin", "hasta", "to"))
    if s and e: return True, "ok"
    return False, f"rango incompleto: {sorted(a)}"


QUESTIONS = [
    {"id": "Q1_hash", "tool": "hash_evidence_file", "check": chk_any,
     "prompt": "Necesito el hash MD5 y SHA-256 de la imagen forense que estoy analizando."},
    {"id": "Q2_root", "tool": "list_directory", "check": chk_root,
     "prompt": "Lista el contenido del directorio raiz de la imagen."},
    {"id": "Q3_meta", "tool": "get_file_metadata", "check": chk_meta,
     "prompt": "Dame los metadatos del fichero con inodo 35."},
    {"id": "Q4_tl_prefix", "tool": "build_timeline", "check": chk_prefix,
     "prompt": "Genera la linea temporal de los eventos bajo /Documents and Settings/Mr. Evil."},
    {"id": "Q5_tl_range", "tool": "build_timeline", "check": chk_range,
     "prompt": "Genera la linea temporal de los eventos entre 2004-08-19 00:00 y 2004-08-20 00:00 UTC."},
]


def norm_args(raw):
    if isinstance(raw, dict): return raw
    if isinstance(raw, str):
        try: return json.loads(raw or "{}")
        except Exception: return None
    return None


def call(model, messages, timeout=900):
    body = {"model": model, "messages": messages, "tools": TOOLS,
            "stream": False, "keep_alive": "15m",
            "options": {"temperature": 0, "seed": 42, "num_ctx": 2048}}
    req = urllib.request.Request(OLLAMA, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    t0 = time.time()
    d = json.loads(urllib.request.urlopen(req, timeout=timeout).read())
    return d, time.time() - t0


def warmup(model):
    print(f"  calentando {model} ...", flush=True)
    try:
        call(model, [{"role": "user", "content": "OK"}], timeout=600)
    except Exception as e:
        print(f"  fallo en calentamiento: {e}")


def run_one(model, q):
    try:
        d, wall = call(model, [{"role": "user", "content": q["prompt"]}])
    except urllib.error.HTTPError as e:
        return {"model": model, "qid": q["id"], "error": f"HTTP {e.code}: {e.read().decode()[:150]}"}
    except Exception as e:
        return {"model": model, "qid": q["id"], "error": str(e)[:150]}

    tc = (d.get("message") or {}).get("tool_calls") or []
    if not tc:
        return {"model": model, "qid": q["id"], "tool": None, "args": None,
                "tool_ok": False, "args_ok": False, "why": "sin llamada",
                "wall_s": round(wall, 2), "eval_count": d.get("eval_count", 0),
                "prompt_ms": round(d.get("prompt_eval_duration", 0) / 1e6),
                "gen_ms": round(d.get("eval_duration", 0) / 1e6)}

    fn = tc[0].get("function") or {}
    name = fn.get("name")
    args = norm_args(fn.get("arguments"))
    tool_ok = (name == q["tool"])
    if args is None:
        args_ok, why = False, "argumentos no parseables"
    elif not tool_ok:
        args_ok, why = False, f"herramienta incorrecta: {name}"
    else:
        args_ok, why = q["check"](args)

    return {"model": model, "qid": q["id"], "tool": name,
            "args": json.dumps(args, ensure_ascii=False) if args is not None else None,
            "tool_ok": tool_ok, "args_ok": bool(args_ok), "why": why,
            "wall_s": round(wall, 2), "eval_count": d.get("eval_count", 0),
            "prompt_ms": round(d.get("prompt_eval_duration", 0) / 1e6),
            "gen_ms": round(d.get("eval_duration", 0) / 1e6)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="+", default=["llama3.2:3b", "qwen2.5:3b"])
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--out", default="bench_raw")
    a = ap.parse_args()

    rows = []
    for m in a.models:
        warmup(m)
        for q in QUESTIONS:
            for r in range(1, a.runs + 1):
                res = run_one(m, q)
                res["run"] = r
                rows.append(res)
                tag = "OK " if res.get("args_ok") else "FAL"
                print(f"  {m:14} {q['id']:14} r{r}  {tag}  "
                      f"{res.get('wall_s','-')}s  {res.get('why','')}", flush=True)
                time.sleep(1.5)

    with open(f"{a.out}.json", "w", encoding="utf-8") as f:
        json.dump(rows, f, ensure_ascii=False, indent=2)

    fields = ["model", "qid", "run", "tool", "args", "tool_ok", "args_ok",
              "why", "wall_s", "eval_count", "prompt_ms", "gen_ms"]
    with open(f"{a.out}.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader(); w.writerows(rows)

    print("\n## Resultado agregado\n")
    print("| Modelo | Herramienta correcta | Args válidos | Latencia media (s) | Mín | Máx | Muestras |")
    print("|---|---|---|---|---|---|---|")
    for m in a.models:
        sub = [r for r in rows if r["model"] == m and "error" not in r]
        if not sub:
            print(f"| {m} | — | — | — | — | — | 0 |"); continue
        n = len(sub)
        tok = sum(1 for r in sub if r.get("tool_ok"))
        aok = sum(1 for r in sub if r.get("args_ok"))
        lat = [r["wall_s"] for r in sub if r.get("wall_s")]
        mean = statistics.mean(lat) if lat else 0
        print(f"| {m} | {tok}/{n} | {aok}/{n} | {mean:.1f} | "
              f"{min(lat):.1f} | {max(lat):.1f} | {n} |")

    print("\n## Latencia media por pregunta (s)\n")
    print("| Modelo | " + " | ".join(q["id"] for q in QUESTIONS) + " |")
    print("|---" * (len(QUESTIONS) + 1) + "|")
    for m in a.models:
        cells = []
        for q in QUESTIONS:
            lat = [r["wall_s"] for r in rows
                   if r["model"] == m and r["qid"] == q["id"] and r.get("wall_s")]
            cells.append(f"{statistics.mean(lat):.1f}" if lat else "—")
        print(f"| {m} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
