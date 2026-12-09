"""Rendering-safety tests for web/app.js.

Evidence (file names, paths, inodo_ruta) is untrusted input: the panel must
treat it as data, never as markup. No JavaScript engine is available in the
test environment, so these tests check the contract statically:

1. escapeHtml neutralizes the markup-significant characters (its replace
   chain is extracted from app.js and applied here).
2. Every ${...} interpolation inside a template literal that builds markup is
   either escapeHtml(...) or matches a closed allowlist of non-evidence shapes.
   Any new interpolation shape fails the test and forces a conscious review.
3. No other HTML-injection sinks are used.
"""

from __future__ import annotations

import re
from pathlib import Path

APP_JS = Path(__file__).resolve().parent.parent / "web" / "app.js"

XSS_PAYLOAD = '<img src=x onerror=alert(1)>'


def _read_js() -> str:
    return APP_JS.read_text(encoding="utf-8")


def _extract_escape_chain(js: str) -> list[tuple[str, str]]:
    match = re.search(r"function escapeHtml\(.*?\)\s*\{(.*?)\n  \}", js, re.DOTALL)
    assert match, "escapeHtml function not found in app.js"
    pairs = re.findall(r'\.replace\(/(.+?)/g,\s*"(.*?)"\)', match.group(1))
    assert pairs, "escapeHtml has no replace chain"
    return [(pat.replace("\\/", "/"), rep) for pat, rep in pairs]


def _py_escape(value: str, chain: list[tuple[str, str]]) -> str:
    out = value
    for pat, rep in chain:
        out = re.sub(pat, rep, out)
    return out


def test_escape_html_renders_payload_as_text() -> None:
    chain = _extract_escape_chain(_read_js())
    escaped = _py_escape(XSS_PAYLOAD, chain)

    assert "<" not in escaped and ">" not in escaped
    assert escaped == "&lt;img src=x onerror=alert(1)&gt;"

    attr_escaped = _py_escape('" onmouseover="alert(1)', chain)
    assert '"' not in attr_escaped

    # '&' must be escaped first, otherwise entities would be double-decoded
    assert _py_escape("&lt;", chain) == "&amp;lt;"


# --- Minimal JS template-literal parser -------------------------------------


def _skip_string(src: str, i: int) -> int:
    quote = src[i]
    i += 1
    while i < len(src):
        if src[i] == "\\":
            i += 2
            continue
        if src[i] == quote:
            return i + 1
        i += 1
    raise AssertionError("unterminated string")


def _parse_template(src: str, i: int, found: list[tuple[str, list[str]]]) -> int:
    """Parse template literal starting at backtick src[i]; append (literal, exprs) to found."""
    assert src[i] == "`"
    i += 1
    literal: list[str] = []
    exprs: list[str] = []
    while i < len(src):
        ch = src[i]
        if ch == "\\":
            literal.append(src[i : i + 2])
            i += 2
        elif ch == "`":
            found.append(("".join(literal), exprs))
            return i + 1
        elif src.startswith("${", i):
            i += 2
            depth = 1
            start = i
            normalized: list[str] = []
            while depth:
                c = src[i]
                if c in "'\"":
                    j = _skip_string(src, i)
                    normalized.append('""')
                    i = j
                elif c == "`":
                    i = _parse_template(src, i, found)
                    normalized.append("``")
                elif c == "{":
                    depth += 1
                    normalized.append(c)
                    i += 1
                elif c == "}":
                    depth -= 1
                    if depth:
                        normalized.append(c)
                    i += 1
                else:
                    normalized.append(c)
                    i += 1
            exprs.append(_normalize_expr("".join(normalized), src[start : i - 1]))
        else:
            literal.append(ch)
            i += 1
    raise AssertionError("unterminated template literal")


def _strip_escape_calls(expr: str) -> str:
    """Replace balanced escapeHtml(...) calls with the token E."""
    while True:
        idx = expr.find("escapeHtml(")
        if idx == -1:
            return expr
        j = idx + len("escapeHtml(")
        depth = 1
        while depth:
            if expr[j] == "(":
                depth += 1
            elif expr[j] == ")":
                depth -= 1
            j += 1
        expr = expr[:idx] + "E" + expr[j:]


def _normalize_expr(normalized: str, raw: str) -> str:
    return re.sub(r"\s+", " ", _strip_escape_calls(normalized)).strip()


# Closed allowlist of interpolation shapes that never carry evidence text.
_SAFE_SHAPES = [
    r"E",
    r"bodyHtml|provHtml|rows|decisionBadge|alertBadge",
    r'fieldVal\(""\)',
    r"(entries|events)\.length",
    r'[\w.]+ \? "" : ""',
    r'[\w.]+ === true \? "" : \([\w.]+ === false \? "" : ""\)',
    r'[\w.]+ (!==|\?) ?(undefined \? )?Number\([\w.]+\)\.toLocaleString\(\)( \+ "")? : ""',
    r'[\w.]+ \? Number\([\w.]+\)\.toLocaleString\(\)( \+ "")? : ""',
    r'[\w.]+ !== undefined \? Number\([\w.]+\)\.toLocaleString\(\) \+ "" : ""',
    r'decision \? E : ""',
    r'decision \? `` : ""',
    r'isHashMissing \? "" : ``',
    r'!isHashMissing \? `` : ""',
]
_SAFE_RE = [re.compile(rf"^(?:{p})$") for p in _SAFE_SHAPES]


def test_all_markup_interpolations_are_escaped_or_allowlisted() -> None:
    js = _read_js()
    found: list[tuple[str, list[str]]] = []
    i = 0
    while i < len(js):
        ch = js[i]
        if js.startswith("//", i):
            i = js.find("\n", i)
            if i == -1:
                break
        elif js.startswith("/*", i):
            i = js.find("*/", i) + 2
        elif ch == "/" and js[:i].rstrip()[-1:] in "(,=:[!&|?{};":
            # regex literal (may contain quotes): skip to the closing unescaped slash
            i += 1
            while js[i] != "/":
                i += 2 if js[i] == "\\" else 1
            i += 1
        elif ch in "'\"":
            i = _skip_string(js, i)
        elif ch == "`":
            i = _parse_template(js, i, found)
        else:
            i += 1

    markup = [(lit, exprs) for lit, exprs in found if "<" in lit or any("``" in e for e in exprs)]
    assert markup, "no markup template literals found; parser may be broken"

    violations: list[str] = []
    for _lit, exprs in markup:
        for expr in exprs:
            if not any(r.match(expr) for r in _SAFE_RE):
                violations.append(expr)

    assert not violations, "Unescaped interpolation in markup template literal:\n" + "\n".join(violations)


def test_no_other_html_injection_sinks() -> None:
    js = _read_js()
    for sink in ("outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in js, f"forbidden sink in app.js: {sink}"


def test_app_js_supports_nested_listing_and_macb_metadata() -> None:
    js = _read_js()
    list_fn = re.search(r"function renderListDirectoryBody\(body\)\s*\{(.*?)\n  \}", js, re.DOTALL)
    assert list_fn, "renderListDirectoryBody not found in app.js"
    list_src = list_fn.group(1)
    assert "body.listing" in list_src
    assert "is_deleted" in list_src
    assert "file_type" in list_src

    meta_fn = re.search(r"function renderMetadataBody\(body\)\s*\{(.*?)\n  \}", js, re.DOTALL)
    assert meta_fn, "renderMetadataBody not found in app.js"
    meta_src = meta_fn.group(1)
    assert "standard_information_times" in meta_src
    assert "file_modified_utc" in meta_src
    assert "is_directory" in meta_src

