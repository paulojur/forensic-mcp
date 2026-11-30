"""Tests verifying that web/ assets are 100% offline with zero external network references."""

from __future__ import annotations

import re
from pathlib import Path

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

# Regular expressions to strip comments before searching for external URLs
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
JS_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
JS_LINE_COMMENT_RE = re.compile(r"//.*$", re.MULTILINE)

FORBIDDEN_EXTERNAL_PATTERNS = [
    re.compile(r"https?://", re.IGNORECASE),
    re.compile(r"//cdn", re.IGNORECASE),
]


def _strip_comments(content: str, suffix: str) -> str:
    """Remove comments according to file format."""
    if suffix == ".html":
        return HTML_COMMENT_RE.sub("", content)
    if suffix == ".css":
        return CSS_COMMENT_RE.sub("", content)
    if suffix == ".js":
        no_block = JS_BLOCK_COMMENT_RE.sub("", content)
        return JS_LINE_COMMENT_RE.sub("", no_block)
    return content


def test_web_assets_are_strictly_offline():
    """All assets under web/ must be completely self-contained with no external domains/CDNs."""
    assert WEB_DIR.exists(), f"Web directory does not exist: {WEB_DIR}"

    web_files = [
        f
        for f in WEB_DIR.rglob("*")
        if f.is_file() and f.suffix in (".html", ".css", ".js", ".json")
    ]
    assert len(web_files) > 0, "No web assets found to verify."

    violations: list[str] = []

    for file_path in web_files:
        raw_text = file_path.read_text(encoding="utf-8")
        clean_text = _strip_comments(raw_text, file_path.suffix)

        for pat in FORBIDDEN_EXTERNAL_PATTERNS:
            matches = pat.findall(clean_text)
            if matches:
                violations.append(
                    f"File '{file_path.relative_to(WEB_DIR)}' contains forbidden external references: {matches}"
                )

    assert not violations, "\n".join(violations)



def test_web_assets_use_no_browser_persistent_storage():
    """web/ must not use localStorage, sessionStorage or indexedDB (no persisted browser state)."""
    forbidden = ("localStorage", "sessionStorage", "indexedDB")
    violations: list[str] = []

    for file_path in WEB_DIR.rglob("*"):
        if not file_path.is_file() or file_path.suffix not in (".html", ".css", ".js"):
            continue
        clean_text = _strip_comments(file_path.read_text(encoding="utf-8"), file_path.suffix)
        for token in forbidden:
            if token in clean_text:
                violations.append(f"{file_path.relative_to(WEB_DIR)} uses {token}")

    assert not violations, "\n".join(violations)
