"""Local review web server (v0.4.0) using standard library http.server and pydantic.

Serves the static forensic findings interface from web/ and provides an
in-process API for storing analyst decisions with a tamper-evident hash chain.
Binds strictly to loopback (127.0.0.1) and rejects untrusted origins.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
import sys
import threading
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Literal
from urllib.parse import unquote, urlparse

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from forensic_mcp.models import utc_now_iso

GENESIS_PREV_HASH = "0" * 64
MAX_PAYLOAD_BYTES = 8192
_CHAIN_LOCK = threading.RLock()


class DecisionInput(BaseModel):
    """Pydantic validator for analyst decision POST payloads."""

    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(..., min_length=1)
    decision: Literal["confirmado", "descartado"]
    analyst_note: str = Field(default="", max_length=500)


def get_decisions_log_path() -> Path:
    """Resolve target decisions.jsonl path from env or default."""
    raw = os.environ.get("FORENSIC_MCP_DECISIONS_LOG", "decisions/decisions.jsonl")
    return Path(raw).resolve()


def validate_decisions_log_location(log_path: Path, evidence_root: Path | None) -> None:
    """Ensure decisions log does not reside inside the evidence root."""
    if evidence_root is None:
        return
    resolved_root = evidence_root.resolve()
    resolved_log = log_path.resolve()
    try:
        resolved_log.relative_to(resolved_root)
        raise ValueError(
            f"SECURITY VIOLATION: decisions log '{resolved_log}' cannot reside "
            f"inside FORENSIC_MCP_EVIDENCE_ROOT '{resolved_root}'."
        )
    except ValueError as err:
        if "SECURITY VIOLATION" in str(err):
            raise
        # Not relative to evidence_root, which is valid


def compute_canonical_record_hash(record_without_hash: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 over canonical UTF-8 JSON representation."""
    canonical_bytes = json.dumps(
        record_without_hash,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical_bytes).hexdigest()


def read_decisions_chain(log_path: Path) -> list[dict[str, Any]]:
    """Read and parse all records in decisions.jsonl."""
    if not log_path.exists():
        return []
    records: list[dict[str, Any]] = []
    with log_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            stripped = line.strip()
            if stripped:
                records.append(json.loads(stripped))
    return records


def append_decision_record(
    log_path: Path,
    finding_id: str,
    decision: str,
    analyst_note: str,
    evidence_root: Path | None = None,
) -> dict[str, Any]:
    """Append a new decision record to the hash chain under thread lock."""
    validate_decisions_log_location(log_path, evidence_root)

    with _CHAIN_LOCK:
        records = read_decisions_chain(log_path)
        if not records:
            next_index = 1
            prev_sha256 = GENESIS_PREV_HASH
        else:
            last = records[-1]
            next_index = int(last["index"]) + 1
            prev_sha256 = str(last["record_sha256"])

        record_dict = {
            "index": next_index,
            "decision_id": str(uuid.uuid4()),
            "finding_id": finding_id.strip(),
            "decision": decision,
            "timestamp_utc": utc_now_iso(),
            "analyst_note": analyst_note.strip(),
            "prev_sha256": prev_sha256,
        }

        record_sha256 = compute_canonical_record_hash(record_dict)
        record_dict["record_sha256"] = record_sha256

        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record_dict, ensure_ascii=False) + "\n")
            fh.flush()

        return record_dict


class UIRequestHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving web/ static assets and /api/decisions endpoints."""

    server_version = "ForensicUI/0.4.0"

    def __init__(
        self,
        request: Any,
        client_address: Any,
        server: Any,
        web_root: Path | None = None,
        decisions_path: Path | None = None,
        evidence_root: Path | None = None,
    ) -> None:
        self.web_root = (web_root or Path("web")).resolve()
        self.decisions_path = (decisions_path or get_decisions_log_path()).resolve()
        env_root = os.environ.get("FORENSIC_MCP_EVIDENCE_ROOT")
        self.evidence_root = evidence_root or (Path(env_root).resolve() if env_root else None)
        super().__init__(request, client_address, server)

    def _send_json_response(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _validate_origin_and_host(self) -> bool:
        """Enforce strict loopback Host and Origin validation."""
        host = self.headers.get("Host", "")
        # Host must match 127.0.0.1:port or localhost:port (or without port if default)
        host_name = host.split(":")[0]
        if host_name not in ("127.0.0.1", "localhost"):
            self._send_json_response(
                HTTPStatus.FORBIDDEN,
                {"error": "FORBIDDEN", "message": "Untrusted Host header."},
            )
            return False

        origin = self.headers.get("Origin")
        if origin is not None:
            parsed = urlparse(origin)
            if parsed.hostname not in ("127.0.0.1", "localhost") or parsed.scheme not in ("http", "https"):
                self._send_json_response(
                    HTTPStatus.FORBIDDEN,
                    {"error": "FORBIDDEN", "message": "Untrusted Origin header."},
                )
                return False
        return True

    def do_GET(self) -> None:  # noqa: N802
        parsed_url = urlparse(self.path)
        path = parsed_url.path

        if path == "/api/decisions":
            if not self._validate_origin_and_host():
                return
            records = read_decisions_chain(self.decisions_path)
            self._send_json_response(HTTPStatus.OK, records)
            return

        # Serve static files from web_root
        rel_path = path.lstrip("/") or "index.html"
        decoded = unquote(rel_path)
        target = (self.web_root / decoded).resolve()

        # Path traversal guard
        try:
            target.relative_to(self.web_root)
        except ValueError:
            self._send_json_response(
                HTTPStatus.FORBIDDEN,
                {"error": "FORBIDDEN", "message": "Path traversal attempt detected."},
            )
            return

        if not target.is_file():
            self._send_json_response(
                HTTPStatus.NOT_FOUND,
                {"error": "NOT_FOUND", "message": f"Resource '{decoded}' not found."},
            )
            return

        content_type, _ = mimetypes.guess_type(str(target))
        if target.suffix == ".json":
            content_type = "application/json; charset=utf-8"
        elif target.suffix == ".html":
            content_type = "text/html; charset=utf-8"
        elif target.suffix == ".css":
            content_type = "text/css; charset=utf-8"
        elif target.suffix == ".js":
            content_type = "application/javascript; charset=utf-8"
        elif not content_type:
            content_type = "application/octet-stream"

        try:
            data = target.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)
        except OSError as err:
            self._send_json_response(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "READ_ERROR", "message": str(err)},
            )

    def do_POST(self) -> None:  # noqa: N802
        parsed_url = urlparse(self.path)
        if parsed_url.path != "/api/decisions":
            self._send_json_response(
                HTTPStatus.NOT_FOUND,
                {"error": "NOT_FOUND", "message": f"Endpoint '{parsed_url.path}' not found."},
            )
            return

        # Security check 1: Content-Type must be strictly application/json
        content_type = self.headers.get("Content-Type", "").strip()
        if content_type != "application/json":
            self._send_json_response(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                {"error": "UNSUPPORTED_MEDIA_TYPE", "message": "Content-Type must be application/json"},
            )
            return

        # Security check 2: Origin and Host validation
        if not self._validate_origin_and_host():
            return

        # Security check 3: Payload size limit (8 KB)
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = 0

        if content_length > MAX_PAYLOAD_BYTES:
            self._send_json_response(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": "PAYLOAD_TOO_LARGE", "message": f"Payload exceeds {MAX_PAYLOAD_BYTES} bytes limit."},
            )
            return

        raw_bytes = self.rfile.read(content_length)
        if len(raw_bytes) > MAX_PAYLOAD_BYTES:
            self._send_json_response(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": "PAYLOAD_TOO_LARGE", "message": f"Payload exceeds {MAX_PAYLOAD_BYTES} bytes limit."},
            )
            return

        try:
            parsed_json = json.loads(raw_bytes.decode("utf-8"))
        except Exception:
            self._send_json_response(
                HTTPStatus.BAD_REQUEST,
                {"error": "INVALID_JSON", "message": "Malformed JSON payload."},
            )
            return

        # Security check 4: Pydantic validation
        try:
            decision_data = DecisionInput.model_validate(parsed_json)
            if not decision_data.finding_id.strip():
                raise ValueError("finding_id cannot be blank.")
        except (ValidationError, ValueError) as exc:
            self._send_json_response(
                HTTPStatus.BAD_REQUEST,
                {"error": "VALIDATION_ERROR", "message": str(exc)},
            )
            return

        # Security check 5: Decisions log cannot reside inside evidence root
        try:
            new_record = append_decision_record(
                log_path=self.decisions_path,
                finding_id=decision_data.finding_id,
                decision=decision_data.decision,
                analyst_note=decision_data.analyst_note,
                evidence_root=self.evidence_root,
            )
        except ValueError as err:
            self._send_json_response(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "STORAGE_VIOLATION", "message": str(err)},
            )
            return
        except OSError as err:
            self._send_json_response(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": "IO_ERROR", "message": f"Failed to persist decision: {err}"},
            )
            return

        self._send_json_response(HTTPStatus.CREATED, new_record)


def create_ui_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    web_root: Path | None = None,
    decisions_path: Path | None = None,
    evidence_root: Path | None = None,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer instance bound strictly to loopback."""
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError(
            f"SECURITY ENFORCEMENT: Server must bind strictly to 127.0.0.1 (received '{host}'). "
            "Binding to 0.0.0.0 or external interfaces is explicitly forbidden."
        )

    def handler_factory(*args: Any, **kwargs: Any) -> UIRequestHandler:
        return UIRequestHandler(
            *args,
            web_root=web_root,
            decisions_path=decisions_path,
            evidence_root=evidence_root,
            **kwargs,
        )

    server = ThreadingHTTPServer((host, port), handler_factory)
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="Forensic local review UI server (v0.4.0)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (strictly 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Listen port (default: 8000)")
    parser.add_argument("--web", default="web", help="Path to static web directory (default: web)")
    args = parser.parse_args()

    if args.host != "127.0.0.1":
        print(
            f"ERROR: Forbidden host '{args.host}'. The UI server only binds to 127.0.0.1.",
            file=sys.stderr,
        )
        sys.exit(1)

    web_path = Path(args.web).resolve()
    decisions_path = get_decisions_log_path()
    env_root = os.environ.get("FORENSIC_MCP_EVIDENCE_ROOT")
    evidence_root = Path(env_root).resolve() if env_root else None

    # Pre-flight check
    try:
        validate_decisions_log_location(decisions_path, evidence_root)
    except ValueError as err:
        print(f"FATAL: {err}", file=sys.stderr)
        sys.exit(1)

    server = create_ui_server(
        host=args.host,
        port=args.port,
        web_root=web_path,
        decisions_path=decisions_path,
        evidence_root=evidence_root,
    )

    print(f"[*] Forensic Review UI Server active at http://127.0.0.1:{args.port}/")
    print(f"[*] Serving static assets from: {web_path}")
    print(f"[*] Decisions log: {decisions_path}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Shutting down UI server gracefully.")
        server.server_close()


if __name__ == "__main__":
    main()

