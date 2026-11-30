"""Security tests for the local forensic UI review server (v0.4.0)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from forensic_mcp.ui_server import create_ui_server


@pytest.fixture
def test_ui_server(tmp_path: Path):
    """Fixture providing a temporary UI server instance on a free loopback port."""
    web_dir = tmp_path / "web"
    web_dir.mkdir()
    (web_dir / "index.html").write_text("<!DOCTYPE html><html><body>Test</body></html>", encoding="utf-8")
    (web_dir / "secret.txt").write_text("confidential", encoding="utf-8")

    decisions_path = tmp_path / "decisions" / "decisions.jsonl"
    evidence_root = tmp_path / "evidence"
    evidence_root.mkdir()

    server = create_ui_server(
        host="127.0.0.1",
        port=0,  # OS assigned ephemeral port
        web_root=web_dir,
        decisions_path=decisions_path,
        evidence_root=evidence_root,
    )
    port = server.server_address[1]

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    yield {
        "server": server,
        "base_url": f"http://127.0.0.1:{port}",
        "port": port,
        "web_dir": web_dir,
        "decisions_path": decisions_path,
        "evidence_root": evidence_root,
    }

    server.shutdown()
    server.server_close()


def test_ui_server_refuses_binding_to_all_interfaces(tmp_path: Path):
    """The server must strictly forbid binding to 0.0.0.0."""
    with pytest.raises(ValueError) as exc_info:
        create_ui_server(host="0.0.0.0", port=8000, web_root=tmp_path)
    assert "SECURITY ENFORCEMENT" in str(exc_info.value)


def test_ui_server_rejects_wrong_content_type(test_ui_server):
    """POST to /api/decisions must return 415 when Content-Type is not application/json."""
    url = f"{test_ui_server['base_url']}/api/decisions"
    data = b'{"finding_id": "f1", "decision": "confirmado"}'

    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Host": f"127.0.0.1:{test_ui_server['port']}"},
        method="POST",
    )

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)
    assert exc_info.value.code == 415


def test_ui_server_rejects_untrusted_origin(test_ui_server):
    """POST with an external Origin header must return 403 Forbidden."""
    url = f"{test_ui_server['base_url']}/api/decisions"
    data = json.dumps({"finding_id": "f1", "decision": "confirmado"}).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Origin": "http://malicious-site.example.com",
            "Host": f"127.0.0.1:{test_ui_server['port']}",
        },
        method="POST",
    )

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)
    assert exc_info.value.code == 403


def test_ui_server_rejects_untrusted_host(test_ui_server):
    """Requests with non-loopback Host header must return 403 Forbidden."""
    url = f"{test_ui_server['base_url']}/api/decisions"
    req = urllib.request.Request(
        url,
        headers={"Host": "attacker.example.com"},
        method="GET",
    )

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)
    assert exc_info.value.code == 403


def test_ui_server_enforces_payload_size_limit(test_ui_server):
    """POST payloads exceeding 8192 bytes must return 413 Payload Too Large."""
    url = f"{test_ui_server['base_url']}/api/decisions"
    large_note = "A" * 8500
    data = json.dumps({"finding_id": "f1", "decision": "confirmado", "analyst_note": large_note}).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Host": f"127.0.0.1:{test_ui_server['port']}"},
        method="POST",
    )

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)
    assert exc_info.value.code == 413


def test_ui_server_pydantic_validation_failure(test_ui_server):
    """Invalid decision payload (e.g. invalid decision enum or extra field) must return 400 Bad Request."""
    url = f"{test_ui_server['base_url']}/api/decisions"
    bad_payload = {"finding_id": "f1", "decision": "invalid_choice"}
    data = json.dumps(bad_payload).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Host": f"127.0.0.1:{test_ui_server['port']}"},
        method="POST",
    )

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)
    assert exc_info.value.code == 400


def test_ui_server_refuses_decisions_log_inside_evidence_root(tmp_path: Path):
    """The server must reject decisions log residing inside the evidence root."""
    evidence_dir = tmp_path / "evidence_root"
    evidence_dir.mkdir()
    inside_log = evidence_dir / "decisions.jsonl"
    web_dir = tmp_path / "web"
    web_dir.mkdir()

    server = create_ui_server(
        host="127.0.0.1",
        port=0,
        web_root=web_dir,
        decisions_path=inside_log,
        evidence_root=evidence_dir,
    )
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    url = f"http://127.0.0.1:{port}/api/decisions"
    data = json.dumps({"finding_id": "f1", "decision": "confirmado"}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "Host": f"127.0.0.1:{port}"},
        method="POST",
    )

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)
    assert exc_info.value.code == 500

    server.shutdown()
    server.server_close()


def test_ui_server_path_traversal_guard(test_ui_server):
    """Attempts to traverse outside web_root must be blocked."""
    url = f"{test_ui_server['base_url']}/../../etc/passwd"
    req = urllib.request.Request(
        url,
        headers={"Host": f"127.0.0.1:{test_ui_server['port']}"},
        method="GET",
    )

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        urllib.request.urlopen(req)
    assert exc_info.value.code in (403, 404)

