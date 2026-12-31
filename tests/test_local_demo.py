from __future__ import annotations

import threading
from http.server import ThreadingHTTPServer

import pytest

from examples.local_demo import DemoHandler, main
from tools.http_headers_audit import audit


@pytest.fixture(scope="module")
def demo_url() -> str:
    server = ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_secure_demo_passes_baseline_and_insecure_demo_has_findings(demo_url: str) -> None:
    secure = audit(f"{demo_url}/secure", allow_private=True)
    insecure = audit(f"{demo_url}/insecure", allow_private=True)

    assert secure.status_code == 200
    assert not [item for item in secure.findings if item.severity != "info"]
    assert [item.evidence for item in secure.findings if item.rule == "technology_disclosure"] == [
        "Server: 0xNullLocalDemo/1.0"
    ]
    assert any(item.rule == "content_security_policy" for item in insecure.findings)


def test_cookie_demo_exposes_synthetic_cookie_findings(demo_url: str) -> None:
    result = audit(f"{demo_url}/cookie", allow_private=True)
    rules = {item.rule for item in result.findings}

    assert "cookie_httponly" in rules
    assert "cookie_samesite" in rules


def test_demo_rejects_non_loopback_binding(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--host", "0.0.0.0"]) == 2
    assert "IPv4 loopback" in capsys.readouterr().out
