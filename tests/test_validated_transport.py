from __future__ import annotations

import socket
import threading
from http.server import ThreadingHTTPServer
from unittest.mock import Mock

import pytest

from examples.local_demo import DemoHandler
from tools.http_headers_audit import AuditError, audit
from tools.validated_transport import ValidatedHTTPConnection, ValidatedHTTPSConnection


def address(ip: str, port: int = 80) -> tuple[object, ...]:
    return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))


def test_dns_rebinding_is_rejected_at_the_actual_connection(monkeypatch) -> None:
    answers = iter(
        [
            [address("93.184.216.34")],
            [address("127.0.0.1")],
        ]
    )
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: next(answers))
    socket_factory = Mock()
    monkeypatch.setattr("tools.validated_transport.socket.socket", socket_factory)

    with pytest.raises(AuditError, match="Non-public target address blocked"):
        audit("http://rebinding.example")

    socket_factory.assert_not_called()


def test_connection_attempts_only_the_validated_address_list(monkeypatch) -> None:
    monkeypatch.setattr(
        "tools.validated_transport.resolve_validated_addresses",
        lambda *args, **kwargs: [
            address("93.184.216.34"),
            address("104.16.85.20"),
        ],
    )
    first = Mock()
    first.connect.side_effect = OSError("refused")
    second = Mock()
    sockets = iter([first, second])
    monkeypatch.setattr("tools.validated_transport.socket.socket", lambda *args: next(sockets))
    connection = ValidatedHTTPConnection("example.com", timeout=1, allow_private=False)

    connection.connect()

    first.connect.assert_called_once_with(("93.184.216.34", 80))
    first.close.assert_called_once_with()
    second.connect.assert_called_once_with(("104.16.85.20", 80))
    assert connection.sock is second


def test_socket_creation_failure_falls_through_to_the_next_address(monkeypatch) -> None:
    monkeypatch.setattr(
        "tools.validated_transport.resolve_validated_addresses",
        lambda *args, **kwargs: [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 80, 0, 0)),
            address("93.184.216.34"),
        ],
    )
    fallback = Mock()
    socket_factory = Mock(side_effect=[OSError("address family not supported"), fallback])
    monkeypatch.setattr("tools.validated_transport.socket.socket", socket_factory)
    connection = ValidatedHTTPConnection("example.com", timeout=1, allow_private=False)

    connection.connect()

    assert socket_factory.call_count == 2
    fallback.connect.assert_called_once_with(("93.184.216.34", 80))
    assert connection.sock is fallback


def test_https_connection_retains_original_hostname_for_tls(monkeypatch) -> None:
    raw_socket = Mock()
    wrapped_socket = Mock()
    context = Mock()
    context.wrap_socket.return_value = wrapped_socket
    monkeypatch.setattr(
        "tools.validated_transport.ValidatedConnection._open_validated_socket",
        lambda self: raw_socket,
    )
    connection = ValidatedHTTPSConnection(
        "audit.example",
        timeout=1,
        allow_private=False,
        context=context,
    )

    connection.connect()

    context.wrap_socket.assert_called_once_with(raw_socket, server_hostname="audit.example")
    assert connection.sock is wrapped_socket


def test_environment_proxies_are_ignored(monkeypatch) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    try:
        result = audit(f"http://{host}:{port}/secure", allow_private=True)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert result.status_code == 200


def test_validated_connection_preserves_http_host_header(monkeypatch) -> None:
    seen_hosts: list[str] = []

    class HostHandler(DemoHandler):
        def do_GET(self) -> None:  # noqa: N802 - stdlib callback name
            seen_hosts.append(self.headers.get("Host", ""))
            super().do_GET()

    server = ThreadingHTTPServer(("127.0.0.1", 0), HostHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _host, port = server.server_address
    original_getaddrinfo = socket.getaddrinfo

    def resolve(host, port_value, *args, **kwargs):
        if host == "audit.test":
            return [address("127.0.0.1", port_value)]
        return original_getaddrinfo(host, port_value, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    try:
        result = audit(f"http://audit.test:{port}/secure", allow_private=True)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert result.status_code == 200
    assert seen_hosts == [f"audit.test:{port}"]
