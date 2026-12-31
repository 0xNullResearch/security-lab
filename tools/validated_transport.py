"""Direct HTTP(S) connections pinned to addresses validated at connect time."""

from __future__ import annotations

import ipaddress
import socket
import ssl
from http.client import HTTPConnection, HTTPSConnection
from typing import Any
from urllib.request import HTTPHandler, HTTPSHandler

Address = tuple[Any, ...]


class TransportError(OSError):
    """A validated transport error safe to show without a traceback."""


def resolve_validated_addresses(
    host: str,
    port: int | None,
    *,
    allow_private: bool,
) -> list[Address]:
    """Resolve and validate every address that may be used for a connection."""
    try:
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TransportError(f"Cannot resolve target hostname: {host}") from exc
    if not addresses:
        raise TransportError(f"Cannot resolve target hostname: {host}")
    if len(addresses) > 32:
        raise TransportError(f"Target hostname returned too many addresses: {host}")
    if not allow_private:
        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])
            if not ip.is_global:
                raise TransportError(
                    f"Non-public target address blocked: {ip}. "
                    "Use --allow-private only for your own lab"
                )
    return addresses


class ValidatedConnection:
    """Mixin that opens a socket only to a prevalidated resolved address."""

    host: str
    port: int
    timeout: float
    source_address: tuple[str, int] | None
    sock: socket.socket | None
    allow_private: bool

    def _open_validated_socket(self) -> socket.socket:
        addresses = resolve_validated_addresses(
            self.host,
            self.port,
            allow_private=self.allow_private,
        )
        last_error: OSError | None = None
        for family, socket_type, protocol, _canonical_name, address in addresses:
            candidate: socket.socket | None = None
            try:
                candidate = socket.socket(family, socket_type, protocol)
                candidate.settimeout(self.timeout)
                if self.source_address is not None:
                    candidate.bind(self.source_address)
                candidate.connect(address)
                return candidate
            except OSError as exc:
                last_error = exc
                if candidate is not None:
                    candidate.close()
        raise TransportError(f"Validated connection failed: {last_error or 'no usable address'}")


class ValidatedHTTPConnection(ValidatedConnection, HTTPConnection):
    def __init__(
        self,
        host: str,
        *,
        timeout: float,
        allow_private: bool,
    ) -> None:
        super().__init__(host, timeout=timeout)
        self.allow_private = allow_private

    def connect(self) -> None:
        self.sock = self._open_validated_socket()


class ValidatedHTTPSConnection(ValidatedConnection, HTTPSConnection):
    def __init__(
        self,
        host: str,
        *,
        timeout: float,
        allow_private: bool,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(
            host,
            timeout=timeout,
            context=context,
        )
        self.allow_private = allow_private

    def connect(self) -> None:
        raw_socket = self._open_validated_socket()
        try:
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
        except Exception:
            raw_socket.close()
            self.sock = None
            raise


class ValidatedHTTPHandler(HTTPHandler):
    def __init__(self, *, allow_private: bool) -> None:
        super().__init__()
        self.allow_private = allow_private

    def http_open(self, request: object) -> object:
        def connection_factory(host: str, *, timeout: float) -> ValidatedHTTPConnection:
            return ValidatedHTTPConnection(
                host,
                timeout=timeout,
                allow_private=self.allow_private,
            )

        return self.do_open(connection_factory, request)


class ValidatedHTTPSHandler(HTTPSHandler):
    def __init__(self, *, allow_private: bool, context: ssl.SSLContext | None = None) -> None:
        super().__init__(context=context)
        self.allow_private = allow_private

    def https_open(self, request: object) -> object:
        def connection_factory(host: str, *, timeout: float) -> ValidatedHTTPSConnection:
            return ValidatedHTTPSConnection(
                host,
                timeout=timeout,
                allow_private=self.allow_private,
                context=self._context,
            )

        return self.do_open(connection_factory, request)
