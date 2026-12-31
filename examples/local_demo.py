#!/usr/bin/env python3
"""Run a loopback-only HTTP lab with intentionally different security headers."""

from __future__ import annotations

import argparse
import ipaddress
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SECURE_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'self'; frame-ancestors 'none'; object-src 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


class DemoHandler(BaseHTTPRequestHandler):
    """Serve static synthetic content without reading files or executing input."""

    server_version = "0xNullLocalDemo/1.0"
    sys_version = ""

    def version_string(self) -> str:
        return self.server_version

    def do_GET(self) -> None:  # noqa: N802 - stdlib callback name
        if self.path == "/secure":
            status = 200
            heading = "Hardened local demo"
        elif self.path == "/cookie":
            status = 200
            heading = "Cookie review demo"
        elif self.path == "/insecure":
            status = 200
            heading = "Intentionally incomplete header baseline"
        else:
            status = 404
            heading = "Synthetic demo route not found"

        body = (
            "<!doctype html><html lang='en'><meta charset='utf-8'>"
            f"<title>{heading}</title><h1>{heading}</h1>"
            "<p>Loopback-only synthetic content for authorized tool testing.</p></html>"
        ).encode()
        self.send_response(status)
        if self.path == "/secure":
            for name, value in SECURE_HEADERS.items():
                self.send_header(name, value)
        if self.path == "/cookie":
            self.send_header("Set-Cookie", "session=synthetic-demo; Path=/")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        print(f"{self.address_string()} - {format % args}", file=sys.stderr)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="IPv4 loopback address")
    parser.add_argument(
        "--port", type=int, default=8000, help="Listening port; 0 selects a free port"
    )
    parser.add_argument(
        "--ready-file",
        type=Path,
        help="Write the bound base URL after the server starts listening",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        host = ipaddress.ip_address(args.host)
    except ValueError:
        print("Demo host must be an IPv4 loopback address")
        return 2
    if host.version != 4 or not host.is_loopback:
        print("Demo host must be an IPv4 loopback address")
        return 2
    if not 0 <= args.port <= 65535:
        print("Demo port must be between 0 and 65535")
        return 2

    server = ThreadingHTTPServer((args.host, args.port), DemoHandler)
    server.daemon_threads = True
    bound_host, bound_port = server.server_address
    url = f"http://{bound_host}:{bound_port}"
    if args.ready_file:
        if not args.ready_file.parent.is_dir():
            print(f"Ready-file directory does not exist: {args.ready_file.parent}")
            server.server_close()
            return 2
        args.ready_file.write_text(f"{url}\n", encoding="utf-8")
    print(f"Serving local demo at {url}; routes: /insecure /secure /cookie")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
