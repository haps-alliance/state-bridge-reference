"""An HTTP server on the standard library, plain or TLS (SB-0122, SB-0123, SB-0130, SB-0551, SB-0573, SB-0901).

It reads at most the body cap plus one byte, builds an `HttpRequest` and calls the handler it is given; the core
refuses what is over its cap with 413 before parsing it. Anything that is not a route is a 404 or a 405, as
`application/problem+json`. A header and a body are all it knows: every decision is the core's.
"""

from __future__ import annotations

import json
import ssl
import threading
from collections.abc import Callable, Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from ..http import PROBLEM_JSON, HttpRequest, HttpResponse
from ..ois.errors import Refused, unsigned
from . import caller

_DRAIN_LIMIT = 4 * 1024 * 1024  # how much of an oversize body is read off the wire and dropped after its refusal
Handler = Callable[[HttpRequest], HttpResponse]
Routes = Mapping[str, tuple[str, int]]  # a path suffix -> its method and the cap on its body, in bytes


def _problem(status: int, title: str) -> HttpResponse:
    body = json.dumps({"type": "about:blank", "title": title, "status": status}, separators=(",", ":")).encode("utf-8")
    return HttpResponse(status, {}, PROBLEM_JSON, body)


class Server:
    """A node's HTTP server, in a thread of its own."""

    def __init__(
        self,
        host: str,
        port: int,
        routes: Routes,
        handler: Handler,
        tls_cert: Path | None = None,
        tls_key: Path | None = None,
        trusted_proxies: Sequence[caller.Network] = (),
    ) -> None:
        owner = self

        class _Handle(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: object) -> None:  # the node logs; the server keeps quiet
                return

            def _serve(self, method: str) -> None:
                path = self.path.split("?")[0]
                found = next((rule for suffix, rule in owner.routes.items() if path.endswith(suffix)), None)
                if found is None:
                    return self._send(_problem(404, "Not found"), close=False)
                allowed, cap = found
                if allowed != method:
                    return self._send(_problem(405, "Method not allowed"), close=False)
                body = b""
                if method == "POST":
                    try:
                        length = int(self.headers.get("Content-Length", ""))
                    except ValueError:
                        return self._send(unsigned(Refused(None, "malformed")), close=True)
                    body = self.rfile.read(min(max(length, 0), cap + 1))  # never more than the cap and one byte
                    if length > cap + 1:
                        self.close_connection = True  # the connection ends after the refusal
                        self._discard(length - (cap + 1))
                remote = caller.caller_address(
                    self.client_address[0], self.headers.get_all("X-Forwarded-For") or [], owner.trusted_proxies
                )
                request = HttpRequest(method, path, (self.headers.get("Content-Type") or "").split(";")[0], remote, body)
                self._send(owner.handler(request), close=False)

            def _discard(self, left: int) -> None:
                """What is over the cap is read off the wire in chunks and dropped, never held and never given to
                the handler, up to a bound, so that a sender that is still sending sees the refusal and not a reset."""
                left = min(left, _DRAIN_LIMIT)
                while left > 0:
                    chunk = self.rfile.read(min(left, 65536))
                    if not chunk:
                        break
                    left -= len(chunk)

            def _send(self, response: HttpResponse, close: bool) -> None:
                self.send_response(response.status)
                self.send_header("Content-Type", response.content_type)
                self.send_header("Content-Length", str(len(response.body)))
                for name, value in response.headers.items():
                    self.send_header(name, value)
                if close or self.close_connection:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                self.end_headers()
                self.wfile.write(response.body)

            def do_POST(self) -> None:  # noqa: N802
                self._serve("POST")

            def do_GET(self) -> None:  # noqa: N802
                self._serve("GET")

            def do_PUT(self) -> None:  # noqa: N802
                self._serve("PUT")

            do_DELETE = do_PATCH = do_PUT  # noqa: N815

        self.routes, self.handler = routes, handler
        self.trusted_proxies = tuple(trusted_proxies)
        self._server = ThreadingHTTPServer((host, port), _Handle)
        self._server.daemon_threads = True
        if tls_cert is not None and tls_key is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(str(tls_cert), str(tls_key))
            self._server.socket = context.wrap_socket(self._server.socket, server_side=True)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True, name="sbref-server")

    @property
    def port(self) -> int:
        """The port it listens on (the one the system gave, when asked for 0)."""
        return self._server.server_address[1]

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
