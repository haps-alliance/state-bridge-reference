"""What goes on the wire: one Protocol, and the implementation on the standard library.

SB-0546, SB-5502, SB-0520: an address that resolves to a loopback, link-local, private or other special address is
refused before any connection is made, on the addresses the name resolves to. SB-0547: a receiver whose only trust
anchors are test anchors may allow them, and other ports and plain HTTP, with the `test_addresses` flag.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit

from ..http import HttpResponse

_MAX_BODY = 16 * 1024 * 1024
_RESPONSE_HEADERS = ("Retry-After",)

Resolver = Callable[[str, int], list[str]]  # host and port -> the addresses it resolves to


@dataclass(frozen=True)
class Failure:
    """A request that got no response. `fast` is a refused connection, a DNS failure, a TLS failure or an address
    the rule refuses (SB-0806); a timeout or a broken connection is not fast."""

    fast: bool
    detail: str


class Transport(Protocol):
    """How a participant reaches another: a POST of a signed message, and a GET of a list, a CRL or a map."""

    def post(self, url: str, body: bytes, content_type: str, timeout_s: float) -> HttpResponse | Failure:
        """POST a body; the response, whatever its status, or a Failure."""
        ...

    def get(self, url: str, timeout_s: float) -> bytes | Failure:
        """GET a file; its body on a 200, else a Failure."""
        ...


def _resolve(host: str, port: int) -> list[str]:
    return sorted({item[4][0] for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})


def refused_address(address: str) -> bool:
    """SB-0546: a loopback, link-local, private, unspecified, multicast or otherwise reserved address."""
    parsed = ipaddress.ip_address(address.split("%")[0])
    mapped = getattr(parsed, "ipv4_mapped", None)
    if mapped is not None:
        parsed = mapped
    return (
        parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_private
        or parsed.is_unspecified
        or parsed.is_multicast
        or parsed.is_reserved
    )


class UrllibTransport:
    """The transport on the standard library (`http.client`, `ssl`, `socket`): no redirect is followed."""

    def __init__(
        self,
        ca_file: str | None = None,
        test_addresses: bool = False,
        routes: dict[str, str] | None = None,
        resolver: Resolver = _resolve,
    ) -> None:
        self._test = test_addresses
        self._routes = routes if routes is not None and test_addresses else {}  # a host -> "host:port", plain HTTP; "*" any
        self._resolver = resolver
        self._context = ssl.create_default_context(cafile=ca_file)

    def _target(self, url: str) -> tuple[str, str, int, str, bool]:
        """The scheme, the host the Host header names, the port, the path and whether it goes by a route."""
        parts = urlsplit(url)
        host = parts.hostname or ""
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        route = self._routes.get(host) or self._routes.get("*")
        if route:
            where, _, port = route.partition(":")
            return "http", where, int(port), path, True
        scheme = parts.scheme.lower()
        port = parts.port or (443 if scheme == "https" else 80)
        return scheme, host, port, path, False

    def _address(self, scheme: str, host: str, port: int) -> str | Failure:
        """The address to connect to: the first one the name resolves to, when none breaks the rule."""
        if scheme not in ("https", "http"):
            return Failure(True, f"scheme {scheme} is not http or https")
        try:
            addresses = self._resolver(host, port)
        except OSError as exc:
            return Failure(True, f"name does not resolve: {exc}")
        if not addresses:
            return Failure(True, "name does not resolve")
        if not self._test and any(refused_address(address) for address in addresses):
            return Failure(True, "resolves to an address that SB-0546 forbids")
        return addresses[0]

    def _send(
        self, method: str, url: str, body: bytes | None, headers: dict[str, str], timeout_s: float, post: bool
    ) -> HttpResponse | Failure:
        scheme, host, port, path, _routed = self._target(url)
        if scheme == "http" and post and not self._test:  # a CRL is fetched over http (RFC 5280): only a GET may
            return Failure(True, "a signed message goes over https only (SB-0120)")
        address = self._address(scheme, host, port)
        if isinstance(address, Failure):
            return address
        try:
            if scheme == "https":
                connection: http.client.HTTPConnection = _Pinned(address, host, port, self._context, timeout_s)
            else:
                connection = http.client.HTTPConnection(address, port, timeout=timeout_s)
            try:
                connection.request(method, path, body, {"Host": host if port in (80, 443) else f"{host}:{port}", **headers})
                response = connection.getresponse()
                data = response.read(_MAX_BODY + 1)
                kept = {name: response.getheader(name) for name in _RESPONSE_HEADERS if response.getheader(name)}
                return HttpResponse(response.status, kept, (response.getheader("Content-Type") or "").split(";")[0].strip(), data)
            finally:
                connection.close()
        except ssl.SSLError as exc:
            return Failure(True, f"TLS failure: {exc}")
        except ConnectionRefusedError as exc:
            return Failure(True, f"connection refused: {exc}")
        except (TimeoutError, socket.timeout) as exc:
            return Failure(False, f"timeout: {exc}")
        except (OSError, http.client.HTTPException) as exc:
            return Failure(False, f"{type(exc).__name__}: {exc}")

    def post(self, url: str, body: bytes, content_type: str, timeout_s: float) -> HttpResponse | Failure:
        return self._send("POST", url, body, {"Content-Type": content_type}, timeout_s, True)

    def get(self, url: str, timeout_s: float) -> bytes | Failure:
        # READING R1-16: SB-0510 asks for a conditional GET so that an unchanged file costs nothing; this GET is
        # unconditional (the signature of `get` has no validator), which costs bandwidth and changes no behaviour.
        found = self._send("GET", url, None, {}, timeout_s, False)
        if isinstance(found, Failure):
            return found
        if found.status != 200 or len(found.body) > _MAX_BODY:
            return Failure(False, f"HTTP {found.status}")
        return found.body


class _Pinned(http.client.HTTPSConnection):
    """An HTTPS connection to an address already checked, with the certificate verified for the host name."""

    def __init__(self, address: str, host: str, port: int, context: ssl.SSLContext, timeout_s: float) -> None:
        super().__init__(address, port, timeout=timeout_s, context=context)
        self._pinned_host = host

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._pinned_host)  # type: ignore[attr-defined]
