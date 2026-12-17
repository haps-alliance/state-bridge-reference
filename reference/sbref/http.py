"""An HTTP request as it reaches a receiver and the response it sends back: plain data, shared by both sides."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

JOSE = "application/jose"  # SB-0130: every signed message
PROBLEM_JSON = "application/problem+json"  # SB-0901: an unsigned error


@dataclass(frozen=True)
class HttpRequest:
    """An HTTP request as it reaches a receiver, an OIS or a data client."""

    method: str
    path: str
    content_type: str
    remote_address: str
    body: bytes


@dataclass(frozen=True)
class HttpResponse:
    """What a receiver sends back: a compact JWS (application/jose) or an unsigned error (application/problem+json)."""

    status: int
    headers: Mapping[str, str]
    content_type: str
    body: bytes
