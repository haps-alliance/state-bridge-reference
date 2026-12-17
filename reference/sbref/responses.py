"""What the receiver of a response reads of it before it verifies anything: the `typ` its header gives, which tells
a signed error from the answer or the receipt expected, and its `jti`, without which no fault report can name it
(SB-0933)."""

from __future__ import annotations

from . import jose, schemas

_UUID = "common/uuid.json"


def _part(body: bytes, index: int) -> object:
    """One part of a compact JWS read as JSON, whatever else is wrong with the response; None when it cannot be."""
    try:
        parts = body.decode("ascii").split(".")
        return jose.load_json(jose.b64url_decode(parts[index])) if len(parts) == 3 else None  # SB-5102
    except (UnicodeDecodeError, ValueError):
        return None


def typ_of(body: bytes) -> object:
    """The `typ` of a response's header, when its header can be read as JSON; None otherwise."""
    header = _part(body, 0)
    return header.get("typ") if isinstance(header, dict) else None


def readable_jti(body: bytes) -> str | None:
    """SB-0567, SB-0697, SB-0933: the `jti` of a response whose claims can be read, whatever else is wrong with it."""
    claims = _part(body, 1)
    jti = claims.get("jti") if isinstance(claims, dict) else None
    return jti if isinstance(jti, str) and not schemas.errors(_UUID, jti) else None
