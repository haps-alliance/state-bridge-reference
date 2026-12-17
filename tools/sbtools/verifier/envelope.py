"""What every receiver checks on a message's envelope: size, form, header, version, time and replay (section 9)."""
from __future__ import annotations

import base64
from urllib.parse import urlsplit

from .. import jws
from ..constants import ERROR_CODES, PARAMETERS
from ..schemas import Schemas

LEEWAY = 30  # P-01
REPLAY_S = 65  # P-05
MAX_BODY = PARAMETERS["P-23"][0] * 1000  # P-23: a check-in, a fault report (1 kB is 1,000 bytes)
MAX_QUERY_BODY = PARAMETERS["P-48"][0] * 1000  # P-48: an area query, an identification query (decisions 0053, 0062)


def class_of(code: str) -> str:
    """The class of a refusal code of V0 (section 9's table, held in constants.ERROR_CODES): fix, wait or stop."""
    return ERROR_CODES[code][1]


def class_by_status(status: int) -> str | None:
    """The class of an error whose code the receiver does not know, by its HTTP status (SB-0916): a 429 or a 503 is wait, a
    401 or a 403 stop and any other 4xx fix; None for any other status, which the rule does not cover."""
    if status in (429, 503):
        return "wait"
    if status in (401, 403):
        return "stop"
    return "fix" if 400 <= status < 500 else None


def refusal(code: str, status: int, signed: bool, *, gate: int | None = None, step: int | None = None, **extra) -> dict:
    out = {"outcome": "refused", "status": status, "code": code, "signed": signed, "class": class_of(code)}
    if gate is not None:
        out["gate"] = gate
    if step is not None:
        out["step"] = step
    out.update(extra)
    return out


def too_large(body: str, limit: int = MAX_BODY) -> bool:
    """More than `limit` bytes of UTF-8: P-23 by default, P-48 for a query (pass MAX_QUERY_BODY)."""
    return len(body.encode("utf-8")) > limit


def read(body: str, typ: str, schemas: Schemas) -> jws.Parsed | None:
    """The message when body is a compact JWS whose header is valid and whose typ is the one expected; else None."""
    try:
        parsed = jws.parse(body)
    except jws.JwsError:
        return None
    if schemas.errors("common/jws-header.json", parsed.header) or parsed.header.get("typ") != typ:
        return None
    return parsed


def _major(version: str) -> str:
    return version.split(".")[0]


def supported(sb_ver: dict, supported_versions: list[dict]) -> bool:
    if not isinstance(sb_ver, dict) or not isinstance(sb_ver.get("core"), str):
        return False
    for v in supported_versions:
        if _major(v["core"]) != _major(sb_ver["core"]):
            continue
        profiles = sb_ver.get("profiles") or {}
        if all(p in (v.get("profiles") or {}) and _major(v["profiles"][p]) == _major(minor) for p, minor in profiles.items()):
            return True
    return False


def core_supported(sb_ver, supported_versions: list[dict]) -> bool:
    """The core major of `sb_ver` is one the receiver supports (decision 0055, point 2: an answer or a receipt that names
    another core major is not the message expected). Profiles are not read: only the core major decides."""
    if not isinstance(sb_ver, dict) or not isinstance(sb_ver.get("core"), str):
        return False
    return any(_major(v["core"]) == _major(sb_ver["core"]) for v in supported_versions)


def version_status(sb_ver, supported_versions: list[dict], schemas: Schemas | None = None) -> str | None:
    """None when the version is supported, "malformed" when sb_ver fails its own schema (given `schemas`; else when it
    is not an object), else "unsupported-version": the format of sb_ver is read before its meaning (decision 0048,
    point 2), and a core major the receiver does not support is refused whatever else in the message fails."""
    if schemas is not None and schemas.errors("common/sb-ver.json", sb_ver):
        return "malformed"
    if supported(sb_ver, supported_versions):
        return None
    return "malformed" if not isinstance(sb_ver, dict) else "unsupported-version"


FORBIDDEN_HEADER = ("crit", "b64", "jku", "jwk", "x5u")  # SB-0138


def forbidden_header(header: dict) -> bool:
    """The header carries a member SB-0138 forbids."""
    return any(m in header for m in FORBIDDEN_HEADER)


def same_endpoint(a: str, b: str) -> bool:
    """Two endpoints are the same when they differ only in the case of the host, in an explicit port 443 or in a closing
    slash (SB-0692, RFC 3986, section 6.2)."""
    def norm(url: str) -> str:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = "" if parts.port in (None, 443) else f":{parts.port}"
        return f"{parts.scheme.lower()}://{host}{port}{parts.path.rstrip('/')}"

    return norm(a) == norm(b)


def endpoint_listed(url: str, endpoints: list[str]) -> bool:
    return any(same_endpoint(url, e) for e in endpoints)


def skewed(iat: int, time: int) -> bool:
    return abs(time - iat) > LEEWAY


def replayed(jti: str, replay: list[dict], time: int) -> bool:
    """A record of this jti was made no later than now and at most REPLAY_S seconds ago."""
    return any(rec["jti"] == jti and 0 <= time - rec["at"] <= REPLAY_S for rec in replay)


def thumbprint_matches(header: dict) -> bool:
    """x5t#S256 is the thumbprint of the DER of x5c[0]; False when x5c[0] does not decode."""
    try:
        return header["x5t#S256"] == jws.thumbprint(base64.b64decode(header["x5c"][0], validate=True))
    except (ValueError, KeyError, IndexError, TypeError):
        return False
