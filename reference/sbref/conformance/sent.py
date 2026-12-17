"""SB-0915: checks one message the implementation sends."""

from __future__ import annotations

import json

from .. import codes, jose, schemas

_PROBLEM_PREFIX = "urn:sb:problem:"


def _bad(kind: str, value: object, allowed: object) -> str | None:
    """A violation line when a code is not among those of core 0.0."""
    return None if value in allowed else f"{kind} {value!r} is not a code of core 0.0"  # type: ignore[operator]


def _problem_code(problem_type: object) -> str:
    """The code a problem type carries."""
    text = str(problem_type)
    return text[len(_PROBLEM_PREFIX):] if text.startswith(_PROBLEM_PREFIX) else text


def _warning_checks(warning: object) -> list[str | None]:
    """SB-0915: the codes inside one warning."""
    if not isinstance(warning, dict):
        return []
    found = [_bad("warning", warning.get("code"), codes.WARNINGS)]
    if warning.get("code") == "region-dropped" and "reason" in warning:
        found.append(_bad("drop reason", warning["reason"], codes.DROP_REASONS))
    if warning.get("code") == "credential-rejected" and "reason" in warning:
        found.append(_bad("sub-reason", warning["reason"], codes.SUB_REASONS))
    return found


def _claim_code_checks(claims: dict) -> list[str | None]:
    """SB-0915: every code a signed message's claims carry, by where each sits."""
    found: list[str | None] = []
    problem = claims.get("problem")
    if isinstance(problem, dict):
        found.append(_bad("error code", _problem_code(problem.get("type")), codes.ERROR_CODES))
        for item in problem.get("rejected", []) if isinstance(problem.get("rejected"), list) else []:
            if isinstance(item, dict):
                found.append(_bad("sub-reason", item.get("reason"), codes.SUB_REASONS))
    for warning in claims.get("warnings", []) if isinstance(claims.get("warnings"), list) else []:
        found.extend(_warning_checks(warning))
    applied = claims.get("area_applied")
    items = applied.get("items") if isinstance(applied, dict) else None
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and "reason" in item:
            found.append(_bad("drop reason", item["reason"], codes.DROP_REASONS))
    if "message" in claims and "code" in claims:
        found.append(_bad("fault-report code", claims["code"], codes.FAULT_REPORT_CODES))
    return found


def _signed_violations(message: str) -> list[str]:
    """Every way one compact JWS fails what a sender owes."""
    try:
        signed = jose.parse(message)
    except jose.Malformed as exc:
        return [f"not a readable signed object: {exc}"]
    found = []
    if not jose.alg_allowed(signed):
        found.append(f"alg {signed.header.get('alg')!r} is not allowed")
    if not jose.thumbprint_ok(signed):
        found.append("x5t#S256 is not the thumbprint of the first certificate")
    if not jose.signature_ok(signed):
        found.append("the signature does not verify")
    schema = schemas.TYP_SCHEMA.get(str(signed.header.get("typ")))
    if schema is None:
        return found + [f"typ {signed.header.get('typ')!r} is not one of section 1's"]
    found += [f"claims: {line}" for line in schemas.errors(schema, signed.claims)]
    sb_ver = signed.claims.get("sb_ver")
    if isinstance(sb_ver, dict) and sb_ver.get("core") == "0.0":
        found += [line for line in _claim_code_checks(signed.claims) if line]
    return found


def _unsigned_violations(body: bytes) -> list[str]:
    """Every way an unsigned error body fails what a sender owes."""
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return ["the unsigned error is not UTF-8 JSON"]
    found = [f"unsigned error: {line}" for line in schemas.errors("common/unsigned-problem.json", value)]
    if isinstance(value, dict):
        line = _bad("error code", _problem_code(value.get("type")), codes.ERROR_CODES)
        found += [line] if line else []
    return found


def violations(message: str | bytes) -> list[str]:
    """SB-0915: what is wrong with one message sent; a compact JWS if text, an unsigned error if bytes."""
    return _unsigned_violations(message) if isinstance(message, bytes) else _signed_violations(message)
