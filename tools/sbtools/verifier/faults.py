"""Fault reports (SB-0931, SB-0934 to SB-0936).

A receiver checks a fault report as it checks a query up to its signature (SB-0934), numbering the gates as
section 6 does: gate 1 size and per-address rate; gate 2 format, version, audience, time and replay; for an OIS,
gate 3 the sender on a list (for a data client, an OIS it holds a check-in from, decision 0049); gate 4 the sender's certificate; gate 5 the signature. Then, the sender known, one a
minute per sender (SB-0935): gate 6, the gate of the cost limits, where section 6 puts the per-sender rate. An
accepted report is answered 202 with a receipt bound to it (SB-0936).

Written from section 9. Expected outcomes of the TV-ERR vectors are written first, from the requirements.
"""
from __future__ import annotations

import hashlib
import uuid

from .. import jws
from . import envelope
from .envelope import refusal
from .held import Held

FAULT_TYP = "sb-fault-report+jwt"
MIN_INTERVAL_S = 60  # P-41: one report a minute accepted from one sender


def _gate(code: str, status: int, gate: int, **extra) -> dict:
    return refusal(code, status, False, gate=gate, **extra)


def receipt_claims(vector: dict, held: Held, report: jws.Parsed) -> dict:
    """The claims of the receipt for an accepted report (SB-0936): from the receiver to the sender, bound to the report
    by its jti and the SHA-256 of its compact JWS, valid against the receipt schema."""
    ctx = held.context
    receiver = ctx["ois"] if vector["role"] == "ois" else ctx["client"]
    sha = jws.b64url(hashlib.sha256(vector["input"]["body"].encode("ascii")).digest())
    claims = {
        "iss": receiver, "aud": report.claims["iss"], "iat": held.time,
        "jti": str(uuid.uuid5(uuid.NAMESPACE_URL, "receipt:" + report.claims["jti"])),
        "sb_ver": {"core": "0.0"}, "request": {"jti": report.claims["jti"], "sha256": sha},
    }
    errors = held.schemas.errors("messages/fault-report-receipt.json", claims)
    if errors:
        raise ValueError(f"the receipt for {report.claims['jti']} fails its schema: {errors}")
    return claims


def compute_fault_report(vector: dict, held: Held) -> dict:
    """A fault report received by an OIS or a data client (SB-0931 to SB-0936)."""
    ctx, time = held.context, held.time
    inp = vector["input"]
    body = inp["body"]
    ois = vector["role"] == "ois"
    # Gate 1
    if envelope.too_large(body):
        return _gate("request-too-large", 413, 1)
    if ctx.get("address_over_limit"):
        return _gate("rate-limited", 429, 1, retry_after=True)
    # Gate 2
    parsed = envelope.read(body, FAULT_TYP, held.schemas)
    if parsed is None:
        return _gate("malformed", 400, 2)
    claims = parsed.claims
    # The version before the rest of the claims (decision 0048, point 2): another major may change anything.
    status = envelope.version_status(claims.get("sb_ver"), ctx["supported_versions"], held.schemas)
    if status == "malformed":
        return _gate("malformed", 400, 2)
    if status == "unsupported-version":
        return _gate("unsupported-version", 400, 2, versions=ctx["supported_versions"])
    if held.schemas.errors("messages/fault-report.json", claims):
        return _gate("malformed", 400, 2)
    if claims["aud"] != (ctx["ois"] if ois else ctx["client"]):
        return _gate("unauthenticated", 401, 2)
    if envelope.skewed(claims["iat"], time):
        return _gate("clock-skew", 401, 2, time=time)
    if envelope.replayed(claims["jti"], ctx.get("replay", []), time):
        return _gate("unauthenticated", 401, 2)
    iss = claims["iss"]
    # Gate 3, for an OIS only: the sender on a data-client list or entity client list.
    listings = held.listings_of(iss) if ois else []
    if ois and not listings:
        return _gate("unauthenticated", 401, 3)
    # Gate 3, for a data client (decision 0049, point 8): the sender is an OIS it holds a check-in from. A context
    # that says nothing of its check-ins holds none (a context is everything the receiver holds): the sender is refused.
    if not ois and iss not in {e["ois"] for e in ctx.get("check_ins_held", [])}:
        return _gate("unauthenticated", 401, 3)
    # Gate 4
    if not envelope.thumbprint_matches(parsed.header):
        return _gate("unauthenticated", 401, 4)
    x5c = parsed.header["x5c"]
    result = held.listing_result(x5c, iss, listings) if ois else held.check_cert(x5c, iss, None, None)
    if result is None or not result.ok:
        return _gate("unauthenticated", 401, 4)
    # Gate 5
    if not jws.verify(parsed, result.path[0].public_key()):
        return _gate("unauthenticated", 401, 5)
    # Gate 6: one a minute per sender (SB-0935), counted from the last report accepted from it.
    last = ctx.get("last_fault_report", {}).get(iss)
    if last is not None and time - last < MIN_INTERVAL_S:
        return _gate("rate-limited", 429, 6, retry_after=True, retry_after_s=max(1, MIN_INTERVAL_S - (time - last)))
    receipt = receipt_claims(vector, held, parsed)
    return {"outcome": "accepted", "status": 202,
            "receipt": {"iss": receipt["iss"], "aud": receipt["aud"], "request": receipt["request"]}}
