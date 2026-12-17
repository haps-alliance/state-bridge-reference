"""Steps 1 to 5 of the figure of section 5 (SB-0550 to SB-0560): who is checking in, cheapest check first."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .. import jose, params, pki, schemas, versions
from ..http import HttpRequest
from ..ois.errors import Refused
from ..trust import Listing, Trust, address_ok
from .state import ClientState

CHECK_IN_TYP = "sb-check-in+jwt"

_SCHEMA = "messages/check-in.json"


@dataclass(frozen=True)
class CheckIn:
    """A check-in, or a check-out, as step 2 read it."""

    raw: str
    signed: jose.Signed
    issuer: str
    jti: str
    check_out: bool
    lease_until: int | None
    endpoints: tuple[str, ...]
    operators: tuple[Mapping[str, object], ...]
    credentials: tuple[str, ...]

    @property
    def binding(self) -> dict[str, str]:
        """SB-0565, SB-0143: the check-in's `jti` and the SHA-256 of its compact JWS."""
        return {"jti": self.jti, "sha256": jose.sha256_b64url(self.raw.encode("ascii"))}


def size_and_rate(state: ClientState, request: HttpRequest) -> None:
    """Step 1 (SB-0551, SB-0552, SB-0908): the body's size, then the address's rate, before anything is parsed; a
    refusal for rate gives the time until the address is under its limit again, in whole seconds, at least 1."""
    if len(request.body) > params.SMALL_BODY_BYTES:
        raise Refused(1, "request-too-large")
    wait = state.over_limit(request.remote_address)
    if wait:
        raise Refused(1, "rate-limited", retry_after=max(1, math.ceil(wait)))


def _envelope(body: bytes) -> jose.Signed:
    """SB-0553, SB-0138, SB-5101: a compact JWS of the check-in's `typ`, with an allowed algorithm."""
    try:
        signed = jose.parse(body.decode("ascii"))
    except (UnicodeDecodeError, jose.Malformed) as exc:
        raise Refused(2, "malformed") from exc
    if signed.header.get("typ") != CHECK_IN_TYP or not jose.alg_allowed(signed):
        raise Refused(2, "malformed")
    return signed


def _version_and_claims(state: ClientState, claims: Mapping[str, object], check_out: bool) -> None:
    """SB-0554, SB-1311, SB-0553: the `sb_ver` before the rest of the claims; a check-out gets no version test."""
    sb_ver = claims.get("sb_ver")
    if not check_out:
        if not versions.well_formed(sb_ver):
            raise Refused(2, "malformed")
        if not versions.supports(state.supported_versions, sb_ver):
            raise Refused(2, "unsupported-version", versions=state.supported_versions)
    if schemas.errors(_SCHEMA, claims):
        raise Refused(2, "malformed")


def _audience_time_replay(state: ClientState, claims: Mapping[str, object], now: int) -> None:
    """SB-0555, SB-0150, SB-0151: the audience, the issued-at, then the replay lookup, which records nothing."""
    if claims["aud"] != state.own_id:
        raise Refused(2, "unauthenticated")
    if abs(now - claims["iat"]) > params.CLOCK_WINDOW_S:  # type: ignore[operator]
        raise Refused(2, "clock-skew", time=now)
    recorded = state.replay.get(claims["jti"])  # type: ignore[arg-type]
    if recorded is not None and now - recorded <= params.REPLAY_WINDOW_S:
        raise Refused(2, "unauthenticated")


def _lease_and_endpoints(claims: Mapping[str, object]) -> None:
    """SB-0556, SB-0557: the lease is exactly P-18; each endpoint's written form keeps the rule of SB-0546."""
    if claims["lease_until"] != claims["iat"] + params.LEASE_S:  # type: ignore[operator]
        raise Refused(2, "malformed")
    if not all(address_ok(endpoint) for endpoint in claims["endpoints"]):  # type: ignore[union-attr]
        raise Refused(2, "malformed")


def read(state: ClientState, request: HttpRequest, now: int) -> CheckIn:
    """Step 2 (SB-0550, SB-0553 to SB-0557, SB-0578): read the check-in without verifying it, first failure first."""
    signed = _envelope(request.body)
    claims = signed.claims
    check_out = claims.get("check_out") is True
    _version_and_claims(state, claims, check_out)
    _audience_time_replay(state, claims, now)
    if not check_out:
        _lease_and_endpoints(claims)
    return CheckIn(
        raw=signed.raw,
        signed=signed,
        issuer=claims["iss"],
        jti=claims["jti"],
        check_out=check_out,
        lease_until=claims.get("lease_until"),
        endpoints=tuple(claims.get("endpoints", ())),
        operators=tuple(claims.get("operators", ())),
        credentials=tuple(claims.get("credentials", ())),
    )


def level_demands(trust: Trust, issuer: str, listing: Listing | None) -> pki.Demands:
    """SB-0558, SB-0257, SB-0258: the anchors of the state the OIS's ID names, no CA, and one list's level."""
    anchors = pki.anchors_for_participant(trust.holdings, issuer)
    if listing is None:
        return pki.Demands(issuer=issuer, anchors=anchors)
    return pki.Demands(
        issuer=issuer,
        anchors=anchors,
        min_level=listing.min_level,  # SB-0517: an entity's list is read at the level of the list that names it
        policy_levels=trust.policy_levels(listing.authority),
    )


def missing_anchors(trust: Trust, issuer: str) -> list[Mapping[str, object]]:
    """SB-5504: the alert a client raises when it holds no anchors for the state the sender's ID names."""
    if pki.anchors_for_participant(trust.holdings, issuer):
        return []
    return [{"code": "no-anchors", "state": issuer.split(":")[2], "unverified": True, "sender": issuer}]


def certificate(trust: Trust, check_in: CheckIn, listings: Sequence[Listing]) -> tuple[pki.Checked | None, ...]:
    """Step 3 (SB-0558, SB-0137): the OIS's certificate, at the level of one list at least; a check-out at none.

    Returns, for a check-in, the check passed in each list's terms, or None for a list whose level it fails
    (SB-0407); for a check-out, the one check made.
    """
    if not jose.thumbprint_ok(check_in.signed):
        raise Refused(3, "unauthenticated")
    holdings = trust.holdings
    asked = [None] if check_in.check_out else list(listings)
    found = []
    for listing in asked:
        demands = level_demands(trust, check_in.issuer, listing)
        checked = pki.check(check_in.signed.x5c, demands, trust.crls, holdings.profile, holdings.now)
        found.append(checked if checked.ok else None)
    if not any(checked is not None for checked in found):
        raise Refused(3, "unauthenticated")
    return tuple(found)


def signature(check_in: CheckIn) -> None:
    """Step 4 (SB-0559): the signature verifies with the key of the first certificate of `x5c`."""
    if not jose.signature_ok(check_in.signed):
        raise Refused(4, "unauthenticated")


def rate(state: ClientState, check_in: CheckIn, now: int) -> None:
    """Step 5 (SB-0560): one check-in a minute from one OIS, counted from the last not refused for rate."""
    previous = state.last_check_in.get(check_in.issuer)
    if previous is not None and now - previous < params.CHECK_IN_INTERVAL_S:
        raise Refused(5, "rate-limited", retry_after=max(1, previous + params.CHECK_IN_INTERVAL_S - now))
    state.last_check_in[check_in.issuer] = now


def resolution(state: ClientState, check_in: CheckIn) -> None:
    """SB-5502: where each endpoint resolves, tested only once the signature has validated; refused signed."""
    if any(state.resolves_badly(endpoint) for endpoint in check_in.endpoints):
        raise Refused(None, "malformed", signed=True)
