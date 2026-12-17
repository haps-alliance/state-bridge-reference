"""Gates 1 to 6 (SB-0620 to SB-0649, SB-0710 to SB-0713): who is asking, cheapest check first.

An area query, an identification query and a fault report go through the same checks up to the signature (SB-0710,
SB-0934): what each of them shares is written once here, and each adds what is its own.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Protocol

from .. import authz, geo, jose, params, payloads, pki, schemas, versions
from ..maps import BoundaryMap
from ..trust import Listing, Trust
from .errors import Refused
from .state import HttpRequest, OisState

QUERY_TYP = "sb-area-query+jwt"
ID_QUERY_TYP = "sb-id-query+jwt"
WILDCARD = "all"

_SCHEMA = "messages/area-query.json"
_ID_SCHEMA = "messages/id-query.json"


class Receiver(Protocol):
    """What the checks up to the signature read of a receiver, an OIS or a data client."""

    own_id: str
    supported_versions: tuple[Mapping[str, object], ...]
    replay: dict[str, int]
    over_limit: Callable[[str], int]  # seconds until the address is under its rate again; 0 when it is under it


@dataclass(frozen=True)
class Item:
    """One request item: a named region, read as its own shape in the request's version, or a polygon (SB-0610)."""

    index: int
    region: str | None
    shapes: tuple[payloads.Polygon, ...]


@dataclass(frozen=True)
class Message:
    """A signed message as gate 2 read it: what a query and a fault report have in common."""

    raw: str
    signed: jose.Signed
    issuer: str
    jti: str

    @property
    def binding(self) -> dict[str, str]:
        """SB-0681, SB-0936, SB-0143: the message's `jti` and the SHA-256 of its compact JWS."""
        return {"jti": self.jti, "sha256": jose.sha256_b64url(self.raw.encode("ascii"))}


@dataclass(frozen=True)
class Query(Message):
    """An area query as gate 2 read it."""

    authorizations: tuple[str, ...]
    wildcard: bool
    items: tuple[Item, ...]
    boundary_map: str | None
    band: payloads.VerticalLimits | None
    positions: bool
    cooperative_zones: bool
    flight_ids: frozenset[str] | None
    zone_ids: frozenset[str] | None


@dataclass(frozen=True)
class IdQuery(Message):
    """An identification query as gate 2 read it (SB-0705)."""

    authorizations: tuple[str, ...]
    flights: tuple[str, ...]  # the flight IDs asked, in the query's order
    areas: tuple[str, ...]  # the cooperative-zone IDs asked, in the query's order


def size_and_rate(state: Receiver, request: HttpRequest, largest: int = params.QUERY_BODY_BYTES) -> None:
    """Gate 1 (SB-0625, SB-0626, SB-0908): the body's size, then the address's rate, before anything is parsed; a
    refusal for rate gives the time until the address is under its limit again, in whole seconds, at least 1."""
    if len(request.body) > largest:
        raise Refused(1, "request-too-large")
    wait = state.over_limit(request.remote_address)
    if wait:
        raise Refused(1, "rate-limited", retry_after=max(1, math.ceil(wait)))


def _envelope(body: bytes, typ: str) -> jose.Signed:
    """SB-0628, SB-5614, SB-0138, SB-0629, SB-0630: the header's format, its `typ` and its `alg`."""
    try:
        signed = jose.parse(body.decode("ascii"))
    except (UnicodeDecodeError, jose.Malformed) as exc:
        raise Refused(2, "malformed") from exc
    if signed.header.get("typ") != typ or not jose.alg_allowed(signed):
        raise Refused(2, "malformed")
    return signed


def _version_and_claims(state: Receiver, claims: Mapping[str, object], schema: str) -> None:
    """SB-1311, SB-0631, SB-0637: the `sb_ver` before the rest of the claims, then the claims' schema."""
    sb_ver = claims.get("sb_ver")
    if not versions.well_formed(sb_ver):
        raise Refused(2, "malformed")
    if not versions.supports(state.supported_versions, sb_ver):
        raise Refused(2, "unsupported-version", versions=state.supported_versions)
    if schemas.errors(schema, claims):
        raise Refused(2, "malformed")


def _audience_and_times(state: Receiver, claims: Mapping[str, object], now: int) -> None:
    """SB-0632, SB-0633, SB-0634: the audience, `iat`, then `exp` against `iat` and against the clock.

    A message that has no `exp` to give, a fault report, is held to its audience and its `iat` (SB-0934).
    """
    iat: int = claims["iat"]  # type: ignore[assignment]
    if claims["aud"] != state.own_id:
        raise Refused(2, "unauthenticated")
    if abs(now - iat) > params.CLOCK_WINDOW_S:
        raise Refused(2, "clock-skew", time=now)
    if "exp" not in claims:
        return
    exp: int = claims["exp"]  # type: ignore[assignment]
    if exp != iat + params.REQUEST_LIFETIME_S:
        raise Refused(2, "malformed")
    if exp < now - params.CLOCK_WINDOW_S:
        raise Refused(2, "clock-skew", time=now)


def opened(state: Receiver, request: HttpRequest, typ: str, schema: str, now: int) -> jose.Signed:
    """The start of gate 2, in the order of SB-0624: the header's format and `typ`, the `sb_ver`, the claims
    against their schema, the audience, then the times. What a message adds comes next, and `unreplayed` last."""
    signed = _envelope(request.body, typ)
    _version_and_claims(state, signed.claims, schema)
    _audience_and_times(state, signed.claims, now)
    return signed


def unreplayed(state: Receiver, jti: str, now: int) -> None:
    """SB-0635: a `jti` recorded in the last 65 s (P-05) is refused, with a lookup that records nothing."""
    recorded = state.replay.get(jti)
    if recorded is not None and now - recorded <= params.REPLAY_WINDOW_S:
        raise Refused(2, "unauthenticated")


def _map_of(trust: Trust, asked: Mapping[str, object]) -> BoundaryMap | None:
    """SB-0636: the file of the version the request names, which some statement must pin at a configured hash."""
    version = asked.get("boundary_map")
    if version is None:
        return None
    if not trust.pinned(version):
        raise Refused(2, "malformed")
    return trust.file(version)  # type: ignore[arg-type]


def _items(asked: Mapping[str, object], file: BoundaryMap | None) -> tuple[Item, ...]:
    """SB-0639, SB-0638: each named region held by the file of the request's version; each polygon well drawn."""
    areas = asked["areas"]
    found = []
    for index, area in enumerate(areas if areas != WILDCARD else ()):  # type: ignore[arg-type]
        if "region" in area:
            region = payloads.region_code(area["region"])
            if file is None or region not in file.shapes:
                raise Refused(2, "malformed")
            found.append(Item(index, region, file.shapes[region]))
    for index, area in enumerate(areas if areas != WILDCARD else ()):  # type: ignore[arg-type]
        if "polygon" in area:
            drawn = payloads.polygon(area["polygon"])
            if len(drawn) < 3 or geo.repeated_vertex(drawn):
                raise Refused(2, "malformed")
            found.append(Item(index, None, (drawn,)))
    return tuple(sorted(found, key=lambda item: item.index))


def _band(asked: Mapping[str, object]) -> payloads.VerticalLimits | None:
    """SB-0637, SB-0607: an altitude band is barometric in both bounds, the lower not above the upper."""
    if "vertical" not in asked:
        return None
    band = payloads.vertical_limits(asked["vertical"])
    if not band.barometric or band.lowest > band.highest:
        raise Refused(2, "malformed")
    return band


def _ids(asked: Mapping[str, object], member: str) -> frozenset[str] | None:
    """An ID filter of the request, or None when it has none."""
    return frozenset(asked[member]) if member in asked else None  # type: ignore[arg-type]


def read(state: OisState, trust: Trust, request: HttpRequest, now: int) -> Query:
    """Gate 2 (SB-0624, SB-0628 to SB-0639): read the request without verifying it, the first failure reported."""
    signed = opened(state, request, QUERY_TYP, _SCHEMA, now)
    claims = signed.claims
    asked: Mapping[str, object] = claims["query"]
    items = _items(asked, _map_of(trust, asked))
    band = _band(asked)
    unreplayed(state, claims["jti"], now)
    content: Mapping[str, bool] = asked["content"]  # type: ignore[assignment]
    return Query(
        raw=signed.raw,
        signed=signed,
        issuer=claims["iss"],
        jti=claims["jti"],
        authorizations=tuple(claims["authorizations"]),
        wildcard=asked["areas"] == WILDCARD,
        items=items,
        boundary_map=asked.get("boundary_map"),  # type: ignore[arg-type]
        band=band,
        positions=content["positions"],
        cooperative_zones=content["cooperative_zones"],
        flight_ids=_ids(asked, "flight_ids"),
        zone_ids=_ids(asked, "zone_ids"),
    )


def read_id(state: OisState, trust: Trust, request: HttpRequest, now: int) -> IdQuery:
    """Gate 2 of an identification query (SB-0710): the area query's, in the order of SB-0624, with its own `typ`
    and schema and with no check of areas or boundary-map versions; `trust` is not read."""
    signed = opened(state, request, ID_QUERY_TYP, _ID_SCHEMA, now)
    claims = signed.claims
    unreplayed(state, claims["jti"], now)
    asked: Mapping[str, list[str]] = claims["query"]
    return IdQuery(
        raw=signed.raw,
        signed=signed,
        issuer=claims["iss"],
        jti=claims["jti"],
        authorizations=tuple(claims["authorizations"]),
        flights=tuple(asked.get("flight_ids", ())),
        areas=tuple(asked.get("zone_ids", ())),
    )


def listed(trust: Trust, message: Message) -> tuple[Listing, ...]:
    """Gate 3 (SB-0640): the issuer is on a data-client list or an entity client list the OIS holds."""
    listings = trust.listings(message.issuer)
    if not listings:
        raise Refused(3, "unauthenticated")
    return listings


def certificate(trust: Trust, message: Message, listings: tuple[Listing, ...]) -> tuple[pki.Checked, ...]:
    """Gate 4 (SB-0641, SB-0137): the client's certificate passes the check in the terms of one listing at least."""
    if not jose.thumbprint_ok(message.signed):
        raise Refused(4, "unauthenticated")
    passed = tuple(
        checked for checked in (trust.check_client(listing, message.signed.x5c) for listing in listings) if checked.ok
    )
    if not passed:
        raise Refused(4, "unauthenticated")
    return passed


def signature(message: Message) -> None:
    """Gate 5 (SB-0642): the signature verifies with the key of the first certificate of `x5c`."""
    if not jose.signature_ok(message.signed):
        raise Refused(5, "unauthenticated")


def _too_many_credentials(authorizations: Sequence[str]) -> bool:
    """SB-0647, SB-0712: more than 64 credentials (P-17), a delegation not being one."""
    credentials = sum(1 for raw in authorizations if not authz.reads_as_delegation(raw))
    return credentials > params.MAX_CREDENTIALS


def _too_complex(query: Query) -> bool:
    """SB-0647: more than 64 credentials, 50 named regions or 1,000 polygon vertices in all."""
    regions = sum(1 for item in query.items if item.region is not None)
    vertices = sum(len(item.shapes[0]) for item in query.items if item.region is None)
    return (
        _too_many_credentials(query.authorizations)
        or regions > params.MAX_REGIONS
        or vertices > params.MAX_VERTICES
    )


def _paced(last: dict[str, int], client: str, now: int) -> None:
    """SB-0645, SB-0711, SB-0646, decision 0055 point 24: one query of a kind each 5 s (P-32) from one client,
    counted from its last one of that kind that passed gate 5 and was not refused for rate; this one now is, unless
    it is refused for rate here. The refusal's `Retry-After` is the time left until the floor, in whole seconds, at
    least 1 (SB-0908)."""
    previous = last.get(client)
    if previous is not None and now - previous < params.POLL_FLOOR_S:
        raise Refused(6, "rate-limited", retry_after=max(1, previous + params.POLL_FLOOR_S - now))
    last[client] = now


def cost(state: OisState, query: Query, now: int) -> None:
    """Gate 6 (SB-0645 to SB-0649): the client's rate, the cost limits, the replay record, then crossing edges."""
    _paced(state.last_accepted, query.issuer, now)
    if _too_complex(query):
        raise Refused(6, "too-complex", signed=True)
    state.replay[query.jti] = now  # SB-0648
    if any(geo.edges_cross(item.shapes[0]) for item in query.items if item.region is None):
        raise Refused(6, "malformed", signed=True)


def cost_of_ids(state: OisState, query: IdQuery, now: int) -> None:
    """Gate 6 of an identification query (SB-0711 to SB-0713): the client's rate, counted apart from its area
    queries', at most 500 IDs (P-26) in all and 64 credentials, then the replay record."""
    _paced(state.last_id_query, query.issuer, now)
    if len(query.flights) + len(query.areas) > params.MAX_IDS or _too_many_credentials(query.authorizations):
        raise Refused(6, "too-complex", signed=True)
    state.replay[query.jti] = now  # SB-0713
