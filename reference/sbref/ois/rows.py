"""The row an OIS logs for each request that passes gate 5 (SB-0687, SB-0734, SB-1201)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone

from .. import jose
from .area import Applied, ChainArea
from .errors import JOSE
from .gates import IdQuery, Query
from .state import HttpResponse


def log_time(seconds: int) -> str:
    """SB-1205: a log time, RFC 3339 in UTC."""
    return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _polygon(raw: str, index: int) -> dict[str, object]:
    """SB-1201: a polygon named by the SHA-256 of the signed object that carries it, and its position in the list that
    holds it there."""
    return {"object": jose.sha256_b64url(raw.encode("ascii")), "index": index}


def _allowed(chains: Sequence[ChainArea]) -> list[dict[str, object]]:
    """The polygons the links of these chains grant, each by the authorization that carries it and its index in that
    authorization's `airspace.polygons`, none twice."""
    found = [
        _polygon(link.raw, index)
        for chain in chains
        for link, grant in zip(chain.chain.links, chain.chain.grants)
        for index in range(len(grant.polygons))
    ]
    return [named for position, named in enumerate(found) if named not in found[:position]]


def by_reference(applied: Applied, query: Query) -> dict[str, list]:
    """SB-1201: the area applied by reference: its named regions by name and its polygons each by the hash of the
    signed object that carries it and its index there: a polygon the request drew by the request and its place in
    `areas`; under the wildcard, which has no item, what the chains allow, by their authorizations."""
    regions = [item.region for item in applied.live if item.region is not None]
    regions += [region for chain in applied.chains for region in chain.regions if not applied.statuses]
    drawn = [_polygon(query.raw, item.index) for item in applied.live if item.region is None]
    if not applied.statuses:
        drawn += _allowed(applied.chains)
    return {"regions": list(dict.fromkeys(regions)), "polygons": drawn}


def by_chains(chains: Sequence[ChainArea]) -> dict[str, list]:
    """SB-0734, SB-1201: the area applied of an identification query, which has no area of its own: what the kept
    chains allow, their named regions and their polygons, the latter by their authorizations."""
    regions = [region for chain in chains for region in chain.regions]
    return {"regions": list(dict.fromkeys(regions)), "polygons": _allowed(chains)}


def uncounted(gate: int | None, address: str, code: str) -> dict[str, object]:
    """SB-0922: a refusal before gate 5 is counted per address and reason, not logged."""
    return {"gate": gate, "address": address, "code": code}


def row(
    query: Query | IdQuery,
    response: HttpResponse,
    now: int,
    *,
    gate: int | None = None,
    code: str | None = None,
    warnings: Sequence[Mapping[str, object]] | None = None,
    entity: str | None = None,
    area_applied: Mapping[str, object] | None = None,
    flights: Sequence[str] | None = None,
) -> dict[str, object]:
    """SB-1201, SB-1202: one light row, naming the certificate, the authorizations and the response by hash.

    For a request answered: its warnings, the area applied by reference, and `flights`, the operator of each
    flight returned or identified, logged as a count per operator.
    """
    found: dict[str, object] = {
        "kind": "row",
        "time": log_time(now),
        "typ": query.signed.header["typ"],
        "request": query.binding,
        "client": query.issuer,
        "certificate": jose.sha256_b64url(query.signed.x5c[0]),
        "credentials": [jose.sha256_b64url(raw.encode("ascii")) for raw in query.authorizations],
        "status": response.status,
    }
    if response.content_type == JOSE:
        found |= {"response": jose.sha256_b64url(response.body), "answered_at": log_time(now)}
    if entity is not None:
        found["entity"] = entity
    if code is not None:
        found["code"] = code
    if gate is not None:
        found["gate"] = gate
    cycle = query.signed.claims.get("cycle_id")
    if cycle is not None:
        found["cycle_id"] = cycle
    if warnings is not None:
        kept = ("code", "reason", "region")
        found["warnings"] = [{key: warning[key] for key in kept if key in warning} for warning in warnings]
    if area_applied is not None:
        found["area_applied"] = dict(area_applied)
    if flights is not None:
        found["flights"] = dict(Counter(flights))
    return found
