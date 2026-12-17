"""Sending a query (SB-0140 to SB-0144, SB-0600 to SB-0607, SB-0702 to SB-0706): the signed request a data client
sends one OIS, an area query or an identification query.

Which credentials to carry (SB-0142, SB-0406, SB-0703), which endpoint to post to (SB-0601, SB-0806) and when
(SB-5603, SB-0709) are the caller's: this module writes one request, and refuses to write one the OIS must refuse.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .. import authz, jose, params, payloads, schemas, versions
from ..ois.gates import ID_QUERY_TYP, QUERY_TYP, WILDCARD
from .state import ClientState

_AREA_SCHEMA = "messages/area-query.json"
_ID_SCHEMA = "messages/id-query.json"


def _lease_runs(state: ClientState, ois: str, now: int) -> bool:
    """SB-0600, SB-0702, SB-0585: the client holds a check-in from the OIS whose lease has not run out on its own
    clock, with the leeway of P-01; a check-in recorded with no lease end is taken as running."""
    held = state.check_ins.get(ois)
    if not held:
        return False
    until = held[-1].lease_until
    return until is None or now <= until + params.CLOCK_WINDOW_S


def _version(state: ClientState, ois: str, now: int) -> dict[str, object]:
    """SB-1323, SB-1321, SB-1325: the version a request is written in: the highest, by core major then core minor,
    that the OIS's latest check-in lists and the client's own manifest holds, not past its sunset. A check-in held
    with no record of the versions it lists gives the core this reference implements."""
    held = state.check_ins[ois][-1]
    if held.versions is None:
        return {"core": params.SPEC_CORE}
    usable = versions.highest_usable(state.manifest, held.versions, now)
    if usable is None:
        raise ValueError("no version the check-in lists and the manifest holds is before its sunset (SB-1323)")
    return {key: usable[key] for key in ("core", "profiles") if key in usable}


def _envelope(state: ClientState, ois: str, authorizations: Sequence[str], now: int, cycle_id: str | None) -> dict:
    """SB-0140, SB-0602, SB-0144, SB-1301: the claims every query carries, for one OIS, with its chain by value."""
    if not _lease_runs(state, ois, now):
        raise ValueError("no check-in with a running lease is held from that OIS (SB-0600, SB-0702)")
    written = _version(state, ois, now)
    credentials = sum(1 for raw in authorizations if not authz.reads_as_delegation(raw))
    if credentials > params.MAX_CREDENTIALS:
        raise ValueError("more than 64 credentials (SB-0605, SB-0704)")
    claims: dict[str, object] = {
        "iss": state.own_id,
        "aud": ois,
        "iat": now,
        "exp": now + params.REQUEST_LIFETIME_S,
        "jti": state.new_id(),
        "sb_ver": written,
    }
    if cycle_id is not None:
        claims["cycle_id"] = cycle_id  # SB-0603
    claims["authorizations"] = list(authorizations)
    return claims


def _signed(state: ClientState, claims: dict, typ: str, schema: str) -> str:
    """SB-0606, SB-0705, SB-0130: the claims, valid against their schema, as a compact JWS of the query's typ."""
    problems = schemas.errors(schema, claims)
    if problems:
        raise ValueError(f"not a query the schema accepts: {problems[0]}")
    return jose.sign(claims, typ, state.key, state.x5c)


def _check_areas(query: Mapping[str, object]) -> None:
    """SB-0604, SB-0605, SB-0607: a version named with any region, at most 50 regions and 1,000 vertices, and a
    band that is barometric in both bounds, the lower not above the upper."""
    areas = query.get("areas")
    items = areas if isinstance(areas, list) else []
    regions = [item for item in items if isinstance(item, Mapping) and "region" in item]
    drawn = [item["polygon"] for item in items if isinstance(item, Mapping) and "polygon" in item]
    if regions and "boundary_map" not in query:
        raise ValueError("a named region with no boundary-map version (SB-0604)")
    try:
        vertices = sum(len(payloads.polygon(shape)) for shape in drawn)
        band = payloads.vertical_limits(query["vertical"]) if "vertical" in query else None
    except payloads.PayloadError as exc:
        raise ValueError(f"not a query the schema accepts: {exc}") from exc
    if len(regions) > params.MAX_REGIONS or vertices > params.MAX_VERTICES:
        raise ValueError("more than 50 named regions or 1,000 polygon vertices (SB-0605)")
    if band is not None and (not band.barometric or band.lowest > band.highest):
        raise ValueError("an altitude band that is not barometric, or whose lower bound is above its upper (SB-0607)")


def build_area_query(
    state: ClientState,
    ois: str,
    query: Mapping[str, object],
    authorizations: Sequence[str],
    now: int,
    cycle_id: str | None = None,
) -> str:
    """SB-0140, SB-0600 to SB-0607: a signed area query for one OIS, valid for 30 s (P-04); ValueError for one
    this section forbids a client to send."""
    if query.get("areas") != WILDCARD:
        _check_areas(query)
    elif "vertical" in query:
        _check_areas({"vertical": query["vertical"]})
    claims = _envelope(state, ois, authorizations, now, cycle_id)
    claims["query"] = dict(query)
    return _signed(state, claims, QUERY_TYP, _AREA_SCHEMA)


def build_id_query(
    state: ClientState,
    ois: str,
    flight_ids: Sequence[str],
    zone_ids: Sequence[str],
    authorizations: Sequence[str],
    now: int,
    cycle_id: str | None = None,
    label: str | None = None,
) -> str:
    """SB-0140, SB-0702 to SB-0706: a signed identification query for one OIS, of at most 500 IDs (P-26) in all."""
    if len(flight_ids) + len(zone_ids) > params.MAX_IDS:
        raise ValueError("more than 500 IDs (SB-0704)")
    claims = _envelope(state, ois, authorizations, now, cycle_id)
    query: dict[str, object] = {}
    if flight_ids:
        query["flight_ids"] = list(flight_ids)
    if zone_ids:
        query["zone_ids"] = list(zone_ids)
    if label is not None:
        query["label"] = label
    claims["query"] = query
    return _signed(state, claims, ID_QUERY_TYP, _ID_SCHEMA)
