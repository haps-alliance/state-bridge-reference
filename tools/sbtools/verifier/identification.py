"""Identification queries: the OIS's answer and the data client's reading of it (section 7)."""
from __future__ import annotations

import hashlib

from .. import geometry, jws, payloads
from . import areas, envelope
from .client import discarded, finish, level_not_met, read_answer
from .envelope import LEEWAY
from .held import Held
from .ois import MAX_CREDENTIALS, MIN_INTERVAL, check_chains, once, refusal, relied_on

ID_QUERY_TYP = "sb-id-query+jwt"
ID_RESPONSE_TYP = "sb-id-response+jwt"
MAX_IDS = 500  # P-26


def gate2(held: Held, body: str):
    """Gate 2 for an identification query (SB-0710): the area query's, with no check of areas or boundary-map
    versions. Returns (parsed, claims) or a refusal dict."""
    ctx, time = held.context, held.time
    parsed = envelope.read(body, ID_QUERY_TYP, held.schemas)
    if parsed is None:
        return refusal("malformed", 400, 2, False)
    claims = parsed.claims
    status = envelope.version_status(claims.get("sb_ver"), ctx["supported_versions"], held.schemas)
    if status == "malformed":
        return refusal("malformed", 400, 2, False)
    if status == "unsupported-version":
        return refusal("unsupported-version", 400, 2, False, versions=ctx["supported_versions"])
    if held.schemas.errors("messages/id-query.json", claims):
        return refusal("malformed", 400, 2, False)
    if claims["aud"] != ctx["ois"]:
        return refusal("unauthenticated", 401, 2, False)
    if envelope.skewed(claims["iat"], time):
        return refusal("clock-skew", 401, 2, False, time=time)
    if claims["exp"] != claims["iat"] + 30:
        return refusal("malformed", 400, 2, False)
    if claims["exp"] + LEEWAY < time:
        return refusal("clock-skew", 401, 2, False, time=time)
    if envelope.replayed(claims["jti"], ctx.get("replay", []), time):
        return refusal("unauthenticated", 401, 2, False)
    return parsed, claims


def usable_regions(authority: dict, bmap: areas.BoundaryMap, code: str) -> list[str]:
    """The statement's regions with the basis ats that the map assigns to the authority's state (SB-0325), and whose
    cap, if any, grants identification (SB-0716)."""
    return [r["region"] for r in authority["regions"]
            if r.get("basis") == "ats" and bmap.state_of(r["region"]) == code
            and ("cap" not in r or "identification" in r["cap"])]


def _current(area: payloads.AreaView, time: int) -> bool:
    """A current cooperative zone: not superseded and its time_end not passed, upcoming ones included (decision 0047)."""
    return not area.superseded and time <= area.time_end


def _meets_all(chain: areas.Chain, outline) -> bool:
    return all(any(geometry.polygons_meet(outline, s) for s in shapes) for shapes in chain.all_shape_sets())


def _flight_area_route(chain: areas.Chain, operator_id: str, view: payloads.PositionView | None, area: payloads.AreaView) -> bool:
    """A flight through its cooperative zone (SB-0721): the area meets every link and the cut, and the flight's
    latest position passes the chain's limits; where the OIS holds no position, the area's barometric floor-to-ceiling
    range is tested in its place, as SB-0674 tests an area."""
    if not _meets_all(chain, area.outline):
        return False
    if view is not None:
        return areas.passes_limits(chain, view)
    return all(not lk.limit_error and (lk.operators is None or operator_id in lk.operators)
               and (lk.vertical is None or payloads.area_within(area, *lk.vertical)) for lk in chain.links)


def _roots(chains: list[areas.Chain]) -> list[str]:
    """The root credentials of the chains, by jti, in the order of the query (SB-0732)."""
    return [jti for _, jti in sorted({ch.credential.index: ch.credential.claims["jti"] for ch in chains}.items())]


def _area_identification(area: payloads.AreaView, entries: dict[str, dict]) -> dict | None:
    """The Identification the fleet holds for a cooperative zone: that of its flight when it covers one, with its aircraft
    part; for an area of several flights, the operator part of the fleet's identification of one of its operator's flights."""
    if len(area.flight_ids) == 1:
        return (entries.get(area.flight_ids[0]) or {}).get("identification")
    for entry in entries.values():
        ident = entry.get("identification")
        if ident is not None and entry["operator_id"] == area.operator_id:
            return {"operator": ident["operator"]}
    return None


def compute_ois_id(vector: dict, held: Held) -> dict:
    """An identification query received by an OIS (SB-0710 to SB-0733)."""
    ctx = held.context
    body = vector["input"]["body"]
    time = held.time
    # Gate 1
    if envelope.too_large(body, envelope.MAX_QUERY_BODY):
        return refusal("request-too-large", 413, 1, False)
    if ctx.get("address_over_limit"):
        return refusal("rate-limited", 429, 1, False, retry_after=True)
    # Gate 2
    g2 = gate2(held, body)
    if isinstance(g2, dict):
        return g2
    parsed, claims = g2
    iss = claims["iss"]
    # Gates 3 to 5 as for an area query.
    listings = held.listings_of(iss)
    if not listings:
        return refusal("unauthenticated", 401, 3, False)
    x5c = parsed.header["x5c"]
    if not envelope.thumbprint_matches(parsed.header):
        return refusal("unauthenticated", 401, 4, False)
    result = held.listing_result(x5c, iss, listings)
    if result is None:
        return refusal("unauthenticated", 401, 4, False)
    if not jws.verify(parsed, result.path[0].public_key()):
        return refusal("unauthenticated", 401, 5, False)
    # Gate 6
    last = ctx.get("last_id_query", {}).get(iss)
    if last is not None and time - last < MIN_INTERVAL:
        return refusal("rate-limited", 429, 6, False, retry_after=True, retry_after_s=max(1, MIN_INTERVAL - (time - last)))
    authorizations = claims["authorizations"]
    query = claims["query"]
    flight_ids, zone_ids = query.get("flight_ids", []), query.get("zone_ids", [])

    def is_credential(compact: str) -> bool:
        try:
            return "parent" not in jws.parse(compact).claims
        except jws.JwsError:
            return True

    if len(flight_ids) + len(zone_ids) > MAX_IDS or sum(1 for c in authorizations if is_credential(c)) > MAX_CREDENTIALS:
        return refusal("too-complex", 413, 6, True, relied_on=relied_on(held, iss))
    # Gate 7
    auths, chains, counted = check_chains(held, claims, authorizations, x5c)
    uncounted = [a for a in auths if a.index not in counted]
    if not chains:
        return refusal("credential-invalid", 403, 7, True, rejected=[a.rejected() for a in uncounted], relied_on=relied_on(held, iss))
    warnings = [{"code": "credential-rejected", **a.rejected()} for a in uncounted]
    kept = [ch for ch in chains if all("identification" in a.claims["scopes"] for a in ch)]
    if not kept:
        return refusal("scope-not-granted", 403, 7, True, relied_on=relied_on(held, iss))
    # Each chain is cut to its credential authority's statement, read in the version it pins first (SB-0716).
    chain_objs, chain_versions = [], []
    for ch in kept:
        authority = ch[0].authority
        version = held.counting_pins(authority)[0]
        chain_map = areas.BoundaryMap(held.boundary_maps[version])
        usable = usable_regions(authority, chain_map, held.state_of(authority["iss"]).code)
        chain_objs.append(areas.Chain([a.link for a in ch], authority, usable, chain_map))
        chain_versions.append(version)
    for ch in chain_objs:
        for region in ch.capped:
            warnings.append({"code": "region-dropped", "reason": "capped", "region": region, "jti": ch.credential.claims["jti"]})
        if len(ch.links) == 2:  # a delegation naming more than its credential (SB-0669)
            for region in ch.links[1].names:
                if region not in ch.links[0].names:
                    warnings.append({"code": "region-dropped", "reason": "outside-authorization", "region": region,
                                     "jti": ch.links[1].claims["jti"]})
    # The test of each ID, on its own (SB-0720 to SB-0724).
    receipt = ctx["receipts"].get(iss, [])
    fleet = held.fleet
    entries = {f["flight_id"]: f for f in fleet["flights"]}  # a flight's ID and operator are read from its entry
    views = {fid: payloads.read_fleet_flight(f) for fid, f in entries.items()}  # None where the OIS holds no position
    all_areas = payloads.zone_ids_of(fleet["cooperative_zones"])
    results = []
    for fid in flight_ids:
        entry = entries.get(fid)
        if entry is None or entry["operator_id"] not in receipt:
            results.append({"id": fid, "status": "not-available"})
            continue
        view = views[fid]
        by_position = areas.flight_chains(chain_objs, view, areas.exact_inside) if view is not None else []
        own = [ar for ar in all_areas.values() if fid in ar.flight_ids and _current(ar, time)]
        by_area = [ch for ch in chain_objs if any(_flight_area_route(ch, entry["operator_id"], view, ar) for ar in own)]
        covering = [ch for ch in chain_objs if ch in by_position or ch in by_area]
        if not covering:
            results.append({"id": fid, "status": "not-available"})
            continue
        # The result carries the Identification the fleet holds for the flight; `aircraft` follows what it holds.
        ident = entry.get("identification")
        results.append({"id": fid, "status": "identified", "credentials": _roots(covering),
                        "by": "position" if by_position else "cooperative-zone", "aircraft": payloads.has_aircraft(ident),
                        **({"identification": ident} if ident is not None else {})})
    for aid in zone_ids:
        ar = all_areas.get(aid)
        if ar is None or ar.operator_id not in receipt or not _current(ar, time):
            results.append({"id": aid, "status": "not-available"})
            continue
        passed = areas.area_chains(chain_objs, ar)
        if not passed:
            results.append({"id": aid, "status": "not-available"})
            continue
        ident = _area_identification(ar, entries)
        # SB-0733 with SB-0732: the aircraft only when the area belongs to one flight and the fleet holds an Identification of
        # that flight that gives an aircraft: an OIS gives only the aircraft it holds.
        results.append({"id": aid, "status": "identified", "credentials": _roots(passed),
                        "aircraft": len(ar.flight_ids) == 1 and payloads.has_aircraft(ident),
                        **({"identification": ident} if ident is not None else {})})
    accepted, seen = [], set()
    for ch in kept:
        for a in ch:
            if a.index not in seen:
                seen.add(a.index)
                accepted.append({"jti": a.claims["jti"], "exp": a.claims["exp"]})
    return {
        "outcome": "accepted", "status": 200,
        "chains": [{"authorizations": [a.claims["jti"] for a in ch], "regions": co.by_name, "capped": co.capped,
                    "boundary_map": v} for ch, co, v in zip(kept, chain_objs, chain_versions)],
        "accepted": accepted, "warnings": once(warnings), "results": results, "relied_on": relied_on(held, iss),
    }


def _chains_of(request: jws.Parsed, accepted: set[str], client: str) -> list[list[areas.Link]]:
    """The chains the client can rebuild from its request's authorizations that the answer accepted: a credential
    whose subject is the client, or a credential and a delegation of the client under it."""
    parsed = []
    for i, compact in enumerate(request.claims["authorizations"]):
        try:
            c = jws.parse(compact).claims
        except jws.JwsError:
            continue
        if c.get("jti") in accepted:
            parsed.append(areas.Link.of(i, c))
    credentials = [lk for lk in parsed if "parent" not in lk.claims]
    chains = [[c] for c in credentials if c.claims.get("sub") == client]
    for d in (lk for lk in parsed if "parent" in lk.claims):
        chains += [[c, d] for c in credentials if c.claims.get("series") == d.claims["parent"] and d.claims.get("sub") == client]
    return chains


def _operator_ok(chain: list[areas.Link], operator_id: str) -> bool:
    return all(not lk.limit_error and (lk.operators is None or operator_id in lk.operators) for lk in chain)


def _vertical_ok(chain: list[areas.Link], view: payloads.PositionView) -> bool:
    for lk in chain:
        if lk.vertical is not None:
            if not payloads.position_within(view, *lk.vertical):
                return False
    return True


def outside_every_chain(covering: list[list[areas.Link]], operator: str, view: payloads.PositionView | None) -> bool:
    """Decision 0051, point 8: the operator or the position is outside the limits of every chain the result names. The
    position is that of a held view, and only when the client holds one."""
    return bool(covering) and all(not _operator_ok(ch, operator) or (view is not None and not _vertical_ok(ch, view)) for ch in covering)


def compute_client_id(vector: dict, held: Held) -> dict:
    """An identification answer received by a data client (SB-0740 to SB-0744)."""
    inp, ctx = vector["input"], held.context
    request_jws = inp["request"]
    request = jws.parse(request_jws)
    response, claims, early = read_answer(held, inp, request, request_jws, ID_RESPONSE_TYP, "messages/id-response.json")
    if early is not None:
        return early
    iss = claims["iss"]
    result = held.check_cert(response.header["x5c"], iss, None, None)
    if not envelope.thumbprint_matches(response.header) or not result.ok or not jws.verify(response, result.path[0].public_key()):
        return discarded("signature-invalid")
    if iss != ctx["check_in"]["ois"] or not envelope.endpoint_listed(inp["answered_from"], ctx["check_in"]["endpoints"]):
        return discarded("signer-mismatch")
    sha = jws.b64url(hashlib.sha256(request_jws.encode("ascii")).digest())
    bound = claims["request"]
    if (claims["aud"] != ctx["client"] or bound["jti"] != request.claims["jti"] or bound["sha256"] != sha
            or envelope.skewed(claims["iat"], held.time)):
        return discarded("request-mismatch")
    # SB-0741: exactly one result for each ID asked.
    query = request.claims["query"]
    asked = sorted(query.get("flight_ids", []) + query.get("zone_ids", []))
    given = sorted(r.get("flight_id") or r.get("zone_id") for r in claims["results"])
    if asked != given:
        return discarded("content-invalid")
    receipt = set(ctx["check_in"]["operators"])
    accepted = {a["jti"] for a in claims["accepted"]}
    chains = _chains_of(request, accepted, ctx["client"])
    held_views = payloads.held_positions(ctx.get("held_positions", []))
    anomalies = []
    for r in claims["results"]:
        if r.get("status") != "identified":
            continue
        is_flight = "flight_id" in r
        key, rid = ("flight", r["flight_id"]) if is_flight else ("zone", r["zone_id"])
        ident = r.get("identification")
        operator = payloads.identification_operator(ident)
        if operator not in receipt:
            anomalies.append({key: rid, "reason": "operator"})
        elif not set(r.get("credentials", [])) <= accepted:
            anomalies.append({key: rid, "reason": "credentials"})
        elif held.schemas.errors("payloads/identification.json", ident):
            anomalies.append({key: rid, "reason": "payload"})
        elif is_flight:
            covering = [ch for ch in chains if ch[0].claims["jti"] in r["credentials"]]
            view = held_views.get(rid)
            if outside_every_chain(covering, operator, view):
                anomalies.append({key: rid, "reason": "area"})
    # No list explains an anomaly here: the rerun reads no list.
    return finish(anomalies, held, claims, set(), level_not_met(held, response.header["x5c"], iss))
