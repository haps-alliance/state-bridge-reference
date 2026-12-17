"""The OIS role: an area query through gates 1 to 7, the area applied, the selection and the answer."""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization

from .. import geometry, jws, payloads
from . import areas, envelope
from .envelope import LEEWAY
from .held import Held

MIN_INTERVAL = 5  # P-32
MAX_CREDENTIALS, MAX_REGIONS, MAX_VERTICES, MAX_FLIGHTS = 64, 50, 1000, 2000
AUTH_TYP = "sb-authorization+jwt"


def refusal(code: str, status: int, gate: int, signed: bool, **extra) -> dict:
    return envelope.refusal(code, status, signed, gate=gate, **extra)


def gate2(vector: dict, held: Held, body: str):
    """Returns (parsed, claims) or a refusal dict."""
    ctx = held.context
    time = held.time
    parsed = envelope.read(body, "sb-area-query+jwt", held.schemas)
    if parsed is None:
        return refusal("malformed", 400, 2, False)
    claims = parsed.claims
    status = envelope.version_status(claims.get("sb_ver"), ctx["supported_versions"], held.schemas)
    if status == "malformed":
        return refusal("malformed", 400, 2, False)
    if status == "unsupported-version":
        return refusal("unsupported-version", 400, 2, False, versions=ctx["supported_versions"])
    if held.schemas.errors("messages/area-query.json", claims):
        return refusal("malformed", 400, 2, False)
    if claims["aud"] != ctx["ois"]:
        return refusal("unauthenticated", 401, 2, False)
    if envelope.skewed(claims["iat"], time):
        return refusal("clock-skew", 401, 2, False, time=time)
    if claims["exp"] != claims["iat"] + 30:
        return refusal("malformed", 400, 2, False)
    if claims["exp"] + LEEWAY < time:
        return refusal("clock-skew", 401, 2, False, time=time)
    query = claims["query"]
    version = query.get("boundary_map")
    if version is not None and version not in held.pinned_by_any():
        return refusal("malformed", 400, 2, False)
    areas_ = query["areas"]
    items = [] if areas_ == "all" else areas_
    for item in items:
        if "region" in item:
            bmap = held.boundary_maps.get(version)
            if bmap is None or item["region"] not in {r["region"] for r in bmap["regions"]}:
                return refusal("malformed", 400, 2, False)
    for item in items:
        if "polygon" in item and geometry.valid_polygon(payloads.read_polygon(item["polygon"]), crossing=False) is not None:
            return refusal("malformed", 400, 2, False)
    if "vertical" in query:
        try:
            lo, hi = payloads.read_vertical(query["vertical"])
        except payloads.PayloadError:
            return refusal("malformed", 400, 2, False)
        if lo > hi:
            return refusal("malformed", 400, 2, False)
    if envelope.replayed(claims["jti"], ctx.get("replay", []), time):
        return refusal("unauthenticated", 401, 2, False)
    return parsed, claims


@dataclass
class Auth:
    index: int
    jti: str | None = None
    claims: dict | None = None
    kind: str | None = None
    reason: str | None = None
    extra: dict = field(default_factory=dict)
    cert: object = None
    x5c: list = field(default_factory=list)
    authority: dict | None = None
    link: areas.Link | None = None
    parents: list["Auth"] = field(default_factory=list)  # for a delegation: the valid parent credentials

    def fail(self, reason: str, **extra) -> "Auth":
        self.reason, self.extra = reason, extra
        return self

    @property
    def valid(self) -> bool:
        return self.reason is None

    def rejected(self) -> dict:
        d = {"index": self.index}
        if self.jti:
            d["jti"] = self.jti
        d["reason"] = self.reason
        d.update(self.extra)
        return d


def cert_sub_reason(reason: str) -> str:
    """SB-0253: the sub-reason of an authorization whose signer fails the certificate check, by what failed: `revoked` for a
    certificate of its path on its CA's CRL; `crl-stale` for a CA of its path whose CRL is past its grace, or of which no
    CRL is held (SB-0262, SB-0263, decisions 0059 and 0064); `signature-invalid` for anything else."""
    if reason == "revoked":
        return "revoked"
    if reason in ("crl-stale", "crl-missing"):
        return "crl-stale"
    return "signature-invalid"


def _invalid_polygon(claims: dict) -> bool:
    """SB-0341, SB-0662: the authorization holds a polygon with crossing edges, a repeated vertex or a last vertex equal to its
    first. Read only once its claims pass the schema."""
    return any(geometry.valid_polygon(payloads.read_polygon(p)) is not None for p in claims.get("airspace", {}).get("polygons", []))


def examine(held: Held, index: int, compact: str) -> Auth:
    """The checks of one authorization that need nothing from the others, in the order of decision 0027."""
    a = Auth(index)
    try:
        parsed = jws.parse(compact)
    except jws.JwsError:
        return a.fail("malformed")
    claims = parsed.claims
    a.claims = claims
    if isinstance(claims.get("jti"), str):
        a.jti = claims["jti"]
    if held.schemas.errors("common/jws-header.json", parsed.header) or parsed.header.get("typ") != AUTH_TYP:
        return a.fail("malformed")
    # Decision 0055, point 3: an sb_ver that fails its schema first, then an unknown claim, then the purpose, then the rest.
    if "sb_ver" in claims and held.schemas.errors("common/sb-ver.json", claims["sb_ver"]):
        return a.fail("malformed")
    known = held.schemas.files["messages/authorization.json"]["properties"]
    unknown = sorted(k for k in claims if k not in known)
    # Decision 0060: `airspace` names regions and polygons only, so `airspace.boundary_map` is a claim the schema does not name.
    if not unknown and isinstance(claims.get("airspace"), dict):
        members = known["airspace"]["properties"]
        unknown = sorted("airspace." + k for k in claims["airspace"] if k not in members)
    if unknown:
        return a.fail("unknown-claim", claim=unknown[0], sb_ver=claims.get("sb_ver"))
    if claims.get("purpose") != "state-bridge":  # decision 0048, point 4: no purpose is another purpose
        return a.fail("wrong-purpose")
    if held.schemas.errors("messages/authorization.json", claims) or _invalid_polygon(claims):
        return a.fail("malformed")
    a.kind = "delegation" if "parent" in claims else "credential"
    if a.kind == "credential":
        a.authority = held.statements.get(claims["iss"])
        if a.authority is None:
            return a.fail("issuer-not-trusted")
        held.note(held.used_statements, (claims["iss"], a.authority["seq"]))
    x5c = parsed.header["x5c"]
    a.x5c = x5c
    if a.authority:
        state = held.state_of(claims["iss"])
        cert_result = held.check_cert(x5c, claims["iss"], state.cas, None, anchors=state.anchors, authorization=compact)
    else:
        # A delegation's signer runs under the anchors of the state its ID names (SB-0257).
        cert_result = held.check_cert(x5c, claims["iss"], None, None, anchors=held.anchors_for(claims["iss"]),
                                      authorization=compact)
    if not cert_result.ok:
        return a.fail(cert_sub_reason(cert_result.reason))
    leaf = cert_result.path[0]
    a.cert = leaf
    if parsed.header["x5t#S256"] != jws.thumbprint(leaf.public_bytes(serialization.Encoding.DER)):
        return a.fail("signature-invalid")
    if not jws.verify(parsed, leaf.public_key()):
        return a.fail("signature-invalid")
    # SB-1025: the signature and the signer's certificate verify: the time of the first verification is recorded, whatever
    # becomes of the other checks and of the chain, and kept until the authorization expires (so not for an expired one).
    if a.jti and isinstance(claims.get("exp"), int) and held.time - LEEWAY <= claims["exp"]:
        held.record_verified(a.jti, compact)
    time = held.time
    if time + LEEWAY < claims["nbf"]:
        return a.fail("not-yet-valid")
    if time - LEEWAY > claims["exp"]:
        return a.fail("expired")
    if claims["nbf"] < leaf.not_valid_before_utc.timestamp() or claims["exp"] > leaf.not_valid_after_utc.timestamp():
        return a.fail("outlives-signer")
    # Decision 0060: an authorization names no version. A credential counts only when its authority's statement pins some
    # version at a hash this receiver configured (SB-0668, SB-0536); a delegation under one that does not has no valid parent.
    if a.authority and not held.counting_pins(a.authority):
        return a.fail("boundary-map-unknown")
    a.link = areas.Link.of(index, claims)
    if a.link.limit_error:
        return a.fail("limit-not-evaluable")
    return a


def _revoked_by(held: Held, issuer: str, claims: dict) -> str | None:
    """None when the issuer's unexpired revocation list is held and does not list the authorization."""
    rl = held.revocation_list(issuer)
    if rl is None or held.time > rl["exp"] + LEEWAY:
        return "no-revocation-list"
    held.note(held.used_revocation_lists, (issuer, rl["seq"]))
    if claims["jti"] in rl["jtis"] or claims["series"] in rl["series"]:
        return "revoked"
    return None


def chain_listed(held: Held, issuer: str, x5c: list[str], authority: str, entity: str | None = None) -> bool:
    """SB-0354: the state of the chain's credential (authority) lists the issuer, on its data-client list or,
    for a chain through entity, on that entity's client list, and the issuer's certificate passes that listing.
    Shared by the OIS and the client role (SB-5611). Notes the lists it reads, named or not, for relied_on (SB-0682)."""
    dc = held.latest_list("data-clients", authority)
    if dc:
        held.note(held.used_client_lists, (dc["iss"], dc["seq"]))
        ent = next((e for e in dc.get("entities", []) if e["id"] == entity), None) if entity else None
        ec = held.latest_list("entity-clients", entity) if ent and "client_list" in ent else None
        if ec:
            held.note(held.used_client_lists, (ec["iss"], ec["seq"]))
    listings = [ls for ls in held.listings_of(issuer) if ls.authority == authority and ls.entity in (None, entity)]
    return held.listing_result(x5c, issuer, listings) is not None


def check_chains(held: Held, claims: dict, authorizations: list[str], x5c: list[str]):
    """Gate 7. Returns (auths, chains, counted) where each chain is a list of Auth; x5c is the request's own."""
    iss = claims["iss"]
    auths = [examine(held, i, c) for i, c in enumerate(authorizations)]
    credentials = [a for a in auths if a.kind == "credential"]
    for a in credentials:
        if a.valid:
            reason = _revoked_by(held, a.claims["iss"], a.claims)
            if reason:
                a.fail(reason)
    delegations = [a for a in auths if a.kind == "delegation"]
    for d in delegations:
        if not d.valid:
            continue
        candidates = [c for c in credentials if c.valid and c.claims["series"] == d.claims["parent"] and c.claims["sub"] == d.claims["iss"]]
        if not candidates:
            d.fail("no-valid-parent")
            continue
        delegable = [c for c in candidates if c.claims.get("delegable") is True]
        if not delegable:
            d.fail("not-delegable")
            continue
        first_failure = None
        for c in delegable:
            client_list = held.client_list_of(c.claims["iss"])
            if client_list:
                held.note(held.used_client_lists, (client_list["iss"], client_list["seq"]))
            entry = next((e for e in client_list["entities"] if e["id"] == d.claims["iss"]), None) if client_list else None
            if entry is None:
                reason = "no-revocation-list"
            elif not held.check_cert(d.x5c, d.claims["iss"], entry.get("ca", client_list["ca"]), None,
                                     anchors=held.anchors_for(d.claims["iss"]), authorization=authorizations[d.index]).ok:
                reason = "signature-invalid"  # SB-0355: not through a CA the parent's list names for the entity
            else:
                reason = _revoked_by(held, d.claims["iss"], d.claims)
            if reason is None:
                d.parents.append(c)
            elif first_failure is None:
                first_failure = reason
        if not d.parents:
            d.fail(first_failure or "no-revocation-list")
    chains: list[list[Auth]] = []
    for c in credentials:
        if c.valid and c.claims["sub"] == iss:
            chains.append([c])
    for d in delegations:
        if d.valid and d.claims["sub"] == iss:
            chains.extend([p, d] for p in d.parents)
    chains.sort(key=lambda ch: (ch[0].index, len(ch), ch[-1].index))
    counted = {a.index for ch in chains for a in ch}
    for a in auths:
        if a.valid and a.index not in counted:
            a.fail("wrong-subject")
    # Last: the chain's state must list the issuer, and the issuer's certificate pass that listing (SB-0354).
    chains = [ch for ch in chains if chain_listed(held, iss, x5c, ch[0].claims["iss"], ch[1].claims["iss"] if len(ch) == 2 else None)]
    listed = {a.index for ch in chains for a in ch}
    for a in auths:
        if a.valid and a.index in counted and a.index not in listed:
            a.fail("client-not-listed")
    return auths, chains, listed


def once(warnings: list[dict]) -> list[dict]:
    """Each warning once, two that agree in every member being one (SB-0685, SB-0717)."""
    seen, out = set(), []
    for w in warnings:
        key = json.dumps(w, sort_keys=True)
        if key not in seen:
            seen.add(key)
            out.append(w)
    return out


def relied_on(held: Held, iss: str) -> dict:
    # Each data-client list and entity client list that names the issuer, in the one copy a receiver holds of each:
    # the latest of its issuer and kind; then each one read to check a chain (SB-0682).
    latest = [held.latest_list(kind, issuer) for kind in ("data-clients", "entity-clients")
              for issuer in dict.fromkeys(x["iss"] for x in held.lists if x.get("list") == kind)]
    naming = [x for x in latest if x and any(c["id"] == iss for c in x.get("clients", []))]
    return {
        "authority_statements": [{"issuer": i, "seq": n} for i, n in held.used_statements],
        "client_lists": [{"issuer": i, "seq": n} for i, n in
                         dict.fromkeys([(x["iss"], x["seq"]) for x in naming] + held.used_client_lists)],
        "revocation_lists": [{"issuer": i, "seq": s} for i, s in held.used_revocation_lists],
        "crls": [{"issuer": i, "number": n} for i, n in held.relied_crls(
            held.used_statements, [(x["iss"], x["seq"]) for x in naming] + held.used_client_lists, held.used_revocation_lists)],
    }


def compute_ois(vector: dict, held: Held) -> dict:
    ctx = held.context
    body = vector["input"]["body"]
    time = held.time
    # Gate 1
    if envelope.too_large(body, envelope.MAX_QUERY_BODY):
        return refusal("request-too-large", 413, 1, False)
    if ctx.get("address_over_limit"):
        return refusal("rate-limited", 429, 1, False, retry_after=True)
    # Gate 2
    g2 = gate2(vector, held, body)
    if isinstance(g2, dict):
        return g2
    parsed, claims = g2
    iss = claims["iss"]
    # Gate 3: any data-client list or entity client list that names the issuer (decisions 0042, 0043).
    listings = held.listings_of(iss)
    if not listings:
        return refusal("unauthenticated", 401, 3, False)
    # Gate 4: the certificate passes at least one of those listings, under the anchors of the state its ID names.
    x5c = parsed.header["x5c"]
    if not envelope.thumbprint_matches(parsed.header):
        return refusal("unauthenticated", 401, 4, False)
    result = held.listing_result(x5c, iss, listings)
    if result is None:
        return refusal("unauthenticated", 401, 4, False)
    # Gate 5
    if not jws.verify(parsed, result.path[0].public_key()):
        return refusal("unauthenticated", 401, 5, False)
    # Gate 6
    last = ctx.get("last_accepted", {}).get(iss)
    if last is not None and time - last < MIN_INTERVAL:
        return refusal("rate-limited", 429, 6, False, retry_after=True, retry_after_s=max(1, MIN_INTERVAL - (time - last)))
    authorizations = claims["authorizations"]

    def is_credential(compact: str) -> bool:
        try:
            return "parent" not in jws.parse(compact).claims
        except jws.JwsError:
            return True

    query = claims["query"]
    items_in = [] if query["areas"] == "all" else query["areas"]
    regions = sum(1 for i in items_in if "region" in i)
    vertices = sum(len(i["polygon"]["vertices"]) for i in items_in if "polygon" in i)
    if sum(1 for c in authorizations if is_credential(c)) > MAX_CREDENTIALS or regions > MAX_REGIONS or vertices > MAX_VERTICES:
        return refusal("too-complex", 413, 6, True, relied_on=relied_on(held, iss))
    # Crossing edges are tested only now, the sender known and its vertices capped (decision 0030).
    for item in items_in:
        if "polygon" in item and geometry.valid_polygon(payloads.read_polygon(item["polygon"])) is not None:
            return refusal("malformed", 400, 6, True, relied_on=relied_on(held, iss))
    # Gate 7
    auths, chains, counted = check_chains(held, claims, authorizations, x5c)
    reliance = lambda: relied_on(held, iss)  # noqa: E731
    uncounted = [a for a in auths if a.index not in counted]
    if not chains:
        return refusal("credential-invalid", 403, 7, True, rejected=[a.rejected() for a in uncounted], relied_on=reliance())
    warnings = [{"code": "credential-rejected", **a.rejected()} for a in uncounted]
    # Area applied
    positive = [ch for ch in chains if all("positions" in a.claims["scopes"] for a in ch)]
    if not positive:
        return refusal("scope-not-granted", 403, 7, True, relied_on=reliance())
    # The request's items are read in the request's version: gate 2 refused a named region without one.
    # Each chain's regions are read in the version its own statement pins, which the answer names per
    # chain (decisions 0006, 0028, 0033).
    version = query.get("boundary_map")
    bmap = areas.BoundaryMap(held.boundary_maps[version]) if version is not None else None
    chain_objs, chain_versions = [], []
    for ch in positive:
        authority = ch[0].authority
        chain_versions.append(areas.chain_version(held.counting_pins(authority), version))
        chain_map = areas.BoundaryMap(held.boundary_maps[chain_versions[-1]])
        usable = areas.usable_regions(authority, chain_map, held.state_of(authority["iss"]).code)
        chain_objs.append(areas.Chain([a.link for a in ch], authority, usable, chain_map))
    for ch in chain_objs:
        for region in ch.capped:
            warnings.append({"code": "region-dropped", "reason": "capped", "region": region, "jti": ch.credential.claims["jti"]})
        if len(ch.links) == 2:  # a delegation naming more than its credential: answered for the overlap, with a warning (3.43)
            for region in ch.links[1].names:
                if region not in ch.links[0].names:
                    warnings.append({"code": "region-dropped", "reason": "outside-authorization", "region": region, "jti": ch.links[1].claims["jti"]})
    items: list[areas.Item] = []
    for i, item in enumerate(items_in):
        if "region" in item:
            items.append(areas.Item(i, item["region"], bmap.shapes(item["region"])))
        else:
            items.append(areas.Item(i, None, [payloads.read_polygon(item["polygon"])]))
    item_status = []
    for item in items:
        status = areas.classify(item, chain_objs)
        if status is None:
            reason = "capped" if areas.classify(item, chain_objs, cut=False) is not None else "outside-authorization"
            item_status.append({"index": item.index, "status": "dropped", "reason": reason})
            w = {"code": "region-dropped", "reason": reason, "index": item.index}
            if item.region is not None:
                w["region"] = item.region
            warnings.append(w)
        else:
            item_status.append({"index": item.index, "status": status})
    if items and all(s["status"] == "dropped" for s in item_status):
        return refusal("area-outside-scope", 403, 7, True, relied_on=reliance())
    live = [item for item, s in zip(items, item_status) if s["status"] != "dropped"]
    wildcard = query["areas"] == "all"
    if wildcard and not any(all(shapes for shapes in ch.all_shape_sets()) for ch in chain_objs):
        return refusal("area-outside-scope", 403, 7, True, relied_on=reliance())

    def in_items(point) -> bool:
        return wildcard or any(geometry.contains(s, point) for it in live for s in it.shapes)

    # Selection
    receipt = ctx["receipts"].get(iss, [])
    fleet = held.fleet
    band = payloads.read_vertical(query["vertical"]) if "vertical" in query else None
    flight_ids, zone_ids = query.get("flight_ids"), query.get("zone_ids")
    all_areas = [payloads.read_cooperative_zone(e["zone"]) for e in fleet["cooperative_zones"]]
    named_flights = set(flight_ids or [])
    for ar in all_areas:
        if zone_ids and ar.zone_id in zone_ids:
            named_flights.update(ar.flight_ids)
    content = query["content"]
    flights, credentials_of = [], {}
    if content["positions"]:
        for f in fleet["flights"]:
            view = payloads.read_fleet_flight(f)
            if view is None:  # the OIS holds no position: it knows the flight only through a cooperative zone (SB-0721)
                continue
            if view.operator_id not in receipt or not in_items((view.lat, view.lng)):
                continue
            passed = areas.flight_chains(chain_objs, view, areas.exact_inside)
            if not passed:
                continue
            if band is not None and not payloads.position_within(view, *band):
                continue
            if (flight_ids or zone_ids) and view.flight_id not in named_flights:
                continue
            flights.append(view.flight_id)
            roots = sorted({ch.credential.index: ch.credential.claims["jti"] for ch in passed}.items())
            credentials_of[view.flight_id] = [jti for _, jti in roots]
    truncated = len(flights) > MAX_FLIGHTS
    if truncated:
        warnings.append({"code": "truncated", "count": len(flights) - MAX_FLIGHTS})
        flights = flights[:MAX_FLIGHTS]
        credentials_of = {k: credentials_of[k] for k in flights}
    coop = []
    if content["cooperative_zones"]:
        for ar in all_areas:
            # Current and superseded areas until their time_end, upcoming ones included (decision 0047).
            if ar.operator_id not in receipt or time > ar.time_end:
                continue
            if zone_ids:
                if ar.zone_id not in zone_ids:
                    continue
            elif flight_ids and not set(flight_ids) & set(ar.flight_ids):
                continue
            if not (wildcard or any(geometry.polygons_meet(ar.outline, s) for it in live for s in it.shapes)):
                continue
            passed = areas.area_chains(chain_objs, ar)
            if not passed:
                continue
            if band is not None and not payloads.area_within(ar, *band):
                continue
            inside_item = wildcard or any(geometry.polygon_inside(ar.outline, s) for it in live for s in it.shapes)
            coop.append({"zone": ar.zone_id, "extends_beyond": not (inside_item and areas.area_inside_chain(passed, ar))})
    receipt_ops = []
    known = {o["id"]: o for o in fleet["operators"]}
    for op in receipt:
        o = known.get(op)
        # SB-5600: an operator of the receipt that the OIS no longer answers for is reported not complete, `since` the receipt's `iat`.
        receipt_ops.append(copy.deepcopy(o) if o else {"id": op, "complete": False, "since": ctx["receipt_times"][iss]})
    accepted, seen = [], set()
    for ch in positive:
        for a in ch:
            if a.index not in seen:
                seen.add(a.index)
                accepted.append({"jti": a.claims["jti"], "exp": a.claims["exp"]})
    return {
        # boundary_map is None when the answer leaves it out (SB-5608).
        "outcome": "accepted", "status": 200, "boundary_map": version, "items": item_status,
        "chains": [{"authorizations": [a.claims["jti"] for a in ch], "regions": co.by_name, "capped": co.capped,
                    "boundary_map": v} for ch, co, v in zip(positive, chain_objs, chain_versions)],
        "accepted": accepted, "warnings": once(warnings), "operators": receipt_ops, "truncated": truncated,
        "flights": flights, "flight_count": len(flights), "flight_credentials": credentials_of,
        "cooperative_zones": coop, "relied_on": reliance(), "first_verified": dict(held.verified),
    }
