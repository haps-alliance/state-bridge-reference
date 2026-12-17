"""The client role (SB-0690 to SB-0697): check an answer against the request it answers."""
from __future__ import annotations

import hashlib
import json

from cryptography.hazmat.primitives import serialization

from .. import geometry, jws, payloads
from ..constants import ERROR_CODES
from . import areas, envelope
from .held import Held
from .ois import chain_listed

TOLERANCE_NM = 0.25  # P-30


PROBLEM_TYP = "sb-problem+jwt"
PROBLEM_PREFIX = "urn:sb:problem:"
# The codes V0 sends only signed (section 9's table, SB-0917): an error with one of them that comes unsigned is not the error it claims to be.
SIGNED_ONLY_CODES = ("too-complex", "credential-invalid", "scope-not-granted", "area-outside-scope", "ois-not-authorized", "ois-blocked")


def discarded(fault: str) -> dict:
    return {"outcome": "discarded", "fault_report": fault}


def unreported() -> dict:
    """An answer discarded with no report: its jti cannot be read, so there is nothing to name; the rejection is
    logged only (SB-0933, decision 0049 points 1 and 5)."""
    return {"outcome": "discarded"}


def _malformed(held: Held, claims) -> dict:
    """Discarded as not the message expected: reported `malformed`, or logged only when its jti cannot be read."""
    jti = claims.get("jti") if isinstance(claims, dict) else None
    return discarded("malformed") if isinstance(jti, str) and not held.schemas.errors("common/uuid.json", jti) else unreported()


def error_class(code: str, status: int) -> str | None:
    """What a sender does about an error it received (section 9): the class of its code when V0 lists it, and by its HTTP
    status when it does not (SB-0916; decision 0064: a code of a later minor is no reason to refuse the error)."""
    return envelope.class_of(code) if code in ERROR_CODES else envelope.class_by_status(status)


def unsigned_error(held: Held, response: dict) -> dict:
    """An unsigned error received in place of an answer (a 429, a 503 or a 401 at any gate, section 9): its body is problem
    details of the form of the schema, with the status the response carries; one that is not is discarded and logged. The
    sender acts by the class of its code, or by its status for a code it does not know (SB-0916)."""
    try:
        body = json.loads(response["body"])
    except ValueError:
        return unreported()
    if not isinstance(body, dict) or held.schemas.errors("common/problem-details.json", body) or body["status"] != response["status"]:
        return unreported()
    code = body["type"][len(PROBLEM_PREFIX):]
    if code in SIGNED_ONLY_CODES:  # SB-0917: unsigned, with a code V0 sends only signed
        return unreported()
    cls = error_class(code, response["status"])
    return unreported() if cls is None else {"outcome": "accepted", "code": code, "class": cls}


def signed_error(parsed: jws.Parsed, request: jws.Parsed, request_jws: str, held: Held, answered_from: str, status: int = 200) -> dict:
    """A signed error received in place of an answer (SB-0152), checked as the answer it stands in for: its claims, its
    signature and certificate, its audience, its binding to the request, its time, its signer and the endpoint it came
    from (decision 0049, point 4). One that fails is discarded and logged, and the request counts as unanswered: no
    fault report is owed about it (point 5; SB-0930 and SB-0697 name an answer or a receipt only)."""
    ctx = held.context
    claims = parsed.claims
    if not isinstance(claims, dict) or held.schemas.errors("messages/problem.json", claims):
        return unreported()
    iss = claims["iss"]
    result = held.check_cert(parsed.header["x5c"], iss, None, None)
    if not envelope.thumbprint_matches(parsed.header) or not result.ok or not jws.verify(parsed, result.path[0].public_key()):
        return unreported()
    if iss != ctx["check_in"]["ois"] or not envelope.endpoint_listed(answered_from, ctx["check_in"]["endpoints"]):
        return unreported()
    sha = jws.b64url(hashlib.sha256(request_jws.encode("ascii")).digest())
    bound, problem = claims.get("request"), claims.get("problem")
    now = held.time
    if (claims["aud"] != ctx["client"] or envelope.skewed(claims["iat"], now)
            or not isinstance(bound, dict) or bound.get("jti") != request.claims["jti"] or bound.get("sha256") != sha
            or not isinstance(problem, dict) or not str(problem.get("type", "")).startswith(PROBLEM_PREFIX)):
        return unreported()
    code = problem["type"][len(PROBLEM_PREFIX):]
    cls = error_class(code, status)
    return unreported() if cls is None else {"outcome": "accepted", "code": code, "class": cls}


def read_answer(held: Held, inp: dict, request: jws.Parsed, request_jws: str, typ: str, schema: str):
    """The front of every answer check: is the response the message expected? Returns (response, claims, None) for one
    that is, else (None, None, outcome): a signed error's, or a discard with the fault code that fits (decision 0049,
    point 1). The signature, the signer and the binding are the caller's."""
    if inp["response"].get("content_type") == "application/problem+json":  # an unsigned error: no report is owed about it either
        return None, None, unsigned_error(held, inp["response"])
    try:
        response = jws.parse(inp["response"]["body"])
    except jws.JwsError:
        # Not a message that can be read, a member name twice included (SB-5102: nothing is read from it, its jti neither, so
        # there is nothing to name, SB-0697): logged only.
        return None, None, unreported()
    claims = response.claims
    if not isinstance(claims, dict):
        return None, None, unreported()
    if response.header.get("typ") == PROBLEM_TYP:  # a signed error: no report is ever owed about it (decision 0049, point 5)
        if envelope.forbidden_header(response.header) or held.schemas.errors("common/jws-header.json", response.header):
            return None, None, unreported()
        return None, None, signed_error(response, request, request_jws, held, inp["answered_from"], inp["response"].get("status", 200))
    if held.schemas.errors("common/jws-header.json", response.header):  # the whole header is format (SB-0138 and the schema)
        return None, None, _malformed(held, claims)
    status, content_type = inp["response"].get("status", 200), inp["response"].get("content_type", "application/jose")
    if response.header.get("typ") != typ or status != 200 or content_type != "application/jose":
        return None, None, _malformed(held, claims)
    # Only a payload that fails its own schema is left to an anomaly of its flight or area (SB-0695); every other
    # part of the claims must read as the answer's schema, or the answer is not the message expected.
    if held.schemas.errors_without_payloads(schema, claims):
        return None, None, _malformed(held, claims)
    # Decision 0055, point 2: an sb_ver that names a core major the receiver does not support is not the message expected.
    if not envelope.core_supported(claims["sb_ver"], held.context["supported_versions"]):
        return None, None, _malformed(held, claims)
    return response, claims, None


# Decision 0055, point 18: one view per request. The anomalies a client's rerun finds by the lists it holds: a flight or a
# cooperative zone outside the chains' shapes ("area"), and an item the OIS dropped that the client's chains would keep
# or partly keep ("dropped"). They rest on the statement (regions, caps, pins), the client lists (who is listed) and the
# revocation lists, which are the copies the answer's `relied_on` names. A newer copy held by the client can explain
# them; a wrong operator, an unaccepted credential, a payload that fails its schema and an index out of range rest on
# no list, and are reported whatever the client holds.
LIST_EXPLAINED = {"area", "dropped"}


def stale_view(held: Held, relied_on) -> list[dict]:
    """The lists the client holds at a higher `seq` than the answer's `relied_on` names for that issuer and kind."""
    relied_on = relied_on if isinstance(relied_on, dict) else {}
    found: list[dict] = []

    def compare(issuer: str, kind: str, answer_seq: int, mine: dict | None) -> None:
        if mine is not None and mine["seq"] != answer_seq:  # another copy than the answer names (SB-5620)
            found.append({"issuer": issuer, "list": kind, "answer_seq": answer_seq, "held_seq": mine["seq"]})

    for e in relied_on.get("authority_statements", []):
        compare(e["issuer"], "authority-statement", e["seq"], held.statements.get(e["issuer"]))
    for e in relied_on.get("client_lists", []):
        mine = max((x for x in (held.latest_list(k, e["issuer"]) for k in ("data-clients", "entity-clients")) if x),
                   key=lambda x: x["seq"], default=None)
        compare(e["issuer"], mine["list"] if mine else "data-clients", e["seq"], mine)
    for e in relied_on.get("revocation_lists", []):
        compare(e["issuer"], "revocations", e["seq"], held.revocation_list(e["issuer"]))
    return found


def level_not_met(held: Held, x5c: list[str], signer: str) -> list[str]:
    """SB-5623, SB-0748: the authorities, in order, whose data-client list names this client and sets a minimum level that the
    signing certificate does not reach (SB-0230, as the statement of the authority maps its policies). The certificate has
    passed the check of section 2 at no level; the level is judged list by list."""
    found: list[str] = []
    for ls in held.listings_of(held.context["client"]):
        if ls.min_level is None or ls.authority in found:
            continue
        statement = held.statements.get(ls.authority)
        result = held.check_cert(x5c, signer, None, ls.min_level, policy_levels=statement.get("policy_levels") if statement else None)
        if not result.ok and result.reason == "level":
            found.append(ls.authority)
    return found


def finish(anomalies: list[dict], held: Held, claims: dict, explained: set[str], below_level: list[str] = ()) -> dict:
    """The outcome of an accepted answer. With a newer copy held, the client applies its own copy to what it keeps, notes
    the difference in `stale_view`, and sends no fault report for the anomalies that difference explains (point 18)."""
    out = {"outcome": "accepted", "anomalies": anomalies}
    # An answer with a warning is an answer in part, a warning it does not know included (SB-0923), and an authorization it
    # rejects counts as rejected for the sub-reason it gives, one it does not know included (SB-0924).
    warnings = claims.get("warnings") or []
    if warnings:
        out["answered"] = "in-part"
    rejected = [{"jti": w.get("jti"), "reason": w["reason"]} for w in warnings
                if w.get("code") == "credential-rejected" and isinstance(w.get("reason"), str)]
    if rejected:
        out["authorizations_rejected"] = rejected
    # A region or an item a warning says was dropped stays dropped, for the reason as given, a reason it does not know
    # included (decision 0064, point 7); no label is compared, so no reason is an anomaly of its own.
    dropped = [{**{k: w[k] for k in ("index", "region") if k in w}, "reason": w["reason"]} for w in warnings
               if w.get("code") == "region-dropped" and isinstance(w.get("reason"), str)]
    if dropped:
        out["dropped"] = dropped
    stale = stale_view(held, claims.get("relied_on"))
    if stale:
        out["stale_view"] = stale
    if [a for a in anomalies if not (stale and a["reason"] in explained)]:
        out["fault_report"] = "content-invalid"
    if below_level:
        # The answer is kept (SB-5623). The one `level-not-met` report waits for a later answer when another report is owed now
        # about this one (SB-0933).
        out["level_not_met"] = list(below_level)
        out.setdefault("fault_report", "level-not-met")
    return out


def _inner(poly, point) -> bool:
    """The point lies inside the shape and at least the tolerance from its edge: inside the shape taken 0.25 NM inward."""
    return geometry.contains(poly, point) and geometry.distance_nm(point, poly) >= TOLERANCE_NM


def _deep(item_shapes, shapes) -> tuple[bool, bool]:
    """(inside, meets) of an item against the shapes of a link, each shape taken TOLERANCE_NM inward (SB-0696).
    An approximation of an inward offset: inside needs every vertex well inside one shape and no edge across its edge;
    meets needs one vertex of the item well inside some shape."""
    inside = bool(item_shapes) and all(
        any(geometry.polygon_inside(p, s) and all(_inner(s, v) for v in p) for s in shapes) for p in item_shapes)
    meets = any(_inner(s, v) for p in item_shapes for s in shapes for v in p)
    return inside, meets


def reclassify(item: areas.Item, chains: list[areas.Chain]) -> str | None:
    """Decision 0026 again, for a request item the OIS dropped, with the chains' shapes taken 0.25 NM inward (SB-0696):
    kept, partial or None. A named region a chain grants by name is kept without a shape test."""
    relations = []
    for chain in chains:
        inside = meets = True
        for link in chain.links:
            if item.region is not None and item.region in chain.link_names(link, True):
                continue
            i, m = _deep(item.shapes, link.polygons if item.region is not None else chain.link_shapes(link))
            inside, meets = inside and i, meets and m
        if item.region is not None:
            ok_ = item.region in chain.usable
            inside, meets = inside and ok_, meets and ok_
        else:
            i, m = _deep(item.shapes, chain.pseudo_shapes())
            inside, meets = inside and i, meets and m
        relations.append((inside, meets))
    if any(i for i, _ in relations):
        return "kept"
    if any(m for _, m in relations):
        return "partial"
    return None


def tolerant_meet(a, b) -> bool:
    """Two polygons meet, or come within the tolerance of each other: the 'intersects' of a cooperative zone's test,
    taken 0.25 NM outward of the shape (SB-5606)."""
    if geometry.polygons_meet(a, b):
        return True
    return any(geometry.distance_nm(v, b) <= TOLERANCE_NM for v in a) or any(geometry.distance_nm(v, a) <= TOLERANCE_NM for v in b)


def area_passes_chain(chain: areas.Chain, area: payloads.AreaView) -> bool:
    """SB-0673 and SB-0674 within 0.25 NM: the area meets a shape of every link and of the cut, and passes the operator
    and vertical limits of every link, an area's barometric range meeting a limit as it does at the OIS."""
    for shapes in chain.all_shape_sets():
        if not any(tolerant_meet(area.outline, s) for s in shapes):
            return False
    for link in chain.links:
        if link.limit_error:
            return False
        if link.operators is not None and area.operator_id not in link.operators:
            return False
        if link.vertical is not None and not payloads.area_within(area, *link.vertical):
            return False
    return True


def _forms_chain(links: list) -> bool:
    """A chain is a credential, or a credential and a delegation that derives from it: the delegation's `parent` is the
    credential's `series` and its issuer is the credential's subject (SB-0351, SB-0349)."""
    cl = [lk.claims for lk in links]
    if len(cl) == 1:
        return "parent" not in cl[0]
    return len(cl) == 2 and "parent" not in cl[0] and cl[1].get("parent") == cl[0].get("series") and cl[1].get("iss") == cl[0].get("sub")


def compute_client(vector: dict, held: Held) -> dict:
    inp, ctx = vector["input"], held.context
    request_jws = inp["request"]
    request = jws.parse(request_jws)
    response, claims, early = read_answer(held, inp, request, request_jws, "sb-area-response+jwt", "messages/area-response.json")
    if early is not None:
        return early
    # Signature and certificate, as gate 4 and gate 5, with no CA rule and no level.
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

    # Rebuild the chains listed in area_applied from the request's own authorizations. Each is cut to the
    # statement of its own credential authority (decision 0032) and read in the version it names, which that
    # statement must pin; a chain that fails either counts for nothing (decision 0033). The request's items
    # are read in the request's version.
    version = request.claims["query"].get("boundary_map")
    bmap = areas.BoundaryMap(held.boundary_maps[version]) if version in held.boundary_maps else None
    parsed_auths = {}
    for i, compact in enumerate(request.claims["authorizations"]):
        try:
            c = jws.parse(compact).claims
        except jws.JwsError:
            continue
        parsed_auths[c.get("jti")] = (i, c)
    chains = []
    anomalies = []
    for position, listed in enumerate(claims["area_applied"]["chains"]):
        links = []
        for jti in listed["authorizations"]:
            if jti in parsed_auths:
                links.append(areas.Link.of(*parsed_auths[jti]))
        if len(links) != len(listed["authorizations"]):
            # SB-0696: a chain naming an authorization the request did not carry
            anomalies.append({"chain": position, "reason": "area-applied"})
            continue
        if not _forms_chain(links):  # SB-0696: authorizations that form no chain
            anomalies.append({"chain": position, "reason": "area-applied"})
            continue
        # SB-5611: a chain of which a link does not grant `positions`, or is not in date at the answer's `iat`, counts for nothing.
        if any("positions" not in lk.claims.get("scopes", []) or not lk.claims["nbf"] <= claims["iat"] <= lk.claims["exp"] for lk in links):
            continue
        statement = held.statements.get(links[0].claims.get("iss"))
        named = listed["boundary_map"]
        if statement is None or named not in held.counting_pins(statement) or named not in held.boundary_maps:
            continue
        # A chain whose state does not list this client, or whose listing the request's certificate fails,
        # counts for nothing (SB-5611).
        entity = links[1].claims.get("iss") if len(links) == 2 else None
        if not chain_listed(held, ctx["client"], request.header["x5c"], statement["iss"], entity):
            continue
        chain_map = areas.BoundaryMap(held.boundary_maps[named])
        chains.append(areas.Chain(links, statement, areas.usable_regions(statement, chain_map, held.state_of(statement["iss"]).code), chain_map))
    query = request.claims["query"]
    items_in = [] if query["areas"] == "all" else query["areas"]
    wildcard = query["areas"] == "all"
    live_shapes = []
    for entry in claims["area_applied"]["items"]:
        if entry["status"] in ("kept", "partial") and isinstance(entry["index"], int) and 0 <= entry["index"] < len(items_in):
            item = items_in[entry["index"]]
            if "region" in item:
                live_shapes.extend(bmap.shapes(item["region"]) if bmap is not None else [])
            else:
                live_shapes.append(payloads.read_polygon(item["polygon"]))
    inside = areas.tolerant_inside(TOLERANCE_NM)
    receipt = set(ctx["check_in"]["operators"])
    accepted = {a["jti"] for a in claims["accepted"]}
    band = payloads.read_vertical(query["vertical"]) if "vertical" in query else None  # the request's altitude band (SB-0612)
    for f in claims.get("flights", []):
        pos = f["position"]
        fid = payloads.flight_named(pos)
        if not isinstance(pos, dict) or payloads.operator_named(pos) not in receipt:
            anomalies.append({"flight": fid, "reason": "operator"})
        elif not set(f["credentials"]) <= accepted:
            anomalies.append({"flight": fid, "reason": "credentials"})
        elif held.schemas.errors("payloads/position.json", pos):
            anomalies.append({"flight": fid, "reason": "payload"})
        else:
            view = payloads.read_position(pos)
            point = (view.lat, view.lng)
            in_item = wildcard or any(inside(s, point) for s in live_shapes)
            # SB-0694 with SB-0612: either altitude within the band, the numbers as they stand, with no tolerance.
            in_band = band is None or payloads.position_within(view, *band)
            # SB-0694: through a chain whose root credential the flight is tagged with, not through any chain the answer states.
            tagged = [ch for ch in chains if ch.credential.claims["jti"] in f["credentials"]]
            if not (in_band and in_item and areas.flight_chains(tagged, view, inside)):
                anomalies.append({"flight": fid, "reason": "area"})
    for a in claims.get("cooperative_zones", []):
        area = a["zone"]
        aid = payloads.area_named(area)
        if not isinstance(area, dict) or payloads.operator_named(area) not in receipt:
            anomalies.append({"zone": aid, "reason": "operator"})
        elif held.schemas.errors("payloads/cooperative-zone.json", area):
            anomalies.append({"zone": aid, "reason": "payload"})
        elif geometry.valid_polygon(payloads.read_cooperative_zone(area).outline) is not None:  # SB-0695, SB-0662
            anomalies.append({"zone": aid, "reason": "payload"})
        else:
            view = payloads.read_cooperative_zone(area)
            # SB-5606: the tests of SB-0673 and SB-0674, within the tolerance, and the request's band: the area's barometric
            # range meets it (decision 0061).
            in_item = wildcard or any(tolerant_meet(view.outline, s) for s in live_shapes)
            in_band = band is None or payloads.area_within(view, *band)
            in_time = view.time_end >= claims["iat"]  # SB-5606: not past its end time at the answer's `iat`
            if not (in_item and in_band and in_time and any(area_passes_chain(c, view) for c in chains)):
                anomalies.append({"zone": aid, "reason": "area"})
    # SB-0696: the area applied lies within the request (each region its own shape), and no item dropped would be kept or partly outside.
    for entry in claims["area_applied"]["items"]:
        index = entry["index"]
        if not isinstance(index, int) or not 0 <= index < len(items_in):
            anomalies.append({"item": index, "reason": "area-applied"})
        elif entry["status"] == "dropped":
            item = items_in[index]
            shapes = bmap.shapes(item["region"]) if "region" in item and bmap is not None else (
                [payloads.read_polygon(item["polygon"])] if "polygon" in item else [])
            if reclassify(areas.Item(index, item.get("region"), shapes), chains) is not None:
                anomalies.append({"item": index, "reason": "dropped"})
    named = {e["index"] for e in claims["area_applied"]["items"] if isinstance(e["index"], int)}
    anomalies += [{"item": i, "reason": "area-applied"} for i in range(len(items_in)) if i not in named]  # SB-0696
    return finish(anomalies, held, claims, LIST_EXPLAINED, level_not_met(held, response.header["x5c"], iss))
