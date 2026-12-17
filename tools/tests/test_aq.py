"""The area-query suite's wave 1 vectors, and the verifier changes they needed (TV-AQ-046 to TV-AQ-111).

Each `check_*` function states, from the requirements, what the verifier must compute for some vectors. A test runs it
on the real verifier; the table of mutations runs it on a mutant of the verifier, built in memory from the source of
the module with one change, and the check must fail. No file is edited, so no stale bytecode can hide a red.
"""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from conftest import REPO
from protocol_helpers import VREL, WORLD
from sbtools import geometry, jws, payloads
from sbtools.ids import det_uuid
from sbtools.verifier import areas, client, held as _held, ois
from sbtools.verifier.client import compute_client
from sbtools.verifier.ois import compute_ois

SUITE = REPO / VREL / "suites" / "aq"
MANIFEST = REPO / VREL / "manifest.json"
T = WORLD["time"]
F = lambda n: det_uuid("flight:" + n)  # noqa: E731
A = lambda n: det_uuid("area:" + n)  # noqa: E731
J = lambda n: det_uuid(n)  # noqa: E731


def vec(n: int) -> dict:
    return json.loads((SUITE / f"TV-AQ-{n:03d}.json").read_text(encoding="utf-8"))


def run_ois(n: int, fn=None) -> dict:
    v = vec(n)
    return (fn or compute_ois)(v, _held.load(v, REPO))


def run_client(n: int, fn=None) -> dict:
    v = vec(n)
    return (fn or compute_client)(v, _held.load(v, REPO))


def mutant(module, *pairs: tuple[str, str]):
    """The module with each (old, new) replacement made once, compiled and run in memory under a name of its own."""
    path = Path(module.__file__)
    source = path.read_text(encoding="utf-8")
    for old, new in pairs:
        assert source.count(old) == 1, f"{old!r} is not exactly once in {path.name}"
        source = source.replace(old, new)
    name = module.__name__ + "_mutant"
    ns = types.ModuleType(name)
    ns.__dict__.update(__file__=str(path), __package__=module.__package__)
    sys.modules[name] = ns
    try:
        exec(compile(source, str(path), "exec"), ns.__dict__)
    finally:
        del sys.modules[name]
    return ns


def refusal(status, code, signed, klass, **kw) -> dict:
    return {"outcome": "refused", "status": status, "code": code, "signed": signed, "class": klass, **kw}


def ids(out: dict, key: str = "flights") -> set:
    return set(out[key])


def areas_of(out: dict) -> set:
    return {a["zone"] for a in out["cooperative_zones"]}


# ----------------------------------------------------------------------------------------------------- the checks
def check_authorization_leeway(ois_fn=None):
    nbf30, nbf31, exp30, exp31 = (run_ois(n, ois_fn) for n in (46, 47, 48, 49))
    assert nbf30["outcome"] == "accepted" and nbf30["accepted"][0]["jti"] == J("C1-nbf30"), "nbf 30 s ahead counts"
    assert nbf31["code"] == "credential-invalid" and nbf31["rejected"][0]["reason"] == "not-yet-valid", "nbf 31 s ahead does not"
    assert nbf31["rejected"][1]["reason"] == "no-valid-parent"
    assert exp30["outcome"] == "accepted" and exp30["accepted"][0]["exp"] == T - 30, "expired 30 s ago counts"
    assert exp31["code"] == "credential-invalid" and exp31["rejected"][0]["reason"] == "expired", "expired 31 s ago does not"


def check_wildcard_is_the_union(ois_fn=None):
    out = run_ois(66, ois_fn)
    assert out["outcome"] == "accepted" and out["items"] == []
    assert ids(out) == {F("F1"), F("F4"), F("F20")}, "flights inside either state's regions; F2, 30 NM north of XAAA, is in none"
    assert out["flight_credentials"][F("F20")] == [J("CB2")], "F20 is State B's alone"
    assert out["flight_credentials"][F("F1")] == [J("C1")]
    assert [c["authorizations"][0] for c in out["chains"]] == [J("C1"), J("CB2")]


def check_altitude_band_filters(ois_fn=None):
    wide, narrow = run_ois(67, ois_fn), run_ois(68, ois_fn)
    assert ids(wide) == {F("F1")}, "F4, in XAAB, is below the band, F2 above it"
    assert areas_of(wide) == {A("CA1")}, "areas whose barometric range overlaps the band and that reach XAAA or XAAB: CA2 does not"
    assert ids(narrow) == {F("F1")}, "F1's pressure altitude is in the band, F4 is below it"
    assert narrow["cooperative_zones"] == []


def check_filters_are_a_union(ois_fn=None):
    both, flights_only = run_ois(71, ois_fn), run_ois(72, ois_fn)
    assert ids(both) == {F("F1"), F("F4")}, "the flight named and the flight of the area named"
    assert areas_of(both) == {A("CA1")}
    assert ids(flights_only) == {F("F1")} and areas_of(flights_only) == {A("CA1")}


def check_area_lifecycle(ois_fn=None):
    # SB-5612 with decision 0047: current and superseded areas until their end time, upcoming ones included.
    lifecycle, aging = run_ois(111, ois_fn), run_ois(70, ois_fn)
    assert areas_of(lifecycle) == {A("CA11"), A("CA12"), A("CA13")}, "current, superseded and upcoming; not CA14"
    assert areas_of(aging) == {A("CA4")}, "CA3's end time has passed"


def check_label_changes_nothing(ois_fn=None):
    assert "label" in jws.parse(vec(73)["input"]["body"]).claims["query"]
    assert "label" not in jws.parse(vec(1)["input"]["body"]).claims["query"]
    assert run_ois(73, ois_fn) == run_ois(1, ois_fn)


def check_per_address_rate(ois_fn=None):
    assert run_ois(50, ois_fn) == refusal(429, "rate-limited", False, "wait", gate=1, retry_after=True)


def check_not_a_jws(ois_fn=None):
    for n in (51, 52, 53):
        assert run_ois(n, ois_fn) == refusal(400, "malformed", False, "fix", gate=2), n


def check_polygon_rules(ois_fn=None):
    for n in (59, 60, 61):
        assert run_ois(n, ois_fn) == refusal(400, "malformed", False, "fix", gate=2), n
    consulted = {  # gate 3 consulted the list naming the issuer, gate 4 the CRLs (SB-0682, SB-0907)
        "authority_statements": [], "client_lists": [{"issuer": "urn:sb:test:authority-a", "seq": 12}],
        "revocation_lists": [],
        "crls": [{"issuer": "CN=TEST-ONLY State A Issuing CA,O=State A TEST,C=XA", "number": 118},
                 {"issuer": "CN=TEST-ONLY State Bridge Root CA,O=State Bridge TEST,C=XX", "number": 3}]}
    assert run_ois(62, ois_fn) == refusal(400, "malformed", True, "fix", gate=6, relied_on=consulted), \
        "crossing edges: signed, after gate 6"


def check_replay_window(ois_fn=None):
    assert run_ois(64, ois_fn) == refusal(401, "unauthenticated", False, "stop", gate=2), "65 s old is a replay"
    assert run_ois(65, ois_fn)["outcome"] == "accepted", "66 s old is not"


def check_three_links(ois_fn=None):
    out = run_ois(83, ois_fn)
    assert out["outcome"] == "accepted"
    assert [c["authorizations"] for c in out["chains"]] == [[J("C1"), J("D1")]]
    assert out["warnings"] == [{"code": "credential-rejected", "index": 2, "jti": J("D7"), "reason": "no-valid-parent"}]
    assert J("D7") not in {a["jti"] for a in out["accepted"]}


def check_great_circle_edge(ois_fn=None):
    for n in (75, 76):
        out = run_ois(n, ois_fn)
        assert out["items"] == [{"index": 0, "status": "partial"}], n
        assert ids(out) == {F("G1"), F("G3")}, f"TV-AQ-{n:03d}: G1 is inside the great-circle edge, G2 outside"


def check_limits(ois_fn=None):
    operator_b, operator_a, vertical = (run_ois(n, ois_fn) for n in (79, 80, 81))
    assert ids(operator_b) == {F("F4")} and operator_b["cooperative_zones"] == []
    assert ids(operator_a) == {F("F1")} and areas_of(operator_a) == {A("CA1")}
    assert ids(vertical) == {F("F1")} and areas_of(vertical) == {A("CA1")}


def check_area_reference_mismatch(ois_fn=None):
    out = run_ois(82, ois_fn)
    assert out["outcome"] == "accepted"
    assert ids(out) == {F("F1"), F("F4")}, "F1 passes on its pressure altitude, F4 on both"
    assert areas_of(out) == {A("CA1")}, "CA1's barometric range, 15,000 to 22,000 m, overlaps the limits 16,800 to 17,900 m"
    assert [c["authorizations"] for c in out["chains"]] == [[J("C1"), J("D1-vb")]], "the authorization counts"
    assert out["warnings"] == []


def check_client_checks(client_fn=None):
    discarded = lambda code: {"outcome": "discarded", "fault_report": code}  # noqa: E731
    expected = {91: discarded("signature-invalid"), 92: discarded("request-mismatch"), 93: discarded("request-mismatch"),
                94: discarded("request-mismatch"), 95: discarded("request-mismatch"),
                96: {"outcome": "accepted", "anomalies": []},
                97: discarded("signer-mismatch"), 98: discarded("signer-mismatch"), 110: {"outcome": "accepted", "anomalies": []}}
    for n, want in expected.items():
        assert run_client(n, client_fn) == want, n
    out = run_client(99, client_fn)
    assert out["anomalies"] == [{"flight": F("F4"), "reason": "operator"}, {"zone": A("CB1"), "reason": "operator"}]
    assert out["fault_report"] == "content-invalid"


def check_client_area_geometry(client_fn=None):
    assert run_client(104, client_fn) == {"outcome": "accepted", "anomalies": []}, "0.13 NM beyond: within 0.25 NM"
    assert run_client(105, client_fn) == {"outcome": "accepted", "anomalies": [{"zone": A("CN2"), "reason": "area"}],
                                          "fault_report": "content-invalid"}, "0.49 NM beyond: dropped"


def check_client_area_applied(client_fn=None):
    assert run_client(102, client_fn)["anomalies"] == [{"item": 1, "reason": "area-applied"}]
    assert run_client(103, client_fn)["anomalies"] == [{"item": 1, "reason": "dropped"}]


def check_signed_error(client_fn=None):
    assert run_client(107, client_fn) == {"outcome": "accepted", "code": "scope-not-granted", "class": "stop"}
    assert run_client(108, client_fn) == {"outcome": "discarded"}
    assert run_client(109, client_fn) == {"outcome": "discarded"}


def check_payloads_are_anomalies(client_fn=None):
    """SB-0695: an answer with a payload that fails its schema is kept; the item is the anomaly."""
    assert run_client(100, client_fn) == {"outcome": "accepted", "anomalies": [{"flight": F("F1"), "reason": "payload"}],
                                          "fault_report": "content-invalid"}
    assert run_client(101, client_fn) == {"outcome": "accepted", "anomalies": [{"zone": A("CP1"), "reason": "payload"}],
                                          "fault_report": "content-invalid"}


# ----------------------------------------------------------------------------------------------------- the tests
def test_authorization_leeway():
    check_authorization_leeway()


def test_wildcard_is_the_union():
    check_wildcard_is_the_union()


def test_altitude_band_filters():
    check_altitude_band_filters()


def test_filters_are_a_union():
    check_filters_are_a_union()


def test_area_lifecycle():
    check_area_lifecycle()


def test_label_changes_nothing():
    check_label_changes_nothing()


def test_per_address_rate_at_gate_1():
    check_per_address_rate()


def test_not_a_jws():
    check_not_a_jws()


def test_polygon_rules():
    check_polygon_rules()


def test_replay_window():
    check_replay_window()


def test_three_links_are_no_chain():
    check_three_links()


def test_great_circle_edge():
    check_great_circle_edge()


def test_limits():
    check_limits()


def test_area_reference_mismatch():
    check_area_reference_mismatch()


def test_client_checks():
    check_client_checks()


def test_client_area_geometry():
    check_client_area_geometry()


def test_client_area_applied():
    check_client_area_applied()


def test_signed_error_is_checked_by_its_binding():
    check_signed_error()


def test_a_payload_that_fails_its_schema_is_an_anomaly():
    check_payloads_are_anomalies()


def test_order_of_gates_5_and_6():
    """SB-0646: a request that fails gate 5 is refused there, though its client's last request was 3 s ago."""
    assert run_ois(63) == refusal(401, "unauthenticated", False, "stop", gate=5)
    assert vec(63)["context"]["last_accepted"] == {"urn:sb:test:client-v": T - 3}


def test_chain_limits_in_the_unit():
    """SB-0664: operator and vertical limits are those of every link that carries one."""
    h = _held.load(vec(80), REPO)
    chain = areas.Chain([areas.Link.of(0, {"airspace": {"regions": ["XAAA"]}, "operators": ["a"], "vertical": {
        "lower": {"value": 1, "reference": "barometric"}, "upper": {"value": 5, "reference": "barometric"}}}),
        areas.Link.of(1, {"airspace": {"regions": ["XAAA"]}, "operators": ["a", "b"]})],
        h.statements["urn:sb:test:authority-a"], ["XAAA"], areas.BoundaryMap(h.boundary_maps["bm-1"]))
    at = lambda operator, geometric, barometric: payloads.PositionView("f", operator, 0, 5, 0.0, 0.0, geometric, barometric, False, False, "nominal")  # noqa: E731
    assert areas.passes_limits(chain, at("a", 3, 3)) and not areas.passes_limits(chain, at("b", 3, 3))
    assert not areas.passes_limits(chain, at("a", 6, 6))
    assert areas.passes_limits(chain, at("a", 3, 6)) and areas.passes_limits(chain, at("a", 6, 3)), "either altitude within the limits"


def _square(lat0, lat1, lng0, lng1):
    return [(lat0, lng0), (lat0, lng1), (lat1, lng1), (lat1, lng0)]


def test_tolerant_meet_and_reclassify_in_the_unit():
    """SB-5606, SB-0696: two squares 0.1 NM apart meet within 0.25 NM, 0.4 NM apart do not; a dropped item is
    reclassified with the chain's shapes taken inward."""
    base = _square(0.0, 1.0, 0.0, 1.0)
    near, far = _square(1.0017, 2.0, 0.0, 1.0), _square(1.0067, 2.0, 0.0, 1.0)  # 0.10 NM and 0.40 NM of latitude
    assert client.tolerant_meet(near, base) and not client.tolerant_meet(far, base)
    assert client.tolerant_meet(base, _square(0.5, 1.5, 0.5, 1.5))  # overlapping squares meet outright
    h = _held.load(vec(103), REPO)
    parsed = {c["jti"]: c for c in (jws.parse(a).claims for a in jws.parse(vec(103)["input"]["request"]).claims["authorizations"])}
    links = [areas.Link.of(0, parsed[J("C1")]), areas.Link.of(1, parsed[J("D1")])]
    statement = h.statements["urn:sb:test:authority-a"]
    bmap = areas.BoundaryMap(h.boundary_maps["bm-1"])
    chain = areas.Chain(links, statement, areas.usable_regions(statement, bmap, "xa"), bmap)
    region = lambda code: areas.Item(1, code, bmap.shapes(code))  # noqa: E731
    assert client.reclassify(region("XAAB"), [chain]) == "kept", "granted by name in both links"
    assert client.reclassify(region("XAAC"), [chain]) is None, "C1 grants it, D1 does not: dropped stays dropped"
    inside = areas.Item(0, None, [_square(0.3, 0.7, 0.3, 0.7)])
    across = areas.Item(0, None, [_square(0.3, 5.0, 0.3, 0.7)])
    outside = areas.Item(0, None, [_square(20.0, 21.0, 20.0, 21.0)])
    assert client.reclassify(inside, [chain]) == "kept"
    assert client.reclassify(across, [chain]) == "partial"
    assert client.reclassify(outside, [chain]) is None
    edge = areas.Item(0, None, [_square(0.3, 0.7, -0.0020, -0.0005)])  # 0.03 to 0.12 NM west of XAAA's own edge at 0 E
    assert client.reclassify(edge, [chain]) is None, "an item only at the edge is not kept or partly outside"


def test_new_cases_carry_a_basis_and_covers():
    cases = json.loads((SUITE / "cases.json").read_text(encoding="utf-8"))["cases"]
    new = [c for c in cases if int(c["id"][-3:]) > 45]
    assert [c["id"] for c in new] == [f"TV-AQ-{n:03d}" for n in range(46, 46 + len(new))]
    assert all(c.get("basis") and c["covers"] for c in new)
    assert all(c["basis"].count("SB-") >= 1 for c in new)


def test_reconciled_covers():
    """The pairs whose outcome the vector tests are in its covers; SB-0906 is not."""
    covers = {v["id"]: set(v["covers"]) for v in json.loads(MANIFEST.read_text(encoding="utf-8"))["vectors"]}
    for req, vectors in {"SB-0900": (2, 12, 14), "SB-0901": (5, 7), "SB-0902": (6, 11, 12, 13, 14), "SB-0905": (16, 17, 19, 20),
                         "SB-0908": (15,), "SB-0912": (18, 22, 37), "SB-0913": (17, 18, 22), "SB-0930": (24, 28),
                         "SB-0914": (2, 5, 7, 16, 19, 20), "SB-1012": (17, 38)}.items():
        for n in vectors:
            assert req in covers[f"TV-AQ-{n:03d}"], (req, n)
    assert "SB-0906" not in covers["TV-AQ-016"] and "SB-0906" not in covers["TV-AQ-017"]


# ----------------------------------------------------------------------------------------------------- mutations
def planar_contains(polygon, point):
    """Point in polygon on latitude and longitude as if they were plane coordinates: what SB-0662 forbids."""
    x, y = point[1], point[0]
    inside = False
    n = len(polygon)
    for i in range(n):
        (y1, x1), (y2, x2) = polygon[i], polygon[(i + 1) % n]
        if (y1 > y) != (y2 > y) and x < (x2 - x1) * (y - y1) / (y2 - y1) + x1:
            inside = not inside
    return inside


def _ois(*pairs):
    return lambda mp: {"ois_fn": mutant(ois, *pairs).compute_ois}


def _client(*pairs):
    return lambda mp: {"client_fn": mutant(client, *pairs).compute_client}


def _planar(mp):
    mp.setattr(geometry, "contains", planar_contains)
    return {}


def _tolerance_zero(mp):
    mp.setattr(client, "TOLERANCE_NM", 0)
    return {}


MUTATIONS = {
    "leeway 29 in examine": (check_authorization_leeway, _ois(
        ('if time + LEEWAY < claims["nbf"]:', 'if time + 29 < claims["nbf"]:'),
        ('if time - LEEWAY > claims["exp"]:', 'if time - 29 > claims["exp"]:'))),
    "the wildcard read as the first chain": (check_wildcard_is_the_union, _ois(
        ('positive = [ch for ch in chains if all("positions" in a.claims["scopes"] for a in ch)]',
         'positive = [ch for ch in chains if all("positions" in a.claims["scopes"] for a in ch)][:1]'))),
    "the band ignored": (check_altitude_band_filters, _ois(
        ('band = payloads.read_vertical(query["vertical"]) if "vertical" in query else None', "band = None"))),
    "the intersection used": (check_filters_are_a_union, _ois(
        ("named_flights.update(ar.flight_ids)", "named_flights.intersection_update(ar.flight_ids)"))),
    "superseded areas dropped": (check_area_lifecycle, _ois(
        ('            if ar.operator_id not in receipt or time > ar.time_end:\n', '            if ar.operator_id not in receipt or time > ar.time_end or ar.superseded:\n'))),
    "areas not started dropped": (check_area_lifecycle, _ois(
        ('            if ar.operator_id not in receipt or time > ar.time_end:\n', '            if ar.operator_id not in receipt or not ar.time_start <= time <= ar.time_end:\n'))),
    "the end time ignored": (check_area_lifecycle, _ois(
        ('            if ar.operator_id not in receipt or time > ar.time_end:\n', '            if ar.operator_id not in receipt:\n'))),
    "the label read as a region": (check_label_changes_nothing, _ois(
        ('    query = claims["query"]\n    items_in =',
         '    query = claims["query"]\n    if str(query.get("label", "")).startswith("XAAC"):\n        query = dict(query, areas=[{"region": "XAAC"}])\n    items_in ='))),
    "gate 6 used for the per-address rate": (check_per_address_rate, _ois(
        ('return refusal("rate-limited", 429, 1, False, retry_after=True)', 'return refusal("rate-limited", 429, 6, False, retry_after=True)'))),
    "gate 2 refusal removed when envelope.read returns None": (check_not_a_jws, _ois(
        ('    if parsed is None:\n        return refusal("malformed", 400, 2, False)\n', "    if parsed is None:\n        parsed = jws.parse(body)\n"))),
    "the crossing test moved to gate 2": (check_polygon_rules, _ois(
        ("payloads.read_polygon(item[\"polygon\"]), crossing=False)", "payloads.read_polygon(item[\"polygon\"]), crossing=True)"))),
    "gate 2 passes time - 1 to envelope.replayed": (check_replay_window, _ois(
        ('envelope.replayed(claims["jti"], ctx.get("replay", []), time)', 'envelope.replayed(claims["jti"], ctx.get("replay", []), time - 1)'))),
    # An OIS that accepts three links: a delegation of a valid delegation counts, with its grandparent credential in front
    # of it, and the listing test reads the entity of the middle link.
    "chains of three accepted": (check_three_links, _ois(
        ('        if not candidates:\n            d.fail("no-valid-parent")\n            continue\n',
         '        if not candidates:\n'
         '            via = [x for x in delegations if x.valid and x.parents and x.claims["series"] == d.claims["parent"]'
         ' and x.claims["sub"] == d.claims["iss"]]\n'
         '            if via:\n                d.parents.append(via[0])\n                continue\n'
         '            d.fail("no-valid-parent")\n            continue\n'),
        ('chains.extend([p, d] for p in d.parents)',
         'chains.extend(([p, d] if p.kind == "credential" else [q, p, d]) for p in d.parents'
         ' for q in (p.parents if p.kind != "credential" else [None]))'),
        ('ch[1].claims["iss"] if len(ch) == 2 else None', 'ch[1].claims["iss"] if len(ch) >= 2 else None'))),
    "the great-circle edge read as a parallel": (check_great_circle_edge, _planar),
    "vertical limits dropped from the chains": (check_limits, _ois(
        ("chain_objs.append(areas.Chain([a.link for a in ch], authority, usable, chain_map))",
         "chain_objs.append(areas.Chain([__import__(\"dataclasses\").replace(a.link, vertical=None) for a in ch], authority, usable, chain_map))"))),
    "the authorization dropped for any vertical limit": (check_area_reference_mismatch, _ois(
        ("    if a.link.limit_error:\n",
         "    if a.link.limit_error or a.link.vertical:\n"))),
    "the iat leeway removed from compute_client": (check_client_checks, _client(
        ('envelope.skewed(claims["iat"], held.time)', 'claims["iat"] != held.time'))),
    "the tolerance 0 in compute_client": (check_client_area_geometry, _tolerance_zero),
    "the area-applied check removed": (check_client_area_applied, _client(
        ('    for entry in claims["area_applied"]["items"]:\n        index = entry["index"]\n',
         '    for entry in []:\n        index = entry["index"]\n'))),
    "the binding of a signed error not checked": (check_signed_error, _client(
        ('bound.get("jti") != request.claims["jti"] or bound.get("sha256") != sha', "False"))),
    "a schema discard put back": (check_payloads_are_anomalies, _client(
        ("    # Only a payload that fails its own schema is left to an anomaly of its flight or area (SB-0695); every other\n",
         '    if held.schemas.errors("messages/area-response.json", claims):\n        return None, None, discarded("request-mismatch")\n'
         "    # Only a payload that fails its own schema is left to an anomaly of its flight or area (SB-0695); every other\n"))),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_turns_the_check_red(name, monkeypatch):
    check, apply = MUTATIONS[name]
    kwargs = apply(monkeypatch)
    with pytest.raises(Exception):
        check(**kwargs)
