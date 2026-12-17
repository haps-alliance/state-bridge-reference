"""The identification suite's verifier (sbtools/verifier/identification.py), against statements of section 7 written here.

Each `check_*` function states, from the requirements, what the verifier must compute for some vectors of TV-ID. The
expected values are written from SB-0705 to SB-0744, not copied from the vectors' own expected outcomes. A test runs a
check on the real verifier; the table of mutations runs it on a mutant of the module, built in memory from its source
with one change, and the check must fail. No file is edited, so no stale bytecode can hide a red.
"""
from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest

from conftest import REPO
from protocol_helpers import VREL, WORLD
from sbtools import jws
from sbtools.ids import det_uuid
from sbtools.verifier import held as _held, identification
from sbtools.verifier.identification import compute_client_id, compute_ois_id

SUITE = REPO / VREL / "suites" / "id"
T = WORLD["time"]
F = lambda n: det_uuid("flight:" + n)  # noqa: E731
A = lambda n: det_uuid("area:" + n)  # noqa: E731
J = lambda n: det_uuid(n)  # noqa: E731
UNKNOWN = det_uuid("unknown-flight")


def vec(n: int, fragment: str) -> dict:
    v = json.loads((SUITE / f"TV-ID-{n:03d}.json").read_text(encoding="utf-8"))
    assert fragment in v["title"], f"TV-ID-{n:03d} is {v['title']!r}"
    return v


def run_ois(n: int, fragment: str, fn=None) -> dict:
    v = vec(n, fragment)
    return (fn or compute_ois_id)(v, _held.load(v, REPO))


def run_client(n: int, fragment: str, fn=None) -> dict:
    v = vec(n, fragment)
    return (fn or compute_client_id)(v, _held.load(v, REPO))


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


def refusal(out: dict, status: int, code: str, signed: bool, klass: str, gate: int) -> None:
    assert out["outcome"] == "refused", out
    assert (out["status"], out["code"], out["signed"], out["class"], out["gate"]) == (status, code, signed, klass, gate), out


def accepted(out: dict) -> dict:
    assert out["outcome"] == "accepted" and out["status"] == 200, out
    return out


def statuses(out: dict) -> list[tuple[str, str]]:
    return [(r["id"], r["status"]) for r in out["results"]]


def by_id(out: dict) -> dict:
    return {r["id"]: r for r in out["results"]}


# ----------------------------------------------------------------------------------------------------- the checks
def check_gate_2_has_no_area_checks(ois_fn=None):
    # SB-0710: a query with a flight ID and no area passes gate 2; so does one that names a version no statement pins
    # and a region the map does not hold, since the query names no area.
    out = accepted(run_ois(1, "two flights, an unknown ID", ois_fn))
    assert statuses(out)[0] == (F("F1"), "identified")
    out = accepted(run_ois(6, "no area to check", ois_fn))
    assert statuses(out) == [(F("F1"), "identified")]
    # The typ is the identification query's: the area query's typ is malformed at gate 2.
    refusal(run_ois(5, "typ is the area query", ois_fn), 400, "malformed", False, "fix", 2)


def check_rate_5_s(ois_fn=None):
    # SB-0711: less than 5 s after the last identification query that passed gate 5 is refused, exactly 5 s is not.
    out = run_ois(11, "4 s after", ois_fn)
    refusal(out, 429, "rate-limited", False, "wait", 6)
    assert out["retry_after"] is True
    accepted(run_ois(12, "5 s after", ois_fn))
    # A query failing gate 5 is not rate-limited, whatever the last time.
    refusal(run_ois(10, "bad signature on a query sent 3 s", ois_fn), 401, "unauthenticated", False, "stop", 5)


def check_too_complex(ois_fn=None):
    # SB-0712 (P-26, P-17): 501 IDs in all, 251 flights and 250 areas, and 65 credentials are 413 too-complex, signed.
    v = vec(13, "501 IDs in all")
    q = jws.parse(v["input"]["body"]).claims["query"]
    assert (len(q["flight_ids"]), len(q["zone_ids"])) == (251, 250) and len(set(q["flight_ids"] + q["zone_ids"])) == 501
    refusal(run_ois(13, "501 IDs in all", ois_fn), 413, "too-complex", True, "fix", 6)
    # 500 in all is answered, one result per ID, each not available, in the order of SB-0731.
    v = vec(14, "500 IDs in all")
    q = jws.parse(v["input"]["body"]).claims["query"]
    assert (len(q["flight_ids"]), len(q["zone_ids"])) == (250, 250)
    out = accepted(run_ois(14, "500 IDs in all", ois_fn))
    assert [r["id"] for r in out["results"]] == q["flight_ids"] + q["zone_ids"]
    assert all(set(r) == {"id", "status"} and r["status"] == "not-available" for r in out["results"])
    # 65 credentials: C1 and 64 derived from it, each with its own jti and a one-certificate header, and D3.
    v = vec(15, "65 credentials")
    body = jws.parse(v["input"]["body"])
    auths = [jws.parse(a) for a in body.claims["authorizations"]]
    credentials = [a for a in auths if "parent" not in a.claims]
    assert len(credentials) == 65 and len(auths) == 66
    assert len({a.claims["jti"] for a in credentials}) == 65
    assert all(len(a.header["x5c"]) == 1 for a in credentials[1:])
    assert len(v["input"]["body"].encode()) < 256_000
    refusal(run_ois(15, "65 credentials", ois_fn), 413, "too-complex", True, "fix", 6)


def check_scope_identification(ois_fn=None):
    # SB-0715: C1 grants identification, D1 does not: the chain C1, D1 is no chain that grants it in every link.
    refusal(run_ois(17, "grants positions only", ois_fn), 403, "scope-not-granted", True, "stop", 7)
    # SB-0714: no valid chain at all is credential-invalid, with each authorization listed.
    out = run_ois(16, "has expired", ois_fn)
    refusal(out, 403, "credential-invalid", True, "stop", 7)
    assert [(r["index"], r["reason"]) for r in out["rejected"]] == [(0, "expired"), (1, "no-valid-parent")]


def check_cut_by_cap(ois_fn=None):
    # SB-0716, SB-0717: State A's statement 10 caps XAAB to positions: the chain keeps XAAA, XAAB is warned as capped,
    # and H, which lies in XAAB, the region the cut left out, is not available. F1 in XAAA is still identified.
    out = accepted(run_ois(18, "whose cap leaves out identification", ois_fn))
    assert out["chains"][0]["regions"] == ["XAAA"] and out["chains"][0]["capped"] == ["XAAB"]
    assert out["warnings"] == [{"code": "region-dropped", "reason": "capped", "region": "XAAB", "jti": J("C1")}]
    assert statuses(out) == [(F("F1"), "identified"), (F("H"), "not-available")]
    # Without the cap H would be identified (TV-ID-018 shares its chain with this one, bar the statement).
    assert out["relied_on"]["authority_statements"] == [{"issuer": "urn:sb:test:authority-a", "seq": 10}]


def check_by_route(ois_fn=None):
    # SB-0732: position when the latest position passes, else cooperative-zone.
    out = accepted(run_ois(1, "two flights, an unknown ID", ois_fn))
    r = by_id(out)
    assert r[F("F1")]["by"] == "position" and r[F("F3")]["by"] == "cooperative-zone"
    assert "by" not in r[A("CA1")]
    out = accepted(run_ois(24, "Within the chain’s vertical limits", ois_fn))
    r = by_id(out)
    assert r[F("F1")]["by"] == "position" and r[F("F3")]["by"] == "cooperative-zone"


def check_flight_area_route_limits(ois_fn=None):
    # SB-0721: a flight's limits are tested on its latest position by either route. F3 at 19,000 m is outside the
    # delegation's 20,000 to 30,000 m, though CA2's band (15,000 to 22,000 m) meets them: not available.
    out = accepted(run_ois(23, "A flight identified through its cooperative zone is tested on its own position", ois_fn))
    r = by_id(out)
    assert r[F("F3")] == {"id": F("F3"), "status": "not-available"}
    # The area asked by its ID is tested on its band (SB-0674): CA1's band meets the limits.
    assert r[A("CA1")]["status"] == "identified"
    # By position, the same limits refuse F1 at 18,000 m.
    out = accepted(run_ois(22, "below the chain’s vertical limits", ois_fn))
    assert statuses(out) == [(F("F1"), "not-available")]


def check_not_available(ois_fn=None):
    # SB-0724: exactly not-available, and nothing more, for each case the test world can build.
    unknown = accepted(run_ois(1, "two flights, an unknown ID", ois_fn))
    assert by_id(unknown)[UNKNOWN] == {"id": UNKNOWN, "status": "not-available"}
    outside = accepted(run_ois(21, "outside what the chain allows, with no cooperative zone", ois_fn))
    assert outside["results"] == [{"id": F("F7"), "status": "not-available"}]
    receipt = accepted(run_ois(28, "does not record", ois_fn))
    r = by_id(receipt)
    assert r[F("F4")] == {"id": F("F4"), "status": "not-available"} and r[A("CA7")] == {"id": A("CA7"), "status": "not-available"}
    assert r[F("F1")]["status"] == "identified"
    ended = accepted(run_ois(29, "An ended cooperative zone asked by its ID", ois_fn))
    r = by_id(ended)
    assert r[A("CA5")] == {"id": A("CA5"), "status": "not-available"} and r[A("CA1")]["status"] == "identified"
    superseded = accepted(run_ois(48, "A superseded cooperative zone asked by its ID", ois_fn))
    r = by_id(superseded)
    assert r[A("CA8")] == {"id": A("CA8"), "status": "not-available"} and r[A("CA9")]["status"] == "identified"
    only = accepted(run_ois(30, "only cooperative zone has ended", ois_fn))
    r = by_id(only)
    assert r[F("F5")] == {"id": F("F5"), "status": "not-available"} and r[F("F3")]["by"] == "cooperative-zone"
    # SB-0717: no warning about an ID.
    assert all(w["code"] != "not-available" for out in (unknown, outside, receipt, ended, superseded, only) for w in out["warnings"])


def check_limits(ois_fn=None):
    # SB-0721, SB-0722: operator limits and vertical limits, barometric, a flight passing on either altitude (decision 0061).
    out = accepted(run_ois(25, "names an operator", ois_fn))
    r = by_id(out)
    assert [r[i]["status"] for i in (F("F1"), F("F4"), A("CA1"), A("CA7"))] == ["not-available", "identified", "not-available", "identified"]
    out = accepted(run_ois(26, "barometric reference", ois_fn))
    r = by_id(out)
    assert [r[i]["status"] for i in (F("F1"), F("F3"), A("CA1"))] == ["identified", "not-available", "identified"]
    out = accepted(run_ois(27, "band lies below", ois_fn))
    assert [s for _, s in statuses(out)] == ["not-available", "not-available"]


def check_results_order(ois_fn=None):
    # SB-0731: flights first, then areas, each list in the query's order (the flight list is neither ascending nor descending by ID).
    v = vec(32, "not sorted")
    q = jws.parse(v["input"]["body"]).claims["query"]
    assert q["flight_ids"] not in (sorted(q["flight_ids"]), sorted(q["flight_ids"], reverse=True))
    assert q["zone_ids"] != sorted(q["zone_ids"])
    out = accepted(run_ois(32, "not sorted", ois_fn))
    assert [r["id"] for r in out["results"]] == q["flight_ids"] + q["zone_ids"]
    assert [r["id"] for r in out["results"]][:4] == [F("F2"), F("F3"), F("F1"), UNKNOWN]


def check_root_credentials(ois_fn=None):
    # SB-0732: every root credential covering the ID, by jti, in the order of the query, though a delegation carried it.
    out = accepted(run_ois(1, "two flights, an unknown ID", ois_fn))
    assert by_id(out)[F("F1")]["credentials"] == [J("C1")]
    out = accepted(run_ois(33, "Two states", ois_fn))
    r = by_id(out)
    assert r[F("F6")]["credentials"] == [J("CB2"), J("C1")] and r[F("H")]["credentials"] == [J("C1")]
    assert [c["authorizations"] for c in out["chains"]] == [[J("CB2"), J("D5-id")], [J("C1"), J("D3")]]


def check_area_aircraft(ois_fn=None):
    # SB-0733, decision 0014: the aircraft only when the area belongs to one flight; CA6 holds F1 and F2.
    out = accepted(run_ois(31, "two flights is identified without its aircraft", ois_fn))
    r = by_id(out)
    assert r[A("CA6")]["aircraft"] is False and r[A("CA1")]["aircraft"] is True
    # A flight's result gives its aircraft as the fleet's Identification holds it: F1's holds one.
    assert by_id(accepted(run_ois(1, "two flights, an unknown ID", ois_fn)))[F("F1")]["aircraft"] is True


def check_label(ois_fn=None):
    # SB-0707: the label changes no decision.
    plain = accepted(run_ois(1, "two flights, an unknown ID", ois_fn))
    labelled = accepted(run_ois(2, "The label of an identification query changes nothing", ois_fn))
    assert plain["results"] == labelled["results"] and plain["warnings"] == labelled["warnings"]
    without = accepted(run_ois(21, "outside what the chain allows, with no cooperative zone", ois_fn))
    with_label = accepted(run_ois(3, "does not widen it", ois_fn))
    assert without["results"] == with_label["results"] == [{"id": F("F7"), "status": "not-available"}]


def check_replay_window(ois_fn=None):
    # SB-0713 (P-05): a jti recorded 65 s ago is a replay, one recorded 66 s ago is not.
    refusal(run_ois(7, "recorded 65 s ago", ois_fn), 401, "unauthenticated", False, "stop", 2)
    accepted(run_ois(8, "recorded 66 s ago", ois_fn))


def check_client_discards(client_fn=None):
    # SB-0740: signature, signer and endpoint, binding; SB-0744: the discard's own code.
    assert run_client(35, "signature does not verify", client_fn) == {"outcome": "discarded", "fault_report": "signature-invalid"}
    assert run_client(36, "another participant than the OIS", client_fn) == {"outcome": "discarded", "fault_report": "signer-mismatch"}
    assert run_client(37, "another endpoint", client_fn) == {"outcome": "discarded", "fault_report": "signer-mismatch"}
    assert run_client(38, "another query than its own", client_fn) == {"outcome": "discarded", "fault_report": "request-mismatch"}
    assert run_client(34, "passes every check", client_fn) == {"outcome": "accepted", "anomalies": []}


def check_client_one_result_per_id(client_fn=None):
    # SB-0741: exactly one result for each ID asked; SB-0744: content-invalid.
    assert run_client(39, "holds no result for one of the IDs", client_fn) == {"outcome": "discarded", "fault_report": "content-invalid"}
    assert run_client(40, "result for an ID it did not ask", client_fn) == {"outcome": "discarded", "fault_report": "content-invalid"}


def check_client_anomalies(client_fn=None):
    # SB-0742: operator, payload and credential tags; SB-0744: content-invalid.
    for n, fragment, reason in ((41, "receipt does not record", "operator"), (42, "payload fails its schema", "payload"),
                                (43, "not among the authorizations accepted", "credentials")):
        assert run_client(n, fragment, client_fn) == {
            "outcome": "accepted", "anomalies": [{"flight": F("F1"), "reason": reason}], "fault_report": "content-invalid"}, n


def check_client_limits(client_fn=None):
    # SB-0743: operator limits of every chain covering the flight; vertical limits only when the position is held.
    flagged = {"outcome": "accepted", "anomalies": [{"flight": F("F1"), "reason": "area"}], "fault_report": "content-invalid"}
    assert run_client(44, "operator is outside the operator limits", client_fn) == flagged
    assert run_client(45, "held position lies outside", client_fn) == flagged
    assert run_client(46, "holds no position", client_fn) == {"outcome": "accepted", "anomalies": []}


CHECKS = [check_gate_2_has_no_area_checks, check_rate_5_s, check_too_complex, check_scope_identification, check_cut_by_cap,
          check_by_route, check_flight_area_route_limits, check_not_available, check_limits, check_results_order,
          check_root_credentials, check_area_aircraft, check_label, check_replay_window]
CLIENT_CHECKS = [check_client_discards, check_client_one_result_per_id, check_client_anomalies, check_client_limits]


# ------------------------------------------------------------------------------------------------------- the tests
def test_gate_2_has_no_area_checks():
    check_gate_2_has_no_area_checks()


def test_rate_5_s():
    check_rate_5_s()


def test_too_complex():
    check_too_complex()


def test_scope_identification():
    check_scope_identification()


def test_cut_by_cap():
    check_cut_by_cap()


def test_by_route():
    check_by_route()


def test_flight_area_route_limits():
    check_flight_area_route_limits()


def test_not_available():
    check_not_available()


def test_limits():
    check_limits()


def test_results_order():
    check_results_order()


def test_root_credentials():
    check_root_credentials()


def test_area_aircraft():
    check_area_aircraft()


def test_label_changes_nothing():
    check_label()


def test_replay_window():
    check_replay_window()


def test_client_discards():
    check_client_discards()


def test_client_one_result_per_id():
    check_client_one_result_per_id()


def test_client_anomalies():
    check_client_anomalies()


def test_client_limits():
    check_client_limits()


def test_every_case_carries_a_basis_and_covers():
    cases = json.loads((SUITE / "cases.json").read_text(encoding="utf-8"))["cases"]
    assert len(cases) == 76
    for c in cases:
        assert c["basis"].strip() and c["covers"], c["id"]
        assert c["id"].startswith("TV-ID-")
        if c["expected"].get("signed") is True and c["expected"].get("outcome") == "refused":
            assert "relied_on" not in c["expected"], c["id"]


# -------------------------------------------------------------------------------------------------- the mutations
def _ois(*pairs):
    return lambda mp: {"ois_fn": mutant(identification, *pairs).compute_ois_id}


def _client(*pairs):
    return lambda mp: {"client_fn": mutant(identification, *pairs).compute_client_id}


MUTATIONS = {
    # test_gate_2_has_no_area_checks: the area query's schema and its boundary-map check kept at gate 2.
    "gate 2 reads the area-query schema": (check_gate_2_has_no_area_checks, _ois(
        ('held.schemas.errors("messages/id-query.json", claims)', 'held.schemas.errors("messages/area-query.json", claims)'))),
    "gate 2 checks the boundary-map version": (check_gate_2_has_no_area_checks, _ois(
        ('    if envelope.replayed(claims["jti"], ctx.get("replay", []), time):\n        return refusal("unauthenticated", 401, 2, False)\n',
         '    version = claims["query"].get("boundary_map")\n    if version is not None and version not in held.pinned_by_any():\n'
         '        return refusal("malformed", 400, 2, False)\n'
         '    if envelope.replayed(claims["jti"], ctx.get("replay", []), time):\n        return refusal("unauthenticated", 401, 2, False)\n'))),
    # test_rate_5_s
    "rate limit with <= in place of <": (check_rate_5_s, _ois(("time - last < MIN_INTERVAL", "time - last <= MIN_INTERVAL"))),
    "rate limit read from the area query's last_accepted": (check_rate_5_s, _ois(
        ('ctx.get("last_id_query", {})', 'ctx.get("last_accepted", {})'))),
    "rate limit before the signature": (check_rate_5_s, _ois(
        ('    # Gates 3 to 5 as for an area query.\n', '    if ctx.get("last_id_query", {}).get(claims["iss"], -99) > time - MIN_INTERVAL:\n'
         '        return refusal("rate-limited", 429, 6, False, retry_after=True)\n    # Gates 3 to 5 as for an area query.\n'))),
    # test_too_complex
    "500 IDs counted as too many": (check_too_complex, _ois(("len(flight_ids) + len(zone_ids) > MAX_IDS", "len(flight_ids) + len(zone_ids) >= MAX_IDS"))),
    "each ID list counted on its own": (check_too_complex, _ois(
        ("len(flight_ids) + len(zone_ids) > MAX_IDS", "max(len(flight_ids), len(zone_ids)) > MAX_IDS"))),
    "65 credentials not too many": (check_too_complex, _ois(
        ("is_credential(c)) > MAX_CREDENTIALS", "is_credential(c)) > MAX_CREDENTIALS + 1"))),
    # test_scope_identification
    "scope read from the first link only": (check_scope_identification, _ois(
        ('all("identification" in a.claims["scopes"] for a in ch)', '"identification" in ch[0].claims["scopes"]'))),
    # test_cut_by_cap
    "cap ignored": (check_cut_by_cap, _ois(
        (' and ("cap" not in r or "identification" in r["cap"])]', "]"))),
    "cap read as the area query reads it": (check_cut_by_cap, _ois(
        ('"identification" in r["cap"]', '"positions" in r["cap"]'))),
    # test_by_route
    "routes swapped": (check_by_route, _ois(
        ('"by": "position" if by_position else "cooperative-zone"', '"by": "cooperative-zone" if by_position else "position"'))),
    # test_flight_area_route_limits
    "area_chains used for a flight's cooperative-zone route": (check_flight_area_route_limits, _ois(
        ("        return areas.passes_limits(chain, view)\n",
         "        return bool(areas.area_chains([chain], area))\n"))),
    "the position's limits not tested on the position route": (check_flight_area_route_limits, _ois(
        ("by_position = areas.flight_chains(chain_objs, view, areas.exact_inside)",
         "by_position = [ch for ch in chain_objs if all(any(areas.exact_inside(s, (view.lat, view.lng)) for s in shapes) for shapes in ch.all_shape_sets())]"))),
    # test_not_available
    "an ended cooperative zone counted as current": (check_not_available, _ois(
        ("return not area.superseded and time <= area.time_end", "return not area.superseded"))),
    "a superseded cooperative zone counted as current": (check_not_available, _ois(
        ("return not area.superseded and time <= area.time_end", "return time <= area.time_end"))),
    "an area not started counted as not current": (check_not_available, _ois(
        ("return not area.superseded and time <= area.time_end", "return not area.superseded and area.time_start <= time <= area.time_end"))),
    "the receipt not consulted for a flight": (check_not_available, _ois(
        ('if entry is None or entry["operator_id"] not in receipt:', "if entry is None:"))),
    "the receipt not consulted for an area": (check_not_available, _ois(
        ("if ar is None or ar.operator_id not in receipt or not _current(ar, time):", "if ar is None or not _current(ar, time):"))),
    # test_limits
    "limits dropped from the flight’s cooperative-zone route": (check_limits, _ois(
        ("def _flight_area_route(chain: areas.Chain, operator_id: str, view: payloads.PositionView | None, area: payloads.AreaView) -> bool:",
         "def _flight_area_route(chain: areas.Chain, operator_id: str, view: payloads.PositionView | None, area: payloads.AreaView) -> bool:\n"
         "    return _meets_all(chain, area.outline)\n\n\ndef _unused(chain, operator_id, view, area):"))),
    # test_results_order
    "flight results sorted by ID": (check_results_order, _ois(("for fid in flight_ids:", "for fid in sorted(flight_ids):"))),
    "area results sorted by ID": (check_results_order, _ois(("for aid in zone_ids:", "for aid in sorted(zone_ids):"))),
    # test_root_credentials
    "the delegation's jti named": (check_root_credentials, _ois(
        ("ch.credential.index: ch.credential.claims[\"jti\"] for ch in chains", "ch.links[-1].index: ch.links[-1].claims[\"jti\"] for ch in chains"))),
    "the credentials sorted by jti": (check_root_credentials, _ois(
        ("    return [jti for _, jti in sorted({ch.credential.index: ch.credential.claims[\"jti\"] for ch in chains}.items())]",
         "    return sorted({ch.credential.claims[\"jti\"] for ch in chains})"))),
    # test_area_aircraft
    "aircraft true for every area": (check_area_aircraft, _ois(('"aircraft": len(ar.flight_ids) == 1 and payloads.has_aircraft(ident),', '"aircraft": True,'))),
    # test_label_changes_nothing
    "a label makes every flight pass by position": (check_label, _ois(
        ("by_position = areas.flight_chains(chain_objs, view, areas.exact_inside)",
         "by_position = areas.flight_chains(chain_objs, view, areas.exact_inside) or (chain_objs if query.get(\"label\") else [])"))),
    # test_replay_window
    "gate 2 passes time - 1 to envelope.replayed": (check_replay_window, _ois(
        ('envelope.replayed(claims["jti"], ctx.get("replay", []), time)', 'envelope.replayed(claims["jti"], ctx.get("replay", []), time - 1)'))),
    # the client
    "the endpoint not checked": (check_client_discards, _client(
        (' or not envelope.endpoint_listed(inp["answered_from"], ctx["check_in"]["endpoints"])', ""))),
    "the binding hash not checked": (check_client_discards, _client(('or bound["sha256"] != sha\n', "\n"))),
    "a count not checked": (check_client_one_result_per_id, _client(("    if asked != given:", "    if False:"))),
    "only a missing result discards": (check_client_one_result_per_id, _client(
        ("    if asked != given:", "    if len(given) < len(asked):"))),
    "the operator of a result not checked": (check_client_anomalies, _client(("        if operator not in receipt:", "        if False:"))),
    "the credential tags not checked": (check_client_anomalies, _client(
        ('        elif not set(r.get("credentials", [])) <= accepted:', "        elif False:"))),
    "the payload schema not checked": (check_client_anomalies, _client(
        ('        elif held.schemas.errors("payloads/identification.json", ident):', "        elif False:"))),
    "the operator limits of the chains not checked": (check_client_limits, _client(
        ("not _operator_ok(ch, operator) or", "False or"))),
    "the vertical limits checked without a held position": (check_client_limits, _client(
        ("(view is not None and not _vertical_ok(ch, view))",
         "(view is None or not _vertical_ok(ch, view))"))),
    "the vertical limits never checked": (check_client_limits, _client(
        ("(view is not None and not _vertical_ok(ch, view))", "False"))),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_turns_the_check_red(name, monkeypatch):
    check, apply = MUTATIONS[name]
    kwargs = apply(monkeypatch)
    with pytest.raises(AssertionError):
        check(**kwargs)
