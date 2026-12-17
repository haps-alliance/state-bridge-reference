"""Decision 0056: no buffer in V0. A named region is its own shape; the cooperative-zone routes stay.

Each `check_*` function states, from the decision and the requirements it amends (SB-0540, SB-0544, SB-0610, SB-0611,
SB-0658, SB-0721, SB-5617, SB-5609), what the verifier must compute for some vectors, written from the geometry of the
test world (XAAA is 0 to 2 N and 0 to 2 E, XAAB 0 to 2 N and 2 to 4 E, XAAC 2 to 4 N and 0 to 2 E, XBBA 0 to 2 N and 0 to 2 W),
not from what the verifier prints. A test runs it on the real verifier; the table of mutations runs it on a mutant, and the
check must fail. The mutant that widens every region by 50 NM is the buffer put back.
"""
from __future__ import annotations

import json

import pytest

from conftest import REPO
from protocol_helpers import VREL
from sbtools import schemas as schemas_mod
from sbtools.ids import det_uuid
from sbtools.verifier import areas, compare, compute

VEC = REPO / VREL / "suites"
F = lambda n: det_uuid("flight:" + n)  # noqa: E731
A = lambda n: det_uuid("area:" + n)  # noqa: E731
J = lambda n: det_uuid(n)  # noqa: E731
BUFFER_DEG = 50 / 60  # the design's 50 NM, which V0 does not have


def run(suite: str, n: int) -> dict:
    v = json.loads((VEC / suite / f"TV-{suite.upper()}-{n:03d}.json").read_text(encoding="utf-8"))
    return compute(v, REPO)


def _widened_shapes(self, code):
    """BoundaryMap.shapes as the buffer would have it: each square region grown by 50 NM on every side."""
    out = []
    for shape in areas.read_shapes(self.regions[code]["shape"]) if code in self.regions else []:
        lats, lngs = [p[0] for p in shape], [p[1] for p in shape]
        lo_a, hi_a, lo_n, hi_n = min(lats) - BUFFER_DEG, max(lats) + BUFFER_DEG, min(lngs) - BUFFER_DEG, max(lngs) + BUFFER_DEG
        out.append([(lo_a, lo_n), (lo_a, hi_n), (hi_a, hi_n), (hi_a, lo_n)])
    return out


def _widened(mp):
    mp.setattr(areas.BoundaryMap, "shapes", _widened_shapes)
    return {}


# ----------------------------------------------------------------------------------------------------- the checks
def check_area_query_regions_are_their_own_shape(**_):
    """SB-0610, SB-0658, SB-0663 (TV-AQ-001): item XAAA keeps F1 (1 N) and not F2 (2.5 N, 30 NM north of XAAA) or F4 (in
    XAAB). SB-0611 (TV-AQ-066): `all` is the union of the chains' own shapes, so F2 is in none. SB-5617 (TV-AQ-141): a
    credential given by polygon counts only inside the own shape of XAAA."""
    one = run("aq", 1)
    assert one["flights"] == [F("F1")] and [a["zone"] for a in one["cooperative_zones"]] == [A("CA1")]
    everything = run("aq", 66)
    assert sorted(everything["flights"]) == sorted([F("F1"), F("F4"), F("F20")]), "F2 is outside every region the chains grant"
    assert [a["zone"] for a in everything["cooperative_zones"]] == [A("CA1")], "CA2 does not intersect either state's regions"
    by_polygon = run("aq", 141)
    assert by_polygon["flights"] == [F("F1")], "F2, F3 and F4 lie inside the polygon and outside XAAA"


def check_client_rerun_finds_the_flight_outside(**_):
    """SB-5609, SB-0694 (TV-AQ-143): an answer under a polygon credential, statement 8 (XAAA alone), that returns F2, 30 NM
    north of XAAA, is found at fault: F2 is an anomaly, reason area."""
    out = run("aq", 143)
    assert out["anomalies"] == [{"flight": F("F2"), "reason": "area"}] and out["fault_report"] == "content-invalid"


def check_checkin_trigger_is_the_own_shape(**_):
    """SB-0540, SB-0544 (TV-CI-133, TV-CI-134): a flight 30 NM south of XAAA triggers no check-in and its operator is not
    named; the flight inside XAAA does, and names its operator alone."""
    near = run("ci", 133)
    assert [(c["client"], c["operators"]) for c in near["check_ins"]] == [("urn:sb:test:client-v", ["urn:sb:test:operator-a"])]
    assert run("ci", 134)["check_ins"] == []


def check_checkin_by_cooperative_zone(**_):
    """SB-0540 (TV-CI-092): a cooperative zone that intersects XAAC owes Client W a check-in naming its operator, though
    the area's only flight is outside every region."""
    out = run("ci", 92)
    assert [(c["client"], c["operators"]) for c in out["check_ins"]] == [("urn:sb:test:client-w", ["urn:sb:test:operator-a"])]


def check_identification_by_position(**_):
    """SB-0721 (TV-ID-061): a flight 30 NM south of XAAA with no cooperative zone is not available by its position."""
    assert run("id", 61)["results"] == [{"id": F("F8"), "status": "not-available"}]


def check_identification_by_cooperative_zone(**_):
    """SB-0721, SB-0732 (TV-ID-062): the flight at the same place, whose current cooperative zone intersects XAAA, is
    identified, by the cooperative zone, under the credential C1."""
    # The result also carries the fleet's Identification and its `aircraft`, which the comparison rule leaves out unless stated.
    assert compare({"results": [{"id": F("F9"), "status": "identified", "credentials": [J("C1")], "by": "cooperative-zone"}]},
                   {"results": run("id", 62)["results"]}) == []


def check_chain_entry_has_no_buffer(**_):
    """SB-5615, SB-0666 (TV-AQ-147): an answer whose chain entry still states `buffer_nm` is not the message expected."""
    assert run("aq", 147) == {"outcome": "discarded", "fault_report": "malformed"}


CHECKS = [check_area_query_regions_are_their_own_shape, check_client_rerun_finds_the_flight_outside,
          check_checkin_trigger_is_the_own_shape, check_checkin_by_cooperative_zone, check_identification_by_position,
          check_identification_by_cooperative_zone, check_chain_entry_has_no_buffer]


@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_the_check_holds_on_the_real_verifier(check):
    check()


# ------------------------------------------------------------------------------------------------------ the schemas
def _errors(rel: str, instance: object) -> list[str]:
    return schemas_mod.Schemas(REPO).errors(rel, instance)


def test_boundary_map_schema_refuses_a_buffered_shape():
    """Decision 0056, point 2: the boundary-map file holds no buffered shape. Red if `buffered_shape` is back among the
    properties of a region, or the region is open to extra members."""
    bm = json.loads((REPO / VREL / "fixtures" / "boundary-maps" / "bm-1.json").read_text(encoding="utf-8"))
    assert _errors("lists/boundary-map.json", bm) == []
    bm["regions"][0]["buffered_shape"] = bm["regions"][0]["shape"]
    assert _errors("lists/boundary-map.json", bm), "a file that still carries buffered_shape is refused"
    del bm["regions"][0]["buffered_shape"], bm["regions"][0]["shape"]
    assert _errors("lists/boundary-map.json", bm), "and a region needs its shape"


def test_area_response_schema_refuses_buffer_nm_in_a_chain():
    """Decision 0056, point 2: a chain entry of `area_applied` has no `buffer_nm`. Red if the property is back."""
    v = json.loads((VEC / "aq" / "TV-AQ-147.json").read_text(encoding="utf-8"))
    from sbtools import jws
    claims = jws.parse(v["input"]["response"]["body"]).claims
    assert "buffer_nm" in claims["area_applied"]["chains"][0]
    assert _errors("messages/area-response.json", claims), "buffer_nm in a chain is refused"
    del claims["area_applied"]["chains"][0]["buffer_nm"]
    assert not _errors("messages/area-response.json", claims)


# ----------------------------------------------------------------------------------------------------- mutations
MUTATIONS = {
    "regions widened by 50 NM: area query": (check_area_query_regions_are_their_own_shape, _widened),
    "regions widened by 50 NM: the client's rerun": (check_client_rerun_finds_the_flight_outside, _widened),
    "regions widened by 50 NM: the check-in trigger": (check_checkin_trigger_is_the_own_shape, _widened),
    "regions widened by 50 NM: identification by position": (check_identification_by_position, _widened),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_turns_the_check_red(name, monkeypatch):
    check, apply = MUTATIONS[name]
    kwargs = apply(monkeypatch)
    with pytest.raises(AssertionError):
        check(**kwargs)
