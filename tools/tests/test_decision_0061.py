"""Decision 0061: barometric areas and limits; a position passes on either altitude.

Each `check_*` function states, from the decision and the requirements it amends (SB-0607, SB-0612, SB-0637, SB-0664, SB-0665,
SB-0674, SB-5622, SB-0694, SB-5606, SB-0721, SB-0722, SB-0743), what the verifier or the schema must do for some vectors,
written from the rule and from the test world, not from what the verifier prints. In the world a flight has two altitudes, in
metres, geometric then barometric: F1 18,000 and 17,850, F2 18,500 and 18,350, F3 19,000 and 18,850, F4 17,000 and 16,850. XAAA
and XAAB hold F1 and F4 (F2 and F3 lie north of both). The cooperative zone CA1 spans 15,000 to 22,000 m barometric and reaches
into XAAA; CA2 lies north of both regions. A test runs each check on the real code; the table of mutations runs it on a mutant,
and the check must fail. Each mutant is named in the first column of MUTATIONS.
"""
from __future__ import annotations

import copy
import json

import pytest

from conftest import REPO
from protocol_helpers import VREL
from sbtools import payloads, schemas as schemas_mod
from sbtools.ids import det_uuid
from sbtools.verifier import areas, client as client_mod, compare, compute, identification, ois

VEC = REPO / VREL / "suites"
FIX = REPO / VREL / "fixtures"
F = lambda n: det_uuid("flight:" + n)  # noqa: E731
A = lambda n: det_uuid("area:" + n)  # noqa: E731
J = lambda n: det_uuid(n)  # noqa: E731


def run(suite: str, n: int) -> dict:
    v = json.loads((VEC / suite / f"TV-{suite.upper()}-{n:03d}.json").read_text(encoding="utf-8"))
    return compute(v, REPO)


def _alt(value: float, reference: str) -> dict:
    return {"value": value, "reference": reference, "units": "M"}


def _schema_errors(name: str, instance: object) -> list[str]:
    return schemas_mod.Schemas(REPO).errors(name, instance)


def _world_area() -> dict:
    world = json.loads((FIX / "world.json").read_text(encoding="utf-8"))
    return payloads.cooperative_zone(world["fleets"]["base"]["cooperative_zones"][0])


# ------------------------------------------------------------------------------------------------------- mutants
class _Payloads:
    """The payloads module with some names replaced: set on the module of the verifier under test (areas, ois, identification),
    so that only that module's calls change."""

    def __init__(self, **replaced):
        self._replaced = replaced

    def __getattr__(self, name):
        return self._replaced[name] if name in self._replaced else getattr(payloads, name)


def _baro_only(view, lo, hi):
    return lo <= view.barometric_m <= hi


def _geo_only(view, lo, hi):
    return lo <= view.geometric_m <= hi


def _lenient_read_vertical(d):
    """read_vertical without the barometric rule: a geometric bound is accepted."""
    return d["lower"]["value"], d["upper"]["value"]


def _everywhere(mp, **replaced):
    """The same replacement in every module that tests a position or an area."""
    for module in (areas, ois, identification, client_mod):
        mp.setattr(module, "payloads", _Payloads(**replaced))
    return {}


def _chain_limits_only(mp, **replaced):
    """The replacement where a chain's limits are tested (the chain tests of areas.py), not in the OIS's band."""
    mp.setattr(areas, "payloads", _Payloads(**replaced))
    return {}


def _band_only(mp, **replaced):
    """The replacement in the OIS's band filter only."""
    mp.setattr(ois, "payloads", _Payloads(**replaced))
    return {}


def _vertical_ok_only(mp, **replaced):
    """The replacement in the client's identification check (`_vertical_ok`) only."""
    mp.setattr(identification, "payloads", _Payloads(**replaced))
    return {}


def _position_baro_only_everywhere(mp):
    return _everywhere(mp, position_within=_baro_only)


def _position_geo_only_everywhere(mp):
    return _everywhere(mp, position_within=_geo_only)


def _limits_ignored(mp):
    return _chain_limits_only(mp, position_within=lambda view, lo, hi: True)


def _band_baro_only(mp):
    return _band_only(mp, position_within=_baro_only)


def _band_geo_only(mp):
    return _band_only(mp, position_within=_geo_only)


def _band_ignored(mp):
    return _band_only(mp, position_within=lambda view, lo, hi: True)


def _limit_accepts_a_geometric_bound(mp):
    return _chain_limits_only(mp, read_vertical=_lenient_read_vertical)


def _band_accepts_a_geometric_bound(mp):
    return _band_only(mp, read_vertical=_lenient_read_vertical)


def _areas_compare_nothing(mp):
    return _everywhere(mp, area_within=lambda area, lo, hi: True)


def _client_rerun_baro_only(mp):
    return _chain_limits_only(mp, position_within=_baro_only)


def _vertical_ok_baro_only(mp):
    return _vertical_ok_only(mp, position_within=_baro_only)


def _placeholder_widened(mp):
    """The placeholder as it was before the decision: the volume of the Geometry payload, with either reference."""
    original = schemas_mod.Schemas.__init__

    def init(self, root):
        original(self, root)
        self.files["payloads/cooperative-zone.json"]["properties"]["volume"] = {"$ref": "geometry.json#/$defs/volume"}

    mp.setattr(schemas_mod.Schemas, "__init__", init)
    return {}


# ----------------------------------------------------------------------------------------------------- the checks
def check_limit_lower_bound_leaks(**_):
    """Rule 4 (TV-AQ-081): the credential C1-vlo limits to 17,900 to 30,000 m barometric. F1 flies at 17,850 m barometric,
    below the lower bound, and 18,000 m geometric, above it: it is returned, with its credential. F4 (16,850 and 17,000 m) is
    below the bound by both and is not. CA1 (15,000 to 22,000 m) meets the range and is returned (rule 5)."""
    out = run("aq", 81)
    assert out["outcome"] == "accepted" and out["warnings"] == []
    assert out["flights"] == [F("F1")] and out["flight_credentials"] == {F("F1"): [J("C1-vlo")]}
    assert [a["zone"] for a in out["cooperative_zones"]] == [A("CA1")]
    assert compare({"results": [{"id": F("F1"), "status": "identified", "credentials": [J("C1")], "by": "position"}]},
                   {"results": run("id", 63)["results"]}) == [], \
        "TV-ID-063: the same rule at the identification query, limits 17,900 to 20,000 m"


def check_limit_upper_bound_leaks(**_):
    """Rule 4 (TV-AQ-082): the delegation D1-vb limits to 16,800 to 17,900 m barometric. F1 flies at 17,850 m barometric,
    below the upper bound, and 18,000 m geometric, above it: it is returned. F4 (16,850 and 17,000 m) is inside by both."""
    out = run("aq", 82)
    assert out["outcome"] == "accepted" and out["warnings"] == []
    assert out["flights"] == [F("F1"), F("F4")]
    assert compare({"results": [{"id": F("F1"), "status": "identified", "credentials": [J("C1")], "by": "position"}]},
                   {"results": run("id", 26)["results"][:1]}) == [], \
        "TV-ID-026: F1 is identified under the same limits"


def check_limit_with_both_altitudes_outside(**_):
    """Rule 4 (TV-AQ-153, TV-AQ-154): the limits 18,100 to 30,000 m and 14,000 to 16,800 m barometric. F1 (17,850 and 18,000
    m) and F4 (16,850 and 17,000 m) have both altitudes below the first and above the second: neither is returned. The area
    CA1 still meets both ranges. TV-ID-022: F1 against 20,000 to 30,000 m is not-available."""
    for n in (153, 154):
        out = run("aq", n)
        assert out["outcome"] == "accepted" and out["flights"] == [] and out["flight_credentials"] == {}, n
        assert [a["zone"] for a in out["cooperative_zones"]] == [A("CA1")], n
    assert run("id", 22)["results"] == [{"id": F("F1"), "status": "not-available"}]


def check_band_passes_on_either_altitude(**_):
    """Rule 3, 4 (TV-AQ-150, TV-AQ-068, TV-AQ-151, TV-AQ-152): the band 17,900 to 20,000 m barometric returns F1 by its
    geometric altitude, 18,000 m; the band 17,800 to 17,900 m returns F1 by its barometric altitude, 17,850 m; 18,100 to
    20,000 m (both altitudes of F1 below it) and 14,000 to 16,800 m (both above it) return nothing."""
    assert run("aq", 150)["flights"] == [F("F1")]
    assert run("aq", 68)["flights"] == [F("F1")]
    assert run("aq", 151)["flights"] == [] and run("aq", 152)["flights"] == []


def check_geometric_limit_is_dropped(**_):
    """Rule 2, SB-0665 (TV-AQ-155, TV-AQ-130): a credential whose vertical limit has a geometric bound, both or the lower, is
    dropped with credential-rejected, sub-reason limit-not-evaluable, and the request is answered for the valid chain C1 and D1.
    A limit with only its upper bound geometric is dropped as well, and a barometric one is read. The authorization schema is
    unchanged: such a limit is still valid against it, the rule is the OIS's."""
    for n, jti in ((155, "C1-vg"), (130, "C1-mix")):
        out = run("aq", n)
        assert out["outcome"] == "accepted"
        assert out["warnings"] == [{"code": "credential-rejected", "index": 2, "jti": J(jti), "reason": "limit-not-evaluable"}], n
        assert [c["authorizations"] for c in out["chains"]] == [[J("C1"), J("D1")]], n
    claims = {"airspace": {"regions": ["XAAA"]}}
    link = lambda lower, upper: areas.Link.of(0, {**claims, "vertical": {"lower": _alt(1, lower), "upper": _alt(2, upper)}})  # noqa: E731
    assert link("barometric", "geometric").limit_error and link("geometric", "geometric").limit_error
    assert not link("barometric", "barometric").limit_error
    credential = json.loads((FIX / "derived" / "aq" / "C1-vg.claims.json").read_text(encoding="utf-8"))
    assert credential["vertical"]["lower"]["reference"] == "geometric"
    assert _schema_errors("messages/authorization.json", credential) == [], "the authorization schema keeps the payloads' altitude type"


def check_geometric_band_is_refused(**_):
    """Rule 3, SB-0637 (TV-AQ-149, TV-AQ-056, TV-AQ-057): a band whose bounds are both geometric, or whose lower bound is
    geometric, is refused at gate 2 with 400 malformed, unsigned; so is a band whose lower limit is above its upper one, with
    both bounds barometric, which is the one fault there."""
    for n in (149, 56, 57):
        out = run("aq", n)
        assert tuple(out.get(k) for k in ("outcome", "status", "code", "signed", "gate")) == ("refused", 400, "malformed", False, 2), n
    for lower, upper in (("barometric", "geometric"), ("geometric", "geometric"), ("geometric", "barometric")):
        with pytest.raises(payloads.PayloadError):
            payloads.read_vertical({"lower": _alt(1, lower), "upper": _alt(2, upper)})
    assert payloads.read_vertical({"lower": _alt(1, "barometric"), "upper": _alt(2, "barometric")}) == (1, 2)


def check_area_passes_on_its_barometric_range(**_):
    """Rule 5, SB-0674 (TV-AQ-129, TV-AQ-156, TV-ID-027): CA1, 15,000 to 22,000 m, is returned for the band 17,800 to 17,900 m
    that its range meets, and is not returned, with no flight either, for 23,000 to 25,000 m, which lies wholly above it. Against
    the delegation limits 23,000 to 30,000 m neither CA1 nor CA2 is identified."""
    assert [a["zone"] for a in run("aq", 129)["cooperative_zones"]] == [A("CA1")]
    out = run("aq", 156)
    assert out["outcome"] == "accepted" and out["cooperative_zones"] == [] and out["flights"] == []
    assert [r["status"] for r in run("id", 27)["results"]] == ["not-available", "not-available"]
    assert [r["status"] for r in run("id", 26)["results"]][2] == "identified", "CA1 meets 16,800 to 17,900 m"


def check_client_rerun_on_either_altitude(**_):
    """Rule 4, SB-0694 (TV-AQ-157, TV-AQ-158): the client reruns the chain's limits on the position. An answer that returns F1
    under the limits 17,900 to 30,000 m barometric (its geometric altitude, 18,000 m, is within them) is no anomaly; one that
    returns F1 under 18,100 to 30,000 m (both altitudes below) is found at fault, reason area, content-invalid. An answer that
    leaves a flight out cannot be found at fault by a rerun: the client sees only what is returned."""
    assert run("aq", 157) == {"outcome": "accepted", "anomalies": []}
    assert run("aq", 158) == {"outcome": "accepted", "anomalies": [{"flight": F("F1"), "reason": "area"}], "fault_report": "content-invalid"}


def check_client_rerun_of_an_area_on_the_band(**_):
    """Rule 5, SB-5606 (TV-AQ-134, TV-AQ-159): the area CN3, 15,000 to 22,000 m barometric, passes the band 14,000 to 23,000 m,
    and is an anomaly, reason area, against 23,000 to 25,000 m; against that band the answer's flight F1 (17,850 and 18,000 m) is
    an anomaly too (SB-0694 with SB-0612)."""
    assert run("aq", 134) == {"outcome": "accepted", "anomalies": []}
    out = run("aq", 159)
    assert sorted(out["anomalies"], key=str) == sorted([{"zone": A("CN3"), "reason": "area"}, {"flight": F("F1"), "reason": "area"}], key=str)
    assert out["fault_report"] == "content-invalid"


def check_identification_client_keeps_a_flight_on_its_geometric_altitude(**_):
    """Rule 4, SB-0743 (TV-ID-064, TV-ID-045): the client holds F1's position (17,850 m barometric, 18,000 m geometric) and the
    delegation limits 17,900 to 20,000 m barometric: the flight is not outside them, and nothing is dropped. Against 20,000 to
    30,000 m both altitudes are outside, and the flight is dropped."""
    assert run("id", 64) == {"outcome": "accepted", "anomalies": []}
    assert run("id", 45) == {"outcome": "accepted", "anomalies": [{"flight": F("F1"), "reason": "area"}], "fault_report": "content-invalid"}


def check_schema_refuses_a_geometric_cooperative_zone(**_):
    """Rule 1, SB-5622 (TV-AQ-128, TV-AQ-134): the schema refuses a cooperative zone whose floor says geometric, or whose
    ceiling does, or both; the area of the world, barometric in both, is valid; the properties of the schema are those of decision 0068, and the Geometry payload keeps both references. The client drops the area of TV-AQ-128, whose
    floor is geometric, as an anomaly, reason payload."""
    area = _world_area()
    assert area["volume"]["altitude_lower"]["reference"] == area["volume"]["altitude_upper"]["reference"] == "barometric"
    assert _schema_errors("payloads/cooperative-zone.json", area) == []
    for floor, ceiling in (("geometric", "barometric"), ("barometric", "geometric"), ("geometric", "geometric")):
        bad = copy.deepcopy(area)
        bad["volume"]["altitude_lower"]["reference"], bad["volume"]["altitude_upper"]["reference"] = floor, ceiling
        assert _schema_errors("payloads/cooperative-zone.json", bad), (floor, ceiling)
    placeholder = json.loads((REPO / "spec/schemas/payloads/cooperative-zone.json").read_text(encoding="utf-8"))
    assert set(placeholder["properties"]) == {"schema_version", "zone_id", "operator_id", "flight_ids", "simulated", "volume", "issued_at",
                                              "approval_status", "state", "superseded_at", "next_recompute_at"}
    geometry = json.loads((REPO / "spec/schemas/payloads/geometry.json").read_text(encoding="utf-8"))
    assert geometry["$defs"]["altitude"]["properties"]["reference"] == {"enum": ["barometric", "geometric"]}
    assert run("aq", 128) == {"outcome": "accepted", "anomalies": [{"zone": A("CN3"), "reason": "payload"}], "fault_report": "content-invalid"}


def check_every_position_carries_both_altitudes(**_):
    """Rule 6: the Position schema requires `alt` and `pressure_altitude`, which rule 4 rests on."""
    position = json.loads((REPO / "spec/schemas/payloads/position.json").read_text(encoding="utf-8"))
    required = position["properties"]["position"]["required"]
    assert "alt" in required and "pressure_altitude" in required


CHECKS = [check_limit_lower_bound_leaks, check_limit_upper_bound_leaks, check_limit_with_both_altitudes_outside,
          check_band_passes_on_either_altitude, check_geometric_limit_is_dropped, check_geometric_band_is_refused,
          check_area_passes_on_its_barometric_range, check_client_rerun_on_either_altitude, check_client_rerun_of_an_area_on_the_band,
          check_identification_client_keeps_a_flight_on_its_geometric_altitude, check_schema_refuses_a_geometric_cooperative_zone,
          check_every_position_carries_both_altitudes]


@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_the_check_holds_on_the_real_verifier(check):
    check()


# ----------------------------------------------------------------------------------------------------- mutations
MUTATIONS = {
    # 1. A limit's lower bound: the flight above it by its geometric altitude only is returned (TV-AQ-081, TV-ID-063).
    "1: test the barometric altitude only": (check_limit_lower_bound_leaks, _position_baro_only_everywhere),
    # 2. A limit's upper bound: the flight below it by its barometric altitude only is returned (TV-AQ-082).
    "2: test the geometric altitude only": (check_limit_upper_bound_leaks, _position_geo_only_everywhere),
    # 3. Both altitudes outside, on the same side (TV-AQ-153, TV-AQ-154).
    "3: ignore the limit": (check_limit_with_both_altitudes_outside, _limits_ignored),
    # 4. The band, the same three (TV-AQ-150, TV-AQ-068, TV-AQ-151, TV-AQ-152).
    "4: apply the band to the barometric altitude only": (check_band_passes_on_either_altitude, _band_baro_only),
    "4: apply the band to the geometric altitude only": (check_band_passes_on_either_altitude, _band_geo_only),
    "4: ignore the band": (check_band_passes_on_either_altitude, _band_ignored),
    # 5. A limit with a geometric bound is dropped (TV-AQ-155, TV-AQ-130).
    "5: accept a geometric bound in a limit": (check_geometric_limit_is_dropped, _limit_accepts_a_geometric_bound),
    # 6. A band with a geometric bound is malformed (TV-AQ-149, TV-AQ-056).
    "6: accept a geometric bound in a band": (check_geometric_band_is_refused, _band_accepts_a_geometric_bound),
    # 7. A cooperative zone passes on the overlap of its range (TV-AQ-156, TV-ID-027).
    "7: compare nothing for an area": (check_area_passes_on_its_barometric_range, _areas_compare_nothing),
    # 8. Identification: the client's `_vertical_ok` (TV-ID-064) and the OIS (TV-ID-063, in 1).
    "8: test the barometric altitude only in _vertical_ok": (check_identification_client_keeps_a_flight_on_its_geometric_altitude, _vertical_ok_baro_only),
    # 9. The client's rerun (TV-AQ-157, TV-AQ-158).
    "9: rerun on the barometric altitude only": (check_client_rerun_on_either_altitude, _client_rerun_baro_only),
    "9: rerun with the limit ignored": (check_client_rerun_on_either_altitude, _limits_ignored),
    "9: rerun an area on nothing": (check_client_rerun_of_an_area_on_the_band, _areas_compare_nothing),
    # 10. The placeholder widened again (the schema, and TV-AQ-128).
    "10: widen the placeholder again": (check_schema_refuses_a_geometric_cooperative_zone, _placeholder_widened),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_turns_the_check_red(name, monkeypatch):
    check, apply = MUTATIONS[name]
    kwargs = apply(monkeypatch)
    with pytest.raises(AssertionError):
        check(**kwargs)
