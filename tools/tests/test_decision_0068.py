"""Decision 0068: the payload formats of V0 (section 16, SB-1600 to SB-1652).

Each `check_*` function states, from section 16 and the schemas of `spec/schemas/payloads/`, what a payload must satisfy and what
the verifier must do with one that does not, written from the rules and not from what the adapter prints. A test runs each check
on the real code; the table of mutations runs it on a mutant (the schema patched in memory, or the adapter), and the check must
fail. Nothing is written to `spec/`.
"""
from __future__ import annotations

import copy
import dataclasses
import json
import re

import pytest

from conftest import REPO
from protocol_helpers import VREL
from sbtools import generate, payloads, schemas as schemas_mod
from sbtools.ids import det_uuid
from sbtools.verifier import compare, compute

VEC = REPO / VREL / "suites"
WORLD = json.loads((REPO / VREL / "fixtures" / "world.json").read_text(encoding="utf-8"))
BASE = WORLD["fleets"]["base"]
POSITION, AREA, IDENT = "payloads/position.json", "payloads/cooperative-zone.json", "payloads/identification.json"
NEW_IDS = ["TV-AQ-208", "TV-AQ-209", "TV-AQ-210", "TV-AQ-211", "TV-AQ-212", "TV-AQ-213", "TV-AQ-214", "TV-AQ-215", "TV-AQ-216",
           "TV-AQ-217", "TV-ID-075", "TV-ID-076"]


def errors(name: str, instance: object) -> list[str]:
    return schemas_mod.Schemas(REPO).errors(name, instance)


def f1() -> dict:
    return next(f for f in BASE["flights"] if f["name"] == "F1")


def position(**over) -> dict:
    return payloads.position({**f1(), **over})


def area() -> dict:
    return payloads.cooperative_zone(next(a for a in BASE["cooperative_zones"] if a["name"] == "CA1"))


def identification() -> dict:
    return payloads.identification("urn:sb:test:operator-a", "001")


def without(obj: dict, path: str) -> dict:
    out = copy.deepcopy(obj)
    parts = path.split(".")
    for p in parts[:-1]:
        out = out[p]
    del out[parts[-1]]
    return out


def vector(vid: str) -> dict:
    suite = vid.split("-")[1].lower()
    return json.loads((VEC / suite / f"{vid}.json").read_text(encoding="utf-8"))


# ------------------------------------------------------------------------------------------------------- mutants
def _patch_schemas(mp, edit):
    """Run `edit(files)` on the schemas every new Schemas object loads: in memory only."""
    original = schemas_mod.Schemas.__init__

    def init(self, root):
        original(self, root)
        edit(self.files)

    mp.setattr(schemas_mod.Schemas, "__init__", init)
    return {}


def _adapter_omits_simulated(mp):
    original = payloads.position
    mp.setattr(payloads, "position", lambda f: {k: v for k, v in original(f).items() if k != "simulated"})
    return {}


def _simulated_not_required(mp):
    return _patch_schemas(mp, lambda files: files[POSITION]["required"].remove("simulated"))


def _time_loses_its_pattern(mp):
    return _patch_schemas(mp, lambda files: files["payloads/common.json"]["$defs"]["time"].pop("pattern"))


def _no_last_fix_rule(mp):
    return _patch_schemas(mp, lambda files: files[POSITION]["allOf"].pop(0))


def _no_remark_rule(mp):
    return _patch_schemas(mp, lambda files: files[POSITION]["allOf"].pop(1))


def _status_closed(mp):
    def edit(files):
        files[POSITION]["properties"]["operational_status"]["enum"] = ["nominal", "off_nominal", "emergency"]
    return _patch_schemas(mp, edit)


def _always_the_timestamp(mp):
    original = payloads.read_position

    def read(d):
        return dataclasses.replace(original(d), measured=payloads.epoch(d["timestamp"]))

    mp.setattr(payloads, "read_position", read)
    return {}


def _approval_status_not_required(mp):
    return _patch_schemas(mp, lambda files: files[AREA]["required"].remove("approval_status"))


def _outline_limit_raised(mp):
    def edit(files):
        files[AREA]["properties"]["volume"]["allOf"][1]["properties"]["outline_polygon"]["properties"]["vertices"]["maxItems"] = 1000
    return _patch_schemas(mp, edit)


def _contains_removed(mp):
    return _patch_schemas(mp, lambda files: files[IDENT]["properties"]["operator"]["properties"]["contacts"].pop("contains"))


def _aircraft_any_of_removed(mp):
    return _patch_schemas(mp, lambda files: files[IDENT]["properties"]["aircraft"].pop("anyOf"))


# ----------------------------------------------------------------------------------------------------- the checks
def check_world_payloads_are_valid(**_):
    """The regenerated base fleet file: every position, area and identification passes its schema (the defaults of the adapter
    give a valid, nominal, measured position and a declared, current area)."""
    file = generate.fleet_file(BASE)
    assert file["flights"] and file["cooperative_zones"]
    for entry in file["flights"]:
        assert errors(POSITION, entry["position"]) == [], entry["name"]
        assert errors(IDENT, entry["identification"]) == [], entry["name"]
    for entry in file["cooperative_zones"]:
        assert errors(AREA, entry["zone"]) == [], entry["name"]


def check_position_requires_each_new_field(**_):
    """SB-1600 and section 16's table of a position's fields: each of these is required."""
    base = position()
    assert errors(POSITION, base) == []
    for path in ("schema_version", "simulated", "operational_status", "track", "ground_speed", "vertical_speed",
                 "position.accuracy_h_m", "position.accuracy_v_m"):
        assert errors(POSITION, without(base, path)), path


def check_time_is_utc_to_the_second(**_):
    """SB-1601: a time is in UTC with the suffix Z, to the whole second."""
    for bad in ("2026-11-02T13:59:40+00:00", "2026-11-02T13:59:40.5Z", "2026-11-02T13:59:40z", "2026-11-02"):
        assert errors(POSITION, {**position(), "timestamp": bad}), bad
    assert errors(POSITION, {**position(), "timestamp": "2026-11-02T13:59:40Z"}) == []


def check_last_fix_exactly_when_extrapolated(**_):
    """SB-1611: the last fix is given with an extrapolated position and with no other."""
    extrapolated = position(extrapolated=True, measured=1793626800, estimated=1793628000)
    assert extrapolated["last_fix"]["time"] == "2026-11-02T13:40:00Z" and extrapolated["timestamp"] == "2026-11-02T14:00:00Z"
    assert errors(POSITION, extrapolated) == []
    assert errors(POSITION, position()) == []
    assert errors(POSITION, without(extrapolated, "last_fix"))
    measured_with_fix = {**position(), "last_fix": extrapolated["last_fix"]}
    assert errors(POSITION, measured_with_fix)


def check_remark_never_with_nominal(**_):
    """SB-1617: a status remark is never given with the status nominal, and holds at most 200 characters."""
    assert errors(POSITION, position(status_remark="Hold"))
    assert errors(POSITION, position(operational_status="off_nominal", status_remark="Command link lost")) == []
    assert errors(POSITION, position(operational_status="off_nominal", status_remark="x" * 200)) == []
    assert errors(POSITION, position(operational_status="off_nominal", status_remark="x" * 201))


def check_unknown_status_and_field_are_kept(**_):
    """SB-1616, SB-1303: a status V0 does not list and a field it does not know pass the schema, and the client keeps the flight
    (TV-AQ-213)."""
    odd = {**position(operational_status="future_status", status_remark="Remark"), "future_field": 1}
    assert errors(POSITION, odd) == []
    assert run_vector("TV-AQ-213") == {"outcome": "accepted", "anomalies": []}


def check_measured_time_is_the_last_fix(**_):
    """SB-1612: the measured time is the last fix's when the position is extrapolated, the position's timestamp otherwise."""
    extrapolated = payloads.read_position(position(extrapolated=True, measured=1793626800, estimated=1793628000))
    assert extrapolated.measured == 1793626800
    measured = payloads.read_position(position())
    assert measured.measured == f1()["measured"]


def check_area_requires_each_new_field(**_):
    """Section 16's table of a cooperative zone's fields: each of these is required, and the old `status` is not."""
    base = area()
    assert errors(AREA, base) == [] and "status" not in base
    for path in ("schema_version", "simulated", "issued_at", "approval_status", "next_recompute_at"):
        assert errors(AREA, without(base, path)), path
    schema = json.loads((REPO / "spec/schemas/payloads/cooperative-zone.json").read_text(encoding="utf-8"))
    assert "status" not in schema["required"]


def check_area_limits(**_):
    """SB-1644: at most 500 flights and an outline of at most 100 vertices."""
    base = area()
    for n, ok in ((500, True), (501, False)):
        flights = {**base, "flight_ids": [det_uuid(f"flight:L{i}") for i in range(n)]}
        assert (errors(AREA, flights) == []) is ok, n
    ring = [(round(i * 0.001, 3), 0.0 if i % 2 else 0.5) for i in range(101)]
    for n, ok in ((100, True), (101, False)):
        shaped = copy.deepcopy(base)
        shaped["volume"]["outline_polygon"] = payloads.polygon(ring[:n])
        assert (errors(AREA, shaped) == []) is ok, n


def check_identification_contacts(**_):
    """SB-1650: one to four contacts, one of the role operations_24x7, each with a phone or an email."""
    base = identification()
    assert errors(IDENT, base) == []

    def with_contacts(contacts):
        out = copy.deepcopy(base)
        out["operator"]["contacts"] = contacts
        return out

    email = {"role": "operations_24x7", "email": "operations@operator-a.example.test"}
    assert errors(IDENT, with_contacts([]))
    assert errors(IDENT, with_contacts([email] * 5))
    assert errors(IDENT, with_contacts([{"role": "other", "email": "a@operator-a.example.test"}]))
    assert errors(IDENT, with_contacts([{"role": "operations_24x7", "phone": "+15555550100"}])) == []
    assert errors(IDENT, with_contacts([{"role": "operations_24x7"}]))


def check_aircraft_serial_or_registration(**_):
    """SB-1651: an aircraft part gives a serial number, a registration or both."""
    base = identification()

    def with_aircraft(aircraft):
        out = copy.deepcopy(base)
        out["aircraft"] = aircraft
        return out

    assert errors(IDENT, with_aircraft({"description": "Test craft"}))
    assert errors(IDENT, with_aircraft({"serial_number": "TEST-SN-1"})) == []
    assert errors(IDENT, with_aircraft({"registration": "TEST-1"})) == []


def run_vector(vid: str) -> dict:
    return compute(vector(vid), REPO)


def check_new_vectors_run(**_):
    """Each of the twelve new vectors gives its expected outcome through the verifier, and is in the manifest."""
    manifest = {m["id"] for m in json.loads((REPO / VREL / "manifest.json").read_text(encoding="utf-8"))["vectors"]}
    for vid in NEW_IDS:
        assert vid in manifest, vid
        v = vector(vid)
        assert compare(v["expected"], run_vector(vid)) == [], vid


PAYLOAD_LITERALS = ("timestamp", "pressure_altitude", "extrapolated", "last_fix", "simulated", "operational_status",
                    "outline_polygon", "altitude_lower", "altitude_upper", "approval_status", "next_recompute_at", "state_of_operator")


def check_only_the_adapter_names_payload_fields(**_):
    """A-02: no module of the verifier or of the checks names a payload field; they read payloads through the adapter."""
    files = sorted((REPO / "tools/sbtools/verifier").glob("*.py")) + sorted((REPO / "tools/checks").glob("*.py"))
    assert files
    for path in files:
        text = path.read_text(encoding="utf-8")
        for literal in PAYLOAD_LITERALS:
            assert not re.search(rf"[\"']{literal}[\"']", text), f"{path.name} names {literal}"
    client = (REPO / "tools/sbtools/verifier/client.py").read_text(encoding="utf-8")
    for name in ("flight_named", "area_named", "operator_named"):
        assert f"payloads.{name}" in client, name
    assert "payloads.identification_operator" in (REPO / "tools/sbtools/verifier/identification.py").read_text(encoding="utf-8")


CHECKS = [check_world_payloads_are_valid, check_position_requires_each_new_field, check_time_is_utc_to_the_second,
          check_last_fix_exactly_when_extrapolated, check_remark_never_with_nominal, check_unknown_status_and_field_are_kept,
          check_measured_time_is_the_last_fix, check_area_requires_each_new_field, check_area_limits,
          check_identification_contacts, check_aircraft_serial_or_registration, check_new_vectors_run,
          check_only_the_adapter_names_payload_fields]


@pytest.mark.parametrize("check", CHECKS, ids=lambda c: c.__name__)
def test_the_check_holds_on_the_real_code(check):
    check()


# ----------------------------------------------------------------------------------------------------- mutations
MUTATIONS = {
    "the adapter omits simulated": (check_world_payloads_are_valid, _adapter_omits_simulated),
    "simulated is not required": (check_position_requires_each_new_field, _simulated_not_required),
    "the time definition loses its pattern": (check_time_is_utc_to_the_second, _time_loses_its_pattern),
    "no rule for the last fix": (check_last_fix_exactly_when_extrapolated, _no_last_fix_rule),
    "no rule for the remark": (check_remark_never_with_nominal, _no_remark_rule),
    "the status is a closed list": (check_unknown_status_and_field_are_kept, _status_closed),
    "the measured time is always the timestamp": (check_measured_time_is_the_last_fix, _always_the_timestamp),
    "approval_status is not required": (check_area_requires_each_new_field, _approval_status_not_required),
    "the outline limit is raised": (check_area_limits, _outline_limit_raised),
    "the contacts need no 24x7 contact": (check_identification_contacts, _contains_removed),
    "the aircraft needs no serial or registration": (check_aircraft_serial_or_registration, _aircraft_any_of_removed),
}


@pytest.mark.parametrize("name", list(MUTATIONS))
def test_mutation_turns_the_check_red(name, monkeypatch):
    check, apply = MUTATIONS[name]
    kwargs = apply(monkeypatch)
    with pytest.raises(AssertionError):
        check(**kwargs)
