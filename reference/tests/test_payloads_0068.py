"""The payload formats of decision 0068 (section 16): what a client reads from a position and an area, and how the
lab's fleet and the OIS's fallback Identification meet the schemas."""

import copy
import json
from datetime import datetime, timezone

import pytest
from conftest import VECTORS

from sbref import payloads, schemas
from sbref.ois import identify
from sbref.ois.state import Fleet
from sbref.run.picture import Picture

OP = "urn:sb:test:operator-a"
OIS = "urn:sb:test:ois-x"
NOW = 1_800_000_000  # a fixed moment, seconds since 1970


def stamp(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def base() -> dict:
    return json.loads((VECTORS / "fixtures" / "fleets" / "base.json").read_text(encoding="utf-8"))


def a_position(**over) -> dict:  # noqa: ANN003
    value = copy.deepcopy(base()["flights"][0]["position"])
    value["timestamp"] = stamp(NOW - 20)
    value.update(over)
    return value


def extrapolated(timestamp: int, last_fix: int, **over) -> dict:  # noqa: ANN003
    value = a_position(**over)
    value["timestamp"] = stamp(timestamp)
    value["position"]["extrapolated"] = True
    value["last_fix"] = {"time": stamp(last_fix), "lat": 1.0, "lng": 0.9, "alt": 18000, "pressure_altitude": 17850}
    return value


def an_area(**over) -> dict:  # noqa: ANN003
    value = copy.deepcopy(base()["cooperative_zones"][0]["zone"])
    value["issued_at"] = stamp(NOW - 3600)
    value["next_recompute_at"] = stamp(NOW + 3600)
    value.update(over)
    return value


def shown(positions: list[dict], areas: list[dict], now: int = NOW) -> dict:
    """The picture's snapshot after one verified answer holding these payloads."""
    picture = Picture()
    picture.answer(
        OIS, now, now,
        [(payloads.position(p), ()) for p in positions],
        [(payloads.cooperative_zone(a), False) for a in areas],
        [{"id": OP, "complete": True}],
    )  # fmt: skip
    return picture.snapshot(now)


def test_measured_time_is_the_last_fix() -> None:
    far = payloads.position(extrapolated(1_800_000_000, 1_800_000_000 - 1200))
    assert far.measured_at == 1_800_000_000 - 1200 and far.at == 1_800_000_000
    plain = payloads.position(a_position())
    assert plain.measured_at == plain.at == NOW - 20


def test_unknown_status_reads_off_nominal() -> None:
    assert payloads.position(a_position(operational_status="future_status", status_remark="x")).status == "off_nominal"
    assert payloads.position(a_position()).status == "nominal"
    assert payloads.position(a_position(operational_status="off_nominal", status_remark="x")).status == "off_nominal"
    emergency = payloads.position(a_position(operational_status="emergency", status_remark="down"))
    assert emergency.status == "emergency" and emergency.remark == "down"


def test_extrapolated_flight_goes_stale_by_its_last_fix() -> None:
    row = shown([extrapolated(NOW - 5, NOW - 1200, freshness_s=60)], [])["flights"][0]
    assert row["stale"] is True
    assert row["age_s"] == pytest.approx(1200, abs=1)


def test_picture_marks_simulated() -> None:
    other = a_position(simulated=True)
    other["flight_id"] = "9c1a58de-7d3f-4b09-8e2a-5f6c1d0a7b33"
    snap = shown([a_position(), other], [an_area(), an_area(simulated=True, zone_id="0e6d1f5a-3b6c-4f0e-9a41-7c2d8b9e1a55")])
    assert {r["flight"]: r["simulated"] for r in snap["flights"]} == {
        a_position()["flight_id"]: False, other["flight_id"]: True}
    assert sorted(r["simulated"] for r in snap["cooperative_zones"]) == [False, True]


def test_picture_marks_an_unverified_area() -> None:
    due = an_area(next_recompute_at=stamp(NOW - 60), zone_id="0e6d1f5a-3b6c-4f0e-9a41-7c2d8b9e1a01")
    not_due = an_area(next_recompute_at=stamp(NOW + 60), zone_id="0e6d1f5a-3b6c-4f0e-9a41-7c2d8b9e1a02")
    gone = an_area(next_recompute_at=stamp(NOW - 60), zone_id="0e6d1f5a-3b6c-4f0e-9a41-7c2d8b9e1a03",
                   state="superseded", superseded_at=stamp(NOW - 120))  # fmt: skip
    rows = {r["zone"]: r["unverified"] for r in shown([], [due, not_due, gone])["cooperative_zones"]}
    assert rows == {due["zone_id"]: True, not_due["zone_id"]: False, gone["zone_id"]: False}


def test_lab_fleet_is_simulated_and_valid() -> None:
    made = payloads.fleet_at(base(), "urn:sb:test:an-operator", NOW)
    assert made["flights"] and made["cooperative_zones"]
    for flight in made["flights"]:
        assert flight["position"]["simulated"] is True
        assert schemas.errors("payloads/position.json", flight["position"]) == []
    for entry in made["cooperative_zones"]:
        area = entry["zone"]
        assert area["simulated"] is True
        assert schemas.errors("payloads/cooperative-zone.json", area) == []
        assert area["issued_at"] == stamp(NOW - 3600) and area["next_recompute_at"] == stamp(NOW + 3 * 3600)


def test_operator_alone_fallback_is_valid() -> None:
    fleet = Fleet(operators=(), positions=(), areas=())
    for operator, state in (("urn:sb:test:operator-z", "ZZ"), ("urn:sb:xa:operator-z", "XA")):
        held = identify._operator_alone(fleet, operator)
        assert schemas.errors("payloads/identification.json", held.payload) == []
        assert held.payload["operator"]["state_of_operator"] == state  # type: ignore[index]
        assert held.payload["operator"]["contacts"][0]["email"] == "operations@operator-z.invalid"  # type: ignore[index]


def test_payload_that_fails_its_schema_is_refused() -> None:
    lacking = a_position()
    del lacking["simulated"]
    no_fix = a_position()
    no_fix["position"]["extrapolated"] = True
    remarked = a_position(status_remark="all well")
    for bad in (lacking, a_position(timestamp="2026-11-02T13:59:40+00:00"), no_fix, remarked):
        with pytest.raises(payloads.PayloadError):
            payloads.position(bad)
    ahead = payloads.position(a_position(operational_status="future_status", something_new={"a": 1}))
    assert ahead.status == "off_nominal"
