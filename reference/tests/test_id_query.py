"""Section 7 on the OIS's side: the answer, what the OIS keeps, and the readings no vector decides."""

import dataclasses
import json

import pytest
from conftest import VECTORS, identity, keys_of

from sbref import jose, payloads, schemas
from sbref.conformance.context import load_holdings
from sbref.conformance.kinds.area_query import _state
from sbref.ois import HttpRequest, area_query, id_query

CLIENT, OIS = "urn:sb:test:client-v", "urn:sb:test:ois-x"
NOW = 1793628000
ANSWER_ONLY_OF_AN_AREA = {"area_applied", "boundary_map", "operators", "truncated", "next_poll_s", "flights"}


def base_vector() -> dict:
    """Two flights, an unknown ID and a cooperative zone asked, under one chain of two links."""
    return json.loads((VECTORS / "suites" / "id" / "TV-ID-001.json").read_text(encoding="utf-8"))


@pytest.fixture
def state():
    vector = base_vector()
    held = _state(vector, load_holdings(vector, VECTORS), VECTORS)
    return held


def claims_of_base() -> dict:
    return dict(jose.parse(base_vector()["input"]["body"]).claims)


def query(**changes: object) -> bytes:
    return jose.sign({**claims_of_base(), **changes}, "sb-id-query+jwt", *keys_of(CLIENT)).encode()


def post(state, body: bytes, now: int = NOW):
    path = "/statebridge/v0/identification-queries"
    return id_query(state, HttpRequest("POST", path, "application/jose", "198.51.100.7", body), now)


def results_of(handled) -> list[dict]:
    return jose.parse(handled.response.body.decode()).claims["results"]


def test_the_answer_is_valid_and_bound_to_the_query(state) -> None:
    body = query()
    asked = claims_of_base()["query"]
    handled = post(state, body)
    response = handled.response
    assert (response.status, response.content_type) == (200, "application/jose")  # SB-0730
    signed = jose.parse(response.body.decode())
    assert signed.header["typ"] == "sb-id-response+jwt" and jose.signature_ok(signed) and jose.thumbprint_ok(signed)
    claims = signed.claims
    assert schemas.errors("messages/id-response.json", claims) == []
    assert (claims["iss"], claims["aud"], claims["iat"]) == (OIS, CLIENT, NOW)
    assert claims["request"] == {"jti": claims_of_base()["jti"], "sha256": jose.sha256_b64url(body)}  # SB-0681
    assert not ANSWER_ONLY_OF_AN_AREA & claims.keys()  # the area answer's envelope, without the area applied
    named = [entry.get("flight_id", entry.get("zone_id")) for entry in claims["results"]]
    assert named == asked["flight_ids"] + asked["zone_ids"]  # SB-0731: one result per ID, flights first
    assert [("flight_id" in entry) for entry in claims["results"]] == [True, True, True, False]
    for entry in claims["results"]:
        if entry["status"] == "identified":
            assert payloads.identification(entry["identification"]).operator == "urn:sb:test:operator-a"
        else:
            assert entry.keys() == {"flight_id", "status"}  # SB-0724: not available, and nothing more
    assert schemas.errors("audit/export-record.json", dict(handled.row)) == []  # SB-0734
    assert handled.row["typ"] == "sb-id-query+jwt" and handled.row["response"] == jose.sha256_b64url(response.body)
    assert handled.row["flights"] == {"urn:sb:test:operator-a": 2} and "gate" not in handled.row


def test_identification_queries_are_paced_apart_from_area_queries(state) -> None:
    state.last_accepted[CLIENT] = NOW - 1  # an area query a second ago
    assert post(state, query()).response.status == 200  # SB-0711: the previous identification query counts
    assert state.last_id_query == {CLIENT: NOW} and state.last_accepted == {CLIENT: NOW - 1}
    second = post(state, query(jti="44444444-4444-4444-8444-444444444444", iat=NOW + 4, exp=NOW + 34), NOW + 4)
    assert (second.response.status, second.row["gate"]) == (429, 6)
    assert second.response.content_type == "application/problem+json" and "Retry-After" in second.response.headers
    area = json.loads((VECTORS / "suites" / "aq" / "TV-AQ-001.json").read_text(encoding="utf-8"))["input"]
    request = HttpRequest("POST", area["path"], "application/jose", "198.51.100.7", area["body"].encode())
    assert area_query(state, request, NOW + 5).response.status == 200  # not held back by the identification queries


def test_an_identification_query_refused_for_rate_does_not_restart_the_wait(state) -> None:
    def at(now: int, number: int) -> bytes:
        return query(jti=f"77777777-7777-4777-8777-{number:012d}", iat=now, exp=now + 30)

    assert post(state, at(NOW, 1), NOW).response.status == 200
    refused = post(state, at(NOW + 3, 2), NOW + 3)
    assert (refused.response.status, refused.row["gate"]) == (429, 6)  # SB-0711
    assert state.last_id_query == {CLIENT: NOW}  # decision 0055 point 24: the refused one is not counted
    assert post(state, at(NOW + 5, 3), NOW + 5).response.status == 200


def test_the_request_id_is_recorded_once_gate_6_passes(state) -> None:
    many = {"flight_ids": [f"00000000-0000-4000-8000-{index:012d}" for index in range(501)]}
    too_complex = post(state, query(query=many))
    assert (too_complex.response.status, too_complex.row["gate"]) == (413, 6)
    assert too_complex.response.content_type == "application/jose" and state.replay == {}  # SB-0712, SB-0713
    jti = claims_of_base()["jti"]
    assert post(state, query(), NOW + 5).response.status == 200 and state.replay == {jti: NOW + 5}
    replayed = post(state, query(), NOW + 10)
    assert (replayed.response.status, replayed.row["gate"]) == (401, 2)


def test_a_flight_with_no_position_is_identified_through_its_area(state) -> None:
    """A reading of SB-0721: the flight is tested on its own position "where the OIS holds one"; with none held,
    a current cooperative zone that covers it and reaches in is enough, and its operator is the area's."""
    by_area = results_of(post(state, query()))[1]
    assert by_area["by"] == "cooperative-zone"
    left = tuple(held for held in state.fleet.positions if held.flight != by_area["flight_id"])
    state.fleet = dataclasses.replace(state.fleet, positions=left)
    again = results_of(post(state, query(jti="44444444-4444-4444-8444-444444444444"), NOW + 5))[1]
    assert (again["status"], again["by"]) == ("identified", "cooperative-zone")
    assert again["credentials"] == by_area["credentials"]
    state.receipts[CLIENT] = ("urn:sb:test:operator-b",)  # SB-0724: an operator the latest receipt does not record
    gone = results_of(post(state, query(jti="55555555-5555-4555-8555-555555555555"), NOW + 10))
    assert {entry["status"] for entry in gone} == {"not-available"}


def test_an_area_of_several_flights_gives_its_operator_alone() -> None:
    whole = payloads.new_identification("urn:sb:test:operator-a", "Operator A", "XA", "ops@a.example.test", "TEST-001")
    assert whole.has_aircraft and whole.operator == "urn:sb:test:operator-a"
    alone = payloads.operator_alone(whole)  # SB-0733
    assert not alone.has_aircraft and alone.operator == whole.operator
    assert schemas.errors("payloads/identification.json", alone.payload) == []
    assert payloads.operator_alone(alone) is alone
    with pytest.raises(payloads.PayloadError):
        payloads.identification({"aircraft": {"registration": "TEST-001"}})


FL = 30.48  # metres in a flight level (100 ft)
NO_POSITION_FLIGHT = "ecf0fc91-2a3d-402c-bbc7-21aac352e974"  # in the cooperative zone CA2 of the fleet


def limited_query(upper_fl: int) -> bytes:
    """The base query, its chain limited to altitudes up to the flight level given."""
    claims = claims_of_base()
    limit = {
        "lower": {"value": 0, "reference": "barometric", "units": "M"},
        "upper": {"value": upper_fl * FL, "reference": "barometric", "units": "M"},
    }
    raws = []
    for raw, signer in zip(claims["authorizations"], ("authority-a", "entity-e")):
        body = {**jose.parse(raw).claims, "vertical": limit}
        raws.append(jose.sign(body, "sb-authorization+jwt", *identity(signer)))
    return query(authorizations=raws)


def with_area_range(state, floor_fl: int, ceiling_fl: int) -> None:
    """The cooperative zone of the flight, its barometric range set to the flight levels given."""
    areas = tuple(
        dataclasses.replace(held, floor_m=floor_fl * FL, ceiling_m=ceiling_fl * FL)
        if NO_POSITION_FLIGHT in held.flights
        else held
        for held in state.fleet.areas
    )
    state.fleet = dataclasses.replace(state.fleet, areas=areas)


def without_position(state) -> None:
    held = tuple(position for position in state.fleet.positions if position.flight != NO_POSITION_FLIGHT)
    state.fleet = dataclasses.replace(state.fleet, positions=held)


def flight_result(state, body: bytes) -> dict:
    return next(entry for entry in results_of(post(state, body)) if entry.get("flight_id") == NO_POSITION_FLIGHT)


def test_flight_without_position_is_identified_on_its_areas_range(state) -> None:
    without_position(state)
    with_area_range(state, 500, 650)
    found = flight_result(state, limited_query(600))
    assert (found["status"], found["by"]) == ("identified", "cooperative-zone")


def test_flight_without_position_is_not_identified_when_its_area_is_wholly_outside_the_limit(state) -> None:
    without_position(state)
    with_area_range(state, 620, 700)
    assert flight_result(state, limited_query(600))["status"] == "not-available"


def test_flight_with_a_position_is_still_tested_on_its_own_position(state) -> None:
    with_area_range(state, 500, 650)
    held = tuple(
        dataclasses.replace(position, geometric_m=610 * FL, barometric_m=610 * FL)
        if position.flight == NO_POSITION_FLIGHT
        else position
        for position in state.fleet.positions
    )
    state.fleet = dataclasses.replace(state.fleet, positions=held)
    assert flight_result(state, limited_query(600))["status"] == "not-available"


def test_identification_answer_below_a_lists_level_is_kept_and_reported() -> None:
    """SB-0748: as an area answer is, in the client's check of what comes back."""
    from test_answers import level_world  # the client of a vector, now held to a minimum its OIS does not meet

    from sbref.client import check_id_answer

    _state, arrive = level_world("id/TV-ID-034.json", check_id_answer, minimum=None)
    baseline = arrive()
    assert baseline.fault_report is None and baseline.alerts == ()
    _state, arrive = level_world("id/TV-ID-034.json", check_id_answer)
    below = arrive()
    assert below.outcome == "accepted" and below.anomalies == () and below.kept == baseline.kept
    assert len(below.kept.results) == 2
    assert jose.parse(below.fault_report.report).claims["code"] == "level-not-met"
    assert below.alerts == ({"code": "level-not-met", "ois": OIS, "states": ["xa"]},)


# R1: the reference follows decision 0066


def test_flight_without_aircraft_is_identified_by_its_operator(state) -> None:
    """SB-0732: a flight for which the OIS holds no Identification, or one that gives no aircraft, is identified with
    its operator alone; a flight the OIS cannot place is still not available."""
    first = results_of(post(state, query()))
    asked = [entry for entry in first if entry["status"] == "identified" and "flight_id" in entry]
    assert asked and all("aircraft" in entry["identification"] for entry in asked)
    flight = asked[0]["flight_id"]
    operator = asked[0]["identification"]["operator"]["operator_id"]
    without = {key: held for key, held in state.fleet.identifications.items() if key != flight}
    state.fleet = dataclasses.replace(state.fleet, identifications=without)  # none held for that flight
    found = next(e for e in results_of(post(state, query(jti="44444444-4444-4444-8444-444444444444"), NOW + 5))
                 if e.get("flight_id") == flight)
    assert found["status"] == "identified" and found["by"] == asked[0]["by"]
    assert found["identification"]["operator"]["operator_id"] == operator and "aircraft" not in found["identification"]
    assert found["credentials"] == asked[0]["credentials"]
    assert schemas.errors("payloads/identification.json", found["identification"]) == []
    # One that gives no aircraft: the same, as the Identification stands.
    bare = payloads.new_identification(operator, "Operator A", "XA", "ops@a.example.test")
    state.fleet = dataclasses.replace(state.fleet, identifications={**without, flight: bare})
    again = next(e for e in results_of(post(state, query(jti="55555555-5555-4555-8555-555555555555"), NOW + 10))
                 if e.get("flight_id") == flight)
    assert again["status"] == "identified" and "aircraft" not in again["identification"]
    assert again["identification"]["operator"]["name"] == "Operator A"
    unknown = [e for e in first if e["status"] == "not-available" and "flight_id" in e]
    assert unknown  # a flight with no position and no area stays not available


def test_row_holds_the_kept_chains_polygons(state) -> None:
    """SB-0734, SB-1201: the row of an identification query holds what the kept chains allow: their named regions and
    their polygons, each by the authorization that carries it and its position in that authorization."""
    credential, delegation = claims_of_base()["authorizations"]
    claims = jose.parse(credential).claims
    square = {"vertices": [{"lat": 0.2, "lng": 0.2}, {"lat": 0.2, "lng": 0.8}, {"lat": 0.8, "lng": 0.8}, {"lat": 0.8, "lng": 0.2}]}
    other = {"vertices": [{"lat": 0.3, "lng": 0.3}, {"lat": 0.3, "lng": 0.7}, {"lat": 0.7, "lng": 0.7}]}
    drawn = jose.sign(
        {**claims, "airspace": {**claims["airspace"], "polygons": [square, other]}},
        "sb-authorization+jwt", *identity("authority-a"),
    )
    handled = post(state, query(authorizations=[drawn, delegation]))
    assert handled.response.status == 200
    area = handled.row["area_applied"]
    assert area["regions"] == ["XAAA", "XAAB"]
    digest = jose.sha256_b64url(drawn.encode())
    assert area["polygons"] == [{"object": digest, "index": 0}, {"object": digest, "index": 1}]
    assert schemas.errors("audit/export-record.json", dict(handled.row)) == []
    plain = post(state, query(jti="44444444-4444-4444-8444-444444444444"), NOW + 5)
    assert plain.row["area_applied"]["polygons"] == [] and plain.row["area_applied"]["regions"] == ["XAAA", "XAAB"]
