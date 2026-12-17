"""The two sides together: the data client builds a query, the reference OIS answers it, the client checks it."""

import json

from conftest import VECTORS, base_vector, keys_of

from sbref import jose, payloads, schemas
from sbref.client import build_area_query, build_id_query, check_area_answer, check_id_answer
from sbref.conformance.context import load_holdings
from sbref.conformance.kinds import answers, area_query as area_kind
from sbref.http import HttpRequest, HttpResponse
from sbref.ois import area_query, id_query

CLIENT, OIS = "urn:sb:test:client-v", "urn:sb:test:ois-x"
ENDPOINT = "https://ois-x.example.test"
NOW = 1793628000
CONTENT = {"positions": True, "cooperative_zones": True}
QUERY = {"areas": [{"region": "XAAA"}], "boundary_map": "bm-1", "content": CONTENT}


def vector(relative: str) -> dict:
    return json.loads((VECTORS / "suites" / relative).read_text(encoding="utf-8"))


def client_of(relative: str):
    """The data client of a client vector's context: its lists, and its check-in from OIS X."""
    given = vector(relative)
    return answers._state(given, load_holdings(given, VECTORS), VECTORS)


def ois_of(given: dict):
    """The OIS of an OIS vector's context: its lists, its fleet and the client's receipt."""
    return area_kind._state(given, load_holdings(given, VECTORS), VECTORS)


def carried(given: dict) -> list[str]:
    """The authorizations the request of an OIS vector carries."""
    return jose.parse(given["input"]["body"]).claims["authorizations"]


def post(path: str, request: str) -> HttpRequest:
    return HttpRequest("POST", f"/statebridge/v0/{path}", "application/jose", "198.51.100.7", request.encode())


def test_an_area_query_answered_and_checked() -> None:
    client, ois = client_of("aq/TV-AQ-023.json"), ois_of(base_vector())
    request = build_area_query(client, OIS, QUERY, carried(base_vector()), NOW)
    assert schemas.errors("messages/area-query.json", jose.parse(request).claims) == []
    handled = area_query(ois, post("area-queries", request), NOW)
    assert handled.response.status == 200
    checked = check_area_answer(client, request, handled.response, ENDPOINT, NOW)
    assert (checked.outcome, checked.anomalies, checked.fault_report, checked.error) == ("accepted", (), None, None)
    assert (checked.answered, checked.stale_view) == ("whole", ())
    answer = jose.parse(handled.response.body.decode()).claims
    returned = [payloads.position(flight["position"]).flight for flight in answer["flights"]]
    assert returned and [position.flight for position, _tags in checked.kept.flights] == returned
    areas = [payloads.cooperative_zone(entry["zone"]).area for entry in answer["cooperative_zones"]]
    assert areas and [area.area for area, _beyond in checked.kept.areas] == areas
    assert sorted(client.positions[OIS]) == sorted(returned)  # SB-0810: held from that OIS from now on
    assert client.check_ins[OIS][-1].last_used == ENDPOINT
    assert answer["jti"] not in client.replay  # SB-0152: an answer is held to its binding, not to the replay record


def test_an_identification_query_answered_and_checked() -> None:
    asked = vector("id/TV-ID-001.json")
    client, ois = client_of("id/TV-ID-034.json"), ois_of(asked)
    flight = ois.fleet.positions[0].flight
    area = ois.fleet.areas[0].area
    request = build_id_query(client, OIS, [flight], [area], carried(asked), NOW, label="a test")
    assert schemas.errors("messages/id-query.json", jose.parse(request).claims) == []
    handled = id_query(ois, post("identification-queries", request), NOW)
    assert handled.response.status == 200
    checked = check_id_answer(client, request, handled.response, ENDPOINT, NOW)
    assert (checked.outcome, checked.anomalies, checked.fault_report, checked.error) == ("accepted", (), None, None)
    results = jose.parse(handled.response.body.decode()).claims["results"]
    assert list(checked.kept.results) == results and [result["status"] for result in results] == ["identified"] * 2


def test_a_flight_moved_outside_the_area_applied_is_an_anomaly_and_is_reported() -> None:
    client, ois = client_of("aq/TV-AQ-023.json"), ois_of(base_vector())
    request = build_area_query(client, OIS, QUERY, carried(base_vector()), NOW)
    honest = area_query(ois, post("area-queries", request), NOW).response
    answer = jose.parse(honest.body.decode()).claims
    assert len(answer["flights"]) == 1
    moved = payloads.position(answer["flights"][0]["position"]).flight
    answer["flights"][0]["position"]["position"]["lat"] = -1.0 / 60.04  # 1 NM south of the region's southern edge
    body = jose.sign(answer, "sb-area-response+jwt", *keys_of(OIS)).encode()
    checked = check_area_answer(client, request, HttpResponse(200, {}, "application/jose", body), ENDPOINT, NOW)
    assert checked.outcome == "accepted" and checked.anomalies == ({"flight": moved, "reason": "area"},)
    assert checked.kept.flights == () and moved not in client.positions[OIS]
    owed = checked.fault_report
    assert owed is not None and owed.to == ENDPOINT + "/statebridge/v0/fault-reports"
    report = jose.parse(owed.report)
    assert report.header["typ"] == "sb-fault-report+jwt" and jose.signature_ok(report)
    assert schemas.errors("messages/fault-report.json", report.claims) == []
    assert (report.claims["iss"], report.claims["aud"], report.claims["code"]) == (CLIENT, OIS, "content-invalid")
    assert report.claims["message"] == {"jti": answer["jti"], "sha256": jose.sha256_b64url(body)}  # SB-0930
