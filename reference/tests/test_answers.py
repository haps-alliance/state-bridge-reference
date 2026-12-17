"""The data client's checks of what comes back: what the vectors cannot state, and the readings none decides."""

import dataclasses
import json

import pytest
from conftest import VECTORS, fixture_claims, identity, keys_of

from sbref import jose, payloads
from sbref.client import build_area_query, build_id_query, check_area_answer, check_id_answer
from sbref.client.state import HeldCheckIn
from sbref.conformance.context import load_holdings
from sbref.conformance.kinds import answers
from sbref.http import HttpResponse
from sbref.state import HeldFile
from sbref.trust import LIST_TYP, Trust

OIS, MOCK_OIS = "urn:sb:test:ois-x", "urn:sb:xa:ois-x"
AUTHORITY_A = "urn:sb:test:authority-a"
ENDPOINT = "https://ois-x.example.test"
REPORTS = ENDPOINT + "/statebridge/v0/fault-reports"
UUID = "5f0c1f0e-8a57-4c0b-9d0e-1f5a2b3c4d5e"


def vector(relative: str) -> dict:
    return json.loads((VECTORS / "suites" / relative).read_text(encoding="utf-8"))


def arrive(relative: str, check=check_area_answer):
    """A client vector's response arrives at the client of its context: the client afterwards, and what it found."""
    given = vector(relative)
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    answer = given["input"]["response"]
    response = HttpResponse(answer["status"], {}, answer["content_type"], answer["body"].encode())
    now = state.trust.holdings.now
    return state, check(state, given["input"]["request"], response, given["input"]["answered_from"], now)


def code_of(checked) -> str:
    return jose.parse(checked.fault_report.report).claims["code"]


def test_no_report_for_what_a_newer_list_explains() -> None:
    """SB-5620: the flight outside the cut of the newer statement is dropped, and nothing is reported."""
    _state, checked = arrive("aq/TV-AQ-145.json")
    assert [found["reason"] for found in checked.anomalies] == ["area"] and checked.stale_view
    assert checked.fault_report is None


def test_a_report_names_only_what_no_list_explains() -> None:
    """SB-5620: the anomaly of an operator is reported; the flight the newer statement explains is not."""
    _state, checked = arrive("aq/TV-AQ-146.json")
    detail = jose.parse(checked.fault_report.report).claims["detail"]
    explained = next(found["flight"] for found in checked.anomalies if found["reason"] == "area")
    reported = next(found["flight"] for found in checked.anomalies if found["reason"] == "operator")
    assert reported in detail and explained not in detail


def test_a_newer_list_the_rerun_did_not_read_explains_nothing() -> None:
    """SB-5620: a newer revocation list is noted, and the flight outside the chains' shapes is still reported."""
    given = vector("aq/TV-AQ-024.json")
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    claims = jose.parse(given["input"]["response"]["body"]).claims
    named = claims["relied_on"]["revocation_lists"][0]
    named["seq"] -= 1  # the answer now names an older copy than the one the client holds
    sent = jose.parse(given["input"]["request"])
    body = jose.sign(claims, "sb-area-response+jwt", *keys_of(OIS)).encode()
    response = HttpResponse(200, {}, "application/jose", body)
    checked = check_area_answer(state, sent.raw, response, ENDPOINT, state.trust.holdings.now)
    assert [entry["list"] for entry in checked.stale_view] == ["revocations"]
    assert [found["reason"] for found in checked.anomalies] == ["area"] and code_of(checked) == "content-invalid"


def test_a_discarded_signed_error_owes_no_report() -> None:
    """SB-0938: discarded and logged, the request unanswered, and no fault report about it."""
    _state, checked = arrive("aq/TV-AQ-108.json")
    assert (checked.outcome, checked.fault_report, checked.answered, checked.error) == ("discarded", None, "no", None)


def test_an_accepted_error_answers_nothing_and_leaves_the_replay_record_alone() -> None:
    """SB-0152, SB-0921: a signed error that passes its checks is kept with its problem; nothing is recorded."""
    state, checked = arrive("aq/TV-AQ-107.json")
    before = dict(state.replay)
    assert checked.outcome == "accepted" and checked.answered == "no" and checked.fault_report is None
    assert checked.error["signed"] is True and checked.error["class"] == "stop" and checked.error["status"] == 403
    assert state.replay == before


def test_an_unsigned_error_of_this_version_keeps_its_own_class() -> None:
    """SB-0916: the class of a code this version lists is the table's, not the status's: clock-skew is Fix."""
    given = vector("aq/TV-AQ-164.json")
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    body = json.dumps({"type": "urn:sb:problem:clock-skew", "status": 401, "title": "Clock skew", "time": 1}).encode()
    response = HttpResponse(401, {}, "application/problem+json", body)
    checked = check_area_answer(state, given["input"]["request"], response, ENDPOINT, state.trust.holdings.now)
    assert (checked.outcome, checked.error["class"], checked.error["signed"]) == ("accepted", "fix", False)
    garbled = HttpResponse(401, {}, "application/problem+json", b"not json")
    checked = check_area_answer(state, given["input"]["request"], garbled, ENDPOINT, state.trust.holdings.now)
    assert (checked.outcome, checked.fault_report) == ("discarded", None)


def test_an_answer_whose_jti_cannot_be_read_owes_no_report() -> None:
    """SB-0697, SB-0933: there is nothing to name."""
    for relative, check in (("aq/TV-AQ-123.json", check_area_answer), ("id/TV-ID-054.json", check_id_answer)):
        _state, checked = arrive(relative, check)
        assert (checked.outcome, checked.reason, checked.fault_report) == ("discarded", "malformed", None)


def test_the_report_goes_to_the_ois_that_checked_in() -> None:
    """SB-0697: an answer from another endpoint is reported under the base of the check-in, to the OIS it names."""
    state, checked = arrive("aq/TV-AQ-098.json")
    report = jose.parse(checked.fault_report.report).claims
    assert (checked.fault_report.to, report["aud"], report["code"]) == (REPORTS, OIS, "signer-mismatch")
    assert state.check_ins[OIS][-1].last_used is None  # a discarded answer is no success


def test_a_discarded_answer_changes_nothing() -> None:
    state, checked = arrive("aq/TV-AQ-091.json")
    assert checked.kept.flights == () and state.positions[OIS] == {} and checked.answered == "no"


def mock_state_exchange(signer: str, answered_from: str = ENDPOINT):
    """The answer of the mock-state vectors, bound to a request that names the OIS that checked in (SB-0602)."""
    given = vector("aq/TV-AQ-133.json")
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    sent = jose.parse(given["input"]["request"]).claims
    now = state.trust.holdings.now
    request = build_area_query(state, MOCK_OIS, sent["query"], sent["authorizations"], now)
    claims = jose.parse(given["input"]["response"]["body"]).claims
    claims["request"] = {"jti": jose.parse(request).claims["jti"], "sha256": jose.sha256_b64url(request.encode())}
    body = jose.sign(claims, "sb-area-response+jwt", *identity(signer)).encode()
    return check_area_answer(state, request, HttpResponse(200, {}, "application/jose", body), answered_from, now)


def test_an_answer_under_the_root_of_the_state_its_ois_names() -> None:
    """SB-0690, SB-0257: what the mock-state vectors mean to show, with a request written for that OIS."""
    kept = mock_state_exchange("ois-x-xa")
    assert (kept.outcome, kept.anomalies, kept.fault_report) == ("accepted", (), None)
    misissued = mock_state_exchange("ois-x-xa-misissued")
    assert (misissued.outcome, code_of(misissued)) == ("discarded", "signature-invalid")
    assert misissued.fault_report.to == REPORTS


def exchange_with_audience(audience: str, answered_from: str = ENDPOINT, held: dict | None = None):
    """The mock-state answer of TV-AQ-133, for a request addressed to `audience` (SB-0692): the answer is signed by
    the OIS that checked in (MOCK_OIS), whose check-in names ENDPOINT, and bound to that request."""
    given = vector("aq/TV-AQ-133.json")
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    for ois, check_ins in (held or {}).items():
        state.check_ins[ois] = check_ins
    sent = jose.parse(given["input"]["request"]).claims
    request = jose.sign({**sent, "aud": audience}, "sb-area-query+jwt", state.key, state.x5c)
    claims = jose.parse(given["input"]["response"]["body"]).claims
    claims["request"] = {"jti": sent["jti"], "sha256": jose.sha256_b64url(request.encode())}
    body = jose.sign(claims, "sb-area-response+jwt", *identity("ois-x-xa")).encode()
    now = state.trust.holdings.now
    return state, check_area_answer(state, request, HttpResponse(200, {}, "application/jose", body), answered_from, now)


def test_the_ois_asked_is_the_one_whose_check_in_names_the_endpoint() -> None:
    """SB-0692, SB-0602: the request's audience is another ID than the OIS whose check-in names the endpoint it was
    posted to; an answer signed by that OIS from that endpoint is accepted, the OIS asked being that one."""
    state, checked = exchange_with_audience("urn:sb:test:ois-y")
    assert "urn:sb:test:ois-y" not in state.check_ins and ENDPOINT in state.check_ins[MOCK_OIS][-1].endpoints
    assert (checked.outcome, checked.fault_report) == ("accepted", None)
    assert state.check_ins[MOCK_OIS][-1].last_used == ENDPOINT
    # Among several that name the endpoint, the request's audience decides.
    other = HeldCheckIn((ENDPOINT,), ("urn:sb:test:operator-a",))
    state, checked = exchange_with_audience(OIS, held={OIS: [other]})
    assert checked.outcome == "discarded" and checked.reason == "signer-mismatch"  # OIS X was asked, and did not sign
    state, checked = exchange_with_audience(MOCK_OIS, held={OIS: [other]})
    assert (checked.outcome, checked.fault_report) == ("accepted", None)


def test_endpoint_with_port_443_and_capitals_is_the_same() -> None:
    """SB-0692: two endpoints are the same when they differ only in the case of the host, an explicit port 443 or a
    closing slash; any other difference is another endpoint."""
    for written in ("https://OIS-X.Example.TEST", "https://ois-x.example.test:443", "https://ois-x.example.test/",
                    "HTTPS://Ois-X.example.test:443/"):
        _state, checked = exchange_with_audience(MOCK_OIS, answered_from=written)
        assert (checked.outcome, checked.fault_report) == ("accepted", None), written
    for other in ("https://ois-x.example.test:8443", "https://ois-x.example.test/other", "http://ois-x.example.test",
                  "https://ois-y.example.test"):
        _state, checked = exchange_with_audience(MOCK_OIS, answered_from=other)
        assert (checked.outcome, checked.reason) == ("discarded", "signer-mismatch"), other


def test_an_answer_from_an_endpoint_of_no_check_in_is_a_signer_mismatch() -> None:
    """SB-0692: with no check-in naming the endpoint, the OIS asked is the request's audience, which the answer's
    endpoint then fails."""
    checked = mock_state_exchange("ois-x-xa", "https://elsewhere.example.test")
    assert (checked.outcome, checked.reason) == ("discarded", "signer-mismatch")
    assert code_of(checked) == "signer-mismatch"


def test_results_twice_for_one_id_are_not_one_each() -> None:
    """SB-0741: exactly one result for each ID asked."""
    given = vector("id/TV-ID-034.json")
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    claims = jose.parse(given["input"]["response"]["body"]).claims
    claims["results"] = [claims["results"][0], claims["results"][0]]
    body = jose.sign(claims, "sb-id-response+jwt", *keys_of(OIS)).encode()
    response = HttpResponse(200, {}, "application/jose", body)
    checked = check_id_answer(state, given["input"]["request"], response, ENDPOINT, state.trust.holdings.now)
    assert (checked.outcome, code_of(checked)) == ("discarded", "content-invalid")


def test_queries_a_client_may_not_send() -> None:
    given = vector("aq/TV-AQ-023.json")
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    sent = jose.parse(given["input"]["request"]).claims
    carried, now = sent["authorizations"], state.trust.holdings.now
    content = {"positions": True, "cooperative_zones": False}
    band = {
        "lower": {"value": 1, "reference": "geometric", "units": "M"},
        "upper": {"value": 2, "reference": "barometric", "units": "M"},
    }
    refused = [
        ("urn:sb:test:ois-y", {"areas": "all", "content": content}),  # SB-0600: no check-in held from it
        (OIS, {"areas": [{"region": "XAAA"}], "content": content}),  # SB-0604: a region, and no version
        (OIS, {"areas": "all", "content": content, "vertical": band}),  # SB-0607
        (OIS, {"areas": "all", "content": {"positions": False, "cooperative_zones": False}}),  # SB-0606
    ]
    for ois, query in refused:
        with pytest.raises(ValueError):
            build_area_query(state, ois, query, carried, now)
    with pytest.raises(ValueError):
        build_id_query(state, OIS, [UUID] * 501, [], carried, now)  # SB-0704
    state.check_ins[OIS][-1] = HeldCheckIn((ENDPOINT,), lease_until=now - 31)
    with pytest.raises(ValueError):
        build_area_query(state, OIS, {"areas": "all", "content": content}, carried, now)  # SB-0600, SB-0585
    state.check_ins[OIS][-1] = HeldCheckIn((ENDPOINT,), lease_until=now - 30)
    claims = jose.parse(build_area_query(state, OIS, {"areas": "all", "content": content}, carried, now, UUID)).claims
    assert (claims["aud"], claims["exp"] - claims["iat"], claims["cycle_id"]) == (OIS, 30, UUID)  # SB-0140, SB-0603
    assert claims["sb_ver"] == {"core": "0.0"} and claims["jti"] != UUID


def test_a_position_held_is_read_from_the_last_area_answer() -> None:
    """SB-0743, SB-0810: the position an area answer gave is the one an identification answer is checked on."""
    state, checked = arrive("aq/TV-AQ-023.json")
    assert sorted(state.positions[OIS]) == sorted(position.flight for position, _tags in checked.kept.flights)
    assert all(isinstance(held, payloads.Position) for held in state.positions[OIS].values())


def retagged(credentials: list[str] | None):
    """TV-AQ-027 with its second flight, which only State B's chain covers, tagged with the credentials given."""
    given = vector("aq/TV-AQ-027.json")
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    claims = jose.parse(given["input"]["response"]["body"]).claims
    tags = [flight["credentials"][0] for flight in claims["flights"]]
    if credentials is not None:
        claims["flights"][1]["credentials"] = credentials
    body = jose.sign(claims, "sb-area-response+jwt", *keys_of(OIS)).encode()
    response = HttpResponse(200, {}, "application/jose", body)
    checked = check_area_answer(state, given["input"]["request"], response, ENDPOINT, state.trust.holdings.now)
    return tags, claims["flights"][1]["position"], checked


def test_flight_outside_the_chain_it_is_tagged_with_is_an_anomaly() -> None:
    """SB-0694: a flight inside chain B only, tagged with chain A's credential, is dropped and reported."""
    (chain_a, chain_b), _position, as_given = retagged(None)
    assert chain_a != chain_b and as_given.anomalies == () and len(as_given.kept.flights) == 2
    _tags, position, wrong = retagged([chain_a])
    assert [(found["flight"], found["reason"]) for found in wrong.anomalies] == [
        (payloads.flight_named(position), "area")
    ]
    assert len(wrong.kept.flights) == 1 and code_of(wrong) == "content-invalid"
    _tags, _position, both = retagged([chain_a, chain_b])
    assert both.anomalies == () and len(both.kept.flights) == 2 and both.fault_report is None


# SB-5623, SB-0748: a certificate below a list's level, between two check-ins

HARDWARE = "MediumDeviceHardware"  # the certificate of OIS X is at MediumDevice


OWN_POLICY = "1.3.6.1.4.1.32473.1.1"
STATE_A_CA = "CN=TEST-ONLY State A Issuing CA,O=State A TEST,C=XA"


def _is_clients_of_a(held: HeldFile) -> bool:
    claims = jose.parse(held.raw).claims
    return claims["iss"] == AUTHORITY_A and claims["list"] == "data-clients"


def level_world(relative: str, check=check_area_answer, minimum: str | None = HARDWARE):
    """A vector's client, now at MediumDeviceHardware through State A's statement, State A's list naming the minimum
    given at the same seq (no newer copy explains anything), and the response of the vector to check, for a client
    whose own certificate meets the minimum and an OIS whose certificate does not."""
    given = vector(relative)
    holdings = load_holdings(given, VECTORS)
    state = answers._state(given, holdings, VECTORS)
    state.key, state.x5c = identity("client-v-own-policy")
    statement = fixture_claims("fixtures/lists/state-a-statement-7.claims.json")
    statement["policy_levels"] = [{"ca": STATE_A_CA, "policy": OWN_POLICY, "level": HARDWARE}]
    states = tuple(
        dataclasses.replace(unit, statements=(jose.sign(statement, LIST_TYP, *keys_of(AUTHORITY_A)),))
        if unit.code == "xa"
        else unit
        for unit in holdings.states
    )
    claims = fixture_claims("fixtures/lists/authority-a-clients-12.claims.json")
    if minimum is not None:
        claims["min_level"] = minimum
    raw = jose.sign(claims, LIST_TYP, *keys_of(AUTHORITY_A))
    kept = [held for held in holdings.lists if not _is_clients_of_a(held)]
    holdings = dataclasses.replace(holdings, states=states, lists=(*kept, HeldFile(raw)))
    state.trust = Trust(holdings)
    answer = given["input"]["response"]
    response = HttpResponse(answer["status"], {}, answer["content_type"], answer["body"].encode())
    now = holdings.now

    def arrive(response: HttpResponse = response):
        return check(state, given["input"]["request"], response, given["input"]["answered_from"], now)

    return state, arrive


def test_answer_under_a_certificate_below_a_lists_level_is_kept_and_reported() -> None:
    _state, arrive = level_world("aq/TV-AQ-023.json", minimum=None)
    baseline = arrive()
    assert baseline.fault_report is None and baseline.alerts == ()
    state, arrive = level_world("aq/TV-AQ-023.json")
    below = arrive()
    assert below.outcome == "accepted" and below.answered == "whole" and below.anomalies == ()
    assert below.kept == baseline.kept and len(below.kept.flights) == 2  # kept in full
    claims = jose.parse(below.fault_report.report).claims
    assert claims["code"] == "level-not-met" and "urn:sb:test:authority-a" in claims["detail"]
    assert below.fault_report.to == REPORTS
    assert below.alerts == ({"code": "level-not-met", "ois": OIS, "states": ["xa"]},)


def test_answer_under_the_check_ins_own_certificate_is_not_reported() -> None:
    state, arrive = level_world("aq/TV-AQ-023.json")
    held = state.check_ins[OIS][-1]
    state.check_ins[OIS][-1] = dataclasses.replace(held, certificate=jose.sha256_b64url(keys_of(OIS)[1][0]))
    own = arrive()
    assert own.outcome == "accepted" and own.fault_report is None and own.alerts == ()


def test_level_report_names_only_the_authorities_whose_level_is_not_met() -> None:
    state, arrive = level_world("aq/TV-AQ-027.json")  # State A raised, State B's list with no minimum
    assert {listing.authority for listing in state.trust.listings(state.own_id)} == {
        "urn:sb:test:authority-a",
        "urn:sb:test:authority-b",
    }
    checked = arrive()
    detail = jose.parse(checked.fault_report.report).claims["detail"]
    assert "urn:sb:test:authority-a" in detail and "urn:sb:test:authority-b" not in detail
    assert checked.alerts[0]["states"] == ["xa"]


def test_a_second_answer_under_the_same_certificate_sends_no_second_report() -> None:
    state, arrive = level_world("aq/TV-AQ-023.json")
    assert arrive().fault_report is not None
    assert state.level_reported[OIS] == {jose.sha256_b64url(keys_of(OIS)[1][0])}
    again = arrive()
    assert again.outcome == "accepted" and again.fault_report is None and again.alerts == ()


def test_a_content_report_takes_the_place_of_the_level_report_for_one_message() -> None:
    """SB-0933: one report about a message; the certificate is reported with the next answer."""
    state, arrive = level_world("aq/TV-AQ-024.json")  # a flight outside the chains' shapes is an anomaly
    first = arrive()
    assert jose.parse(first.fault_report.report).claims["code"] == "content-invalid" and first.alerts
    assert state.level_reported == {}
    assert jose.parse(arrive().fault_report.report).claims["code"] == "content-invalid"


def _error_exchange(relative: str, problem: dict, status: int, signed: bool):
    """A client vector's request, answered with an error of the problem and the status given, signed by the OIS that
    checked in and bound to that request, or unsigned."""
    given = vector(relative)
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    request = jose.parse(given["input"]["request"])
    if not signed:
        body = json.dumps({**problem, "status": status}).encode()
        response = HttpResponse(status, {}, "application/problem+json", body)
    else:
        claims = {
            "iss": OIS, "aud": request.claims["iss"], "iat": state.trust.holdings.now,
            "jti": UUID, "sb_ver": {"core": "0.0"},
            "request": {"jti": request.claims["jti"], "sha256": jose.sha256_b64url(request.raw.encode())},
            "problem": {**problem, "status": status},
        }  # fmt: skip
        body = jose.sign(claims, "sb-problem+jwt", *keys_of(OIS)).encode()
        response = HttpResponse(status, {}, "application/jose", body)
    return check_area_answer(state, given["input"]["request"], response, ENDPOINT, state.trust.holdings.now)


def test_unsigned_error_with_a_signed_only_code_is_discarded() -> None:
    """SB-0917: an unsigned error whose code V0 sends only signed is not the error it claims to be: discarded, logged,
    and no fault report; the same code signed is taken, and a code V0 sends unsigned is taken unsigned."""
    for code, status in (("credential-invalid", 403), ("scope-not-granted", 403), ("too-complex", 413),
                         ("area-outside-scope", 403), ("ois-blocked", 403), ("ois-not-authorized", 403)):
        problem = {"type": f"urn:sb:problem:{code}", "title": code}
        unsigned = _error_exchange("aq/TV-AQ-107.json", problem, status, signed=False)
        assert (unsigned.outcome, unsigned.error, unsigned.fault_report, unsigned.answered) == ("discarded", None, None, "no")
        rejected = {"rejected": [{"index": 0, "reason": "malformed"}]} if code == "credential-invalid" else {}
        signed = _error_exchange("aq/TV-AQ-107.json", {"type": problem["type"], **rejected}, status, signed=True)
        assert (signed.outcome, signed.error["code"], signed.error["signed"]) == ("accepted", code, True)
    unsigned_ok = _error_exchange("aq/TV-AQ-107.json", {"type": "urn:sb:problem:rate-limited", "title": "x"}, 429, False)
    assert (unsigned_ok.outcome, unsigned_ok.error["class"], unsigned_ok.error["signed"]) == ("accepted", "wait", False)


def test_signed_429_is_accepted() -> None:
    """SB-0917, SB-0152: a 429 or a 503 that comes signed is accepted once it passes the checks of a signed error, as
    Wait; one bound to another request is discarded as any signed error is."""
    for code, status in (("rate-limited", 429), ("unavailable", 503)):
        checked = _error_exchange("aq/TV-AQ-107.json", {"type": f"urn:sb:problem:{code}"}, status, signed=True)
        assert (checked.outcome, checked.error["code"], checked.error["class"]) == ("accepted", code, "wait")
        assert checked.error["signed"] is True and checked.fault_report is None and checked.answered == "no"


# The rerun of an area answer's content: each test edits one thing of a vector's exchange and signs it again.


def edited(relative: str, request=None, answer=None, check=check_area_answer):
    """A client vector's exchange with its request and its answer edited by the functions given (each takes the claims
    and changes them), the request signed again by the client and the answer by the OIS, bound to that request."""
    given = vector(relative)
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    sent = json.loads(json.dumps(jose.parse(given["input"]["request"]).claims))
    if request is not None:
        request(sent)
    raw = jose.sign(sent, "sb-area-query+jwt", state.key, state.x5c)
    claims = json.loads(json.dumps(jose.parse(given["input"]["response"]["body"]).claims))
    claims["request"] = {"jti": sent["jti"], "sha256": jose.sha256_b64url(raw.encode())}
    if answer is not None:
        answer(claims)
    body = jose.sign(claims, "sb-area-response+jwt", *keys_of(OIS)).encode()
    response = HttpResponse(200, {}, "application/jose", body)
    return state, check(state, raw, response, given["input"]["answered_from"], state.trust.holdings.now)


def reasons(checked) -> list[tuple[str, object, str]]:
    """Each anomaly as (what it names, its value, why), in a fixed order."""
    return sorted((next(key for key in found if key != "reason"), next(v for k, v in found.items() if k != "reason"),
                   found["reason"]) for found in checked.anomalies)


def test_area_with_crossing_outline_is_a_payload_anomaly() -> None:
    """SB-0695, SB-0662: a cooperative zone whose outline has crossing edges, a repeated vertex or a last vertex equal
    to its first is dropped as an anomaly, reason payload, though its payload passes its schema."""
    square = [(0.5, 0.5), (0.5, 1.5), (1.5, 1.5), (1.5, 0.5)]
    zone_id = "74140e27-558a-43c6-a8e3-e508dde98461"

    def outline(*corners: tuple[float, float]):
        def edit(claims: dict) -> None:
            claims["cooperative_zones"][0]["zone"]["volume"]["outline_polygon"] = {
                "vertices": [{"lat": lat, "lng": lng} for lat, lng in corners]
            }

        return edit

    _state, whole = edited("aq/TV-AQ-177.json", answer=outline(*square))
    assert whole.anomalies == () and len(whole.kept.areas) == 1  # a proper outline is kept
    for wrong in (
        [(0.5, 0.5), (1.5, 1.5), (0.5, 1.5), (1.5, 0.5)],  # crossing edges
        [square[0], square[1], square[1], square[2], square[3]],  # a repeated vertex
        [*square, square[0]],  # a last vertex equal to its first
    ):
        _state, checked = edited("aq/TV-AQ-177.json", answer=outline(*wrong))
        assert reasons(checked) == [("zone", zone_id, "payload")] and checked.kept.areas == ()


def test_flight_outside_the_requests_band_is_dropped() -> None:
    """SB-0694, SB-0612: a flight neither of whose two altitudes (barometric 17,850 and geometric 18,000 m) lies within
    the request's altitude band is dropped, reason area; with either inside, or at its edge, it is kept; no tolerance
    applies to an altitude."""

    def band(lower: float, upper: float):
        def edit(claims: dict) -> None:
            claims["query"]["vertical"] = {
                "lower": {"value": lower, "reference": "barometric", "units": "M"},
                "upper": {"value": upper, "reference": "barometric", "units": "M"},
            }

        return edit

    flights = sorted(
        entry["position"]["flight_id"]
        for entry in jose.parse(vector("aq/TV-AQ-023.json")["input"]["response"]["body"]).claims["flights"]
    )
    for lower, upper in ((18500, 19500), (17000, 17849.99), (18000.01, 19000)):  # beyond by a hair too
        _state, checked = edited("aq/TV-AQ-023.json", request=band(lower, upper), answer=lambda c: c["cooperative_zones"].clear())
        assert reasons(checked) == [("flight", flight, "area") for flight in flights], (lower, upper)
    for lower, upper in ((17800, 17900), (17900, 18100), (17850, 18000), (18000, 18000)):
        _state, checked = edited("aq/TV-AQ-023.json", request=band(lower, upper))
        assert checked.anomalies == (), (lower, upper)


def test_request_item_not_named_is_an_anomaly() -> None:
    """SB-0696: an item of the request that `area_applied.items` does not name is an anomaly, reason area-applied,
    naming the item by its position in the request; an entry that names no item still is, as before."""

    def two_items(claims: dict) -> None:
        claims["query"]["areas"] = [{"region": "XAAA"}, {"region": "XAAB"}]

    _state, checked = edited("aq/TV-AQ-023.json", request=two_items)
    assert [found for found in checked.anomalies if found["reason"] == "area-applied"] == [{"item": 1, "reason": "area-applied"}]

    def names_a_third(claims: dict) -> None:
        claims["area_applied"]["items"].append({"index": 5, "status": "kept"})

    _state, checked = edited("aq/TV-AQ-023.json", answer=names_a_third)
    assert [found for found in checked.anomalies if found["reason"] == "area-applied"] == [{"item": 5, "reason": "area-applied"}]
    _state, whole = edited("aq/TV-AQ-023.json")
    assert whole.anomalies == ()


def test_chain_the_request_did_not_carry_is_an_anomaly() -> None:
    """SB-0696: a chain of `area_applied` naming an authorization the request did not carry, or whose authorizations
    form no chain, is an anomaly, reason area-applied, naming the chain by its position there; the flights that only
    it covered are dropped as before."""

    def another(claims: dict) -> None:
        claims["area_applied"]["chains"][0]["authorizations"] = [UUID]

    _state, checked = edited("aq/TV-AQ-023.json", answer=another)
    assert [found for found in checked.anomalies if found["reason"] == "area-applied"] == [{"chain": 0, "reason": "area-applied"}]
    assert {found["reason"] for found in checked.anomalies} == {"area", "area-applied"} and len(checked.anomalies) == 3

    def reversed_chain(claims: dict) -> None:
        claims["area_applied"]["chains"][0]["authorizations"].reverse()  # the delegation first: no chain

    _state, checked = edited("aq/TV-AQ-023.json", answer=reversed_chain)
    assert [found for found in checked.anomalies if found["reason"] == "area-applied"] == [{"chain": 0, "reason": "area-applied"}]

    def second_chain(claims: dict) -> None:
        claims["area_applied"]["chains"].append({**claims["area_applied"]["chains"][0], "authorizations": [UUID]})

    _state, checked = edited("aq/TV-AQ-023.json", answer=second_chain)
    assert [found for found in checked.anomalies if found["reason"] == "area-applied"] == [{"chain": 1, "reason": "area-applied"}]
    assert {found["reason"] for found in checked.anomalies} == {"area-applied"}  # the first chain still serves the flights


def test_area_past_its_end_is_an_anomaly() -> None:
    """SB-5606: a cooperative zone past its end time at the answer's `iat` is dropped, reason area, whole as it is."""
    zone_id = "74140e27-558a-43c6-a8e3-e508dde98461"
    square = {"vertices": [{"lat": lat, "lng": lng} for lat, lng in ((0.5, 0.5), (0.5, 1.5), (1.5, 1.5), (1.5, 0.5))]}

    def ending(moment: str):
        def edit(claims: dict) -> None:
            volume = claims["cooperative_zones"][0]["zone"]["volume"]
            volume["outline_polygon"], volume["time_end"] = square, moment

        return edit

    _state, running = edited("aq/TV-AQ-177.json", answer=ending("2026-11-02T14:00:01Z"))  # the answer's iat
    assert running.anomalies == ()
    _state, ended = edited("aq/TV-AQ-177.json", answer=ending("2026-11-02T14:00:00Z"))
    assert reasons(ended) == [("zone", zone_id, "area")] and ended.kept.areas == ()


def _reissued(raw: str, **changes: object) -> str:
    """An authorization signed again by Authority A with claims changed."""
    return jose.sign({**jose.parse(raw).claims, **changes}, "sb-authorization+jwt", *identity("authority-a"))


def test_chain_without_positions_counts_for_nothing() -> None:
    """SB-5611: in the rerun a chain of which a link does not grant `positions` counts for nothing, so the flights it
    alone covered are dropped, reason area."""
    flights = sorted(
        entry["position"]["flight_id"]
        for entry in jose.parse(vector("aq/TV-AQ-023.json")["input"]["response"]["body"]).claims["flights"]
    )

    def identification_only(claims: dict) -> None:
        claims["authorizations"][0] = _reissued(claims["authorizations"][0], scopes=["identification"])

    _state, checked = edited("aq/TV-AQ-023.json", request=identification_only)
    assert reasons(checked) == [("flight", flight, "area") for flight in flights]
    _state, both = edited("aq/TV-AQ-023.json", request=lambda c: c["authorizations"].__setitem__(
        0, _reissued(c["authorizations"][0], scopes=["positions", "identification"])))
    assert both.anomalies == ()


def test_chain_out_of_date_at_the_answer_counts_for_nothing() -> None:
    """SB-5611: a chain of which a link is not in date at the answer's `iat`, with the leeway of P-01 on
    `nbf` and `exp`, counts for nothing in the rerun."""
    iat = 1793628001  # the answer's
    flights = sorted(
        entry["position"]["flight_id"]
        for entry in jose.parse(vector("aq/TV-AQ-023.json")["input"]["response"]["body"]).claims["flights"]
    )

    def credential(**changes: object):
        def edit(claims: dict) -> None:
            claims["authorizations"][0] = _reissued(claims["authorizations"][0], **changes)

        return edit

    for changes in ({"exp": iat - 31}, {"nbf": iat + 31}):
        _state, checked = edited("aq/TV-AQ-023.json", request=credential(**changes))
        assert reasons(checked) == [("flight", flight, "area") for flight in flights], changes
    for changes in ({"exp": iat - 30}, {"nbf": iat + 30}):  # within the leeway: in date
        _state, checked = edited("aq/TV-AQ-023.json", request=credential(**changes))
        assert checked.anomalies == (), changes


def test_answer_naming_a_newer_copy_owes_no_report_and_a_fetch() -> None:
    """SB-5620: the client holds statement 8 and the answer names 7 (TV-AQ-145: a flight outside the cut, explained);
    with the answer naming 9, the newer copy, the client applies its own copy all the same, owes no fault report for
    what that explains, and notes the list to fetch at once; where it holds the newer copy, nothing is to fetch."""
    _state, older_answer = edited("aq/TV-AQ-145.json")
    assert older_answer.fault_report is None and older_answer.fetch == ()
    assert [(e["answer_seq"], e["held_seq"]) for e in older_answer.stale_view] == [(7, 8)]

    def names_nine(claims: dict) -> None:
        claims["relied_on"]["authority_statements"][0]["seq"] = 9

    _state, newer_answer = edited("aq/TV-AQ-145.json", answer=names_nine)
    assert newer_answer.fault_report is None  # the flight outside the cut is what the difference explains
    assert [(e["issuer"], e["list"], e["answer_seq"], e["held_seq"]) for e in newer_answer.stale_view] == [
        (AUTHORITY_A, "authority-statement", 9, 8)
    ]
    assert [(e["issuer"], e["list"]) for e in newer_answer.fetch] == [(AUTHORITY_A, "authority-statement")]
    assert [found["reason"] for found in newer_answer.anomalies] == ["area"]  # dropped, by the client's own copy

    def names_eight(claims: dict) -> None:
        claims["relied_on"]["authority_statements"][0]["seq"] = 8

    _state, same = edited("aq/TV-AQ-145.json", answer=names_eight)
    assert same.stale_view == () and same.fetch == () and same.fault_report is not None  # no difference: reported


def test_level_not_met_is_read_from_the_report_and_the_chain_from_its_position() -> None:
    """README, where each key is read: `level_not_met` names the authorities the report's `detail` names; an anomaly
    about a chain of the area applied is named `{"chain": its position, "reason": "area-applied"}`."""
    _state, arrive = level_world("aq/TV-AQ-027.json")  # State A raised, State B's list with no minimum
    outcome = answers._outcome(arrive())
    assert outcome["fault_report"] == "level-not-met" and outcome["level_not_met"] == ["urn:sb:test:authority-a"]
    _state, plain = edited("aq/TV-AQ-023.json")
    assert "level_not_met" not in answers._outcome(plain)

    def another(claims: dict) -> None:
        claims["area_applied"]["chains"][0]["authorizations"] = [UUID]

    _state, checked = edited("aq/TV-AQ-023.json", answer=another)
    assert {"chain": 0, "reason": "area-applied"} in answers._outcome(checked)["anomalies"]


def test_level_report_waits_for_a_later_answer_when_another_report_is_owed() -> None:
    """SB-5623: with another report owed about an answer, the level-not-met report waits; a later answer under the same
    certificate that owes no other report carries it."""
    state, arrive = level_world("aq/TV-AQ-024.json")  # a flight outside the chains' shapes is an anomaly
    assert jose.parse(arrive().fault_report.report).claims["code"] == "content-invalid"
    assert state.level_reported == {}
    clean = vector("aq/TV-AQ-023.json")["input"]
    later = HttpResponse(200, {}, "application/jose", clean["response"]["body"].encode())
    checked = check_area_answer(state, clean["request"], later, clean["answered_from"], state.trust.holdings.now)
    assert jose.parse(checked.fault_report.report).claims["code"] == "level-not-met"
    assert state.level_reported[OIS] == {jose.sha256_b64url(keys_of(OIS)[1][0])}


def test_request_goes_in_the_highest_common_version() -> None:
    """SB-1323, SB-1321, SB-1325: a request is written in the highest version, by core major and then core minor, that
    the OIS's latest check-in lists and the client's own manifest holds, not past its sunset, whatever the order of
    the manifest or of the check-in's list."""
    given = vector("aq/TV-AQ-023.json")
    state = answers._state(given, load_holdings(given, VECTORS), VECTORS)
    sent = jose.parse(given["input"]["request"]).claims
    now = state.trust.holdings.now
    held = state.check_ins[OIS][-1]

    def written(manifest: list[dict], listed: list[dict]) -> dict:
        state.manifest = tuple(manifest)
        state.check_ins[OIS][-1] = dataclasses.replace(held, versions=tuple(listed))
        raw = build_area_query(state, OIS, sent["query"], sent["authorizations"], now)
        return jose.parse(raw).claims["sb_ver"]

    old, mid, new = ({"core": "0.0"}, {"core": "0.9"}, {"core": "0.10"})
    preferred = lambda entry: {**entry, "status": "preferred"}  # noqa: E731
    assert written([preferred(old), preferred(new), preferred(mid)], [mid, old, new]) == new  # 0.10 is above 0.9
    assert written([preferred(mid), preferred(new), preferred(old)], [old, new, mid]) == new
    assert written([preferred(new), preferred(old)], [mid, old]) == old  # what the manifest does not hold is not used
    assert written([preferred(new), preferred(mid)], [mid]) == mid  # what the check-in does not list is not used
    ended = {**new, "status": "deprecated", "sunset": now}  # at the clock: past its sunset (SB-1325)
    assert written([ended, preferred(mid)], [new, mid]) == mid
    later = {**new, "status": "deprecated", "sunset": now + 1}
    assert written([later, preferred(mid)], [mid, new]) == new
    with pytest.raises(ValueError):
        written([preferred(new)], [mid])


def test_the_fault_report_goes_to_the_endpoint_last_used_when_the_latest_check_in_names_it() -> None:
    """SB-0697: the report goes to the endpoint last used with success when the latest check-in names it, else to that
    check-in's first endpoint."""
    first, second = "https://a.example.test", "https://b.example.test"

    def target(held: HeldCheckIn) -> str:
        state, _checked = arrive("aq/TV-AQ-098.json")  # an answer from another endpoint: reported (signer-mismatch)
        state.check_ins[OIS] = [held]
        given = vector("aq/TV-AQ-098.json")
        response = HttpResponse(200, {}, "application/jose", given["input"]["response"]["body"].encode())
        return check_area_answer(state, given["input"]["request"], response, given["input"]["answered_from"],
                                 state.trust.holdings.now).fault_report.to

    assert target(HeldCheckIn((first, second), last_used=second)) == second + "/statebridge/v0/fault-reports"
    assert target(HeldCheckIn((first, second), last_used=None)) == first + "/statebridge/v0/fault-reports"
    assert target(HeldCheckIn((first, second), last_used="https://old.example.test")) == first + "/statebridge/v0/fault-reports"
