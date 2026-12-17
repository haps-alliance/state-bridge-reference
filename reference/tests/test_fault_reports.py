"""Fault reports received (section 9): the round trip both ways, and what the receiver keeps."""

import dataclasses
import json

import pytest
from conftest import VECTORS, fixture_claims, keys_of

from sbref import jose, schemas
from sbref.client import HeldCheckIn, check_in
from sbref.conformance.context import load_holdings
from sbref.conformance.kinds.area_query import _state
from sbref.conformance.kinds.check_in import _client_state, _fleet, _ois_state
from sbref.faults import build_fault_report, fault_report
from sbref.http import HttpRequest, HttpResponse
from sbref.ois import build_check_in, check_receipt, owed
from sbref.state import HeldFile
from sbref.trust import Trust

CLIENT, OIS, OTHER_OIS = "urn:sb:test:client-v", "urn:sb:test:ois-x", "urn:sb:test:ois-y"
NOW = 1793628000
ABOUT = {"jti": "5b500fe5-64a7-4573-8ff7-9a08c840067f", "sha256": "V2Zdv45NHTI_PyXzJHP5hJIuujyjBH3D8f2TZBcExIs"}
PATH = "/statebridge/v0/fault-reports"


def vector(suite: str, name: str) -> dict:
    return json.loads((VECTORS / "suites" / suite / f"{name}.json").read_text(encoding="utf-8"))


def receiving_ois():
    """An OIS whose lists name the data client, as the vectors of a fault report give it."""
    given = vector("err", "TV-ERR-015")
    return _state(given, load_holdings(given, VECTORS), VECTORS)


def client_of(suite: str, name: str):
    given = vector(suite, name)
    return _client_state(given, load_holdings(given, VECTORS), VECTORS)


def post(state, message: str, now: int = NOW):
    return fault_report(state, HttpRequest("POST", PATH, "application/jose", "198.51.100.7", message.encode()), now)


def receipt_of(handled, report: str, sender: str, receiver: str) -> dict:
    """The receipt of an accepted report, checked for its form and its binding (SB-0936)."""
    assert (handled.response.status, handled.response.content_type) == (202, "application/jose")
    signed = jose.parse(handled.response.body.decode())
    assert signed.header["typ"] == "sb-fault-report-receipt+jwt"
    assert jose.signature_ok(signed) and jose.thumbprint_ok(signed)
    assert schemas.errors("messages/fault-report-receipt.json", signed.claims) == []
    assert (signed.claims["iss"], signed.claims["aud"], signed.claims["iat"]) == (receiver, sender, NOW)
    asked = jose.parse(report).claims
    assert signed.claims["request"] == {"jti": asked["jti"], "sha256": jose.sha256_b64url(report.encode())}
    return signed.claims


def badly_signed(message: str, other: str) -> str:
    return message.rsplit(".", 1)[0] + "." + other.rsplit(".", 1)[1]


def test_a_report_a_data_client_builds_is_accepted_by_the_ois() -> None:
    """The client owes an `endpoints-changed` report about a check-in (SB-0580); the OIS it goes to takes it."""
    client = client_of("ci", "TV-CI-001")
    client.check_ins[OIS] = [HeldCheckIn(("https://ois-x.example.test",))]
    arriving = vector("ci", "TV-CI-001")["input"]
    request = HttpRequest("POST", arriving["path"], "application/jose", "198.51.100.7", arriving["body"].encode())
    (owed_report,) = check_in(client, request, NOW).fault_reports
    assert owed_report.to == "https://ois-x.example.test" + PATH
    ois = receiving_ois()
    handled = post(ois, owed_report.report)
    receipt_of(handled, owed_report.report, CLIENT, OIS)
    reported = jose.parse(owed_report.report).claims
    assert handled.alerts == (
        {
            "code": "fault-report",
            "sender": CLIENT,
            "reported": "endpoints-changed",
            "about": reported["message"],
            "endpoints": reported["endpoints"],
        },
    )
    assert schemas.errors("audit/export-record.json", dict(handled.row)) == []  # SB-1203: kept in full
    assert handled.row["jws"] == owed_report.report and handled.row["receipt"] == handled.response.body.decode()


def test_a_report_an_ois_builds_is_accepted_by_the_data_client() -> None:
    """The OIS owes a report about a receipt it discards (SB-0567); the client it checked in with takes it."""
    given = vector("ci", "TV-CI-088")
    ois = _ois_state(given, load_holdings(given, VECTORS), VECTORS, OIS, _fleet(given, VECTORS))
    client = client_of("ci", "TV-CI-001")
    (plan,), _check_outs = owed(ois, [], NOW)
    contacts = {"operations": "mailto:operations@ois.example.test", "security": "mailto:security@ois.example.test"}
    sent = build_check_in(ois, plan, ["https://ois.example.test"], contacts, [], NOW)
    request = HttpRequest("POST", "/statebridge/v0/check-ins", "application/jose", "198.51.100.7", sent.encode())
    good = jose.parse(check_in(client, request, NOW).response.body.decode()).claims
    wrong = jose.sign({**good, "lease_until": good["lease_until"] - 1}, "sb-check-in-receipt+jwt", *keys_of(CLIENT))
    received = HttpResponse(200, {}, "application/jose", wrong.encode())
    checked = check_receipt(ois, sent, plan.addresses[0], received, NOW)
    assert checked.outcome == "discarded" and checked.report is not None
    assert checked.report.to == plan.addresses[0][: -len("/statebridge/v0/check-ins")] + PATH
    handled = post(client, checked.report.report)  # the client holds the check-in it has just accepted
    receipt_of(handled, checked.report.report, OIS, CLIENT)
    assert handled.alerts[0]["reported"] == "content-invalid"
    assert handled.alerts[0]["about"] == {"jti": good["jti"], "sha256": jose.sha256_b64url(wrong.encode())}


def test_what_the_receiver_keeps_of_a_report() -> None:
    ois = receiving_ois()
    first = build_fault_report(client_of("ci", "TV-CI-001"), OIS, ABOUT, "content-invalid", NOW, detail="An operator.")
    other = build_fault_report(client_of("ci", "TV-CI-002"), OIS, ABOUT, "content-invalid", NOW)
    refused = post(ois, badly_signed(first, other))
    assert (refused.response.status, refused.row["gate"]) == (401, 5)
    assert ois.replay == {} and ois.last_fault_report == {} and refused.alerts == ()  # nothing before the signature
    accepted = post(ois, first)
    jti = jose.parse(first).claims["jti"]
    assert accepted.response.status == 202 and accepted.alerts[0]["detail"] == "An operator."
    assert ois.replay == {jti: NOW} and ois.last_fault_report == {CLIENT: NOW}  # SB-0151, SB-0935
    replayed = post(ois, first, NOW + 5)
    assert (replayed.response.status, replayed.row["gate"]) == (401, 2)
    later = jose.parse(other).claims | {"iat": NOW + 59}
    second = jose.sign(later, "sb-fault-report+jwt", *keys_of(CLIENT))
    limited = post(ois, second, NOW + 59)
    assert (limited.response.status, limited.row["gate"], limited.row["code"]) == (429, 6, "rate-limited")
    assert limited.response.content_type == "application/problem+json"  # SB-0908: a 429 is never signed
    assert limited.response.headers["Retry-After"] == "1" and limited.alerts == ()
    assert ois.last_fault_report == {CLIENT: NOW} and later["jti"] not in ois.replay  # counted from the last accepted
    assert limited.row["jws"] == second  # SB-1203: kept, with the refusal that answered it
    third = jose.sign(later | {"iat": NOW + 60}, "sb-fault-report+jwt", *keys_of(CLIENT))
    assert post(ois, third, NOW + 60).response.status == 202 and ois.last_fault_report == {CLIENT: NOW + 60}


def test_a_code_the_receiver_does_not_know_is_logged_as_given() -> None:
    ois = receiving_ois()
    report = build_fault_report(client_of("ci", "TV-CI-001"), OIS, ABOUT, "answer-too-slow", NOW)
    handled = post(ois, report)  # SB-0942: accepted as a report of V0 is
    assert handled.response.status == 202
    assert handled.row["reported"] == "answer-too-slow" and handled.alerts[0]["reported"] == "answer-too-slow"
    loud = jose.parse(report).claims | {"code": "Answer_Too_Slow"}
    shouted = jose.sign(loud, "sb-fault-report+jwt", *keys_of(CLIENT))
    refused = post(receiving_ois(), shouted)  # SB-0931: a code that has not the form is against the schema
    assert (refused.response.status, refused.row["gate"]) == (400, 2)


@pytest.mark.parametrize("lease_until", [NOW + 3600, NOW - 3600])
def test_a_data_client_takes_reports_only_from_an_ois_it_holds_a_check_in_from(lease_until: int) -> None:
    """SB-0941. A reading: a check-in held counts whatever its lease, since the report of a bad receipt for a
    check-out can only come once the lease has been ended (SB-0579)."""
    given = vector("ci", "TV-CI-088")
    client = client_of("err", "TV-ERR-016")
    client.check_ins = {OIS: [HeldCheckIn(("https://ois-x.example.test",), lease_until=lease_until)]}
    stranger = _ois_state(given, load_holdings(given, VECTORS), VECTORS, OTHER_OIS, _fleet(given, VECTORS))
    refused = post(client, build_fault_report(stranger, CLIENT, ABOUT, "malformed", NOW))
    assert (refused.response.status, refused.row["gate"]) == (401, 3)
    assert refused.response.content_type == "application/problem+json"
    known = _ois_state(given, load_holdings(given, VECTORS), VECTORS, OIS, _fleet(given, VECTORS))
    report = build_fault_report(known, CLIENT, ABOUT, "malformed", NOW)
    receipt_of(post(client, report), report, OIS, CLIENT)
    assert client.last_fault_report == {OIS: NOW}


def test_an_ois_fault_report_is_held_to_no_level() -> None:
    """SB-0934: a data client holds an OIS's certificate to the anchors of the OIS's state alone, whatever minimum a
    list that names the client sets."""
    given = vector("ci", "TV-CI-088")
    ois = _ois_state(given, load_holdings(given, VECTORS), VECTORS, OIS, _fleet(given, VECTORS))
    client = client_of("ci", "TV-CI-001")
    claims = fixture_claims("fixtures/lists/authority-a-clients-12.claims.json") | {"min_level": "MediumDeviceHardware"}
    raised = HeldFile(jose.sign(claims, "sb-list+jwt", *keys_of("urn:sb:test:authority-a")))
    holdings = dataclasses.replace(client.trust.holdings, lists=(raised,))
    client.trust = Trust(holdings)
    (listing,) = client.trust.listings(CLIENT)
    assert listing.min_level == "MediumDeviceHardware"  # a list names the client at a level the OIS does not reach
    client.check_ins[OIS] = [HeldCheckIn(("https://ois-x.example.test",))]
    report = build_fault_report(ois, CLIENT, ABOUT, "content-invalid", NOW)
    handled = post(client, report)
    assert handled.response.status == 202
    receipt_of(handled, report, OIS, CLIENT)
