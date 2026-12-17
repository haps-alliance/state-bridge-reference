"""The check-in on both sides (sections 4 and 5): the round trip, what each side records, and what it owes."""

import dataclasses
import json

import pytest
from conftest import VECTORS, fixture_claims, keys_of

from sbref import compliance, jose, schemas
from sbref.client import HeldCheckIn, check_in
from sbref.conformance.context import load_holdings
from sbref.conformance.kinds.check_in import _client_state, _fleet, _ois_state
from sbref.http import HttpRequest, HttpResponse
from sbref.ois import build_check_in, build_check_out, check_receipt, owed
from sbref.state import HeldFile
from sbref.trust import Trust

CLIENT, OIS, OTHER_OIS = "urn:sb:test:client-v", "urn:sb:test:ois-x", "urn:sb:test:ois-y"
OPERATOR = "urn:sb:test:operator-a"
NOW = 1793628000
ENDPOINTS = ["https://ois.example.test", "https://ois-backup.example.test"]
CONTACTS = {"operations": "mailto:operations@ois.example.test", "security": "mailto:security@ois.example.test"}
ADDRESS = "https://client-v.example.test/statebridge/v0/check-ins"


def vector(name: str) -> dict:
    return json.loads((VECTORS / "suites" / "ci" / f"{name}.json").read_text(encoding="utf-8"))


def client_state(name: str = "TV-CI-001", **context: object):
    """A data client as a vector's context gives it, with any key of the context replaced."""
    given = vector(name)
    given["context"].update(context)
    return _client_state(given, load_holdings(given, VECTORS), VECTORS)


def ois_state(name: str = "TV-CI-088"):
    """An OIS with one flight inside a region the client covers, as the plan vectors give it."""
    given = vector(name)
    return _ois_state(given, load_holdings(given, VECTORS), VECTORS, OIS, _fleet(given, VECTORS))


def post(state, message: str, now: int = NOW, address: str = "198.51.100.7"):
    return check_in(state, HttpRequest("POST", "/statebridge/v0/check-ins", "application/jose", address, message.encode()), now)


def claims_of(message: str | bytes) -> dict:
    return jose.parse(message if isinstance(message, str) else message.decode()).claims


def sign_as(participant: str, claims: dict, typ: str = "sb-check-in+jwt") -> str:
    return jose.sign(claims, typ, *keys_of(participant))


def a_check_in(issuer: str = OIS, **changes: object) -> str:
    """A check-in as the first vector's, signed again with any claim changed."""
    claims = {**claims_of(vector("TV-CI-001")["input"]["body"]), "iss": issuer, **changes}
    return sign_as(issuer, claims)


def badly_signed(message: str) -> str:
    other = a_check_in(jti="44444444-4444-4444-8444-444444444444")
    return message.rsplit(".", 1)[0] + "." + other.rsplit(".", 1)[1]


def test_round_trip_of_a_check_in() -> None:
    ois, client = ois_state(), client_state()
    plan, check_outs = owed(ois, [], NOW)
    assert [(one.client, one.operators, one.compliance, one.version) for one in plan] == [
        (CLIENT, (OPERATOR,), False, {"core": "0.0"})
    ] and check_outs == ()
    sent = build_check_in(ois, plan[0], ENDPOINTS, CONTACTS, [], NOW)
    asked = claims_of(sent)
    assert jose.parse(sent).header["typ"] == "sb-check-in+jwt" and schemas.errors("messages/check-in.json", asked) == []
    assert asked["lease_until"] == NOW + 86_400 and asked["endpoints"] == ENDPOINTS  # SB-0543
    handled = post(client, sent)
    signed = jose.parse(handled.response.body.decode())
    receipt = signed.claims
    assert (handled.response.status, handled.response.content_type) == (200, "application/jose")
    assert signed.header["typ"] == "sb-check-in-receipt+jwt" and jose.signature_ok(signed)
    assert schemas.errors("messages/check-in-receipt.json", receipt) == []
    assert receipt["request"] == {"jti": asked["jti"], "sha256": jose.sha256_b64url(sent.encode())}  # SB-0565
    assert (receipt["iss"], receipt["aud"], receipt["lease_until"]) == (CLIENT, OIS, asked["lease_until"])
    assert receipt["operators"] == asked["operators"] and receipt["versions"] == list(client.manifest)
    assert handled.row["allowed_by"] == [{"issuer": "urn:sb:test:authority-a", "list": "data-clients", "seq": 12}]
    assert handled.alerts == () and handled.fault_reports == ()
    checked = check_receipt(ois, sent, plan[0].addresses[0], handled.response, NOW)  # SB-0566
    assert (checked.outcome, checked.code, checked.report) == ("accepted", None, None)
    assert ois.receipts == {CLIENT: (OPERATOR,)}  # SB-0671: the operators of the latest receipt
    assert ois.manifests == {CLIENT: tuple(client.manifest)}  # SB-0568
    held = client.check_ins[OIS]
    assert [(one.endpoints, one.operators, one.lease_until, one.raw) for one in held] == [
        (tuple(ENDPOINTS), (OPERATOR,), NOW + 86_400, sent)
    ] and held[0].receipt == handled.response.body.decode()  # SB-0569, SB-0572


def test_round_trip_of_a_check_out() -> None:
    ois, client = ois_state("TV-CI-093"), client_state()
    client.check_ins[OIS] = [HeldCheckIn(tuple(ENDPOINTS), (OPERATOR,), NOW + 40_000)]
    client.last_check_in[OIS] = NOW - 10
    plan, check_outs = owed(ois, [CLIENT], NOW)
    assert plan == () and check_outs == (CLIENT,)  # SB-0577: no traffic is left
    sent = build_check_out(ois, CLIENT, NOW)
    asked = claims_of(sent)
    assert schemas.errors("messages/check-in.json", asked) == []
    assert asked.keys() == {"iss", "aud", "iat", "jti", "sb_ver", "check_out"}
    handled = post(client, sent)  # 10 s after the last check-in: a check-out is not counted (SB-0578)
    receipt = claims_of(handled.response.body)
    assert handled.response.status == 200 and schemas.errors("messages/check-in-receipt.json", receipt) == []
    assert receipt["lease_until"] == receipt["iat"] == NOW and "operators" not in receipt  # SB-0579
    assert receipt["request"] == {"jti": asked["jti"], "sha256": jose.sha256_b64url(sent.encode())}
    assert handled.row["check_out"] is True and handled.row["allowed_by"] == []
    assert client.check_ins[OIS][0].lease_until == NOW and client.check_ins[OIS][0].endpoints == tuple(ENDPOINTS)
    assert client.last_check_in == {OIS: NOW - 10} and client.replay == {asked["jti"]: NOW}
    ois.receipts[CLIENT] = (OPERATOR,)
    assert check_receipt(ois, sent, ADDRESS, handled.response, NOW).outcome == "accepted"
    assert ois.receipts == {CLIENT: ()}
    late = HttpResponse(200, {}, "application/jose", post(client_state(), a_check_in()).response.body)
    assert check_receipt(ois, sent, ADDRESS, late, NOW).reason == "request-mismatch"  # another check-in's receipt


def test_a_check_out_is_answered_when_nothing_is_held() -> None:
    client = client_state(lists=[])
    handled = post(client, build_check_out(ois_state(), CLIENT, NOW))
    assert handled.response.status == 200 and client.check_ins == {}  # SB-0579


def test_a_check_in_to_a_client_no_list_names_stops_at_the_certificate() -> None:
    """A reading: SB-0558 asks for the level of one list at least, so with no list the certificate cannot pass."""
    client = client_state(lists=[])
    refused = post(client, a_check_in())
    assert (refused.response.status, refused.row["step"]) == (401, 3)
    assert refused.response.content_type == "application/problem+json" and refused.alerts == ()
    assert client.replay == {} and client.last_check_in == {}


def test_the_replay_record_and_the_last_check_in_time() -> None:
    client = client_state()
    first = a_check_in()
    jti = claims_of(first)["jti"]
    assert post(client, badly_signed(first)).row["step"] == 4
    assert client.replay == {} and client.last_check_in == {}  # nothing is counted before the signature validates
    assert post(client, first).response.status == 200
    assert client.replay == {jti: NOW} and client.last_check_in == {OIS: NOW}  # SB-0151, SB-0560
    replayed = post(client, first, NOW + 5)
    assert (replayed.response.status, replayed.row["step"]) == (401, 2)  # SB-0151
    second = a_check_in(jti="55555555-5555-4555-8555-555555555555", iat=NOW + 59, lease_until=NOW + 59 + 86_400)
    limited = post(client, second, NOW + 59)
    assert (limited.response.status, limited.row["step"]) == (429, 5)
    assert limited.response.content_type == "application/problem+json"
    assert limited.response.headers["Retry-After"] == "1"
    assert client.last_check_in == {OIS: NOW} and "55555555-5555-4555-8555-555555555555" not in client.replay
    third = a_check_in(jti="66666666-6666-4666-8666-666666666666", iat=NOW + 60, lease_until=NOW + 60 + 86_400)
    assert post(client, third, NOW + 60).response.status == 200  # counted from the last one not refused for rate
    assert client.last_check_in == {OIS: NOW + 60} and len(client.check_ins[OIS]) == 2


def test_jti_recorded_when_the_ois_policy_refuses() -> None:
    """SB-0151: a check-in's `jti` is recorded once it passes the per-OIS limit, whatever the client then answers: a
    check-in a list refuses is recorded too, and the same message again is a replay."""
    client = client_state("TV-CI-029")  # its only list blocks the OIS
    message = a_check_in()
    refused = post(client, message)
    assert (refused.response.status, refused.row["step"], refused.row["code"]) == (403, 6, "ois-blocked")
    signed = jose.parse(refused.response.body.decode())
    assert signed.header["typ"] == "sb-problem+jwt" and schemas.errors("messages/problem.json", signed.claims) == []
    assert refused.row["not_allowed"] == [{"issuer": "urn:sb:test:authority-a", "seq": 23, "why": "blocked"}]
    assert client.last_check_in == {OIS: NOW} and client.check_ins == {}
    assert client.replay == {claims_of(message)["jti"]: NOW}
    again = post(client, message, NOW + 1)
    assert (again.response.status, again.row["step"]) == (401, 2)  # SB-0151: refused as a replay
    # A check-in refused for rate does not pass the limit, so it is not recorded; nor one that fails before it.
    limited = a_check_in(jti="55555555-5555-4555-8555-555555555555", iat=NOW + 30, lease_until=NOW + 30 + 86_400)
    assert post(client, limited, NOW + 30).response.status == 429
    assert "55555555-5555-4555-8555-555555555555" not in client.replay
    unsigned = client_state("TV-CI-029")
    assert post(unsigned, badly_signed(message)).row["step"] == 4 and unsigned.replay == {}


def test_where_an_endpoint_resolves_is_tested_between_the_signature_and_the_per_ois_limit() -> None:
    """SB-5502: after the signature and before the limit: a check-in whose endpoint resolves badly is refused signed
    malformed even within a minute of the last, and counts for neither the rate nor the replay record."""
    client = client_state()
    assert post(client, a_check_in()).response.status == 200
    client.resolves_badly = lambda endpoint: endpoint == "https://ois-x-backup.example.test"
    second = a_check_in(jti="55555555-5555-4555-8555-555555555555", iat=NOW + 20, lease_until=NOW + 20 + 86_400)
    refused = post(client, second, NOW + 20)  # 20 s after the last: the limit would refuse it, but is not reached
    assert (refused.response.status, refused.response.content_type) == (400, "application/jose")
    assert client.last_check_in == {OIS: NOW} and "55555555-5555-4555-8555-555555555555" not in client.replay
    assert post(client, badly_signed(second), NOW + 20).row["step"] == 4  # the signature is tested before either
    client.resolves_badly = lambda endpoint: False
    limited = post(client, second, NOW + 20)
    assert limited.response.status == 429  # and with no bad endpoint, the limit refuses it
    assert limited.response.headers["Retry-After"] == "40"  # SB-0908: the time left of the minute, in whole seconds


def test_where_an_endpoint_resolves_is_tested_after_the_signature() -> None:
    client = client_state()
    client.resolves_badly = lambda endpoint: endpoint == "https://ois-x-backup.example.test"
    assert post(client, badly_signed(a_check_in())).row["step"] == 4  # unsigned: the signature comes first
    message = a_check_in()
    refused = post(client, message)  # SB-5502: a signed 400 malformed, bound to the check-in
    assert (refused.response.status, refused.response.content_type) == (400, "application/jose")
    claims = claims_of(refused.response.body)
    assert claims["problem"]["type"] == "urn:sb:problem:malformed"
    assert claims["request"] == {"jti": claims_of(message)["jti"], "sha256": jose.sha256_b64url(message.encode())}
    assert client.check_ins == {}


def test_an_operator_two_oiss_claim_raises_an_alert() -> None:
    client = client_state()
    assert post(client, a_check_in()).alerts == ()
    other = a_check_in(OTHER_OIS, jti="77777777-7777-4777-8777-777777777777", operators=[{"id": OPERATOR}])
    handled = post(client, other)
    assert handled.response.status == 200  # SB-0563: an alert, not a refusal
    assert handled.alerts == ({"code": "operator-claimed-twice", "claimed": OPERATOR, "ois": OTHER_OIS, "other": OIS},)
    lapsed = client_state()
    lapsed.check_ins[OIS] = [HeldCheckIn(tuple(ENDPOINTS), (OPERATOR,), NOW - 31)]
    assert post(lapsed, other).alerts == ()  # the other lease has run out, leeway included (SB-0585)


def test_the_endpoints_changed_report_names_the_new_check_in() -> None:
    client = client_state()
    client.check_ins[OIS] = [HeldCheckIn(("https://ois-x.example.test",), last_used="https://ois-x.example.test")]
    message = a_check_in()  # names the backup, which no check-in held names
    handled = post(client, message)
    assert handled.alerts == (
        {"code": "endpoints-changed", "ois": OIS, "endpoints": ["https://ois-x-backup.example.test"]},
    )
    (owed_report,) = handled.fault_reports
    assert owed_report.to == "https://ois-x.example.test/statebridge/v0/fault-reports"
    report = jose.parse(owed_report.report)
    assert report.header["typ"] == "sb-fault-report+jwt" and jose.signature_ok(report)
    assert schemas.errors("messages/fault-report.json", report.claims) == []
    assert (report.claims["iss"], report.claims["aud"], report.claims["code"]) == (CLIENT, OIS, "endpoints-changed")
    assert report.claims["message"] == {"jti": claims_of(message)["jti"], "sha256": jose.sha256_b64url(message.encode())}
    assert report.claims["endpoints"] == claims_of(message)["endpoints"]  # all of them, in failover order
    assert len(client.check_ins[OIS]) == 2


def test_a_compliance_certificate_is_judged_for_one_list() -> None:
    given = vector("TV-CI-031")  # a list that requires a certificate, and a check-in that carries a valid one
    client = _client_state(given, load_holdings(given, VECTORS), VECTORS)
    trust = client.trust.at(NOW)
    check = jose.parse(given["input"]["body"])
    (listing,) = trust.listings(CLIENT)
    path = trust.check_client(listing, client.x5c).path  # any path under the trial's CA will not do: see below
    ois_path = jose.parse(a_check_in()).x5c
    certificate = check.claims["credentials"][0]

    def judge(**changes: object) -> compliance.Judged:
        asked = {"ois": OIS, "ois_path": ois_path, "sb_ver": {"core": "0.0"}, "authority": listing.authority}
        return compliance.judge(certificate, trust=trust, **{**asked, **changes})  # type: ignore[arg-type]

    def judge_with(raw: str) -> compliance.Judged:
        return compliance.judge(raw, ois=OIS, ois_path=ois_path, sb_ver={"core": "0.0"}, authority=listing.authority, trust=trust)

    valid = judge()
    assert valid.counts and valid.reasons == ()
    assert valid.statement.issuer == listing.authority and valid.revocations.issuer == "urn:sb:test:tester-t"
    assert judge(ois=OTHER_OIS).reasons == ("subject",)  # SB-0422
    assert judge(ois_path=path).reasons == ("ca",)  # SB-0422: the client's own path runs through another CA
    assert judge(sb_ver={"core": "0.0", "profiles": {"xa": "1.0"}}).reasons == ("versions",)  # SB-0425
    assert judge(authority="urn:sb:test:authority-b").reasons == ("tester",)  # SB-0420
    assert compliance.judge("not.a.jws", ois=OIS, ois_path=ois_path, sb_ver={}, authority="x", trust=trust).reasons == ("form",)
    inside = jose.parse(certificate).claims
    for issued in (inside["nbf"] - 10**6, inside["exp"] + 10**6):  # SB-0153: its `iat` is not tested
        reissued = jose.sign({**jose.parse(certificate).claims, "iat": issued}, compliance.TYP, *keys_of("urn:sb:test:tester-t"))
        assert judge_with(reissued).counts
    late = compliance.judge(
        certificate, ois=OIS, ois_path=ois_path, sb_ver={"core": "0.0"}, authority=listing.authority,
        trust=client.trust.at(check.claims["iat"] + 400 * 86_400),
    )  # fmt: skip
    assert not late.counts and "dates" in late.reasons  # SB-0423


def test_a_receipt_the_ois_cannot_use() -> None:
    ois, client = ois_state(), client_state()
    plan, _none = owed(ois, [], NOW)
    sent = build_check_in(ois, plan[0], ENDPOINTS, CONTACTS, [], NOW)
    good = post(client, sent).response
    tampered = good.body.rsplit(b".", 1)[0] + b"." + post(client_state(), a_check_in()).response.body.rsplit(b".", 1)[1]
    checked = check_receipt(ois, sent, ADDRESS, HttpResponse(200, {}, "application/jose", tampered), NOW)
    assert (checked.outcome, checked.reason) == ("discarded", "signature-invalid")
    assert checked.report.to == "https://client-v.example.test/statebridge/v0/fault-reports"  # SB-0567
    report = jose.parse(checked.report.report)
    assert schemas.errors("messages/fault-report.json", report.claims) == [] and jose.signature_ok(report)
    assert report.claims["message"] == {"jti": claims_of(good.body)["jti"], "sha256": jose.sha256_b64url(tampered)}
    assert (report.claims["iss"], report.claims["aud"]) == (OIS, CLIENT)
    assert ois.receipts == {} and ois.manifests == {}  # a discarded receipt changes nothing
    elsewhere = check_receipt(ois, sent, "https://client-v.example.test/elsewhere", HttpResponse(200, {}, "application/jose", tampered), NOW)
    assert (elsewhere.outcome, elsewhere.report) == ("discarded", None)  # no check-in address, no base to report under
    for not_the_path in (ADDRESS + "/", ADDRESS + "?x=1", "https://client-v.example.test/statebridge/v0/check-ins/old"):
        other = check_receipt(ois, sent, not_the_path, HttpResponse(200, {}, "application/jose", tampered), NOW)
        assert (other.outcome, other.report) == ("discarded", None), not_the_path  # SB-0567: it does not end in the path
    wrong_status = check_receipt(ois, sent, ADDRESS, HttpResponse(201, {}, "application/jose", good.body), NOW)
    assert (wrong_status.reason, wrong_status.report is not None) == ("malformed", True)
    unreadable = check_receipt(ois, sent, ADDRESS, HttpResponse(200, {}, "application/jose", b"<html>"), NOW)
    assert (unreadable.outcome, unreadable.reason, unreadable.report) == ("discarded", "malformed", None)  # SB-0933
    problem = {"type": "urn:sb:problem:rate-limited", "status": 429, "title": "Rate limited"}
    unsigned = HttpResponse(429, {"Retry-After": "60"}, "application/problem+json", json.dumps(problem).encode())
    limited = check_receipt(ois, sent, ADDRESS, unsigned, NOW)
    assert (limited.outcome, limited.code, limited.report) == ("unsigned-error", "rate-limited", None)  # SB-0549


def problem_from(client: str, sent: str, audience: str = OIS) -> HttpResponse:
    """A signed 403 in place of a receipt, bound to the check-in sent."""
    claims = {
        "iss": client, "aud": audience, "iat": NOW, "jti": "88888888-8888-4888-8888-888888888888",
        "sb_ver": {"core": "0.0"},
        "request": {"jti": claims_of(sent)["jti"], "sha256": jose.sha256_b64url(sent.encode())},
        "problem": {"type": "urn:sb:problem:ois-blocked", "status": 403, "title": "OIS blocked"},
    }  # fmt: skip
    return HttpResponse(403, {}, "application/jose", sign_as(client, claims, "sb-problem+jwt").encode())


def test_a_signed_error_in_place_of_a_receipt() -> None:
    ois = ois_state()
    sent = build_check_in(ois, owed(ois, [], NOW)[0][0], ENDPOINTS, CONTACTS, [], NOW)
    accepted = check_receipt(ois, sent, ADDRESS, problem_from(CLIENT, sent), NOW)
    assert (accepted.outcome, accepted.code, accepted.report) == ("accepted", "ois-blocked", None)  # SB-0152
    for response, why in (
        (problem_from(CLIENT, sent, OTHER_OIS), "request-mismatch"),
        (problem_from("urn:sb:test:client-w", sent), "signer-mismatch"),
        (HttpResponse(400, {}, "application/jose", problem_from(CLIENT, sent).body), "malformed"),  # SB-0917
    ):
        discarded = check_receipt(ois, sent, ADDRESS, response, NOW)
        assert (discarded.outcome, discarded.reason) == ("discarded", why)
        assert discarded.report is None  # SB-0567, SB-0938: no fault report about a signed error
    assert ois.receipts == {} and ois.manifests == {}


def test_a_check_outs_receipt_gives_its_own_time_and_no_operators() -> None:
    ois = ois_state()
    sent = build_check_out(ois, CLIENT, NOW)
    binding = {"jti": claims_of(sent)["jti"], "sha256": jose.sha256_b64url(sent.encode())}
    base = {"iss": CLIENT, "aud": OIS, "iat": NOW, "jti": "99999999-9999-4999-8999-999999999999",
            "sb_ver": {"core": "0.0"}, "request": binding, "versions": [{"core": "0.0", "status": "preferred"}]}  # fmt: skip

    def outcome(**claims: object) -> tuple[str, str | None]:
        body = sign_as(CLIENT, {**base, **claims}, "sb-check-in-receipt+jwt").encode()
        checked = check_receipt(ois, sent, ADDRESS, HttpResponse(200, {}, "application/jose", body), NOW)
        return checked.outcome, checked.reason

    assert outcome(lease_until=NOW) == ("accepted", None)
    assert outcome(lease_until=NOW, operators=[]) == ("accepted", None)  # an empty list names no operators
    assert outcome(lease_until=NOW + 86_400) == ("discarded", "content-invalid")  # SB-0564: the lease alone
    assert outcome(lease_until=NOW, operators=[{"id": OPERATOR}]) == ("discarded", "content-invalid")


def test_the_version_follows_the_latest_receipt() -> None:
    ois = ois_state()
    assert owed(ois, [], NOW)[0][0].version == {"core": "0.0"}  # the first time, that of a list entry (SB-0548)
    newer = {"core": "1.0", "status": "preferred"}
    ois.manifests[CLIENT] = (newer, {"core": "0.0", "status": "deprecated", "sunset": NOW + 1})
    assert owed(ois, [], NOW)[0][0].version == {"core": "0.0"}  # SB-1321: the highest both accept
    ois.manifests[CLIENT] = (newer, {"core": "0.0", "status": "deprecated", "sunset": NOW})
    assert owed(ois, [], NOW)[0][0].alert is not None  # past its sunset at the clock (SB-1325): none is left
    ois.supported_versions = ()
    plan = owed(ois, [], NOW)[0][0]
    assert plan.version is None  # an OIS that supports no version at all has none to write
    with pytest.raises(ValueError):
        build_check_in(ois, plan, ENDPOINTS, CONTACTS, [], NOW)


def test_an_ois_with_only_a_sunset_version_in_common_still_checks_in() -> None:
    ois = ois_state()
    ois.supported_versions = ({"core": "0.0"}, {"core": "0.2"})
    ois.manifests[CLIENT] = (
        {"core": "1.0", "status": "preferred"},
        {"core": "0.0", "status": "deprecated", "sunset": NOW},
    )
    (plan,) = owed(ois, [], NOW)[0]
    assert plan.version == {"core": "0.0"}  # SB-0540: past its sunset though it is
    assert plan.alert == f"no version in common with client {CLIENT}"
    assert claims_of(build_check_in(ois, plan, ENDPOINTS, CONTACTS, [], NOW))["sb_ver"] == {"core": "0.0"}


def test_an_ois_with_no_version_of_the_manifest_checks_in_in_its_own_highest() -> None:
    ois = ois_state()
    ois.supported_versions = ({"core": "0.0"}, {"core": "0.3"}, {"core": "0.2"})
    ois.manifests[CLIENT] = ({"core": "1.0", "status": "preferred"},)
    (plan,) = owed(ois, [], NOW)[0]
    assert plan.version == {"core": "0.3"}
    assert plan.alert == f"no version in common with client {CLIENT}"
    assert claims_of(build_check_in(ois, plan, ENDPOINTS, CONTACTS, [], NOW))["sb_ver"] == {"core": "0.3"}


def test_a_version_before_its_sunset_is_still_preferred() -> None:
    ois = ois_state()
    ois.supported_versions = ({"core": "0.0"}, {"core": "0.1"})
    ois.manifests[CLIENT] = (
        {"core": "0.1", "status": "deprecated", "sunset": NOW},
        {"core": "0.0", "status": "preferred"},
    )
    (plan,) = owed(ois, [], NOW)[0]
    assert plan.version == {"core": "0.0"} and plan.alert is None


def test_a_check_in_keeps_the_endpoint_rule() -> None:
    ois = ois_state()
    plan = owed(ois, [], NOW)[0][0]
    for endpoints in ([], ["https://ois.example.test:8443"], ["http://ois.example.test"], ["https://192.0.2.1"],
                      [f"https://ois-{n}.example.test" for n in range(5)]):  # fmt: skip
        with pytest.raises(ValueError):
            build_check_in(ois, plan, endpoints, CONTACTS, [], NOW)  # SB-0546
    certificate = "a.b.c"
    assert "credentials" not in claims_of(build_check_in(ois, plan, ENDPOINTS, CONTACTS, [certificate], NOW))  # SB-0430


def receipt_exchange():
    """An OIS, the check-in it sends, and the receipt that the client sends back, for the client of the first vector."""
    ois, client = ois_state(), client_state()
    plan, _none = owed(ois, [], NOW)
    sent = build_check_in(ois, plan[0], ENDPOINTS, CONTACTS, [], NOW)
    return ois, sent, plan[0].addresses[0], post(client, sent).response


def with_lists(ois, lists: tuple[HeldFile, ...]) -> None:
    ois.trust = Trust(dataclasses.replace(ois.trust.holdings, lists=lists))


def clients_list_at(minimum: str | None) -> HeldFile:
    """Authority A's data-client list at its seq 12, naming the minimum level given."""
    claims = fixture_claims("fixtures/lists/authority-a-clients-12.claims.json")
    if minimum is not None:
        claims["min_level"] = minimum
    return HeldFile(sign_as("urn:sb:test:authority-a", claims, "sb-list+jwt"))


def test_receipt_of_a_client_no_list_names_is_held_to_its_anchors_alone() -> None:
    """SB-0566: once no list names the client, its receipt is checked under the anchors of its state alone, so that
    a check-out after a delisting can be confirmed."""
    ois, sent, address, response = receipt_exchange()
    with_lists(ois, ())
    assert ois.trust.listings(CLIENT) == ()
    assert check_receipt(ois, sent, address, response, NOW).outcome == "accepted"


def test_receipt_of_a_listed_client_must_pass_one_listing() -> None:
    """SB-0566: while a list names the client, its receipt is held as gate 4 holds its requests."""
    ois, sent, address, response = receipt_exchange()
    with_lists(ois, (clients_list_at(None),))
    assert check_receipt(ois, sent, address, response, NOW).outcome == "accepted"
    ois, sent, address, response = receipt_exchange()
    with_lists(ois, (clients_list_at("MediumDeviceHardware"),))  # the client's certificate is at MediumDevice
    refused = check_receipt(ois, sent, address, response, NOW)
    assert (refused.outcome, refused.reason) == ("discarded", "signature-invalid")


def receipt_for(sent: str, **claims: object) -> HttpResponse:
    """A receipt from the client for the check-in sent, with the claims given in place of the honest ones."""
    asked = claims_of(sent)
    base = {
        "iss": CLIENT, "aud": OIS, "iat": NOW, "jti": "99999999-9999-4999-8999-999999999999", "sb_ver": {"core": "0.0"},
        "request": {"jti": asked["jti"], "sha256": jose.sha256_b64url(sent.encode())},
        "lease_until": asked["lease_until"], "operators": asked["operators"],
        "versions": [{"core": "0.0", "status": "preferred"}],
    }  # fmt: skip
    body = sign_as(CLIENT, {**base, **claims}, "sb-check-in-receipt+jwt").encode()
    return HttpResponse(200, {}, "application/jose", body)


def check_in_with_operators(ois, *operators: dict) -> str:
    """The check-in the OIS would send, its operators replaced by these entries, signed again."""
    plan, _none = owed(ois, [], NOW)
    sent = build_check_in(ois, plan[0], ENDPOINTS, CONTACTS, [], NOW)
    return sign_as(OIS, {**claims_of(sent), "operators": list(operators)})


A, B = {"id": OPERATOR, "freshness_s": 60}, {"id": "urn:sb:test:operator-b", "freshness_s": 120}


def test_receipt_with_another_freshness_is_content_invalid() -> None:
    """SB-0564: a receipt's operators are compared with the check-in's as whole entries, each with its `freshness_s`:
    the same IDs with another freshness are not the operators the check-in named."""
    ois = ois_state()
    sent = check_in_with_operators(ois, A, B)
    assert check_receipt(ois, sent, ADDRESS, receipt_for(sent), NOW).outcome == "accepted"
    for changed in ([A, {**B, "freshness_s": 121}], [{"id": A["id"]}, B], [A, {"id": B["id"], "freshness_s": 120, "x": 1}]):
        checked = check_receipt(ois_state(), sent, ADDRESS, receipt_for(sent, operators=changed), NOW)
        assert (checked.outcome, checked.reason) == ("discarded", "content-invalid"), changed
        assert checked.report is not None and jose.parse(checked.report.report).claims["code"] == "content-invalid"


def test_receipt_operators_in_another_order_pass() -> None:
    """SB-0564: the operators of a receipt are compared in any order."""
    ois = ois_state()
    sent = check_in_with_operators(ois, A, B)
    checked = check_receipt(ois, sent, ADDRESS, receipt_for(sent, operators=[B, A]), NOW)
    assert (checked.outcome, checked.reason, checked.report) == ("accepted", None, None)
    assert ois.receipts == {CLIENT: ("urn:sb:test:operator-b", OPERATOR)}
    assert ois.receipt_times == {CLIENT: NOW}  # SB-5600: the `iat` of the latest receipt


def test_highest_version_is_by_number_not_by_order() -> None:
    """SB-1321: the highest version both accept is by core major and then core minor, whatever the order of the
    client's manifest or of the OIS's own list: 0.10 is above 0.9, and 1.0 above both."""
    ois = ois_state()
    ois.supported_versions = ({"core": "0.9"}, {"core": "0.10"}, {"core": "0.0"})
    ois.manifests[CLIENT] = (
        {"core": "0.9", "status": "preferred"},
        {"core": "0.10", "status": "deprecated", "sunset": NOW + 90 * 86_400},
        {"core": "0.0", "status": "deprecated", "sunset": NOW + 90 * 86_400},
    )
    assert owed(ois, [], NOW)[0][0].version == {"core": "0.10"}
    ois.supported_versions = ({"core": "0.0"}, {"core": "0.9"}, {"core": "1.0"}, {"core": "0.10"})
    ois.manifests[CLIENT] = (
        {"core": "0.10", "status": "preferred"},
        {"core": "1.0", "status": "deprecated", "sunset": NOW + 90 * 86_400},
        {"core": "0.9", "status": "preferred"},
    )
    assert owed(ois, [], NOW)[0][0].version == {"core": "1.0"}
    ois.manifests[CLIENT] = ({"core": "0.0", "status": "preferred"}, {"core": "0.9", "status": "preferred"})
    assert owed(ois, [], NOW)[0][0].version == {"core": "0.9"}  # whichever order the manifest holds them in
    ois.manifests[CLIENT] = ({"core": "0.9", "status": "preferred"}, {"core": "0.0", "status": "preferred"})
    assert owed(ois, [], NOW)[0][0].version == {"core": "0.9"}


def test_statement_named_only_when_a_tester_was_looked_up() -> None:
    """SB-0907, SB-0420: a data client that refuses a check-in names an authority statement in `relied_on` only when
    it looked up a tester in it: not when it carried no compliance certificate, nor when the certificate it carried
    is not read (its form, its schema) and no tester is looked up."""

    def statements(name: str) -> list[dict]:
        given = vector(name)
        refused = post(_client_state(given, load_holdings(given, VECTORS), VECTORS), given["input"]["body"])
        assert refused.response.status == 403
        return claims_of(refused.response.body)["relied_on"]["authority_statements"]

    assert statements("TV-CI-030") == []  # a list that requires a certificate: none carried
    assert statements("TV-CI-049") == []  # a certificate of another typ: not read
    assert statements("TV-CI-050") == []  # a certificate with a claim its schema lacks: not read
    assert statements("TV-CI-043") == [{"issuer": "urn:sb:test:authority-b", "seq": 3}]  # a tester looked up
    assert statements("TV-CI-057") == [{"issuer": "urn:sb:test:authority-a", "seq": 7}]
