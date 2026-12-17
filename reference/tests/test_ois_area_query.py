"""Section 6 on the OIS's side: the answer, the refusals, and what the OIS records."""

import json

import pytest
from conftest import VECTORS, base_vector, identity, keys_of
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from sbref import jose, params, schemas
from sbref.conformance.context import load_holdings
from sbref.conformance.kinds.area_query import _state
from sbref.ois import HttpRequest, area_query
from sbref.ois.state import record_first_verified

CLIENT, OIS = "urn:sb:test:client-v", "urn:sb:test:ois-x"
NOW = 1793628000


@pytest.fixture
def state():
    vector = base_vector()
    return _state(vector, load_holdings(vector, VECTORS), VECTORS)


def claims_of_base() -> dict:
    return dict(jose.parse(base_vector()["input"]["body"]).claims)


def query(**changes: object) -> bytes:
    claims = {**claims_of_base(), **changes}
    return jose.sign(claims, "sb-area-query+jwt", *keys_of(CLIENT)).encode()


def post(state, body: bytes, now: int = NOW):
    return area_query(state, HttpRequest("POST", "/statebridge/v0/area-queries", "application/jose", "198.51.100.7", body), now)


def query_at(now: int, number: int, **changes: object) -> bytes:
    """A query of the base vector with its own `jti` and a lifetime around `now`."""
    return query(jti=f"66666666-6666-4666-8666-{number:012d}", iat=now, exp=now + 30, **changes)


def badly_signed(body: bytes) -> bytes:
    other = query(jti="44444444-4444-4444-8444-444444444444")
    return body.rsplit(b".", 1)[0] + b"." + other.rsplit(b".", 1)[1]


def problem_of(handled) -> dict:
    assert handled.response.content_type == "application/problem+json"
    return json.loads(handled.response.body)


def test_the_answer_is_valid_and_bound_to_the_request(state) -> None:
    body = query()
    handled = post(state, body)
    response = handled.response
    assert (response.status, response.content_type) == (200, "application/jose")
    signed = jose.parse(response.body.decode())
    assert signed.header["typ"] == "sb-area-response+jwt" and jose.signature_ok(signed) and jose.thumbprint_ok(signed)
    claims = signed.claims
    assert schemas.errors("messages/area-response.json", claims) == []
    assert (claims["iss"], claims["aud"], claims["iat"]) == (OIS, CLIENT, NOW)
    assert claims["request"] == {"jti": claims_of_base()["jti"], "sha256": jose.sha256_b64url(body)}  # SB-0681
    assert claims["next_poll_s"] >= 5 and "continuation" not in claims
    assert schemas.errors("audit/export-record.json", dict(handled.row)) == []
    assert handled.row["response"] == jose.sha256_b64url(response.body) and "gate" not in handled.row


def test_an_unsigned_refusal_carries_only_what_sb_0622_allows(state) -> None:
    wrong_audience = post(state, query(aud="urn:sb:test:ois-y"))
    assert wrong_audience.response.status == 401 and wrong_audience.row["gate"] == 2
    assert problem_of(wrong_audience).keys() == {"type", "status", "title"}
    skewed = problem_of(post(state, query(iat=NOW - 31, exp=NOW - 1)))
    assert skewed.keys() == {"type", "status", "title", "time"} and skewed["time"] == NOW
    other_major = problem_of(post(state, query(sb_ver={"core": "1.0"})))
    assert other_major.keys() == {"type", "status", "title", "versions"} and other_major["versions"] == [{"core": "0.0"}]
    for refused in (skewed, other_major):
        assert schemas.errors("common/unsigned-problem.json", refused) == []


def test_a_signed_refusal_is_bound_to_the_request(state) -> None:
    body = query(authorizations=claims_of_base()["authorizations"][1:])  # the delegation without its credential
    handled = post(state, body)
    assert (handled.response.status, handled.response.content_type) == (403, "application/jose")
    signed = jose.parse(handled.response.body.decode())
    assert signed.header["typ"] == "sb-problem+jwt" and jose.signature_ok(signed)
    claims = signed.claims
    assert schemas.errors("messages/problem.json", claims) == []
    assert claims["aud"] == CLIENT
    assert claims["request"] == {"jti": claims_of_base()["jti"], "sha256": jose.sha256_b64url(body)}  # SB-0623
    assert [item["reason"] for item in claims["problem"]["rejected"]] == ["no-valid-parent"]
    assert claims["relied_on"]["client_lists"]  # SB-0907
    assert handled.row["gate"] == 7 and schemas.errors("audit/export-record.json", dict(handled.row)) == []


def test_the_replay_record_appears_only_after_gate_6(state) -> None:
    jti = claims_of_base()["jti"]
    assert post(state, badly_signed(query())).row["gate"] == 5
    assert jti not in state.replay
    crowded = [{"lat": 0.001 * n, "lng": 0.5 + 0.0001 * (n % 7)} for n in range(1001)]
    asked = {**claims_of_base()["query"], "areas": [{"polygon": {"vertices": crowded}}]}
    too_complex = post(state, query(query=asked))
    assert (too_complex.response.status, too_complex.row["gate"]) == (413, 6)
    assert jti not in state.replay  # SB-0648: gate 6 was not passed
    state.last_accepted.clear()
    refused_later = post(state, query(authorizations=claims_of_base()["authorizations"][1:]))
    assert refused_later.row["gate"] == 7 and state.replay == {jti: NOW}
    replayed = post(state, query())
    assert (replayed.response.status, replayed.row["gate"]) == (401, 2)  # SB-0635


def test_a_request_refused_at_gate_5_does_not_count_against_the_rate(state) -> None:
    assert post(state, badly_signed(query())).row["gate"] == 5
    assert state.last_accepted == {}  # SB-0646
    assert post(state, query()).response.status == 200
    assert state.last_accepted == {CLIENT: NOW}
    again = post(state, query(jti="55555555-5555-4555-8555-555555555555"))
    assert (again.response.status, again.row["gate"]) == (429, 6)  # SB-0645
    assert again.response.content_type == "application/problem+json" and "Retry-After" in again.response.headers
    assert "55555555-5555-4555-8555-555555555555" not in state.replay


def test_a_query_refused_for_rate_does_not_restart_the_five_seconds(state) -> None:
    assert post(state, query_at(NOW, 1), NOW).response.status == 200
    refused = post(state, query_at(NOW + 3, 2), NOW + 3)
    assert (refused.response.status, refused.row["gate"]) == (429, 6)  # SB-0645
    assert state.last_accepted == {CLIENT: NOW}  # decision 0055 point 24: the refused one is not counted
    assert post(state, query_at(NOW + 5, 3), NOW + 5).response.status == 200


def test_a_query_refused_at_gate_7_still_counts(state) -> None:
    unchained = claims_of_base()["authorizations"][1:]  # the delegation without its credential
    assert post(state, query_at(NOW, 1, authorizations=unchained), NOW).row["gate"] == 7
    assert state.last_accepted == {CLIENT: NOW}  # it passed gate 5 and was not refused for rate
    assert post(state, query_at(NOW + 3, 2), NOW + 3).row["gate"] == 6


def test_gate_1_refuses_before_parsing(state) -> None:
    oversized = post(state, b"x" * 2_048_001)
    assert (oversized.response.status, oversized.row["gate"]) == (413, 1)
    assert post(state, b"x" * 2_048_000).row["gate"] == 2


# SB-1025: the record of the first verification of an authorization

SUPERSEDED_VECTOR = "suites/pki/TV-PKI-032.json"  # a credential signed with a key revoked as superseded at 11:00Z
BEFORE_REVOCATION = 1793610000  # 2026-11-02T09:00Z, between CRL 118 and the revocation time of 11:00Z
OLD_STATE_A_CRL = "pki/TEST-ONLY-state-a-ca.crl.pem"


def world_before_the_revocation():
    """The world of TV-PKI-032 with no record and the CRL of the State A CA that predates the revocation: the state,
    the body of its request, and the CRL that revokes the key."""
    given = json.loads((VECTORS / SUPERSEDED_VECTOR).read_text(encoding="utf-8"))
    context = given["context"]
    context["verified_authorizations"] = []
    revoking = next(path for path in context["crls"] if path.endswith("state-a-ca-119.crl.pem"))
    context["crls"] = [OLD_STATE_A_CRL if path == revoking else path for path in context["crls"]]
    held = _state(given, load_holdings(given, VECTORS), VECTORS)
    claims = dict(jose.parse(given["input"]["body"]).claims)
    revoking_crl = x509.load_pem_x509_crl((VECTORS / revoking).read_bytes()).public_bytes(serialization.Encoding.DER)
    return held, claims, revoking_crl


def request_at(claims: dict, now: int, number: int, authorizations: list[str] | None = None) -> HttpRequest:
    changes = {"jti": f"88888888-8888-4888-8888-{number:012d}", "iat": now, "exp": now + 30}
    if authorizations is not None:
        changes["authorizations"] = authorizations
    body = jose.sign({**claims, **changes}, "sb-area-query+jwt", *keys_of(CLIENT)).encode()
    return HttpRequest("POST", "/statebridge/v0/area-queries", "application/jose", "198.51.100.7", body)


def digests(claims: dict) -> list[str]:
    return [jose.sha256_b64url(raw.encode("utf-8")) for raw in claims["authorizations"]]


def test_first_verification_is_recorded_once() -> None:
    held, claims, _crl = world_before_the_revocation()
    assert area_query(held, request_at(claims, BEFORE_REVOCATION, 1), BEFORE_REVOCATION).response.status == 200
    assert held.first_verified == {digest: BEFORE_REVOCATION for digest in digests(claims)}
    later = BEFORE_REVOCATION + 60
    assert area_query(held, request_at(claims, later, 2), later).response.status == 200
    assert held.first_verified == {digest: BEFORE_REVOCATION for digest in digests(claims)}


def test_an_authorization_that_fails_is_not_recorded() -> None:
    held, claims, _crl = world_before_the_revocation()
    credential = claims["authorizations"][0]
    other = claims["authorizations"][1]
    forged = credential.rsplit(".", 1)[0] + "." + other.rsplit(".", 1)[1]  # the signature of another object
    handled = area_query(held, request_at(claims, BEFORE_REVOCATION, 3, [forged]), BEFORE_REVOCATION)
    assert handled.response.status == 403 and handled.verified == ()
    assert held.first_verified == {} and held.first_verified_until == {}


def test_the_record_outlives_a_new_crl() -> None:
    held, claims, revoking_crl = world_before_the_revocation()
    assert area_query(held, request_at(claims, BEFORE_REVOCATION, 4), BEFORE_REVOCATION).response.status == 200
    assert held.trust.crls.offer(revoking_crl)  # the CRL that revokes the credential's key as superseded at 11:00Z
    assert set(digests(claims)) <= held.first_verified.keys()
    assert area_query(held, request_at(claims, NOW, 5), NOW).response.status == 200
    held.first_verified.clear()  # without the record, the same request is refused
    refused = area_query(held, request_at(claims, NOW + 60, 6), NOW + 60)
    assert refused.response.status == 403 and refused.row["code"] == "credential-invalid"


def test_an_expired_authorizations_entry_is_dropped() -> None:
    held, claims, _crl = world_before_the_revocation()
    area_query(held, request_at(claims, BEFORE_REVOCATION, 7), BEFORE_REVOCATION)
    credential, delegation = digests(claims)
    expiry = held.first_verified_until[credential]
    assert expiry < held.first_verified_until[delegation]
    record_first_verified(held, (), expiry + params.CLOCK_WINDOW_S)  # still within the leeway of its expiry
    assert credential in held.first_verified
    record_first_verified(held, (), expiry + params.CLOCK_WINDOW_S + 1)
    assert credential not in held.first_verified and credential not in held.first_verified_until
    assert delegation in held.first_verified


# R1: the reference follows decision 0066


def test_operator_no_longer_answered_for_is_incomplete_since_the_receipt(state) -> None:
    """SB-5600: an operator of the client's latest receipt that the fleet does not hold is reported not complete,
    `since` the `iat` of that receipt; the operators the fleet holds are reported as before."""
    gone = "urn:sb:test:operator-c"
    state.receipts[CLIENT] = (*state.receipts[CLIENT], gone)
    state.receipt_times[CLIENT] = NOW - 3600
    handled = post(state, query())
    operators = jose.parse(handled.response.body.decode()).claims["operators"]
    assert {"id": gone, "complete": False, "since": NOW - 3600} in operators
    assert {"id": "urn:sb:test:operator-a", "complete": True} in operators and len(operators) == 3
    assert schemas.errors("messages/area-response.json", jose.parse(handled.response.body.decode()).claims) == []


def test_retry_after_is_the_time_left(state) -> None:
    """SB-0908: `Retry-After` gives whole seconds, at least 1, until the limit lifts: the time left of the five
    seconds of SB-0645, and of the wait an address's limit gives."""
    assert post(state, query_at(NOW, 1), NOW).response.status == 200
    for later, left in ((NOW + 1, "4"), (NOW + 4, "1"), (NOW + 2, "3")):
        refused = post(state, query_at(later, 10 + later - NOW), later)
        assert (refused.response.status, refused.response.headers["Retry-After"]) == (429, left)
    state.over_limit = lambda address: 17.2  # seconds until the address is under its rate again
    over = post(state, query_at(NOW + 10, 30), NOW + 10)
    assert (over.response.status, over.row["gate"], over.response.headers["Retry-After"]) == (429, 1, "18")
    state.over_limit = lambda address: 0.1
    assert post(state, query_at(NOW + 11, 31), NOW + 11).response.headers["Retry-After"] == "1"


def test_row_names_a_polygon_by_its_object_and_index(state) -> None:
    """SB-1201: the row names a polygon by the SHA-256 of the signed object that carries it and its position in the
    list that holds it there: the request and its `areas`, or an authorization and its `airspace.polygons`."""
    square = {"vertices": [{"lat": 0.2, "lng": 0.2}, {"lat": 0.2, "lng": 0.8}, {"lat": 0.8, "lng": 0.8}, {"lat": 0.8, "lng": 0.2}]}
    asked = {**claims_of_base()["query"], "areas": [{"region": "XAAA"}, {"polygon": square}]}
    body = query(query=asked)
    handled = post(state, body)
    assert handled.response.status == 200
    area = handled.row["area_applied"]
    assert area["regions"] == ["XAAA"] and area["polygons"] == [{"object": jose.sha256_b64url(body), "index": 1}]
    assert schemas.errors("audit/export-record.json", dict(handled.row)) == []
    # Under the wildcard, the polygons the chains allow, by their authorizations.
    credential, delegation = claims_of_base()["authorizations"]
    drawn = jose.sign(
        {**jose.parse(credential).claims, "airspace": {"regions": ["XAAA"], "polygons": [square, square]}},
        "sb-authorization+jwt", *identity("authority-a"),
    )
    wildcard = {**claims_of_base()["query"], "areas": "all"}
    again = post(state, query_at(NOW + 6, 40, query=wildcard, authorizations=[drawn, delegation]), NOW + 6)
    assert again.response.status == 200
    allowed = again.row["area_applied"]["polygons"]
    assert allowed == [{"object": jose.sha256_b64url(drawn.encode()), "index": 0}] or {
        "object": jose.sha256_b64url(drawn.encode()), "index": 1
    } in allowed
    assert schemas.errors("audit/export-record.json", dict(again.row)) == []


def test_rate_comes_before_cost(state) -> None:
    """SB-0647, SB-0645: in gate 6 the rate limit comes before the cost limits: a client over its rate that also
    carries too many credentials gets the 429, not the 413; one that is not over its rate gets the 413. An
    authorization with no `parent`, or that cannot be read, counts as a credential."""
    credential, delegation = claims_of_base()["authorizations"]
    crowd = [credential] * 65
    assert post(state, query_at(NOW, 1), NOW).response.status == 200
    limited = post(state, query_at(NOW + 1, 2, authorizations=crowd), NOW + 1)
    assert (limited.response.status, limited.row["gate"]) == (429, 6)
    assert "66666666-6666-4666-8666-000000000002" not in state.replay
    complex_ = post(state, query_at(NOW + 5, 3, authorizations=crowd), NOW + 5)
    assert (complex_.response.status, complex_.row["gate"]) == (413, 6)
    unreadable = ["abc.def.ghi"] * 65  # a compact JWS in form, with no claims to read
    assert post(state, query_at(NOW + 10, 4, authorizations=unreadable), NOW + 10).response.status == 413
    state.last_accepted.clear()
    assert post(state, query_at(NOW + 20, 5, authorizations=[delegation] * 65), NOW + 20).response.status != 413


def test_a_warning_is_given_once(state) -> None:
    """SB-0685: two warnings that agree in every member are one; the same authorization twice in a request, rejected
    both times, is not two entries of one warning (they differ in their position)."""
    from sbref.ois import answer

    twice = {"code": "region-dropped", "reason": "capped", "region": "XAAC", "jti": "994d0bfd-40b3-445b-ba09-2547740d9535"}
    other = {**twice, "region": "XAAB"}
    assert answer.once([twice, other, dict(twice), {"code": "truncated", "count": 1}, {"code": "truncated", "count": 1}]) == [
        twice, other, {"code": "truncated", "count": 1}
    ]
    # Through the whole answer: two delegations of one credential make two chains with one root, and a region both
    # chains lose to the cut is one warning, not two.
    credential, delegation = claims_of_base()["authorizations"]
    claims = jose.parse(credential).claims
    wider = [*claims["airspace"]["regions"], "XAZZ"]
    root = jose.sign({**claims, "airspace": {"regions": wider}}, "sb-authorization+jwt", *identity("authority-a"))
    delegations = [
        jose.sign(
            {**jose.parse(delegation).claims, "jti": jti, "airspace": {"regions": wider}},
            "sb-authorization+jwt", *identity("entity-e"),
        )
        for jti in ("77777777-7777-4777-8777-777777777777", "88888888-8888-4888-8888-888888888888")
    ]
    handled = post(state, query_at(NOW, 50, authorizations=[root, *delegations]))
    assert handled.response.status == 200
    answered = jose.parse(handled.response.body.decode()).claims
    assert len(answered["area_applied"]["chains"]) == 2
    capped = [w for w in answered["warnings"] if w["code"] == "region-dropped" and w["region"] == "XAZZ"]
    assert capped == [{"code": "region-dropped", "reason": "capped", "region": "XAZZ", "jti": claims["jti"]}]


def test_extends_beyond_under_all(state) -> None:
    """SB-0673: under the wildcard `all`, which has no item, `extends_beyond` is tested against the chains alone: an
    area wholly inside what a chain allows does not extend beyond, though no item holds it; one that reaches out does."""
    import dataclasses

    from sbref import payloads

    def area(identity: str, corners: list[tuple[float, float]]) -> payloads.CooperativeZone:
        payload = json.loads(json.dumps(dict(state.fleet.areas[0].payload)))
        payload["zone_id"] = identity
        payload["volume"]["outline_polygon"] = {"vertices": [{"lat": lat, "lng": lng} for lat, lng in corners]}
        return payloads.cooperative_zone(payload)

    inside = area("11111111-1111-4111-8111-111111111111", [(0.5, 0.5), (0.5, 1.5), (1.5, 1.5), (1.5, 0.5)])
    reaching = area("22222222-2222-4222-8222-222222222222", [(0.5, 2.5), (0.5, 3.5), (1.5, 3.5), (1.5, 2.5)])
    state.fleet = dataclasses.replace(state.fleet, areas=(inside, reaching))
    wildcard = {**claims_of_base()["query"], "areas": "all"}
    handled = post(state, query(query=wildcard))
    areas = jose.parse(handled.response.body.decode()).claims["cooperative_zones"]
    assert {entry["zone"]["zone_id"]: entry["extends_beyond"] for entry in areas} == {
        inside.area: False,  # inside XAAA, which the chain allows
        reaching.area: False,  # inside XAAB, which the chain allows too
    }
    far = area("33333333-3333-4333-8333-333333333333", [(0.5, 0.5), (0.5, 1.5), (3.0, 1.5), (3.0, 0.5)])  # lat 3: XAAC
    state.fleet = dataclasses.replace(state.fleet, areas=(inside, far))
    again = post(state, query_at(NOW + 5, 70, query=wildcard), NOW + 5)
    flags = {entry["zone"]["zone_id"]: entry["extends_beyond"] for entry in jose.parse(again.response.body.decode()).claims["cooperative_zones"]}
    assert flags == {inside.area: False, far.area: True}  # it reaches from XAAA past XAAB's edge into XAAC


def test_a_cut_region_the_version_does_not_hold_is_capped(state) -> None:
    """SB-0657: a `capped` warning for each region that every link of a chain names and the cut removes: a region the
    statement does not grant, and one the boundary-map version read does not hold at all."""
    credential, delegation = claims_of_base()["authorizations"]
    claims = jose.parse(credential).claims
    wider = jose.sign(
        {**claims, "airspace": {"regions": [*claims["airspace"]["regions"], "XAZZ"]}}, "sb-authorization+jwt", *identity("authority-a")
    )
    delegated = jose.sign(
        {**jose.parse(delegation).claims, "airspace": {"regions": [*claims["airspace"]["regions"], "XAZZ"]}},
        "sb-authorization+jwt", *identity("entity-e"),
    )
    handled = post(state, query(authorizations=[wider, delegated]))
    assert handled.response.status == 200
    dropped = [w for w in jose.parse(handled.response.body.decode()).claims["warnings"] if w["code"] == "region-dropped"]
    assert {(w["reason"], w["region"], w["jti"]) for w in dropped} >= {("capped", "XAZZ", claims["jti"])}
    # A region the file holds but the statement does not grant State A (XBBA is State B's) is cut as well.
    both = [*claims["airspace"]["regions"], "XBBA"]
    held = jose.sign({**claims, "airspace": {"regions": both}}, "sb-authorization+jwt", *identity("authority-a"))
    kept = jose.sign(
        {**jose.parse(delegation).claims, "airspace": {"regions": both}}, "sb-authorization+jwt", *identity("entity-e")
    )
    foreign = post(state, query_at(NOW + 5, 61, authorizations=[held, kept]), NOW + 5)
    assert foreign.response.status == 200
    assert ("capped", "XBBA", claims["jti"]) in {
        (w["reason"], w["region"], w["jti"]) for w in jose.parse(foreign.response.body.decode()).claims["warnings"]
        if w["code"] == "region-dropped"
    }
    # A region only the credential names is not capped: the delegation does not name it (SB-0669 is its own warning).
    only_credential = post(state, query_at(NOW + 10, 60, authorizations=[wider, delegation]), NOW + 10)
    kinds = {(w["reason"], w["region"]) for w in jose.parse(only_credential.response.body.decode()).claims["warnings"]
             if w["code"] == "region-dropped"}
    assert ("capped", "XAZZ") not in kinds
