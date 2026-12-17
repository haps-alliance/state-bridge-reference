"""The OIS's check-in duty over time, on a fake clock and a fake network (sections 5 and 9)."""

import json

import pytest
from conftest import forge, identity
from run_support import (
    CHECK_IN_URL, CLIENT, LISTS, NOW, OIS, check_ins_to_client, make_world, refused, write_fleet,
)

from sbref import jose
from sbref.http import HttpResponse
from sbref.run import ois_duty
from sbref.run.transport import Failure

HOUR = 3600
NO_TRAFFIC = {"flights": (), "areas": ()}


def claims_of(sent) -> dict:
    return jose.parse(sent.body.decode("ascii")).claims


def at(world, seconds: float) -> None:
    """Move the clock to `seconds` after the world time and tick the OIS."""
    world.clock.t = NOW + seconds
    world.ois.tick(world.clock.now())


def client_at(world, seconds: float) -> None:
    """Move the clock to `seconds` after the world time and tick the client."""
    world.clock.t = NOW + seconds
    world.client.tick(world.clock.now())


def test_sb_0540_checks_in_once_traffic_is_inside(tmp_path) -> None:
    world = make_world(tmp_path)
    write_fleet(world, **NO_TRAFFIC)
    at(world, 0)
    assert check_ins_to_client(world) == []  # no flight is inside a region of the client, nothing is sent
    write_fleet(world)
    at(world, 1)
    sent = check_ins_to_client(world)
    assert len(sent) == 1 and claims_of(sent[0])["aud"] == CLIENT
    assert {entry["id"] for entry in claims_of(sent[0])["operators"]} == {"urn:sb:test:operator-a", "urn:sb:test:operator-b"}


def test_sb_0549_retry_waits_one_minute(tmp_path) -> None:
    world = make_world(tmp_path)
    world.net.script[CHECK_IN_URL] = [Failure(False, "timeout")]
    at(world, 0)
    assert [s.at for s in check_ins_to_client(world)] == [NOW]
    for second in (1, 30, 59):
        at(world, second)
    assert len(check_ins_to_client(world)) == 1  # not before the minute is out
    at(world, 60)
    assert [s.at for s in check_ins_to_client(world)] == [NOW, NOW + 60]


def test_sb_0549_retry_after_longer_wins(tmp_path) -> None:
    world = make_world(tmp_path)
    world.net.script[CHECK_IN_URL] = [refused(429, "rate-limited", {"Retry-After": "120"})]
    at(world, 0)
    for second in (60, 90, 119):
        at(world, second)
    assert len(check_ins_to_client(world)) == 1  # a Retry-After of 120 s is longer than the minute
    at(world, 120)
    assert [s.at for s in check_ins_to_client(world)] == [NOW, NOW + 120]


def test_sb_0549_each_failure_is_logged(tmp_path) -> None:
    world = make_world(tmp_path)
    world.net.script[CHECK_IN_URL] = [Failure(False, "timeout")]
    notes = world.ois.tick(NOW)
    assert any(row["event"] == "check-in-failed" and row["client"] == CLIENT for row in notes.rows)


def test_sb_0575_renews_every_12_h(tmp_path) -> None:
    world = make_world(tmp_path)
    at(world, 0)
    assert len(check_ins_to_client(world)) == 1
    for hours in range(1, 12):
        at(world, hours * HOUR)
    assert len(check_ins_to_client(world)) == 1  # nothing between the acceptance and 12 h
    at(world, 12 * HOUR)
    sent = check_ins_to_client(world)
    assert len(sent) == 2
    renewal = claims_of(sent[1])
    assert renewal["iat"] == NOW + 12 * HOUR and renewal["lease_until"] == renewal["iat"] + 24 * HOUR
    assert world.client.state.check_ins[OIS][-1].lease_until == renewal["lease_until"]  # and the client took it


def test_sb_0576_renews_at_once_on_new_operator(tmp_path) -> None:
    world = make_world(tmp_path)
    write_fleet(world, flights=("F1", "F2", "F3"))  # Operator B has no flight yet
    at(world, 0)
    assert [e["id"] for e in claims_of(check_ins_to_client(world)[0])["operators"]] == ["urn:sb:test:operator-a"]
    write_fleet(world)  # Operator B enters the client's regions
    at(world, 61)
    sent = check_ins_to_client(world)
    assert len(sent) == 2 and sent[1].at == NOW + 61
    assert {e["id"] for e in claims_of(sent[1])["operators"]} == {"urn:sb:test:operator-a", "urn:sb:test:operator-b"}


def test_sb_0576_renews_at_once_on_changed_endpoints(tmp_path) -> None:
    world = make_world(tmp_path)
    at(world, 0)
    world.ois.duty.endpoints = ("https://ois-x.example.test", "https://ois-x-2.example.test")  # SB-0582, SB-1120
    at(world, 61)
    sent = check_ins_to_client(world)
    assert len(sent) == 2 and sent[1].at == NOW + 61
    assert claims_of(sent[1])["endpoints"] == ["https://ois-x.example.test", "https://ois-x-2.example.test"]


def test_sb_0576_renews_at_once_when_it_stops_answering_for_an_operator(tmp_path) -> None:
    world = make_world(tmp_path)
    at(world, 0)
    write_fleet(world, flights=("F1", "F2", "F3"), operators=("urn:sb:test:operator-a",))
    at(world, 61)
    sent = check_ins_to_client(world)
    assert len(sent) == 2 and [e["id"] for e in claims_of(sent[1])["operators"]] == ["urn:sb:test:operator-a"]


def test_sb_0576_an_operator_that_only_left_the_regions_waits_for_the_renewal(tmp_path) -> None:
    world = make_world(tmp_path)
    at(world, 0)
    write_fleet(world, flights=("F1", "F2", "F3"))  # Operator B is still answered for, with no flight in the regions
    at(world, 61)
    assert len(check_ins_to_client(world)) == 1
    at(world, 12 * HOUR)
    assert [e["id"] for e in claims_of(check_ins_to_client(world)[1])["operators"]] == ["urn:sb:test:operator-a"]


def test_sb_0577_checks_out_when_traffic_has_left(tmp_path) -> None:
    world = make_world(tmp_path)
    at(world, 0)
    write_fleet(world, **NO_TRAFFIC)
    at(world, 61)
    for second in (62, 120, 600, 3 * HOUR):
        at(world, second)
    sent = check_ins_to_client(world)
    outs = [s for s in sent if claims_of(s).get("check_out") is True]
    assert len(sent) == 2 and len(outs) == 1  # one check-out, then nothing
    assert set(claims_of(outs[0])) == {"iss", "aud", "iat", "jti", "sb_ver", "check_out"}
    assert world.client.state.check_ins[OIS][-1].lease_until <= NOW + 61  # the client ended the lease


def test_sb_0574_tries_each_address_in_turn(tmp_path) -> None:
    """Two lists, two states, two check-in addresses: the first gives no answer, and the second is tried."""
    key, x5c = identity("authority-b")
    claims = json.loads((LISTS / "authority-b-clients-5.claims.json").read_text(encoding="utf-8"))
    claims["seq"] = 7
    claims["clients"][0]["check_in"] = "https://client-v-b.example.test/statebridge/v0/check-ins"
    listing = tmp_path / "authority-b-clients-7.jws"
    listing.write_text(jose.sign(claims, "sb-list+jwt", key, x5c), encoding="utf-8")
    from run_support import SEED_LISTS

    seeds = [str(listing if name == "authority-b-clients-3" else LISTS / f"{name}.jws") for name in SEED_LISTS]
    world = make_world(tmp_path, ois_over={"seed_lists": seeds})
    world.net.nodes["client-v-b.example.test"] = world.client
    first = CHECK_IN_URL
    second = "https://client-v-b.example.test/statebridge/v0/check-ins"
    in_xbba = {"name": "FB", "flight_id": "7d4d1c6a-7a2e-4c63-9d0a-0f8c1f4b2a11", "operator_id": "urn:sb:test:operator-a",
               "position": {"schema_version": "0.4", "flight_id": "7d4d1c6a-7a2e-4c63-9d0a-0f8c1f4b2a11",
                            "operator_id": "urn:sb:test:operator-a", "simulated": False,
                            "timestamp": "2026-11-02T13:59:40Z", "freshness_s": 60, "operational_status": "nominal",
                            "position": {"lat": 1.0, "lng": -1.0, "alt": 18000, "pressure_altitude": 17850,
                                         "accuracy_h_m": 50, "accuracy_v_m": 30, "extrapolated": False},
                            "track": 90, "ground_speed": 15, "vertical_speed": 0}}  # fmt: skip
    write_fleet(world, flights=(), areas=(), extra=(in_xbba,))
    world.net.script[first] = [Failure(False, "timeout")]
    notes = world.ois.tick(NOW)
    assert [s.url for s in world.net.posts("client-v")] == [first]
    assert any(a["code"] == "check-in-address-failed" for a in notes.alerts)  # and the team is told
    at(world, 60)
    assert [s.url for s in world.net.posts("client-v")] == [first, second]  # the second address is tried in turn
    assert world.client.state.check_ins[OIS]  # and it returned a valid receipt


def test_sb_0567_discarded_receipt_reported_and_retried(tmp_path) -> None:
    world = make_world(tmp_path)
    key, x5c = identity("client-v")
    header = {"alg": "ES256", "typ": "sb-check-in-receipt+jwt", "x5c": [__import__("base64").b64encode(d).decode() for d in x5c],
              "x5t#S256": jose.sha256_b64url(x5c[0])}  # fmt: skip
    claims = {"iss": CLIENT, "aud": OIS, "iat": NOW, "jti": "5a6b7c8d-1111-4222-8333-444455556666", "sb_ver": {"core": "0.0"}}
    bad = forge(header, claims, key)  # a receipt that is not the message expected: it has no binding, no lease
    world.net.script[CHECK_IN_URL] = [HttpResponse(200, {}, "application/jose", bad.encode())]
    world.ois.tick(NOW)
    reports = world.net.posts("client-v.example.test/statebridge/v0/fault-reports")
    assert len(reports) == 1 and reports[0].at == NOW  # to the base of the address the check-in went to
    report = jose.parse(reports[0].body.decode()).claims
    assert (report["code"], report["aud"], report["message"]["jti"]) == ("malformed", CLIENT, claims["jti"])
    at(world, 59)
    assert len(check_ins_to_client(world)) == 1
    at(world, 60)
    assert [s.at for s in check_ins_to_client(world)] == [NOW, NOW + 60]  # the check-in is retried after a minute


def test_sb_0567_no_report_for_an_address_that_is_not_a_check_in_address(tmp_path) -> None:
    from sbref.ois import checkin

    world = make_world(tmp_path)
    assert checkin._fault_address("https://client-v.example.test/other") is None


@pytest.mark.parametrize("who", ["ois", "client"])
def test_sb_0920_stop_waits_for_the_refresh(tmp_path, who) -> None:
    world = make_world(tmp_path)
    if who == "ois":
        world.net.script[CHECK_IN_URL] = [refused(401, "unauthenticated")]
        world.ois.tick(NOW)
        assert any(a["code"] == "check-in-refused" and a["cls"] == "stop" for a in world.ois.store.rows("alerts"))
        for second in range(60, 3600, 60):
            at(world, second)
        assert len(check_ins_to_client(world)) == 1  # not again until the next hourly refresh
        at(world, 3600)
        assert len(check_ins_to_client(world)) == 2
    else:
        from run_support import area_queries

        world.ois.tick(NOW)
        world.net.script["https://ois-x.example.test/statebridge/v0/area-queries"] = [refused(401, "unauthenticated")]
        world.client.tick(NOW)
        assert any(a["code"] == "refusal" and a["cls"] == "stop" for a in world.client.store.rows("alerts"))
        for second in range(60, 3600, 60):
            client_at(world, second)
        assert len(area_queries(world)) == 1
        client_at(world, 3600)
        assert len(area_queries(world)) == 2


@pytest.mark.parametrize("who", ["ois", "client"])
def test_sb_0919_fix_not_resent_unchanged(tmp_path, who) -> None:
    world = make_world(tmp_path)
    if who == "ois":
        world.net.script[CHECK_IN_URL] = [refused(400, "malformed")]
        world.ois.tick(NOW)
        assert any(a["code"] == "check-in-refused" and a["cls"] == "fix" for a in world.ois.store.rows("alerts"))
        for second in range(60, 3600, 60):
            at(world, second)
        assert len(check_ins_to_client(world)) == 1  # the same check-in is not sent again before the refresh
        world.ois.duty.endpoints = ("https://ois-x-2.example.test",)  # a changed message may go at once
        at(world, 3540 + 30)
        assert len(check_ins_to_client(world)) == 2
    else:
        from run_support import area_queries

        world.ois.tick(NOW)
        world.net.script["https://ois-x.example.test/statebridge/v0/area-queries"] = [refused(400, "malformed")]
        world.client.tick(NOW)
        for second in range(60, 3600, 60):
            client_at(world, second)
        assert len(area_queries(world)) == 1
        world.client.poller.query = {**world.client.poller.query, "areas": [{"region": "XAAB"}]}  # a changed query
        client_at(world, 3540 + 30)
        assert len(area_queries(world)) == 2


def test_sb_0918_a_retry_is_a_new_message(tmp_path) -> None:
    world = make_world(tmp_path)
    world.net.script[CHECK_IN_URL] = [Failure(False, "timeout")]
    at(world, 0)
    at(world, 60)
    first, second = (claims_of(s) for s in check_ins_to_client(world))
    assert first["jti"] != second["jti"] and first["iat"] < second["iat"]


def test_sb_0571_each_check_in_and_receipt_is_kept_in_full(tmp_path) -> None:
    world = make_world(tmp_path)
    at(world, 0)
    rows = [r for r in world.ois.store.rows("checkins") if r["client"] == CLIENT]
    assert len(rows) == 1 and rows[0]["sent"] == check_ins_to_client(world)[0].body.decode()
    assert jose.parse(rows[0]["answer"]["body"]).header["typ"] == "sb-check-in-receipt+jwt"


def test_the_renewal_interval_is_p19() -> None:
    assert ois_duty.RENEW_S == 12 * HOUR
