"""The hourly refresh: each source at its own random offset, the last good copy kept, alerts as data (SB-0260 to SB-0268,
SB-0510 to SB-0538)."""

from conftest import VECTORS
from run_support import NOW, STATEMENT_A, make_world

from sbref import jose
from sbref.run.transport import Failure

HOUR = 3600
A = "urn:sb:test:authority-a"
PKI = VECTORS / "pki"
CRL_GRACE = 24 * HOUR
CRL_NEXT_UPDATE = 1793685600  # 2026-11-03T06:00:00Z, the next update of the test PKI's CRLs


def crl_numbers(node) -> dict[bytes, int]:  # noqa: ANN001
    from cryptography import x509

    return {
        crl.issuer.public_bytes(): crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        for crl in node.trust.crls.held()
    }


def crl_source(node, name: str):  # noqa: ANN001, ANN201
    return next(s for s in node.refresher.sources() if s.kind == "crl" and name in s.url)


def run(world, seconds: int, step: int = 60) -> None:
    for second in range(0, seconds + 1, step):
        world.clock.t = NOW + second
        world.client.tick(world.clock.now())


def test_sb_0260_each_ca_crl_fetched_hourly_at_its_offset(tmp_path) -> None:
    draws: list[tuple[float, float]] = []

    def uniform(low: float, high: float) -> float:
        draws.append((low, high))
        return 120.0 * len(draws)  # a different offset for each source, a whole number of ticks

    world = make_world(tmp_path, uniform=uniform)
    run(world, 2 * HOUR + 3600)
    assert set(draws) == {(0.0, float(HOUR))}  # each offset is drawn within the hour from the injected random
    offsets = {120.0 * k for k in range(1, len(draws) + 1)}
    for name in ("root-ca.crl", "state-a-ca.crl"):
        times = [sent.at - NOW for sent in world.net.gets_of(name)]
        assert len(times) == 3 and times[0] in offsets  # at its own offset
        assert [b - a for a, b in zip(times, times[1:])] == [HOUR, HOUR]  # one hour apart
    first = {name: world.net.gets_of(name)[0].at for name in ("root-ca.crl", "state-a-ca.crl")}
    assert len(set(first.values())) == 2  # each CA at an offset of its own


def test_sb_0511_each_list_is_fetched_hourly(tmp_path) -> None:
    world = make_world(tmp_path, uniform=lambda low, high: 600.0)
    run(world, 2 * HOUR + 1200)
    times = [sent.at - NOW for sent in world.net.gets_of("state-a.example.test/clients")]
    assert times == [600, 600 + HOUR, 600 + 2 * HOUR]  # at its offset, then hourly, whatever the tick


def test_sb_0262_last_good_crl_kept_when_a_fetch_fails(tmp_path) -> None:
    world = make_world(tmp_path)
    before = crl_numbers(world.client)
    assert len(before) == 4
    notes = world.client.refresher.apply(crl_source(world.client, "state-a-ca"), Failure(False, "timeout"), NOW)
    assert crl_numbers(world.client) == before  # the last good CRL of each CA stays
    assert notes.rows[0]["outcome"] == "failed"


def test_sb_0268_older_crl_not_taken(tmp_path) -> None:
    world = make_world(tmp_path)
    source = crl_source(world.client, "state-a-ca")
    newer = (PKI / "TEST-ONLY-state-a-ca-119.crl.pem").read_bytes()
    older = (PKI / "TEST-ONLY-state-a-ca-117.crl.pem").read_bytes()
    world.client.refresher.apply(source, newer, NOW)
    held = crl_numbers(world.client)
    assert sorted(held.values()).count(119) == 1  # a newer one is taken
    notes = world.client.refresher.apply(source, older, NOW + HOUR)
    assert crl_numbers(world.client) == held and notes.rows[0]["outcome"] == "not-taken"  # an older one never replaces it


def test_sb_0267_a_crl_that_is_not_a_crl_is_not_taken(tmp_path) -> None:
    world = make_world(tmp_path)
    before = crl_numbers(world.client)
    notes = world.client.refresher.apply(crl_source(world.client, "state-a-ca"), b"not a CRL at all", NOW)
    assert crl_numbers(world.client) == before and notes.rows[0]["outcome"] == "not-taken"


def test_sb_0264_alert_when_a_crl_is_past_its_grace(tmp_path) -> None:
    world = make_world(tmp_path)
    refresher = world.client.refresher
    assert not [a for a in refresher.watch(CRL_NEXT_UPDATE + CRL_GRACE).alerts if a["code"] == "crl-past-grace"]  # not yet
    alerts = [a for a in refresher.watch(CRL_NEXT_UPDATE + CRL_GRACE + 1).alerts if a["code"] == "crl-past-grace"]
    assert len(alerts) == 4 and all(a["next_update"] == CRL_NEXT_UPDATE for a in alerts)  # one for each CA's CRL
    assert not [a for a in refresher.watch(CRL_NEXT_UPDATE + CRL_GRACE + 2).alerts if a["code"] == "crl-past-grace"]  # once


def test_sb_0530_alert_when_next_update_passes(tmp_path) -> None:
    world = make_world(tmp_path)
    refresher = world.client.refresher
    held = world.client.trust.held(A, "authority-statement")
    assert not [a for a in refresher.watch(NOW).alerts if a["code"] == "list-next-update-passed"]
    update = held.claims["next_update"]
    alerts = [a for a in refresher.watch(update + 1).alerts if a["code"] == "list-next-update-passed"]
    assert {(a["issuer"], a["list"]) for a in alerts} >= {(A, "authority-statement"), (A, "data-clients")}
    assert not [a for a in refresher.watch(update + 2).alerts if a["code"] == "list-next-update-passed"]  # once each


def test_sb_0529_the_last_good_list_is_kept_when_a_fetch_fails(tmp_path) -> None:
    world = make_world(tmp_path)
    before = world.client.trust.held(A, "authority-statement").seq
    source = next(s for s in world.client.refresher.sources() if s.url == STATEMENT_A)
    notes = world.client.refresher.apply(source, Failure(False, "timeout"), NOW)
    assert world.client.trust.held(A, "authority-statement").seq == before
    assert notes.rows[0]["outcome"] == "kept" and notes.rows[0]["reason"] == "fetch-failed"


def test_sb_0525_a_list_with_a_lower_seq_is_not_taken(tmp_path) -> None:
    world = make_world(tmp_path)
    source = next(s for s in world.client.refresher.sources() if s.url == STATEMENT_A)
    older = (VECTORS / "fixtures/lists/state-a-statement-7.jws").read_bytes()
    notes = world.client.refresher.apply(source, older, NOW)
    assert notes.rows[0]["outcome"] == "kept" and notes.rows[0]["reason"] == "sequence"


def test_sb_5620_a_list_named_newer_is_fetched_at_once(tmp_path) -> None:
    world = make_world(tmp_path, uniform=lambda low, high: 1800.0)
    world.client.tick(NOW + 1)
    assert all(s.url != STATEMENT_A for s in world.client.refresher.due(NOW + 2))  # not before its hour
    world.client.refresher.request_now(A, "authority-statement")
    assert [s.url for s in world.client.refresher.due(NOW + 2)] == [STATEMENT_A]


def test_sb_0513_a_boundary_map_is_fetched_only_for_a_pin_at_a_configured_hash(tmp_path) -> None:
    bm1 = (VECTORS / "fixtures/boundary-maps/bm-1.json").read_bytes()
    url = "https://maps.example.test/boundary-maps/bm-1.json"
    world = make_world(tmp_path, client_over={"boundary_maps": [
        {"version": "bm-1", "sha256": jose.sha256_b64url(bm1)},
        {"version": "bm-0", "file": str(VECTORS / "fixtures/boundary-maps/bm-0.json")},
    ]})  # fmt: skip
    assert world.client.trust.file("bm-1") is None and world.client.trust.file("bm-0") is not None
    world.net.gets[url] = b'{"version":"bm-1"}'  # not the file at the pinned hash
    world.client.tick(NOW)
    assert world.client.trust.file("bm-1") is None  # the hash does not match the pin
    assert [s.url for s in world.net.gets_of("maps.example.test")] == [url]  # and no fetch for the version it holds
    world.net.gets[url] = bm1
    source = next(s for s in world.client.refresher.sources() if s.kind == "map")
    world.client.refresher.apply(source, bm1, NOW + 5)
    assert world.client.trust.file("bm-1") is not None
