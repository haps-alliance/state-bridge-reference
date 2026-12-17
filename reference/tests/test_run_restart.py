"""What a restart must not lose: check-ins, fetch times, the record of first verification (SB-0534, SB-0570, SB-1025)."""

from conftest import VECTORS
from run_support import NOW, OIS, STATEMENT_A, area_queries, check_ins_to_client, make_world, rebuild

from sbref import jose
from sbref.run.store import Store

STATEMENT_8 = (VECTORS / "fixtures/lists/state-a-statement-8.jws").read_text(encoding="utf-8").strip()
A = "urn:sb:test:authority-a"


def test_sb_0570_restart_resumes_polling_from_the_store(tmp_path) -> None:
    world = make_world(tmp_path, persistent=True)
    world.ois.tick(NOW)
    assert len(check_ins_to_client(world)) == 1
    world.clock.advance(30)
    client = rebuild(world, "client")  # the client restarts on the same data directory
    assert OIS in client.state.check_ins and client.state.check_ins[OIS][-1].raw is not None
    notes = client.tick(world.clock.now())
    assert len(check_ins_to_client(world)) == 1  # no new check-in
    assert len(area_queries(world)) == 1  # and it polled from the check-in it had stored
    assert any(row["event"] == "poll-answered" for row in notes.rows)
    assert not [a for a in notes.alerts if a["code"] == "restart-without-check-ins"]


def test_sb_0570_restart_alert_when_none(tmp_path) -> None:
    world = make_world(tmp_path, persistent=True)
    notes = rebuild(world, "client").tick(world.clock.now())
    assert [a["code"] for a in notes.alerts if a["code"] == "restart-without-check-ins"] == ["restart-without-check-ins"]
    assert area_queries(world) == []  # nothing to poll


def test_sb_0572_the_client_keeps_each_check_in_and_receipt_in_full(tmp_path) -> None:
    world = make_world(tmp_path, persistent=True)
    world.ois.tick(NOW)
    held = Store(world.client.config.data_dir).get("checkins", OIS)
    item = held["items"][0]
    assert item["raw"] == check_ins_to_client(world)[0].body.decode()
    assert jose.parse(item["receipt"]).header["typ"] == "sb-check-in-receipt+jwt"


def test_sb_0534_fetch_times_survive_a_restart(tmp_path) -> None:
    world = make_world(tmp_path, persistent=True)
    world.net.gets[STATEMENT_A] = STATEMENT_8.encode()
    world.client.tick(NOW)  # the statement of State A is fetched: seq 8, at the world time
    held = world.client.trust.held(A, "authority-statement")
    assert (held.seq, held.fetched_at) == (8, NOW)
    world.clock.advance(120)
    client = rebuild(world, "client")
    again = client.trust.held(A, "authority-statement")
    assert (again.seq, again.fetched_at) == (8, NOW)  # the copy and the time it was fetched
    before = len(world.net.gets_of("state-a.example.test/statement"))
    client.tick(world.clock.now())
    assert len(world.net.gets_of("state-a.example.test/statement")) == before  # and its next turn, an hour on


def test_sb_1025_the_record_of_first_verification_survives_a_restart(tmp_path) -> None:
    world = make_world(tmp_path, persistent=True)
    world.ois.tick(NOW)
    world.client.tick(NOW)
    first = dict(world.ois.state.first_verified)
    assert first  # the authorizations of the query were verified, and their first time recorded
    world.clock.advance(30)
    ois = rebuild(world, "ois")
    assert ois.state.first_verified == first and set(ois.state.first_verified_until) == set(first)


def test_sb_0571_the_ois_keeps_its_receipts_across_a_restart(tmp_path) -> None:
    world = make_world(tmp_path, persistent=True)
    world.ois.tick(NOW)
    operators = world.ois.state.receipts["urn:sb:test:client-v"]
    assert operators
    ois = rebuild(world, "ois")
    assert ois.state.receipts["urn:sb:test:client-v"] == operators  # the answer's completeness and scope still stand
    assert ois.duty.records["urn:sb:test:client-v"].lease_until == NOW + 86400
    world.clock.advance(30)
    ois.tick(world.clock.now())
    assert len(check_ins_to_client(world)) == 1  # and it does not check in again for nothing
