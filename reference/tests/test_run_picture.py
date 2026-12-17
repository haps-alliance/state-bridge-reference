"""What the data client shows over time: a gap shows as a gap, and what is retired is logged (sections 8 and 11)."""

from run_support import NOW, OIS, OIS_HOST, area_queries, make_world, write_fleet

OP_A, OP_B = "urn:sb:test:operator-a", "urn:sb:test:operator-b"
HOUR = 3600


def checked_in(tmp_path, **kw):  # noqa: ANN003, ANN201
    world = make_world(tmp_path, **kw)
    world.ois.tick(NOW)
    return world


def at(world, seconds: float):  # noqa: ANN201
    world.clock.t = NOW + seconds
    return world.client.tick(world.clock.now())


def shown(world) -> dict:
    return world.client.picture.snapshot(world.clock.now())


def flights(world) -> set[str]:
    return {entry["flight"] for entry in shown(world)["flights"]}


def retired(world) -> list[dict]:
    return shown(world)["retired"]


def down_world(tmp_path):  # noqa: ANN201
    """The OIS answers at 0 and 10, then goes quiet: it counts as down after the polls at 20, 30 and 40."""
    world = checked_in(tmp_path)
    at(world, 0)
    at(world, 10)
    world.net.down.add(OIS_HOST)
    for second in (20, 30, 40):
        at(world, second)
    return world


def test_sb_0819_no_data_since_last_verified_answer(tmp_path) -> None:
    world = down_world(tmp_path)
    warnings = [w for w in shown(world)["warnings"] if w["code"] == "no-data"]
    assert len(warnings) == 1
    assert warnings[0]["ois"] == OIS and sorted(warnings[0]["operators"]) == [OP_A, OP_B]  # each operator of the check-in
    assert warnings[0]["since"] == NOW + 10  # T: the last verified answer, not when it went down
    assert warnings[0]["areas"] == [{"region": "XAAA"}]  # and the region


def test_sb_0821_cleared_on_verified_answer(tmp_path) -> None:
    world = down_world(tmp_path)
    world.net.down.clear()
    for second in range(41, 120):
        at(world, second)
    assert not [w for w in shown(world)["warnings"] if w["code"] == "no-data"]


def test_sb_0820_stale_by_expected_freshness(tmp_path) -> None:
    world = down_world(tmp_path)
    by_flight = {entry["measured_at"]: entry for entry in shown(world)["flights"]}
    assert not by_flight[1793627980]["stale"]  # F1: measured 20 s before the world time, fresh for 60 s
    world.clock.t = NOW + 41 + 60
    stale = {entry["flight"]: entry["stale"] for entry in shown(world)["flights"]}
    assert all(stale.values())  # the clock, less the measured time, now exceeds its freshness: still shown, stale
    assert len(stale) >= 1  # never dropped silently


def test_sb_0820_fresh_flight_is_not_stale_while_the_ois_answers(tmp_path) -> None:
    world = checked_in(tmp_path)
    at(world, 0)
    assert [entry["stale"] for entry in shown(world)["flights"]] == [False]


def test_sb_1112_operator_incomplete_since(tmp_path) -> None:
    world = checked_in(tmp_path, client_over={"query": {"areas": [{"region": "XAAB"}], "boundary_map": "bm-1",
                                                        "content": {"positions": True, "cooperative_zones": True}}})  # fmt: skip
    at(world, 0)
    found = [w for w in shown(world)["warnings"] if w["code"] == "operator-incomplete"]
    assert found == [{"code": "operator-incomplete", "ois": OIS, "operated_by": OP_B, "since": 1793627280}]


def test_sb_1114_retired_on_check_out(tmp_path) -> None:
    world = checked_in(tmp_path)
    at(world, 0)
    assert flights(world) and shown(world)["cooperative_zones"]
    write_fleet(world, flights=(), areas=())
    world.clock.t = NOW + 61
    world.ois.tick(world.clock.now())  # the check-out
    assert flights(world) == set() and shown(world)["cooperative_zones"] == []
    assert {row["why"] for row in retired(world)} == {"check-out"}  # and it was logged that they were retired
    assert {row["kind"] for row in retired(world)} == {"flight", "area"}


def test_sb_1114_retired_on_renewal_without_operator(tmp_path) -> None:
    world = checked_in(tmp_path, client_over={"query": {"areas": [{"region": "XAAB"}], "boundary_map": "bm-1",
                                                        "content": {"positions": True, "cooperative_zones": True}}})  # fmt: skip
    at(world, 0)
    held = flights(world)
    assert held and {entry["operated_by"] for entry in shown(world)["flights"]} == {OP_B}  # F4, Operator B's, is shown
    write_fleet(world, flights=("F1", "F2", "F3"), operators=(OP_A,))  # the OIS stops answering for Operator B
    world.clock.t = NOW + 61
    world.ois.tick(world.clock.now())  # it renews at once, without Operator B
    assert flights(world) == set()
    assert any(row["why"] == "renewed-without-operator" for row in retired(world))


def test_sb_1115_flight_not_returned_is_retired_while_complete(tmp_path) -> None:
    world = checked_in(tmp_path)
    at(world, 0)
    assert len(flights(world)) == 1  # F1, Operator A's, inside XAAA
    write_fleet(world, flights=("F2", "F3", "F4"))  # F1 is gone; Operator A is still reported complete
    world.clock.t = NOW + 20
    world.ois.tick(world.clock.now())
    at(world, 20)
    assert flights(world) == set()
    assert [row["why"] for row in retired(world) if row["kind"] == "flight"] == ["not-returned-while-complete"]


def test_sb_1115_flight_not_returned_is_kept_while_incomplete(tmp_path) -> None:
    world = checked_in(tmp_path, client_over={"query": {"areas": [{"region": "XAAB"}], "boundary_map": "bm-1",
                                                        "content": {"positions": True, "cooperative_zones": True}}})  # fmt: skip
    at(world, 0)
    held = flights(world)
    assert held
    write_fleet(world, flights=("F1", "F2", "F3"))  # F4 is gone; Operator B is still reported incomplete
    world.clock.t = NOW + 20
    world.ois.tick(world.clock.now())
    at(world, 20)
    assert flights(world) == held  # kept, at its last position, ageing
    assert not [row for row in retired(world) if row["kind"] == "flight"]


def _without_unverified(rows: list) -> list:
    """The area rows less the `unverified` mark, which follows the client's clock (SB-1642) and so changes with time."""
    return [{key: value for key, value in row.items() if key != "unverified"} for row in rows]


def test_sb_1116_lapsed_lease_keeps_last_positions(tmp_path) -> None:
    world = checked_in(tmp_path)
    at(world, 0)
    held = flights(world)
    areas = _without_unverified(shown(world)["cooperative_zones"])
    lapsed = 24 * HOUR + 31  # the lease runs out on the client's clock, with the leeway of 30 s, no renewal
    notes = at(world, lapsed)
    assert [a["code"] for a in notes.alerts if a["code"] == "lease-lapsed"] == ["lease-lapsed"]  # SB-0585
    assert len(area_queries(world)) == 1  # and no more polling
    at(world, lapsed + 600)
    assert flights(world) == held and _without_unverified(shown(world)["cooperative_zones"]) == areas  # kept, each with its age
    assert all(entry["age_s"] > 24 * HOUR for entry in shown(world)["flights"])
    assert [w["code"] for w in shown(world)["warnings"] if w["ois"] == OIS and w["code"] == "no-data"] == ["no-data"]
    assert not retired(world)
