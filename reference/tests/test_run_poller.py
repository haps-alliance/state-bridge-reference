"""The data client's cycles over time: whom to ask, failures, rotation, down and back-off (sections 8, 9 and 11)."""

from run_support import CLIENT, NOW, OIS, OIS_BASE, OIS_HOST, make_world, refused

from sbref import jose, params
from sbref.client import HeldCheckIn
from sbref.http import HttpResponse
from sbref.run import poller as poller_module
from sbref.run.transport import Failure

OTHER = "urn:sb:test:ois-y"
AREA_URL = f"{OIS_BASE}/statebridge/v0/area-queries"
LOW = lambda low, high: low  # noqa: E731
HIGH = lambda low, high: high  # noqa: E731


def checked_in(tmp_path, **kw):  # noqa: ANN003, ANN201
    """A world in which the OIS has checked in with the client; the clock is at the world time."""
    world = make_world(tmp_path, **kw)
    world.ois.tick(NOW)
    assert OIS in world.client.state.check_ins
    return world


def at(world, seconds: float):  # noqa: ANN201
    """Tick the client `seconds` after the world time."""
    world.clock.t = NOW + seconds
    return world.client.tick(world.clock.now())


def add_other_ois(world, lease_until: float = NOW + 3600, endpoint: str = "https://ois-y.example.test") -> None:
    """A second OIS the client holds a check-in from, for the cycle's sake."""
    world.client.state.check_ins[OTHER] = [HeldCheckIn((endpoint,), ("urn:sb:test:operator-c",), int(lease_until))]


def posts_at(world, url: str = AREA_URL) -> list[float]:
    return [sent.at - NOW for sent in world.net.posts(url.split("//")[1]) if sent.url == url]


def plan(world, seconds: float):  # noqa: ANN201
    world.clock.t = NOW + seconds
    return world.client.poller.plan(world.clock.now())


def test_sb_0800_cycle_asks_each_ois_with_a_valid_lease(tmp_path) -> None:
    world = checked_in(tmp_path)
    add_other_ois(world, lease_until=NOW - 100)  # its lease has lapsed, past the leeway of 30 s
    requests, notes = plan(world, 0)
    assert [request.ois for request in requests] == [OIS]
    assert not any(row["event"] == "query-not-built" for row in notes.rows)
    assert [a["code"] for a in notes.alerts] == ["lease-lapsed"]  # SB-0585: ended, and the team told


def test_sb_0800_an_ois_waiting_out_a_retry_after_is_not_asked(tmp_path) -> None:
    world = checked_in(tmp_path)
    world.net.script[AREA_URL] = [refused(429, "rate-limited", {"Retry-After": "30"})]
    at(world, 0)
    for second in (10, 20, 29):
        at(world, second)
    assert posts_at(world) == [0]
    at(world, 30)
    assert posts_at(world) == [0, 30]  # SB-0816: a Retry-After of 30 s is waited out, N being 10 s


def test_sb_0801_each_request_its_own(tmp_path) -> None:
    world = checked_in(tmp_path)
    add_other_ois(world)
    requests, _notes = plan(world, 0)
    assert sorted(request.ois for request in requests) == [OIS, OTHER]
    first, second = (jose.parse(request.message) for request in requests)
    assert {first.claims["aud"], second.claims["aud"]} == {OIS, OTHER}
    assert first.claims["jti"] != second.claims["jti"] and first.raw != second.raw
    assert first.claims["cycle_id"] == second.claims["cycle_id"] == requests[0].cycle_id == requests[1].cycle_id
    assert first.claims["query"] == second.claims["query"]  # the same query to each
    assert jose.signature_ok(first) and jose.signature_ok(second)
    assert first.claims["authorizations"] == second.claims["authorizations"]
    assert first.claims["iss"] == second.claims["iss"] == CLIENT


def test_sb_0805_a_cycle_waits_up_to_5_s_for_each_answer() -> None:
    assert poller_module.GIVE_UP_S == 5.0  # P-35


def test_poll_floor_p32(tmp_path) -> None:
    world = checked_in(tmp_path, client_over={"interval_s": 1}, uniform=LOW)
    world.net.down.add(OIS_HOST)  # every poll fails, so no suggested next poll comes to bound the next one
    for second in range(0, 61):
        at(world, second)
    times = posts_at(world)
    assert len(times) > 5
    assert min(b - a for a, b in zip(times, times[1:])) >= params.POLL_FLOOR_S  # never two within 5 s, N being 1 s


def test_poll_floor_p32_after_a_verified_answer(tmp_path) -> None:
    world = checked_in(tmp_path, client_over={"interval_s": 1})
    for second in range(0, 31):
        at(world, second)
    times = posts_at(world)
    assert len(times) >= 2 and min(b - a for a, b in zip(times, times[1:])) >= params.POLL_FLOOR_S


def test_sb_5603_not_before_the_suggested_next_poll(tmp_path) -> None:
    world = checked_in(tmp_path, client_over={"interval_s": 5})
    at(world, 0)
    answer = jose.parse(world.net.posts(OIS_HOST)[-1].answer.body.decode()).claims
    for second in range(1, 3 * int(answer["next_poll_s"])):
        at(world, second)
    assert posts_at(world)[1] >= answer["next_poll_s"]


def endpoints_world(tmp_path, count: int, **kw):  # noqa: ANN003, ANN201
    bases = [OIS_BASE] + [f"https://ois-x-{k}.example.test" for k in range(2, count + 1)]
    world = make_world(tmp_path, ois_over={"endpoints": bases}, **kw)
    for base in bases[1:]:
        world.net.nodes[base.split("//")[1]] = world.ois
    world.ois.tick(NOW)
    return world, [f"{base}/statebridge/v0/area-queries" for base in bases]


def test_sb_0806_fast_failure_next_endpoint_same_cycle(tmp_path) -> None:
    world, (first, second) = endpoints_world(tmp_path, 2)
    world.net.script[first] = [Failure(True, "connection refused")]
    at(world, 0)
    sent = [(s.at - NOW, s.url) for s in world.net.posts("area-queries")]
    assert sent == [(0, first), (0, second)]  # at once, in the same cycle
    cycle_ids = {jose.parse(s.body.decode()).claims["cycle_id"] for s in world.net.posts("area-queries")}
    assert len(cycle_ids) == 1
    at(world, 10)
    assert world.net.posts("area-queries")[-1].url == second  # and it stays on the one that works


def test_sb_0806_slow_failure_next_poll(tmp_path) -> None:
    world, (first, second) = endpoints_world(tmp_path, 2)
    world.net.script[first] = [Failure(False, "timeout")]
    world.net.script[second] = [Failure(False, "timeout")]
    at(world, 0)
    assert [s.url for s in world.net.posts("area-queries")] == [first]  # not at once
    at(world, 10)
    assert [s.url for s in world.net.posts("area-queries")] == [first, second]  # at the next poll
    at(world, 20)
    assert [s.url for s in world.net.posts("area-queries")] == [first, second, first]  # and it wraps round


def test_sb_0583_an_endpoint_a_renewal_dropped_is_left_at_once(tmp_path) -> None:
    world, (first, second) = endpoints_world(tmp_path, 2)
    world.net.script[first] = [Failure(False, "timeout")]
    at(world, 0)
    at(world, 10)
    assert world.net.posts("area-queries")[-1].url == second
    world.client.state.check_ins[OIS].append(HeldCheckIn((OIS_BASE,), (), world.client.state.check_ins[OIS][-1].lease_until))
    at(world, 20)
    assert world.net.posts("area-queries")[-1].url == first  # the renewal that dropped the second endpoint


def failing(world, seconds: float, result, step: int = 0):  # noqa: ANN001, ANN201
    """Plan at `seconds` and give the one request the `result`; the request and the poll."""
    world.clock.t = NOW + seconds
    requests, _notes = world.client.poller.plan(world.clock.now())
    assert len(requests) == 1, f"nothing to ask at {seconds}"
    done, followed = world.client.poller.apply(requests[0], result, world.clock.now())
    return requests[0], world.client.poller.poll(OIS), done, followed


def test_sb_0815_what_counts_as_failed(tmp_path) -> None:
    world = checked_in(tmp_path)
    results = [
        Failure(False, "timeout"),  # no answer
        refused(503, "unavailable"),  # a 5xx
        HttpResponse(500, {}, "text/html", b"<html>oops</html>"),  # a 5xx that is no error of ours
        refused(429, "rate-limited"),  # a refusal
        HttpResponse(200, {}, "application/jose", b"a.b.c"),  # an answer that fails its checks
    ]
    for count, result in enumerate(results, start=1):
        _request, poll, _done, _followed = failing(world, 100 * count, result)
        assert poll.fails == count and poll.last_verified is None  # each a failed poll


def test_sb_0818_down_after_three_failed_polls(tmp_path) -> None:
    world = checked_in(tmp_path)
    world.net.down.add(OIS_HOST)
    for second in (0, 10):
        at(world, second)
    assert not world.client.poller.poll(OIS).down  # two failed polls are not three
    at(world, 20)
    assert world.client.poller.poll(OIS).down and world.client.poller.poll(OIS).fails == 3


def test_sb_0818_down_after_30_s(tmp_path) -> None:
    world = checked_in(tmp_path, client_over={"interval_s": 40})
    world.net.down.add(OIS_HOST)
    at(world, 0)
    assert not world.client.poller.poll(OIS).down
    at(world, 40)  # 40 s without a verified answer, after two failed polls only
    poll = world.client.poller.poll(OIS)
    assert poll.fails == 2 and poll.down


def test_sb_0818_down_not_before_every_endpoint_tried(tmp_path) -> None:
    world, _urls = endpoints_world(tmp_path, 4)
    world.net.down |= {OIS_HOST} | {f"ois-x-{k}.example.test" for k in (2, 3, 4)}
    for second in (0, 10, 20):
        at(world, second)
    poll = world.client.poller.poll(OIS)
    assert poll.fails == 3 and not poll.down  # three failed polls, three endpoints of four tried
    at(world, 30)
    assert world.client.poller.poll(OIS).down  # every endpoint tried once


def test_sb_0825_no_back_off_before_down(tmp_path) -> None:
    world = checked_in(tmp_path, uniform=HIGH)
    world.net.down.add(OIS_HOST)
    for second in range(0, 21):
        at(world, second)
    assert posts_at(world) == [0, 10, 20]  # the normal cycle, to the third failed poll that makes it down


def test_sb_0826_back_off_bounds(tmp_path) -> None:
    n_interval = 10
    for retry in (0, 20, 90):
        for n in range(0, 7):
            for pick, name in ((LOW, "low"), (HIGH, "high")):
                (tmp_path / f"{retry}-{n}-{name}").mkdir()
                world = checked_in(tmp_path / f"{retry}-{n}-{name}", uniform=pick)
                poll = world.client.poller.poll(OIS)
                poll.down, poll.since_down = True, n
                headers = {"Retry-After": str(retry)} if retry else {}
                request, poll, _done, _followed = failing(world, 100, refused(429, "rate-limited", headers))
                lowest, highest = max(n_interval, retry), max(retry, min(60, n_interval * 2**n))
                wait = poll.next_poll - request.sent_at
                assert wait == (lowest if name == "low" else highest), (retry, n, name, wait)
                assert lowest <= wait <= highest


def test_sb_0827_back_off_reset_on_verified_answer(tmp_path) -> None:
    world = checked_in(tmp_path)
    world.net.down.add(OIS_HOST)
    for second in (0, 10, 20, 30):
        at(world, second)
    poll = world.client.poller.poll(OIS)
    assert poll.down and poll.since_down >= 1
    world.net.down.clear()
    for second in range(31, 80):
        at(world, second)
    assert (poll.down, poll.fails, poll.since_down) == (False, 0, 0)
    verified = [s for s in world.net.posts(OIS_HOST) if isinstance(s.answer, HttpResponse) and s.answer.status == 200 and s.at - NOW > 30]
    assert len(verified) >= 2 and verified[1].at - verified[0].at <= 20  # and polls at the normal interval again


def test_sb_0816_the_reason_of_a_refusal_is_kept(tmp_path) -> None:
    world = checked_in(tmp_path)
    world.net.script[AREA_URL] = [refused(429, "rate-limited", {"Retry-After": "7"})]
    at(world, 0)
    assert world.client.poller.poll(OIS).reason == {"code": "rate-limited", "status": 429, "class": "wait"}


def test_sb_1130_alert_when_more_than_one_poll_in_four_fails(tmp_path) -> None:
    world = checked_in(tmp_path)
    results = [Failure(False, "timeout"), None, None, Failure(False, "timeout")]
    alerts = []
    for count, result in enumerate(results):
        world.clock.t = NOW + 100 * count
        requests, _ = world.client.poller.plan(world.clock.now())
        if result is None:
            result = world.net.post(requests[0].url, requests[0].message.encode(), "application/jose", 5)
        done, _ = world.client.poller.apply(requests[0], result, world.clock.now())
        alerts += [a for a in done.alerts if a["code"] == "polls-failing"]
    assert len(alerts) == 1  # two failed polls in four, over ten minutes


def test_sb_1132_alert_when_every_ois_polled_in_a_cycle_fails(tmp_path) -> None:
    world = checked_in(tmp_path)
    add_other_ois(world)
    world.net.down |= {OIS_HOST, "ois-y.example.test"}
    notes = at(world, 0)
    assert [a for a in notes.alerts if a["code"] == "no-data"]  # "no State Bridge data since T", once
    notes = at(world, 10)
    assert len([a for a in notes.alerts if a["code"] == "no-data"]) == 1


def test_sb_1132_no_alert_while_one_ois_answers(tmp_path) -> None:
    world = checked_in(tmp_path)
    add_other_ois(world)
    world.net.down.add("ois-y.example.test")
    assert not [a for a in at(world, 0).alerts if a["code"] == "no-data"]


def test_sb_0747_identification_asked_again_hourly(tmp_path) -> None:
    world = checked_in(tmp_path, client_over={"interval_s": 600})
    ids = f"{OIS_HOST}/statebridge/v0/identification-queries"
    for second in range(0, 4200, 600):
        at(world, second)
    assert len(world.net.posts(ids)) == 1  # the flights are asked about once, after the first area answer
    asked_at = world.net.posts(ids)[0].at - NOW
    at(world, asked_at + 3600)
    assert len(world.net.posts(ids)) == 2  # and again an hour (P-31) after the answer
    asked = jose.parse(world.net.posts(ids)[0].body.decode()).claims["query"]
    assert asked["flight_ids"] and asked["zone_ids"]


def test_sb_0836_log_times_are_utc_and_each_request_is_logged_under_its_cycle(tmp_path) -> None:
    world = checked_in(tmp_path)
    notes = at(world, 0)
    answered = [row for row in notes.rows if row["event"] == "poll-answered" and row["kind"] == "area"]
    assert answered and answered[0]["time"] == "2026-11-02T14:00:00Z"
    assert answered[0]["cycle_id"] and answered[0]["request"] and answered[0]["answer"]  # SB-0835: both kept whole


def test_sb_0142_carry_the_newest_of_each_series_and_none_that_is_withheld() -> None:
    from conftest import fixture_text

    names = ("C1", "C1-old", "CB2", "D1")
    held = [fixture_text(f"fixtures/authorizations/{name}.jws") for name in names]
    kept = poller_module.carry(held, NOW, set())
    assert jose.parse(kept[0]).claims["iss"] == "urn:sb:test:authority-a" and len(kept) == 3  # C1-old expired
    assert len({jose.parse(raw).claims.get("series") for raw in kept}) == 3
    blocked = poller_module.carry(held, NOW, {"urn:sb:test:authority-b"})
    assert [jose.parse(raw).claims["iss"].split(":")[-1] for raw in blocked] == ["authority-a", "entity-e"]


def test_sb_0822_the_states_withheld_from_an_ois_are_shown_with_why(tmp_path) -> None:
    world = checked_in(tmp_path)
    row = {"not_allowed": [{"issuer": "urn:sb:test:authority-b", "seq": 3, "why": "blocked"}]}
    withheld = world.client._withheld(row, NOW)  # noqa: SLF001
    assert withheld == [{"state": "xb", "authority": "urn:sb:test:authority-b", "why": "blocked"}]
    world.client.picture.withheld(OIS, withheld)
    assert world.client.picture.snapshot(NOW)["withheld"][OIS] == withheld
