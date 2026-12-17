"""No request storm: ticking once a second, as the real loop does, a failed request is not sent again at the next tick
(SB-0549, SB-0806, SB-0818, SB-0825). The tests of the other files tick only at chosen times, which hid it."""

from run_support import CLIENT_HOST, NOW, OIS, OIS_HOST, make_world
from test_run_poller import AREA_URL, endpoints_world

from sbref.run.refresh import HOUR_S

ID_URL = f"{OIS_HOST}/statebridge/v0/identification-queries"
N = 10


def checked_in(tmp_path, **kw):  # noqa: ANN003, ANN201
    world = make_world(tmp_path, **kw)
    world.ois.tick(NOW)
    return world


def every_second(world, seconds: int, start: int = 0, who: str = "client") -> None:
    for second in range(start, start + seconds + 1):
        world.clock.t = NOW + second
        if who in ("client", "both"):
            world.client.tick(world.clock.now())
        if who in ("ois", "both"):
            world.ois.tick(world.clock.now())


def times(world, fragment: str, url: str | None = None) -> list[float]:
    return [s.at - NOW for s in world.net.posts(fragment) if url is None or s.url == url]


def test_sb_0806_an_identification_query_is_not_sent_again_within_the_cycle(tmp_path) -> None:
    world = checked_in(tmp_path)
    every_second(world, 0)  # the area query is answered at once
    world.net.refused.add(OIS_HOST)  # and then the OIS refuses connections
    every_second(world, 30, start=1)
    asked = times(world, "identification-queries")
    assert asked and all(b - a >= N for a, b in zip(asked, asked[1:])), asked  # at most one for each cycle of N


def test_sb_0818_three_failed_polls_one_endpoint(tmp_path) -> None:
    world = checked_in(tmp_path)
    world.net.refused.add(OIS_HOST)  # everything is refused from t = 0; no flight is known, so no identification query
    poll = world.client.poller.poll(OIS)
    for second in range(0, 21):
        world.clock.t = NOW + second
        world.client.tick(world.clock.now())
        assert poll.fails == 1 + second // N  # a failed poll at 0, 10 and 20
        assert poll.down == (second >= 20), second  # down at the third, not before
    assert times(world, "area-queries") == [0, 10, 20] and not times(world, "identification-queries")


def test_sb_0806_each_endpoint_attempt_is_a_failed_poll(tmp_path) -> None:
    world, _urls = endpoints_world(tmp_path, 2)
    world.net.refused |= {OIS_HOST, "ois-x-2.example.test"}
    poll = world.client.poller.poll(OIS)
    for second in range(0, 10):
        world.clock.t = NOW + second
        world.client.tick(world.clock.now())
        assert poll.fails == 2 and not poll.down, second  # one failed poll for each endpoint, in the cycle of t = 0
    every_second(world, 0, start=10)
    assert poll.down  # the third failed poll in a row, every endpoint tried, at t = 10
    assert poll.fails == 4  # the attempts at both endpoints of the cycle of t = 10 each count


def test_sb_0708_a_failed_identification_query_is_a_failed_poll(tmp_path) -> None:
    world = checked_in(tmp_path)
    every_second(world, 0)  # the area query is answered at t = 0: the flights it returned are owed an identification query
    poll = world.client.poller.poll(OIS)
    world.net.refused.add(OIS_HOST)
    every_second(world, 0, start=1)
    assert times(world, "identification-queries") == [1] and poll.fails == 1  # it failed, and counts
    for second in range(2, 10):
        every_second(world, 0, start=second)
    assert times(world, "identification-queries") == [1]  # not again before the next cycle
    every_second(world, 0, start=10)
    assert poll.fails == 2 and not poll.down  # the area query of t = 10 fails
    every_second(world, 0, start=11)
    assert times(world, "identification-queries") == [1, 11]
    assert poll.fails == 3 and poll.down  # the third failed poll in a row, with the identification query's


def test_sb_0806_two_endpoints_each_tried_once_per_cycle(tmp_path) -> None:
    world, (first, second) = endpoints_world(tmp_path, 2)
    world.net.refused |= {OIS_HOST, "ois-x-2.example.test"}
    every_second(world, 29)
    for urls in ([first, second],):
        for cycle in (0, 10, 20):
            sent = [(s.at - NOW, s.url) for s in world.net.posts("area-queries") if cycle <= s.at - NOW < cycle + 10]
            assert sorted(url for _t, url in sent) == sorted(urls) and {t for t, _u in sent} == {cycle}, sent


def test_no_request_storm_when_everything_fails(tmp_path) -> None:
    refresh_hosts = {"state-a.example.test", "state-b.example.test", "pki.example.test", "tester-t.example.test", "entity-e.example.test", "maps.example.test"}
    # The OIS cannot reach its clients: a check-in for each of the two it owes, one retry minute apart (SB-0549).
    (tmp_path / "a").mkdir()
    world = make_world(tmp_path / "a")
    world.net.refused |= {OIS_HOST, CLIENT_HOST, "client-w.example.test"} | refresh_hosts
    every_second(world, 600, who="ois")
    owed = 2
    assert len(world.net.posts("check-ins")) <= owed * (600 // 60 + 1)
    assert len(world.net.gets_of("")) <= len(world.ois.refresher.sources()) * (int(600 // HOUR_S) + 1)  # one turn each, at its offset
    # The client cannot reach an OIS that checked in: one poll for each cycle of N, an area query and an identification query.
    (tmp_path / "b").mkdir()
    other = checked_in(tmp_path / "b")
    every_second(other, 0)
    other.net.refused |= {OIS_HOST, CLIENT_HOST} | refresh_hosts
    every_second(other, 600, start=1)
    assert len(other.net.posts("area-queries")) <= 1 + 600 // N + 1
    assert len(other.net.posts("identification-queries")) <= 1 + 600 // N + 1
    both = len(other.client.refresher.sources()) + len(other.ois.refresher.sources())  # the OIS ticked once, at the start
    assert len(other.net.gets_of("")) <= both * (int(600 // HOUR_S) + 1)
