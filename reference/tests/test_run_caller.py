"""The address a request is counted against, behind a trusted proxy (SB-0552, SB-0626; READING R8-1)."""

import http.client
import json

import pytest
from run_support import NOW, base_config, make_world

from sbref.run import __main__ as entry
from sbref.run import caller
from sbref.run import config as cfg
from sbref.run.node import Rate
from sbref.run.server import Server

T = caller.networks(["10.0.0.0/8"])
PROXY = "10.0.0.5"


def test_a_connection_from_elsewhere_keeps_its_own_address() -> None:
    assert caller.caller_address("203.0.113.9", ["198.51.100.7"], T) == "203.0.113.9"
    assert caller.caller_address("203.0.113.9", ["198.51.100.7"], ()) == "203.0.113.9"


def test_the_rightmost_address_that_is_not_a_proxy_is_the_caller() -> None:
    assert caller.caller_address(PROXY, ["192.0.2.66, 198.51.100.7"], T) == "198.51.100.7"
    assert caller.caller_address(PROXY, ["192.0.2.66,\t198.51.100.7 "], T) == "198.51.100.7"  # a tab or a space around an entry


def test_trusted_hops_are_walked_through() -> None:
    assert caller.caller_address(PROXY, ["198.51.100.7, 10.0.0.9, 10.0.1.1"], T) == "198.51.100.7"


def test_several_header_lines_are_one_list_in_order() -> None:
    assert caller.caller_address(PROXY, ["192.0.2.66", "198.51.100.7"], T) == "198.51.100.7"
    assert caller.caller_address(PROXY, ["198.51.100.7", "10.0.0.9"], T) == "198.51.100.7"


def test_no_caller_in_the_header_gives_the_connection_s_address() -> None:
    assert caller.caller_address(PROXY, [], T) == PROXY
    assert caller.caller_address(PROXY, ["10.0.0.9"], T) == PROXY


@pytest.mark.parametrize("header", ["198.51.100.7, unknown", "198.51.100.7, 198.51.100.8:4711", "198.51.100.7, "])
def test_an_entry_that_is_not_an_address_ends_the_walk(header: str) -> None:
    assert caller.caller_address(PROXY, [header], T) == PROXY


def test_one_address_has_one_spelling() -> None:
    assert caller.caller_address(PROXY, ["2001:DB8::0001"], T) == "2001:db8::1"


def test_trusted_proxies_are_read_strictly(tmp_path) -> None:  # noqa: ANN001
    found = caller.networks(["10.80.1.0/26", "192.0.2.1"])
    assert [network.prefixlen for network in found] == [26, 32]
    for value in ("10.0.0.1/24", "10.0.0.300", "proxy.example.test"):
        with pytest.raises(ValueError, match=value.replace(".", r"\.")):
            caller.networks([value])
    with pytest.raises(ValueError, match="167772160"):
        caller.networks([167772160])  # a number is not read as the address it would spell
    with pytest.raises(cfg.ConfigError, match="trusted_proxies"):
        cfg.parse(base_config(tmp_path, "ois", listen={"trusted_proxies": ["10.0.0.1/24"]}), tmp_path)
    assert cfg.parse(base_config(tmp_path, "ois"), tmp_path).listen.trusted_proxies == ()


def _post(port: int, forwarded: str) -> tuple[int, dict, str | None]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(
            "POST", "/statebridge/v0/area-queries", body=b"not a jws",
            headers={"Content-Type": "application/jose", "X-Forwarded-For": forwarded},
        )  # fmt: skip
        response = connection.getresponse()
        return response.status, json.loads(response.read()), response.getheader("Retry-After")
    finally:
        connection.close()


def _serve(tmp_path, **options):  # noqa: ANN001, ANN003, ANN202
    world = make_world(tmp_path)
    world.ois.rate = Rate(1, 60)
    server = Server("127.0.0.1", 0, world.ois.routes, lambda request: world.ois.handle(request, NOW), **options)
    server.start()
    return server


def test_behind_a_trusted_proxy_each_caller_has_its_own_limit(tmp_path) -> None:  # noqa: ANN001
    server = _serve(tmp_path, trusted_proxies=caller.networks(["127.0.0.1"]))
    try:
        status, body, _ = _post(server.port, "198.51.100.7")
        assert (status, body["type"]) == (400, "urn:sb:problem:malformed")
        status, body, retry = _post(server.port, "198.51.100.7")
        assert (status, body["type"]) == (429, "urn:sb:problem:rate-limited")
        assert retry is not None
        assert _post(server.port, "198.51.100.8")[0] == 400
        assert _post(server.port, "198.51.100.9, 198.51.100.7")[0] == 429  # the left entry is the caller's own writing
    finally:
        server.stop()


def test_without_a_trusted_proxy_the_header_changes_nothing(tmp_path) -> None:  # noqa: ANN001
    server = _serve(tmp_path)
    try:
        assert _post(server.port, "198.51.100.7")[0] == 400
        assert _post(server.port, "198.51.100.8")[0] == 429
    finally:
        server.stop()


def test_main_gives_the_server_its_trusted_proxies(tmp_path) -> None:  # noqa: ANN001
    world = make_world(tmp_path)
    config = cfg.parse(base_config(tmp_path, "ois", listen={"port": 0, "trusted_proxies": ["127.0.0.1"]}), tmp_path)
    server = entry._server(config, world.ois, world.clock)  # noqa: SLF001
    try:
        assert server.trusted_proxies == config.listen.trusted_proxies
        assert server.trusted_proxies
    finally:
        server._server.server_close()  # noqa: SLF001 - it was bound and never started
