"""The transport and the server, on real sockets at 127.0.0.1 only (SB-0546, SB-0547, SB-5502, SB-0551, SB-0123)."""

import http.client
import json

import pytest
from run_support import NOW, make_world

from sbref import params
from sbref.http import HttpResponse
from sbref.run import transport as transport_module
from sbref.run.server import Server
from sbref.run.transport import Failure, UrllibTransport


class Local:
    """A tiny server on 127.0.0.1 that gives a file."""

    def __enter__(self) -> "Local":
        self.server = Server("127.0.0.1", 0, {"/file": ("GET", 0), "/send": ("POST", 100)}, self.handle)
        self.server.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.stop()

    @staticmethod
    def handle(request) -> HttpResponse:  # noqa: ANN001
        return HttpResponse(200, {}, "text/plain", b"the file")


@pytest.mark.parametrize("address", ["127.0.0.1", "10.0.0.1", "169.254.10.1", "192.168.1.5", "::1", "fd00::5", "0.0.0.0"])
def test_sb_0546_private_address_refused_unless_test_addresses(address) -> None:
    refusing = UrllibTransport(resolver=lambda host, port: [address])
    for result in (refusing.post("https://ois.example.test/x", b"", "application/jose", 1), refusing.get("https://ois.example.test/x", 1)):
        assert isinstance(result, Failure) and result.fast and "SB-0546" in result.detail  # before any connection
    assert transport_module.refused_address(address)
    allowing = UrllibTransport(test_addresses=True, resolver=lambda host, port: [address])
    assert allowing._address("https", "ois.example.test", 443) == address  # noqa: SLF001 - SB-0547: the flag lifts the rule


def test_sb_0546_one_refused_address_among_the_resolved_ones_refuses_the_name() -> None:
    mixed = UrllibTransport(resolver=lambda host, port: ["93.184.216.34", "10.0.0.1"])
    result = mixed.get("https://ois.example.test/x", 1)
    assert isinstance(result, Failure) and "SB-0546" in result.detail
    assert not transport_module.refused_address("93.184.216.34")


def test_sb_0547_the_same_addresses_are_allowed_with_the_test_flag() -> None:
    with Local() as local:
        url = f"http://127.0.0.1:{local.server.port}/file"
        refusing = UrllibTransport()
        assert isinstance(refusing.get(url, 2), Failure)  # a loopback address, and not https
        allowing = UrllibTransport(test_addresses=True)
        assert allowing.get(url, 2) == b"the file"
        posted = allowing.post(f"http://127.0.0.1:{local.server.port}/send", b"x", "application/jose", 2)
        assert isinstance(posted, HttpResponse) and posted.status == 200


def test_a_name_that_does_not_resolve_is_a_fast_failure() -> None:
    def nowhere(host: str, port: int) -> list[str]:
        raise OSError("no such name")

    result = UrllibTransport(resolver=nowhere).get("https://nowhere.example.test/", 1)
    assert isinstance(result, Failure) and result.fast


def test_a_refused_connection_is_fast_and_a_timeout_is_not() -> None:
    allowing = UrllibTransport(test_addresses=True, routes={"*": "127.0.0.1:1"})
    result = allowing.get("https://anywhere.example.test/", 2)
    assert isinstance(result, Failure) and result.fast  # SB-0806: a refused connection
    import socket

    silent = socket.socket()
    silent.bind(("127.0.0.1", 0))
    silent.listen(1)  # accepts the connection and never answers
    try:
        routed = UrllibTransport(test_addresses=True, routes={"*": f"127.0.0.1:{silent.getsockname()[1]}"})
        slow = routed.get("https://anywhere.example.test/", 0.3)
        assert isinstance(slow, Failure) and not slow.fast
    finally:
        silent.close()


def test_a_signed_message_is_never_posted_over_plain_http_without_the_test_flag() -> None:
    result = UrllibTransport(resolver=lambda host, port: ["93.184.216.34"]).post("http://ois.example.test/x", b"", "application/jose", 1)
    assert isinstance(result, Failure) and result.fast


def served(tmp_path):  # noqa: ANN201
    """A client node behind a server on 127.0.0.1, and what its handler saw."""
    world = make_world(tmp_path)
    seen: list[int] = []

    def handler(request):  # noqa: ANN001, ANN202
        seen.append(len(request.body))
        return world.client.handle(request, NOW)

    server = Server("127.0.0.1", 0, world.client.routes, handler)
    server.start()
    return world, server, seen


def post(server: Server, path: str, body: bytes) -> tuple[int, str, bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
    try:
        connection.request("POST", path, body, {"Content-Type": "application/jose"})
        response = connection.getresponse()
        return response.status, response.getheader("Content-Type"), response.read()
    finally:
        connection.close()


def test_server_body_cap_before_parsing(tmp_path) -> None:
    world, server, seen = served(tmp_path)
    cap = params.SMALL_BODY_BYTES
    try:
        for size in (cap + 1, 3 * cap):  # one byte over the cap, and far over it
            status, kind, body = post(server, "/statebridge/v0/check-ins", b"a" * size)
            assert status == 413 and kind == "application/problem+json"
            assert json.loads(body)["type"] == "urn:sb:problem:request-too-large"
            assert seen[-1] == cap + 1  # the handler never sees the body whole
        status, _kind, body = post(server, "/statebridge/v0/check-ins", b"a" * cap)
        assert status == 400 and json.loads(body)["type"] == "urn:sb:problem:malformed"  # at the cap: read, and refused as not a JWS
        assert seen[-1] == cap
    finally:
        server.stop()


def test_the_server_answers_404_and_405_as_problem_json(tmp_path) -> None:
    world, server, _seen = served(tmp_path)
    try:
        status, kind, body = post(server, "/elsewhere", b"x")
        assert (status, kind) == (404, "application/problem+json") and json.loads(body)["status"] == 404
        connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
        connection.request("GET", "/statebridge/v0/check-ins")
        response = connection.getresponse()
        assert (response.status, response.getheader("Content-Type")) == (405, "application/problem+json")
        connection.close()
    finally:
        server.stop()


def test_sb_0123_the_ois_serves_its_status_unsigned(tmp_path) -> None:
    world = make_world(tmp_path)
    server = Server("127.0.0.1", 0, world.ois.routes, lambda request: world.ois.handle(request, NOW))
    server.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
        connection.request("GET", "/statebridge/v0/status")
        response = connection.getresponse()
        status = json.loads(response.read())
        assert response.status == 200 and status == {"versions": [{"core": "0.0"}], "time": NOW, "up": True}
        connection.close()
    finally:
        server.stop()
