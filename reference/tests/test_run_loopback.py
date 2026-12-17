"""An OIS node and a data client node, from the fixtures, on real sockets at 127.0.0.1: the whole of it, over HTTP."""

import json
import shutil

from conftest import VECTORS
from run_support import (
    CLIENT_HOST, NOW, OIS, OIS_HOST, FakeClock, FakeNet, World, base_config, id_source, write_fleet,
)

from sbref.run import config as cfg
from sbref.run.node import ClientNode, OisNode
from sbref.run.server import Server
from sbref.run.store import MemoryStore
from sbref.run.transport import UrllibTransport

EXPECTED = json.loads((VECTORS / "suites/aq/TV-AQ-001.json").read_text(encoding="utf-8"))["expected"]


def test_loopback_end_to_end(tmp_path) -> None:
    clock = FakeClock()
    routes: dict[str, str] = {}
    transport = UrllibTransport(test_addresses=True, routes=routes)  # SB-0547: test anchors only, local addresses
    fleet = tmp_path / "fleet.json"
    shutil.copy(VECTORS / "fixtures" / "fleets" / "base.json", fleet)
    ois = OisNode(cfg.parse(base_config(tmp_path, "ois"), tmp_path), transport, MemoryStore(), lambda a, b: a, id_source("o"), NOW)
    client = ClientNode(cfg.parse(base_config(tmp_path, "client"), tmp_path), transport, MemoryStore(), lambda a, b: a, id_source("c"), NOW)
    servers = [
        Server("127.0.0.1", 0, node.routes, lambda request, node=node: node.handle(request, clock.now()))
        for node in (ois, client)
    ]
    for server in servers:
        server.start()
    try:
        routes.update({OIS_HOST: f"127.0.0.1:{servers[0].port}", CLIENT_HOST: f"127.0.0.1:{servers[1].port}", "*": "127.0.0.1:1"})
        world = World(tmp_path, clock, FakeNet(clock), ois, client, fleet, [])

        ois.tick(clock.now())  # the OIS checks in with the client, over HTTP
        assert OIS in client.state.check_ins
        client.tick(clock.now())  # the client polls
        shown = client.picture.snapshot(clock.now())
        wanted = {flight for flight in EXPECTED["flights"]}
        assert {entry["flight"] for entry in shown["flights"]} == wanted and wanted  # the flights the vector expects
        assert {entry["zone"] for entry in shown["cooperative_zones"]} == {area["zone"] for area in EXPECTED["cooperative_zones"]}
        assert {entry["ois"] for entry in shown["flights"]} == {OIS}
        assert not shown["warnings"] or all(w["code"] == "operator-incomplete" for w in shown["warnings"])

        write_fleet(world, flights=(), areas=())  # the fleet file is emptied
        clock.advance(61)
        ois.tick(clock.now())  # the OIS checks out
        shown = client.picture.snapshot(clock.now())
        assert shown["flights"] == [] and shown["cooperative_zones"] == []
        assert {row["why"] for row in shown["retired"]} == {"check-out"}  # and the picture says it retired them
        assert client.state.check_ins[OIS][-1].lease_until <= clock.now()
    finally:
        for server in servers:
            server.stop()
