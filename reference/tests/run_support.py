"""What the tests of the runtime share: a fake clock, a fake network that reaches nodes in the same process, and the
test world of the vectors built as two nodes, an OIS and a data client, with no socket."""

from __future__ import annotations

import hashlib
import json
import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from conftest import VECTORS

from sbref.http import HttpRequest, HttpResponse
from sbref.run import config as cfg
from sbref.run.node import ClientNode, OisNode
from sbref.run.store import MemoryStore, Store
from sbref.run.transport import Failure

NOW = 1793628000
PKI = VECTORS / "pki"
LISTS = VECTORS / "fixtures" / "lists"
OIS, CLIENT = "urn:sb:test:ois-x", "urn:sb:test:client-v"
OIS_HOST, CLIENT_HOST = "ois-x.example.test", "client-v.example.test"
OIS_BASE = f"https://{OIS_HOST}"
CHECK_IN_URL = f"https://{CLIENT_HOST}/statebridge/v0/check-ins"
CONTENT = {"positions": True, "cooperative_zones": True}
QUERY = {"areas": [{"region": "XAAA"}], "boundary_map": "bm-1", "content": CONTENT}
SEED_LISTS = [
    "state-a-statement-7", "state-b-statement-3", "authority-a-clients-12", "authority-a-revocations-31",
    "entity-e-revocations-4", "authority-b-clients-3", "authority-b-revocations-9",
]  # fmt: skip
STATEMENT_A = "https://state-a.example.test/statement.jws"


class FakeClock:
    """A clock the test moves."""

    def __init__(self, start: float = NOW) -> None:
        self.t = float(start)

    def now(self) -> float:
        return self.t

    def advance(self, seconds: float) -> float:
        self.t += seconds
        return self.t


def id_source(seed: str):  # noqa: ANN201
    """A new lowercase UUID v4 for each message, the same at every run."""
    count = 0

    def new_id() -> str:
        nonlocal count
        count += 1
        return str(uuid.UUID(bytes=hashlib.sha256(f"{seed}:{count}".encode()).digest()[:16], version=4))

    return new_id


@dataclass
class Sent:
    """One thing a node put on the wire."""

    at: float
    kind: str  # "post" or "get"
    url: str
    body: bytes = b""
    answer: object = None


@dataclass
class FakeNet:
    """A fake transport: a node answers by its host name; a script of answers and failures overrides it; every
    request is recorded with its time."""

    clock: FakeClock
    nodes: dict[str, object] = field(default_factory=dict)
    script: dict[str, list] = field(default_factory=dict)  # url -> answers to give next, in order
    down: set[str] = field(default_factory=set)  # hosts that give no answer
    refused: set[str] = field(default_factory=set)  # hosts that refuse the connection: a fast failure
    gets: dict[str, bytes] = field(default_factory=dict)  # url -> a file to serve
    log: list[Sent] = field(default_factory=list)

    @staticmethod
    def host(url: str) -> str:
        return url.split("//", 1)[1].split("/", 1)[0]

    def post(self, url: str, body: bytes, content_type: str, timeout_s: float):  # noqa: ANN201
        queue = self.script.get(url)
        if queue:
            answer = queue.pop(0)
        elif self.host(url) in self.refused:
            answer = Failure(True, "connection refused")
        elif self.host(url) in self.down or self.host(url) not in self.nodes:
            answer = Failure(False, "timeout")
        else:
            path = "/" + url.split("//", 1)[1].split("/", 1)[1]
            request = HttpRequest("POST", path, content_type, "198.51.100.7", body)
            answer = self.nodes[self.host(url)].handle(request, self.clock.now())  # type: ignore[attr-defined]
        self.log.append(Sent(self.clock.now(), "post", url, body, answer))
        return answer

    def get(self, url: str, timeout_s: float):  # noqa: ANN201
        queue = self.script.get(url)
        if queue:
            answer = queue.pop(0)
        elif self.host(url) in self.refused:
            answer = Failure(True, "connection refused")
        elif url in self.gets:
            answer = self.gets[url]
        else:
            answer = Failure(False, "not served")
        self.log.append(Sent(self.clock.now(), "get", url, b"", answer))
        return answer

    def posts(self, fragment: str = "") -> list[Sent]:
        return [s for s in self.log if s.kind == "post" and fragment in s.url]

    def gets_of(self, fragment: str = "") -> list[Sent]:
        return [s for s in self.log if s.kind == "get" and fragment in s.url]


def refused(status: int, code: str, headers: dict[str, str] | None = None) -> HttpResponse:
    """An unsigned refusal as a receiver sends it."""
    body = json.dumps({"type": f"urn:sb:problem:{code}", "status": status, "title": code}).encode()
    return HttpResponse(status, headers or {}, "application/problem+json", body)


@dataclass
class World:
    """An OIS and a data client of the test world, on a fake clock and a fake network."""

    root: Path
    clock: FakeClock
    net: FakeNet
    ois: OisNode
    client: ClientNode
    fleet_file: Path
    uniform_value: list

    def tick(self, who: str = "both"):  # noqa: ANN201
        now = self.clock.now()
        out = []
        if who in ("both", "ois"):
            out.append(self.ois.tick(now))
        if who in ("both", "client"):
            out.append(self.client.tick(now))
        return out


def _chain(root: Path, name: str, leaf: str, ca: str) -> Path:
    path = root / f"{name}-chain.pem"
    path.write_bytes((PKI / f"TEST-ONLY-{leaf}.cert.pem").read_bytes() + (PKI / f"TEST-ONLY-{ca}.cert.pem").read_bytes())
    return path


def base_config(root: Path, role: str, **over) -> dict:  # noqa: ANN003
    """The config of the OIS or the client of the test world, as the JSON value."""
    own = OIS if role == "ois" else CLIENT
    leaf, ca = ("ois-x", "trial-ca") if role == "ois" else ("client-v", "state-a-ca")
    config: dict = {
        "role": role,
        "own_id": own,
        "key_file": str(PKI / f"TEST-ONLY-{leaf}.key.pem"),
        "chain_file": str(_chain(root, role, leaf, ca)),
        "trust_anchors": [str(PKI / "TEST-ONLY-root-ca.cert.pem")],
        "states": [
            {"code": "xa", "authorities": ["urn:sb:test:authority-a"], "statement": STATEMENT_A,
             "cas": ["CN=TEST-ONLY State A Issuing CA,O=State A TEST,C=XA"], "anchors": [str(PKI / "TEST-ONLY-root-ca.cert.pem")]},
            {"code": "xb", "authorities": ["urn:sb:test:authority-b"], "statement": "https://state-b.example.test/statement.jws",
             "cas": ["CN=TEST-ONLY State B Issuing CA,O=State B TEST,C=XB"], "anchors": [str(PKI / "TEST-ONLY-root-ca.cert.pem")]},
        ],  # fmt: skip
        "boundary_maps": [
            {"version": "bm-1", "file": str(VECTORS / "fixtures/boundary-maps/bm-1.json")},
            {"version": "bm-0", "file": str(VECTORS / "fixtures/boundary-maps/bm-0.json")},
        ],
        "supported_versions": [{"core": "0.0"}],
        "data_dir": str(root / f"data-{role}"),
        "seed_lists": [str(LISTS / f"{name}.jws") for name in SEED_LISTS],
        "seed_crls": [str(PKI / f"TEST-ONLY-{name}.crl.pem") for name in ("root-ca", "state-a-ca", "state-b-ca", "trial-ca")],
        "rate": {"requests": 10000, "window_s": 60},
    }  # fmt: skip
    if role == "ois":
        config |= {
            "endpoints": [OIS_BASE],
            "contacts": {"operations": "mailto:operations@ois.example.test", "security": "mailto:security@ois.example.test"},
            "fleet_file": str(root / "fleet.json"),
        }
    else:
        authorizations = root / "authorizations"
        authorizations.mkdir(exist_ok=True)
        for name in ("C1", "D1", "D3"):
            shutil.copy(VECTORS / "fixtures" / "authorizations" / f"{name}.jws", authorizations / f"{name}.jws")
        config |= {
            "manifest": [{"core": "0.0", "status": "preferred"}],
            "authorizations_dir": str(authorizations),
            "query": QUERY,
            "interval_s": 10,
        }
    return config | over


def make_world(
    root: Path, *, uniform=None, persistent: bool = False, ois_over: dict | None = None, client_over: dict | None = None  # noqa: ANN001
) -> World:
    """The two nodes, at the world time, on a fake network. The fleet file starts as the vectors' base fleet."""
    clock = FakeClock()
    net = FakeNet(clock)
    fleet = root / "fleet.json"
    shutil.copy(VECTORS / "fixtures" / "fleets" / "base.json", fleet)
    choose = uniform or (lambda low, high: low)
    ois_config = cfg.parse(base_config(root, "ois", **(ois_over or {})), root)
    client_config = cfg.parse(base_config(root, "client", **(client_over or {})), root)
    stores = (Store(ois_config.data_dir), Store(client_config.data_dir)) if persistent else (MemoryStore(), MemoryStore())
    ois = OisNode(ois_config, net, stores[0], choose, id_source("ois"), clock.now())
    client = ClientNode(client_config, net, stores[1], choose, id_source("client"), clock.now())
    net.nodes[OIS_HOST], net.nodes[CLIENT_HOST] = ois, client
    return World(root, clock, net, ois, client, fleet, [])


def rebuild(world: World, role: str, uniform=None):  # noqa: ANN001, ANN201
    """A new node on the same data directory: a restart."""
    config = cfg.parse(base_config(world.root, role), world.root)
    choose = uniform or (lambda low, high: low)
    store = Store(config.data_dir)
    if role == "ois":
        node = OisNode(config, world.net, store, choose, id_source("ois2"), world.clock.now())
        world.net.nodes[OIS_HOST] = node
        world.ois = node
    else:
        node = ClientNode(config, world.net, store, choose, id_source("client2"), world.clock.now())
        world.net.nodes[CLIENT_HOST] = node
        world.client = node
    return node


def write_fleet(
    world: World,
    flights: tuple[str, ...] = ("F1", "F2", "F3", "F4"),
    operators: tuple[str, ...] | None = None,
    areas: tuple[str, ...] = ("CA1", "CA2"),
    extra: tuple[dict, ...] = (),
) -> None:
    """Write the OIS's fleet file from the vectors' base fleet: the flights, operators and areas named, and any
    more. The node reads it again when it changes."""
    import os

    base = json.loads((VECTORS / "fixtures" / "fleets" / "base.json").read_text(encoding="utf-8"))
    base["flights"] = [f for f in base["flights"] if f["name"] in flights] + list(extra)
    if operators is not None:
        base["operators"] = [o for o in base["operators"] if o["id"] in operators]
    base["cooperative_zones"] = [a for a in base["cooperative_zones"] if a["name"] in areas]
    world.fleet_file.write_text(json.dumps(base), encoding="utf-8")
    stamp = int(world.clock.now() * 1e9) + len(world.net.log) + 1
    os.utime(world.fleet_file, ns=(stamp, stamp))


def check_ins_to_client(world: World) -> list[Sent]:
    """What the OIS posted to Client V's check-in address."""
    return world.net.posts("client-v.example.test/statebridge/v0/check-ins")


def area_queries(world: World, host: str = OIS_HOST) -> list[Sent]:
    """What the client posted to an OIS's area-query address."""
    return world.net.posts(f"{host}/statebridge/v0/area-queries")
