"""What the authority tests share: a config that states the world of the fixtures, and a way to run the commands."""

from __future__ import annotations

import io
import json
import uuid
from pathlib import Path

from conftest import VECTORS

from sbref.authority.__main__ import run
from sbref.authority.config import ConfiguredSigner, load_signer, read_config

T0 = 1793628000
AUTHORITY = "urn:sb:test:authority-a"
PKI = VECTORS / "pki"
STATE_A_CA = "CN=TEST-ONLY State A Issuing CA,O=State A TEST,C=XA"
TRIAL_CA = "CN=TEST-ONLY Trial Issuing CA,O=State Bridge TEST,C=XX"
ANCHOR = PKI / "TEST-ONLY-root-ca.cert.pem"
CRLS = [PKI / f"TEST-ONLY-{name}.crl.pem" for name in ("root-ca", "state-a-ca", "state-b-ca", "trial-ca")]
CONTACTS = "mailto:{kind}@{name}.example.test"


def client(name: str, regions: list[str]) -> dict:
    return {
        "id": f"urn:sb:test:{name}",
        "serves": ["urn:sb:test:entity-e"],
        "regions": regions,
        "check_in": f"https://{name}.example.test/statebridge/v0/check-ins",
        "versions": [{"core": "0.0", "status": "preferred"}],
        "contacts": {
            "operations": CONTACTS.format(kind="operations", name=name),
            "security": CONTACTS.format(kind="security", name=name),
        },
    }


def world(tmp: Path) -> dict:
    """The config of State A's authority, as the fixtures of the vectors have it."""
    chain = tmp / "authority-a.chain.pem"
    chain.write_bytes((PKI / "TEST-ONLY-authority-a.cert.pem").read_bytes() + (PKI / "TEST-ONLY-state-a-ca.cert.pem").read_bytes())
    return {
        "authority_id": AUTHORITY,
        "state": "xa",
        "key_file": str(PKI / "TEST-ONLY-authority-a.key.pem"),
        "chain_file": str(chain),
        "ca": [STATE_A_CA],
        "purpose": "civil",
        "regions": [{"region": code, "basis": "ats"} for code in ("XAAA", "XAAB", "XAAC")],
        "boundary_maps": [
            {"version": "bm-1", "url": "https://maps.example.test/boundary-maps/bm-1.json", "file": str(VECTORS / "fixtures/boundary-maps/bm-1.json")},
            {"version": "bm-0", "url": "https://maps.example.test/boundary-maps/bm-0.json", "file": str(VECTORS / "fixtures/boundary-maps/bm-0.json")},
        ],
        "testers": [
            {"id": "urn:sb:test:tester-t", "ca": [TRIAL_CA], "revocation_list": "https://tester-t.example.test/revocations.jws"}
        ],
        "addresses": {
            "statement": "https://state-a.example.test/statement.jws",
            "client_list": "https://state-a.example.test/clients.jws",
            "revocation_list": "https://state-a.example.test/revocations.jws",
        },
        "ois_policy": {"compliance": "none", "blocked": []},
        "entities": [{"id": "urn:sb:test:entity-e", "revocation_list": "https://entity-e.example.test/revocations.jws"}],
        "clients": [client("client-v", ["XAAA", "XAAB", "XAAC"]), client("client-w", ["XAAA"])],
        "statement_next_update_s": 604800,
        "clients_next_update_s": 604800,
        "revocations_next_update_s": 86400,
        "revocations_exp_s": 604800,
        "out_dir": str(tmp / "out"),
        "ledger_file": str(tmp / "ledger.json"),
    }


def write_config(tmp: Path, **changes: object) -> Path:
    """The world's config on disk, with the fields named changed (a value of None removes the field)."""
    config = {**world(tmp), **changes}
    path = tmp / "authority.json"
    path.write_text(json.dumps({k: v for k, v in config.items() if v is not None}), encoding="utf-8")
    return path


def signer_of(config_path: Path) -> tuple:
    """The config as read, and what signs for it."""
    config = read_config(config_path)
    return config, load_signer(config, lambda: str(uuid.uuid4()))


class Ids:
    """A source of UUIDs that counts, so that a run is the same each time."""

    def __init__(self, start: int = 1) -> None:
        self.n = start

    def __call__(self) -> str:
        self.n += 1
        return str(uuid.UUID(int=(0x4000 << 112) | (0x8 << 62) | self.n))


SHARED_IDS = Ids()  # one source for every run of a test, as the real tool's uuid4 is one source for every run


def command(config_path: Path, *argv: str, now: int = T0, ids: Ids | None = None) -> tuple[int, str, str]:
    """Run one command in this process: the exit status, what it printed, what it wrote to the error stream."""
    out, err = io.StringIO(), io.StringIO()
    code = run(
        [argv[0], "--config", str(config_path), *argv[1:]],
        clock=lambda: now, new_id=ids or SHARED_IDS, out=out, err=err,
    )  # fmt: skip
    return code, out.getvalue(), err.getvalue()


def verify_args() -> list[str]:
    return ["--anchor", str(ANCHOR), *[arg for crl in CRLS for arg in ("--crl", str(crl))]]


def receiver_holdings(now: int):
    """The holdings of a receiver configured for State A alone: its anchors, CAs, CRLs and boundary-map files, and no
    list yet (taken from the base vector of the area queries, as the other tests take them)."""
    from dataclasses import replace

    from conftest import base_vector
    from sbref.conformance.context import load_holdings

    holdings = load_holdings(base_vector(), VECTORS)
    units = tuple(replace(unit, statements=()) for unit in holdings.states if unit.code == "xa")
    return replace(holdings, now=now, states=units, lists=())


def offer_all(trust, out_dir: Path) -> list:
    """Offer a receiver's Trust the three files, at the addresses of the config, as it would fetch them."""
    given = {
        "authority-statement": ("statement.jws", "https://state-a.example.test/statement.jws"),
        "data-clients": ("clients.jws", "https://state-a.example.test/clients.jws"),
        "revocations": ("revocations.jws", "https://state-a.example.test/revocations.jws"),
    }
    return [
        trust.offer(address, AUTHORITY, kind, (out_dir / name).read_text(encoding="utf-8"))
        for kind, (name, address) in given.items()
    ]


def read_jws(path: Path) -> str:
    """A signed file as served: its text without the line end."""
    return path.read_text(encoding="utf-8").strip()
