"""What `init` writes and `refresh` renews: a whole trial in one folder, on TEST-ONLY keys.

The PKI is the lab's own (`pki.py`); the lists and the credential are made by calling `sbref.authority`, as its
operator would; the nodes' configs are those of `sbref.run`, with nothing added to make the lab pass.
"""

from __future__ import annotations

import io
import json
import os
import re
import tempfile
import uuid
from collections.abc import Sequence
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from .. import geo, jose, maps, params, payloads
from ..authority.__main__ import run as authority
from ..authority.ledger import Ledger
from . import pki

REPOSITORY = Path(__file__).resolve().parents[3]
VECTORS = REPOSITORY / "spec" / "test-vectors"
STATE, AUTHORITY, OIS, CLIENT = "xa", "urn:sb:test:lab-authority", "urn:sb:test:lab-ois", "urn:sb:test:lab-client"
OPERATOR = "urn:sb:test:lab-operator"
HOSTS = {  # the names every address in the trial uses; each resolves, by `test_routes`, to a port on 127.0.0.1
    "state": "lab-state.example.test", "pki": "lab-pki.example.test", "ois": "lab-ois.example.test",
    "client": "lab-client.example.test",
}  # fmt: skip
MAP_VERSION = "lab-1"
DEFAULT_REGIONS = ["XAAA", "XAAB"]
PORTS = {"web": 8480, "ois": 8481, "client": 8482}
DAY_S = 86400
CREDENTIAL_DAYS = 7  # P-13
RENEW_BEFORE_S = 48 * 3600  # P-14
RETENTION = f"https://{HOSTS['state']}/rules/retention"


class LabError(ValueError):
    """A refusal, in plain words."""


def addresses(map_version: str = MAP_VERSION) -> dict[str, str]:
    return {
        "statement": f"https://{HOSTS['state']}/statement.jws",
        "client_list": f"https://{HOSTS['state']}/clients.jws",
        "revocation_list": f"https://{HOSTS['state']}/revocations.jws",
        "map": f"https://{HOSTS['state']}/maps/{map_version}.json",
        "root_crl": f"http://{HOSTS['pki']}/root.crl",
        "ca_crl": f"http://{HOSTS['pki']}/ca.crl",
        "check_in": f"https://{HOSTS['client']}/statebridge/v0/check-ins",
        "ois": f"https://{HOSTS['ois']}",
    }


def served_files(directory: Path) -> dict[str, Path]:
    """What `serve` gives, by path: what the authority and the CA publish, at the addresses the configs name."""
    out = directory / "authority" / "out"
    version = _facts(directory)["map_version"]
    return {
        "/statement.jws": out / "statement.jws", "/clients.jws": out / "clients.jws",
        "/revocations.jws": out / "revocations.jws", f"/maps/{version}.json": directory / "maps" / f"{version}.json",
        "/root.crl": directory / "pki" / "root.crl.pem", "/ca.crl": directory / "pki" / "ca.crl.pem",
    }  # fmt: skip


def _facts(directory: Path) -> dict:
    """What the lab's `lab.json` says of the state, the map, the regions and the places, with the default lab's values
    for a key that is absent (a folder made before a map of one's own could be given still works)."""
    held = json.loads((directory / "lab.json").read_text(encoding="utf-8")) if (directory / "lab.json").is_file() else {}
    return {
        "state": held.get("state", STATE), "map_version": held.get("map_version", MAP_VERSION),
        "regions": held.get("regions") or DEFAULT_REGIONS, "flights_in": held.get("flights_in"), "places": held.get("places"),
    }  # fmt: skip


def _inside(path: Path, folder: Path) -> bool:
    try:
        path.relative_to(folder)
    except ValueError:
        return False
    return True


def _check_folder(directory: Path) -> Path:
    target = directory.resolve()
    if _inside(target, REPOSITORY.resolve()) and not _inside(target, Path(tempfile.gettempdir()).resolve()):
        raise LabError(f"{directory} is inside the repository: the lab never writes there (use a folder outside it)")
    if target.exists() and (not target.is_dir() or any(target.iterdir())):
        raise LabError(f"{directory} exists and is not empty")
    return target


def _write(path: Path, data: bytes | str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = data.encode("utf-8") if isinstance(data, str) else data
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(raw)
    os.chmod(path, mode)


def _json(path: Path, value: object) -> None:
    _write(path, json.dumps(value, indent=2) + "\n")


def _template(name: str) -> dict:
    return json.loads((VECTORS / "fixtures" / name).read_text(encoding="utf-8"))


def _boundary_map() -> bytes:
    """Two test regions of the vectors' boundary map, assigned to the mock state, as the lab's own version.

    READING R3-1: the shapes of the lab's map and of its fleet are taken from the vectors' TEST-ONLY fixtures, since only
    `payloads` names a payload field (decision 0068), and the lab is not to be a second place that does."""
    held = _template("boundary-maps/bm-1.json")
    held["regions"] = held["regions"][:2]
    held["version"] = MAP_VERSION
    return (json.dumps(held, indent=2) + "\n").encode("utf-8")


def _authority_config(ca_name: str, map_hash: str, state: str, map_version: str, regions: Sequence[str]) -> dict:
    where = addresses(map_version)
    return {
        "authority_id": AUTHORITY,
        "state": state,
        "key_file": "../keys/TEST-ONLY-lab-authority.key.pem",
        "chain_file": "../pki/authority.chain.pem",
        "ca": [ca_name],
        "purpose": "civil",
        "regions": [{"region": code, "basis": "ats"} for code in regions],
        "boundary_maps": [{"version": map_version, "url": where["map"], "file": f"../maps/{map_version}.json", "sha256": map_hash}],
        "addresses": {k: where[k] for k in ("statement", "client_list", "revocation_list")},
        "ois_policy": {"compliance": "none", "blocked": []},
        "clients": [{
            "id": CLIENT, "serves": [CLIENT], "regions": list(regions), "check_in": where["check_in"],
            "versions": [{"core": "0.0", "status": "preferred"}],
            "contacts": {"operations": "mailto:operations@lab-client.example.test", "security": "mailto:security@lab-client.example.test"},
        }],
        "statement_next_update_s": 7 * DAY_S, "clients_next_update_s": 7 * DAY_S,
        "revocations_next_update_s": DAY_S, "revocations_exp_s": 7 * DAY_S,
        "out_dir": "out", "ledger_file": "ledger.json",
    }  # fmt: skip


def _node_config(role: str, ca_name: str, ports: dict[str, int], map_hash: str, state: str, map_version: str, regions: Sequence[str]) -> dict:
    own, leaf = (OIS, "lab-ois") if role == "ois" else (CLIENT, "lab-client")
    short = "ois" if role == "ois" else "client"
    routes = {HOSTS["state"]: f"127.0.0.1:{ports['web']}", HOSTS["pki"]: f"127.0.0.1:{ports['web']}",
              HOSTS["ois"]: f"127.0.0.1:{ports['ois']}", HOSTS["client"]: f"127.0.0.1:{ports['client']}"}  # fmt: skip
    config: dict = {
        "role": role, "own_id": own,
        "key_file": f"../keys/TEST-ONLY-{leaf}.key.pem", "chain_file": f"../pki/{short}.chain.pem",
        "trust_anchors": ["../pki/root.cert.pem"],
        "states": [{"code": state, "authorities": [AUTHORITY], "statement": addresses()["statement"], "cas": [ca_name],
                    "anchors": ["../pki/root.cert.pem"]}],  # fmt: skip
        "boundary_maps": [{"version": map_version, "sha256": map_hash, "file": f"../maps/{map_version}.json"}],
        "supported_versions": [{"core": "0.0"}],
        "data_dir": "data",
        "listen": {"host": "127.0.0.1", "port": ports[short]},
        "test_addresses": True, "test_routes": routes,
        "seed_lists": [f"../authority/out/{name}.jws" for name in ("statement", "clients", "revocations")],
        "seed_crls": ["../pki/root.crl.pem", "../pki/ca.crl.pem"],
    }  # fmt: skip
    if role == "ois":
        config |= {
            "endpoints": [addresses()["ois"]],
            "contacts": {"operations": "mailto:operations@lab-ois.example.test", "security": "mailto:security@lab-ois.example.test"},
            "fleet_file": "fleet.json",
        }
    else:
        config |= {
            "manifest": [{"core": "0.0", "status": "preferred"}], "authorizations_dir": "authorizations",
            "query": {"areas": [{"region": code} for code in regions], "boundary_map": map_version,
                      "content": {"positions": True, "cooperative_zones": True}},  # fmt: skip
            "interval_s": 10,
        }
    return config


def _authority_run(directory: Path, now: int, *argv: str) -> str:
    out, err = io.StringIO(), io.StringIO()
    code = authority(
        [argv[0], "--config", str(directory / "authority" / "authority.json"), "--now", str(now), *argv[1:]],
        clock=lambda: now, new_id=lambda: str(uuid.uuid4()), out=out, err=err,
    )  # fmt: skip
    if code != 0:
        raise LabError(f"sbref.authority {argv[0]} refused: {err.getvalue().strip()}")
    return out.getvalue()


def _issue(directory: Path, now: int, regions: Sequence[str], series: str | None = None) -> None:
    argv = ["credential", "--sub", CLIENT, "--regions", *regions, "--scopes", "positions", "identification",
            "--days", str(CREDENTIAL_DAYS), "--retention", RETENTION, "--use", "a local trial"]  # fmt: skip
    if series is not None:
        argv += ["--series", series]
    _authority_run(directory, now, *argv)
    issued = Ledger.load(directory / "authority" / "ledger.json").issued()[-1]
    _write(directory / "client" / "authorizations" / f"{issued.jti}.jws", issued.jws + "\n")


def _fleet(directory: Path, now: int, places: Sequence[Sequence[float]] | None = None) -> None:
    held = [(float(lat), float(lng)) for lat, lng in places] if places else None
    _json(directory / "ois" / "fleet.json", payloads.fleet_at(_template("fleets/base.json"), OPERATOR, now, held))


def _own_map(map_file: Path, state: str | None, regions: Sequence[str] | None, flights_in: str | None) -> tuple[bytes, maps.BoundaryMap, str, list[str], str]:
    """Read the boundary-map file of one's own and settle the state, the regions and the region of the lab's flights."""
    if state is None or not re.fullmatch("[a-z]{2}", state):
        raise LabError("--state is required with --map: two small letters, a state the map file assigns regions to")
    try:
        raw = map_file.read_bytes()
    except OSError as exc:
        raise LabError(f"cannot read {map_file}: {exc}") from exc
    try:
        held = maps.read_map(raw)
    except ValueError as exc:
        raise LabError(f"{map_file} is not a boundary-map file: {exc}") from exc
    # READING R6-3: the text names no default for the regions of a trial on a map of one's own: every region the file
    # assigns to the state, sorted; more than a request may name (P-24) is refused, so that the lab never writes a
    # statement or a query that its own rules refuse.
    owned = sorted(code for code, owner in held.assignment.items() if owner == state)
    if not owned:
        raise LabError(f"the map file assigns no region to the state {state}")
    if regions is None:
        if len(owned) > params.MAX_REGIONS:
            raise LabError(
                f"the map file assigns {len(owned)} regions to {state}, and a request may name {params.MAX_REGIONS} (P-24): "
                "name the regions of the trial with --regions"
            )
        chosen = owned
    else:
        chosen = list(dict.fromkeys(regions))
        for code in chosen:
            if code not in held.assignment:
                raise LabError(f"region {code} is not in the map file")
            if held.assignment[code] != state:
                raise LabError(f"region {code} is assigned to {held.assignment[code]} in the map file, not to {state}")
        if not chosen or len(chosen) > params.MAX_REGIONS:
            raise LabError(f"name between 1 and {params.MAX_REGIONS} regions with --regions")
    placed = chosen[0] if flights_in is None else flights_in
    if placed not in chosen:
        raise LabError(f"--flights-in {placed} is not one of the regions of the trial: {', '.join(chosen)}")
    return raw, held, state, chosen, placed


def init(
    directory: Path, now: int, ports: dict[str, int] | None = None, *, map_file: Path | None = None, state: str | None = None,
    regions: Sequence[str] | None = None, flights_in: str | None = None,
) -> Path:  # fmt: skip
    """Write a whole trial into the new folder `directory`; refuses one that is inside the repository (unless it is
    under the temporary directory) or that exists and is not empty.

    With `map_file` the trial runs on that boundary-map file, copied byte for byte, and on the state `state` (which the
    file must assign regions to); `regions` are those the trial claims (default: every region the file assigns to the
    state) and `flights_in` is the region its two flights are placed in (default: the first of the regions). Without
    `map_file` it runs on the two test regions of the vectors' map and the mock state."""
    if map_file is None and (state is not None or regions is not None or flights_in is not None):
        raise LabError("--state, --regions and --flights-in need --map")
    target = _check_folder(directory)
    ports = {**PORTS, **(ports or {})}
    places: list[tuple[float, float]] | None = None
    if map_file is None:
        raw_map, lab_state, lab_regions, map_version, placed = _boundary_map(), STATE, list(DEFAULT_REGIONS), MAP_VERSION, None
    else:
        raw_map, held, lab_state, lab_regions, placed = _own_map(map_file, state, regions, flights_in)
        map_version = held.version
        # READING R6-1: nothing in the text says where a lab's own traffic goes on a map of one's own: the lab puts its two
        # flights at two interior points of the first shape of the region `flights_in` (`geo.interior_points`).
        try:
            places = [(lat, lng) for lat, lng in geo.interior_points(held.shapes[placed][0], 2)]
        except ValueError as exc:
            raise LabError(f"no place for the lab's flights in region {placed}: {exc}") from exc
    where = addresses(map_version)
    ids = {AUTHORITY: "lab-authority.example.test", OIS: HOSTS["ois"], CLIENT: HOSTS["client"]}
    made = pki.make_pki(now, ids, where["ca_crl"], where["root_crl"])
    ca_name = made.ca.certificate.subject.rfc4514_string()
    target.mkdir(parents=True, exist_ok=True)
    for name, identity in (("root", made.root), ("ca", made.ca)):
        _write(target / "keys" / f"TEST-ONLY-lab-{name}.key.pem", pki.pem_key(identity), 0o600)
        _write(target / "pki" / f"{name}.cert.pem", pki.pem_certificate(identity))
    for participant, short, long in ((AUTHORITY, "authority", "lab-authority"), (OIS, "ois", "lab-ois"), (CLIENT, "client", "lab-client")):
        leaf = made.leaves[participant]
        _write(target / "keys" / f"TEST-ONLY-{long}.key.pem", pki.pem_key(leaf), 0o600)
        _write(target / "pki" / f"{short}.cert.pem", pki.pem_certificate(leaf))
        _write(target / "pki" / f"{short}.chain.pem", pki.pem_certificate(leaf) + pki.pem_certificate(made.ca))
    _write(target / "pki" / "root.crl.pem", pki.pem_crl(pki.make_crl(made.root, 1, now)))  # lists the CA as not revoked
    _write(target / "pki" / "ca.crl.pem", pki.pem_crl(pki.make_crl(made.ca, 1, now)))
    _write(target / "maps" / f"{map_version}.json", raw_map)
    map_hash = jose.sha256_b64url(raw_map)
    _json(target / "authority" / "authority.json", _authority_config(ca_name, map_hash, lab_state, map_version, lab_regions))
    _json(target / "ois" / "ois.json", _node_config("ois", ca_name, ports, map_hash, lab_state, map_version, lab_regions))
    _json(target / "client" / "client.json", _node_config("client", ca_name, ports, map_hash, lab_state, map_version, lab_regions))
    _authority_run(target, now, "publish")
    _issue(target, now, lab_regions)
    _fleet(target, now, places)
    root_hash = jose.sha256_b64url(made.root.certificate.public_bytes(serialization.Encoding.DER))
    _json(target / "lab.json", {
        "made_at": now, "state": lab_state, "authority": AUTHORITY, "ois": OIS, "client": CLIENT, "fleet_operator": OPERATOR,
        "ca_names": [ca_name], "root_sha256": root_hash, "map_version": map_version, "map_sha256": map_hash,
        "ports": ports, "hosts": HOSTS, "addresses": where,
        "regions": lab_regions, "flights_in": placed, "places": places,
    })  # fmt: skip
    _write(target / "README.md", readme(root_hash, map_hash, ca_name, ports, state=lab_state, map_version=map_version, regions=lab_regions, own_map=map_file is not None))
    return target


def unsound_regions(directory: Path) -> tuple[str, ...]:
    """The regions whose shape in the folder's map file is not a polygon (SB-5506): the lab goes on with them."""
    version = _facts(directory)["map_version"]
    return maps.read_map((directory / "maps" / f"{version}.json").read_bytes()).unsound


def refresh(directory: Path, now: int) -> list[str]:
    """What a trial's scheduled job does: new CRLs (next update 24 h ahead, each number one higher), the authority's
    `publish`, the credential reissued in its series when it is within 48 h of its expiry (P-14), and the fleet's
    measured times moved to `now`. Says what it did."""
    if not (directory / "lab.json").is_file():
        raise LabError(f"{directory} is not a lab folder (no lab.json)")
    facts = _facts(directory)
    done = []
    for name in ("root", "ca"):
        key = serialization.load_pem_private_key((directory / "keys" / f"TEST-ONLY-lab-{name}.key.pem").read_bytes(), None)
        certificate = pki.x509.load_pem_x509_certificate((directory / "pki" / f"{name}.cert.pem").read_bytes())
        path = directory / "pki" / f"{name}.crl.pem"
        number = pki.crl_number(path.read_bytes()) + 1
        _write(path, pki.pem_crl(pki.make_crl(pki.Identity(key, certificate), number, now)))  # type: ignore[arg-type]
        done.append(f"{name} CRL number {number}, next update in {pki.CRL_HOURS} h")
    _authority_run(directory, now, "publish")
    done.append("the authority published its three lists")
    newest: dict[str, object] = {}
    for item in Ledger.load(directory / "authority" / "ledger.json").issued():
        if item.sub == CLIENT and (item.series not in newest or item.exp > newest[item.series].exp):  # type: ignore[attr-defined]
            newest[item.series] = item
    for series, item in newest.items():
        if item.exp - now <= RENEW_BEFORE_S:  # type: ignore[attr-defined]
            _issue(directory, now, facts["regions"], series)
            done.append(f"the credential of series {series} was reissued")
    _fleet(directory, now, facts["places"])
    done.append("the fleet's measured times are now")
    return done


def _listed(codes: Sequence[str]) -> str:
    quoted = [f"`{code}`" for code in codes]
    return quoted[0] if len(quoted) == 1 else ", ".join(quoted[:-1]) + f" and {quoted[-1]}"


def readme(
    root_hash: str, map_hash: str, ca_name: str, ports: dict[str, int], *, state: str = STATE, map_version: str = MAP_VERSION,
    regions: Sequence[str] = DEFAULT_REGIONS, own_map: bool = False,
) -> str:  # fmt: skip
    """The README that `init` writes into the folder."""
    where = addresses(map_version)
    what = (f"The boundary-map file, copied byte for byte from the one given: its regions are those of the map, and the trial claims {_listed(regions)} of the state `{state}`"
            if own_map else f"The boundary-map file: two test regions of the mock state `{state}`")  # fmt: skip
    return f"""# A local trial of the State Bridge

*TEST-ONLY. Made by `python -m sbref.lab init`. Nothing here is real: every key and certificate was made on the spot,
for this folder, and says so in its name. Never use any of it for anything else.*

A state authority, an OIS and a data client run on this machine. Every address in the lists and the certificates is a
name under `example.test` that the nodes' configs (`test_addresses` and `test_routes`) send to a port on 127.0.0.1.

## What is where

| Path | What |
| --- | --- |
| `keys/` | Every private key, `TEST-ONLY-*.key.pem`, mode 0600. The only place a key is, and nothing prints one |
| `pki/` | The root and issuing CA certificates, each participant's certificate and chain, and the CRLs of the root and the CA |
| `maps/{map_version}.json` | {what} |
| `authority/` | The authority's config and ledger, and `out/` with what it publishes: `statement.jws`, `clients.jws`, `revocations.jws`, `credentials/` |
| `ois/ois.json`, `ois/fleet.json` | The OIS's config, and its fleet: two flights and one cooperative zone of `{OPERATOR}` |
| `client/client.json`, `client/authorizations/` | The data client's config, and the credential the authority issued to it |
| `lab.json` | The facts of this trial: the IDs, the ports, the hashes |

Participant IDs: `{AUTHORITY}`, `{OIS}`, `{CLIENT}`. Regions: {_listed(regions)}.

## The four commands

Run each in its own terminal, from the repository's `reference` folder with `PYTHONPATH=.` (or as the repository's
`Makefile` does), and give the folder you made. The ports are {ports['web']} (what the authority and the CA publish),
{ports['ois']} (the OIS) and {ports['client']} (the data client): `init` took them from `--web-port`, `--ois-port` and
`--client-port`.

```bash
python -m sbref.lab serve DIR
python -m sbref.run client --config DIR/client/client.json
python -m sbref.run ois --config DIR/ois/ois.json
python -m sbref.lab refresh DIR        # once a day: new CRLs, new lists, the credential reissued, the fleet's times
```

## What to expect

The OIS checks in with the data client at once (`receipt-accepted` on the OIS's output), and the data client polls the
OIS about every 10 s (`poll-answered` on its output). Within a few seconds `client/data/picture.json` holds the two
flights and the cooperative zone, each flight tagged with its OIS and operator. Stop the OIS and, after 3 failed
polls, the picture says "no data from OIS {OIS} since T" and keeps the flights, ageing.

The trial lives 90 days, the validity of its certificates (P-11); `refresh` keeps CRLs, lists, the credential and the
fleet current for as long as it runs, but makes no new certificate.

## Replacing one node by another party's

Stop our node and start the other party's, on the same port, with the same ID and the same key and certificate
chain from `keys/` and `pki/` (or make it its own certificate under the lab's issuing CA, which this folder holds the
key of). What that party must be given, the root certificate and its hash by a second channel (SB-0201):

- the root certificate, `pki/root.cert.pem`, whose SHA-256 (base64url, of the DER) is `{root_hash}`: check it against
  a copy sent another way before using it as an anchor;
- the state's code, `{state}`, and the authority's ID, `{AUTHORITY}`;
- the address of the statement, `{where['statement']}`, whose lists name the others;
- the name of the issuing CA, `{ca_name}`;
- the SHA-256 of the boundary-map file, `{map_hash}`, for version `{map_version}`.

It must also send every name above, `{HOSTS['state']}`, `{HOSTS['pki']}`, `{HOSTS['ois']}` and `{HOSTS['client']}`, to
127.0.0.1 and the ports above, over plain HTTP (the relaxation of SB-0547 for local testing), and take the CRLs at
`{where['ca_crl']}` and `{where['root_crl']}`. The data client's check-in address is `{where['check_in']}`, and the
OIS's endpoint is `{where['ois']}`. To try another party's data client against our OIS, give it the credential in
`client/authorizations/` and the query in `client/client.json`.
"""
