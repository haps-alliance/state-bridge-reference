"""One JSON config file per participant, read into frozen dataclasses (SB-0201, SB-0205, SB-0536).

Every path in the file is read relative to the folder of the file. The signing key is read from `key_file` and from
nowhere else; nothing in this package prints or logs it.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .. import jose, payloads
from ..ois.state import Fleet, OperatorPicture
from ..state import HeldFile, Holdings, Profile, StateUnit
from . import caller

DEFAULT_PROFILE = {
    "message_signing_eku": "1.3.6.1.4.1.11243.20.1.1",  # id-messageSigning, section 2
    "levels": {  # the Doc 10169 device levels, lowest first (section 2)
        "LowDevice": "1.3.27.16.1.1.0.2",
        "MediumDevice": "1.3.27.16.1.1.0.5",
        "MediumDeviceHardware": "1.3.27.16.1.1.0.8",
    },
}


class ConfigError(ValueError):
    """A config file that cannot be used, said in plain words."""


@dataclass(frozen=True)
class Listen:
    """Where the server listens, and the certificate it serves when it speaks TLS."""

    host: str = "127.0.0.1"
    port: int = 8443
    tls_cert: Path | None = None
    tls_key: Path | None = None
    trusted_proxies: tuple[caller.Network, ...] = ()


@dataclass(frozen=True)
class StateConfig:
    """SB-0205: what a participant configures for one state."""

    code: str
    authorities: tuple[str, ...]
    statement: str  # the address of the authority's statement
    cas: tuple[str, ...]
    anchors: tuple[Path, ...]


@dataclass(frozen=True)
class MapConfig:
    """SB-0536: a version of the common boundary-map file, by its SHA-256 and, when held, its file."""

    version: str
    sha256: str | None
    file: Path | None
    address: str | None


@dataclass(frozen=True)
class Rate:
    """The per-address rate limit, outside the protocol (SB-0552, SB-0626): requests in a window."""

    requests: int = 120
    window_s: int = 60


@dataclass(frozen=True)
class Config:
    """A participant's whole configuration."""

    role: str  # "ois" or "client"
    own_id: str
    key_file: Path
    chain_file: Path
    trust_anchors: tuple[Path, ...]
    states: tuple[StateConfig, ...]
    boundary_maps: tuple[MapConfig, ...]
    supported_versions: tuple[Mapping[str, object], ...]
    data_dir: Path
    listen: Listen
    profile: Profile
    test_addresses: bool = False
    test_routes: Mapping[str, str] = field(default_factory=dict)  # a host name -> "host:port": local tests only
    ca_file: Path | None = None  # the CA certificates TLS to a peer is verified against
    rate: Rate = field(default_factory=Rate)
    seed_lists: tuple[Path, ...] = ()  # lists loaded by hand (SB-0514)
    seed_crls: tuple[Path, ...] = ()
    crl_addresses: tuple[str, ...] = ()  # CRL addresses beyond those the certificates carry (SB-0260)
    endpoints: tuple[str, ...] = ()  # OIS: its own base addresses, in failover order (SB-0546)
    contacts: Mapping[str, object] = field(default_factory=dict)  # OIS: operations and security (SB-0542)
    compliance: tuple[Path, ...] = ()  # OIS: compliance certificates
    fleet_file: Path | None = None  # OIS: the fleet, in the shape of the vectors' fleet files
    manifest: tuple[Mapping[str, object], ...] = ()  # client: its version manifest, newest first (SB-1320)
    authorizations_dir: Path | None = None  # client: compact JWS files, one authorization each
    query: Mapping[str, object] = field(default_factory=dict)  # client: what it asks (areas, content, ...)
    interval_s: float = 10.0  # client: the normal interval N between polls of one OIS


def _need(raw: Mapping[str, object], key: str) -> object:
    if key not in raw:
        raise ConfigError(f"the config has no `{key}`")
    return raw[key]


def _paths(base: Path, values: Iterable[str]) -> tuple[Path, ...]:
    return tuple(base / value for value in values)


def _state(base: Path, raw: Mapping[str, object]) -> StateConfig:
    return StateConfig(
        code=str(_need(raw, "code")),
        authorities=tuple(_need(raw, "authorities")),  # type: ignore[arg-type]
        statement=str(_need(raw, "statement")),
        cas=tuple(raw.get("cas", ())),  # type: ignore[arg-type]
        anchors=_paths(base, raw.get("anchors", ())),  # type: ignore[arg-type]
    )


def _map(base: Path, raw: Mapping[str, object]) -> MapConfig:
    file = base / str(raw["file"]) if "file" in raw else None
    if file is None and "sha256" not in raw:
        raise ConfigError(f"boundary map {raw.get('version')} has neither a file nor a SHA-256 (SB-0536)")
    return MapConfig(str(_need(raw, "version")), raw.get("sha256"), file, raw.get("address"))  # type: ignore[arg-type]


def parse(raw: Mapping[str, object], base: Path) -> Config:
    """A config from its JSON value; `base` is the folder its relative paths are read from."""
    role = str(_need(raw, "role"))
    if role not in ("ois", "client"):
        raise ConfigError("`role` is `ois` or `client`")
    listen = raw.get("listen", {})
    profile = raw.get("profile", DEFAULT_PROFILE)
    fleet = raw.get("fleet_file")
    authorizations = raw.get("authorizations_dir")
    rate = raw.get("rate", {})
    try:
        proxies = caller.networks(listen.get("trusted_proxies", ()))  # type: ignore[union-attr]
    except ValueError as exc:
        raise ConfigError(f"`listen.trusted_proxies`: {exc}") from exc
    config = Config(
        role=role,
        own_id=str(_need(raw, "own_id")),
        key_file=base / str(_need(raw, "key_file")),
        chain_file=base / str(_need(raw, "chain_file")),
        trust_anchors=_paths(base, raw.get("trust_anchors", ())),  # type: ignore[arg-type]
        states=tuple(_state(base, item) for item in _need(raw, "states")),  # type: ignore[attr-defined]
        boundary_maps=tuple(_map(base, item) for item in raw.get("boundary_maps", ())),  # type: ignore[attr-defined]
        supported_versions=tuple(_need(raw, "supported_versions")),  # type: ignore[arg-type]
        data_dir=base / str(_need(raw, "data_dir")),
        listen=Listen(
            host=listen.get("host", "127.0.0.1"),  # type: ignore[union-attr]
            port=int(listen.get("port", 8443)),  # type: ignore[union-attr]
            tls_cert=base / listen["tls_cert"] if "tls_cert" in listen else None,  # type: ignore[operator]
            tls_key=base / listen["tls_key"] if "tls_key" in listen else None,  # type: ignore[operator]
            trusted_proxies=proxies,
        ),
        profile=Profile(profile["message_signing_eku"], tuple(profile["levels"].items())),  # type: ignore[index]
        test_addresses=bool(raw.get("test_addresses", False)),
        test_routes=dict(raw.get("test_routes", {})),  # type: ignore[arg-type]
        ca_file=base / raw["ca_file"] if "ca_file" in raw else None,  # type: ignore[operator]
        rate=Rate(int(rate.get("requests", 120)), int(rate.get("window_s", 60))),  # type: ignore[union-attr]
        seed_lists=_paths(base, raw.get("seed_lists", ())),  # type: ignore[arg-type]
        seed_crls=_paths(base, raw.get("seed_crls", ())),  # type: ignore[arg-type]
        crl_addresses=tuple(raw.get("crl_addresses", ())),  # type: ignore[arg-type]
        endpoints=tuple(raw.get("endpoints", ())),  # type: ignore[arg-type]
        contacts=dict(raw.get("contacts", {})),  # type: ignore[arg-type]
        compliance=_paths(base, raw.get("compliance", ())),  # type: ignore[arg-type]
        fleet_file=base / fleet if fleet else None,  # type: ignore[operator]
        manifest=tuple(raw.get("manifest", ())),  # type: ignore[arg-type]
        authorizations_dir=base / authorizations if authorizations else None,  # type: ignore[operator]
        query=dict(raw.get("query", {})),  # type: ignore[arg-type]
        interval_s=float(raw.get("interval_s", 10.0)),  # type: ignore[arg-type]
    )
    if role == "ois" and not config.endpoints:
        raise ConfigError("an OIS config has `endpoints` (SB-0546)")
    if role == "client" and not config.manifest:
        raise ConfigError("a data client config has a `manifest` (SB-1320)")
    return config


def load(path: str | Path) -> Config:
    """Read a config file."""
    file = Path(path)
    try:
        value = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read the config {file}: {exc}") from exc
    return parse(value, file.parent)


# The material of a config


def _certificates(pem: bytes) -> list[x509.Certificate]:
    return x509.load_pem_x509_certificates(pem)


def certificate_der(path: Path) -> bytes:
    """A PEM certificate file as DER."""
    return _certificates(path.read_bytes())[0].public_bytes(serialization.Encoding.DER)


def own_key(config: Config) -> tuple[ec.EllipticCurvePrivateKey, tuple[bytes, ...]]:
    """The signing key and the chain, own certificate first, a self-signed root left out (section 1)."""
    key = serialization.load_pem_private_key(config.key_file.read_bytes(), password=None)
    chain = [c for c in _certificates(config.chain_file.read_bytes())]
    chain = [c for i, c in enumerate(chain) if i == 0 or c.subject != c.issuer]
    return key, tuple(c.public_bytes(serialization.Encoding.DER) for c in chain)  # type: ignore[return-value]


def read_crl(raw: bytes) -> bytes:
    """A CRL as DER, from DER or PEM."""
    if b"-----BEGIN" in raw[:4096]:
        return x509.load_pem_x509_crl(raw).public_bytes(serialization.Encoding.DER)
    return raw


def holdings_of(
    config: Config, now: int, crls: Iterable[bytes] = (), map_files: Mapping[str, bytes] | None = None
) -> tuple[Holdings, dict[str, str]]:
    """What the config gives the core as holdings, and the SHA-256 it configures for each boundary-map version.

    The lists it loads by hand are `lists`; the copies fetched are given to `Trust` apart, with their fetch times.
    A boundary-map file given with its hash that does not match it is refused (SB-0201, SB-0536).
    """
    files: dict[str, bytes] = dict(map_files or {})
    hashes: dict[str, str] = {}
    for item in config.boundary_maps:
        if item.sha256 is not None:
            hashes[item.version] = item.sha256
        if item.file is not None:
            raw = item.file.read_bytes()
            if item.sha256 is not None and jose.sha256_b64url(raw) != item.sha256:
                raise ConfigError(f"boundary map {item.version}: the file does not match its SHA-256 (SB-0536)")
            files[item.version] = raw
    # A fetched file counts only at its configured hash; one that does not match is left out.
    files = {v: raw for v, raw in files.items() if v not in hashes or jose.sha256_b64url(raw) == hashes[v]}
    anchors = tuple(certificate_der(path) for path in config.trust_anchors)
    units = tuple(
        StateUnit(
            code=item.code,
            authorities=item.authorities,
            statements=(),
            anchors=tuple(certificate_der(path) for path in item.anchors),
            cas=item.cas,
        )
        for item in config.states
    )
    seeds = tuple(HeldFile(path.read_text(encoding="utf-8").rstrip()) for path in config.seed_lists)
    held = tuple(read_crl(path.read_bytes()) for path in config.seed_crls) + tuple(crls)
    holdings = Holdings(
        now=now,
        profile=config.profile,
        trust_anchors=anchors,
        states=units,
        lists=seeds,
        crls=held,
        boundary_maps=files,
        supported_versions=config.supported_versions,
        extra={},
    )
    return holdings, hashes


def read_fleet(path: Path) -> Fleet:
    """The OIS's fleet, from a file in the shape of the vectors' fleet files, read through `payloads` only."""
    held = json.loads(path.read_text(encoding="utf-8"))
    flights = held["flights"]
    return Fleet(
        operators=tuple(OperatorPicture(o["id"], o["complete"], o.get("since")) for o in held["operators"]),
        positions=tuple(payloads.position(flight["position"]) for flight in flights if "position" in flight),
        areas=tuple(payloads.cooperative_zone(entry["zone"]) for entry in held["cooperative_zones"]),
        identifications={
            flight["flight_id"]: payloads.identification(flight["identification"])
            for flight in flights
            if "identification" in flight
        },
    )


def read_authorizations(directory: Path) -> tuple[str, ...]:
    """The compact JWS files of a folder, one authorization each, in the order of their names."""
    return tuple(file.read_text(encoding="utf-8").strip() for file in sorted(directory.glob("*.jws")))
