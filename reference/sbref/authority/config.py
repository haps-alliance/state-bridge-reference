"""The authority's one JSON config, read into frozen dataclasses and refused with a plain message when it is wrong.

The config names files by path, relative to the folder the config is in. It names the key file; it never holds a key.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .. import jose, pki


class ConfigError(ValueError):
    """The config cannot be used; the message says which field and why."""


@dataclass(frozen=True)
class Region:
    region: str
    basis: str
    cap: tuple[str, ...] | None


@dataclass(frozen=True)
class MapPin:
    """One boundary-map file the statement pins: the bytes are read when the config names a file."""

    version: str
    url: str
    sha256: str
    raw: bytes | None


@dataclass(frozen=True)
class Tester:
    id: str
    ca: tuple[str, ...]
    revocation_list: str


@dataclass(frozen=True)
class PolicyLevel:
    ca: str
    policy: str
    level: str


@dataclass(frozen=True)
class Addresses:
    statement: str
    client_list: str
    revocation_list: str


@dataclass(frozen=True)
class OisPolicy:
    compliance: str
    blocked: tuple[str, ...]


@dataclass(frozen=True)
class Entity:
    id: str
    revocation_list: str
    ca: tuple[str, ...] | None
    client_list: str | None


@dataclass(frozen=True)
class Client:
    id: str
    serves: tuple[str, ...]
    regions: tuple[str, ...]
    check_in: str
    versions: tuple[Mapping[str, object], ...]
    contacts: Mapping[str, object]
    ca: tuple[str, ...] | None


@dataclass(frozen=True)
class AuthorityConfig:
    authority_id: str
    state: str
    key_file: Path
    chain_file: Path
    ca: tuple[str, ...]
    purpose: str | None
    regions: tuple[Region, ...]
    boundary_maps: tuple[MapPin, ...]
    testers: tuple[Tester, ...]
    policy_levels: tuple[PolicyLevel, ...]
    min_level: str | None
    addresses: Addresses
    ois_policy: OisPolicy | None
    entities: tuple[Entity, ...]
    clients: tuple[Client, ...]
    statement_next_update_s: int
    clients_next_update_s: int
    revocations_next_update_s: int
    revocations_exp_s: int
    statement_exp_s: int | None
    clients_exp_s: int | None
    first_seq: int
    out_dir: Path
    ledger_file: Path


@dataclass(frozen=True)
class ConfiguredSigner:
    """What signs: satisfies `sbref.state.Signer`."""

    own_id: str
    key: ec.EllipticCurvePrivateKey
    x5c: tuple[bytes, ...]
    new_id: Callable[[], str]


_REQUIRED = (
    "authority_id", "state", "key_file", "chain_file", "ca", "regions", "boundary_maps", "addresses", "clients",
    "statement_next_update_s", "clients_next_update_s", "revocations_next_update_s", "revocations_exp_s", "out_dir",
    "ledger_file",
)  # fmt: skip
_OPTIONAL = (
    "purpose", "testers", "policy_levels", "min_level", "ois_policy", "entities", "statement_exp_s", "clients_exp_s",
    "first_seq",
)  # fmt: skip
_CLIENT_REQUIRED = ("id", "serves", "regions", "check_in", "versions", "contacts")
_STATE_CODE = re.compile(r"[a-z]{2}")


def _fail(where: str, why: str) -> ConfigError:
    return ConfigError(f"config: {where} {why}")


def _object(value: object, where: str, required: tuple[str, ...], optional: tuple[str, ...] = ()) -> dict:
    if not isinstance(value, dict):
        raise _fail(where, "must be a JSON object")
    for name in required:
        if name not in value:
            raise _fail(f"{where}.{name}" if where != "the config" else name, "is missing")
    for name in value:
        if name not in required and name not in optional:
            raise _fail(f"{where}.{name}" if where != "the config" else name, "is not a field of the config")
    return value


def _text(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise _fail(where, "must be a non-empty string")
    return value


def _number(value: object, where: str, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise _fail(where, f"must be a whole number of at least {minimum}")
    return value


def _texts(value: object, where: str, minimum: int = 0) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) < minimum:
        raise _fail(where, f"must be a list of at least {minimum} strings")
    return tuple(_text(item, f"{where}[{index}]") for index, item in enumerate(value))


def _ca_names(value: object, where: str) -> tuple[str, ...]:
    """SB-0504: each CA by its subject name, written as an RFC 4514 string."""
    names = _texts(value, where, 1)
    for index, name in enumerate(names):
        try:
            x509.Name.from_rfc4514_string(name)
        except ValueError as exc:
            raise _fail(f"{where}[{index}]", "is not an RFC 4514 name") from exc
    return names


def _path(base: Path, value: object, where: str) -> Path:
    return base / _text(value, where)


def _regions(value: object, where: str) -> tuple[Region, ...]:
    if not isinstance(value, list):
        raise _fail(where, "must be a list")
    found = []
    for index, item in enumerate(value):
        item = _object(item, f"{where}[{index}]", ("region", "basis"), ("cap",))
        cap = _texts(item["cap"], f"{where}[{index}].cap", 1) if "cap" in item else None
        found.append(Region(_text(item["region"], f"{where}[{index}].region"), _text(item["basis"], f"{where}[{index}].basis"), cap))
    return tuple(found)


def _pins(base: Path, value: object) -> tuple[MapPin, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= 2:
        raise _fail("boundary_maps", "must list one or two maps, the current one first")
    pins = []
    for index, item in enumerate(value):
        where = f"boundary_maps[{index}]"
        item = _object(item, where, ("version", "url"), ("file", "sha256"))
        raw = None
        digest = item.get("sha256")
        if "file" in item:
            path = _path(base, item["file"], f"{where}.file")
            if not path.is_file():
                raise _fail(f"{where}.file", f"names a file that does not exist: {item['file']}")
            raw = path.read_bytes()
            if digest is not None and digest != jose.sha256_b64url(raw):
                raise _fail(where, "gives a sha256 that is not the file's")
            digest = jose.sha256_b64url(raw)
        if digest is None:
            raise _fail(where, "needs a file or a sha256")
        pins.append(MapPin(_text(item["version"], f"{where}.version"), _text(item["url"], f"{where}.url"), _text(digest, f"{where}.sha256"), raw))
    # READING R2-1: SB-0322 and SB-0503 ask the issuer to name only regions the map assigns to its state; with
    # a hash and no file nothing can be checked, so the current map must be given as a file.
    if pins[0].raw is None:
        raise _fail("boundary_maps[0]", "is the current map and needs a file: its regions are checked against it")
    return tuple(pins)


def _clients(value: object) -> tuple[Client, ...]:
    if not isinstance(value, list):
        raise _fail("clients", "must be a list")
    found = []
    for index, item in enumerate(value):
        where = f"clients[{index}]"
        item = _object(item, where, _CLIENT_REQUIRED, ("ca",))
        versions = item["versions"]
        if not isinstance(versions, list) or not versions:
            raise _fail(f"{where}.versions", "must be a non-empty list")
        if not isinstance(item["contacts"], dict):
            raise _fail(f"{where}.contacts", "must be an object")
        found.append(
            Client(
                _text(item["id"], f"{where}.id"), _texts(item["serves"], f"{where}.serves", 1),
                _texts(item["regions"], f"{where}.regions", 1), _text(item["check_in"], f"{where}.check_in"),
                tuple(versions), dict(item["contacts"]),
                _ca_names(item["ca"], f"{where}.ca") if "ca" in item else None,
            )
        )  # fmt: skip
    return tuple(found)


def read_config(path: Path) -> AuthorityConfig:
    """Read the config file; raises ConfigError with a plain message."""
    path = Path(path)
    try:
        value = jose.load_json(path.read_bytes())
    except OSError as exc:
        raise ConfigError(f"config: {path} cannot be read") from exc
    except ValueError as exc:
        raise ConfigError(f"config: {path} is not UTF-8 JSON, or holds a member name twice") from exc
    base = path.resolve().parent
    top = _object(value, "the config", _REQUIRED, _OPTIONAL)
    state = _text(top["state"], "state")
    if not _STATE_CODE.fullmatch(state):
        raise _fail("state", "must be the state's lowercase two-letter code")
    addresses = _object(top["addresses"], "addresses", ("statement", "client_list", "revocation_list"))
    policy = None
    if "ois_policy" in top:
        given = _object(top["ois_policy"], "ois_policy", ("compliance", "blocked"))
        policy = OisPolicy(_text(given["compliance"], "ois_policy.compliance"), _texts(given["blocked"], "ois_policy.blocked"))
    testers = []
    for index, item in enumerate(top.get("testers", [])):
        item = _object(item, f"testers[{index}]", ("id", "ca", "revocation_list"))
        testers.append(Tester(_text(item["id"], f"testers[{index}].id"), _ca_names(item["ca"], f"testers[{index}].ca"), _text(item["revocation_list"], f"testers[{index}].revocation_list")))
    levels = []
    for index, item in enumerate(top.get("policy_levels", [])):
        item = _object(item, f"policy_levels[{index}]", ("ca", "policy", "level"))
        levels.append(PolicyLevel(_ca_names([item["ca"]], f"policy_levels[{index}].ca")[0], _text(item["policy"], f"policy_levels[{index}].policy"), _text(item["level"], f"policy_levels[{index}].level")))
    entities = []
    for index, item in enumerate(top.get("entities", [])):
        where = f"entities[{index}]"
        item = _object(item, where, ("id", "revocation_list"), ("ca", "client_list"))
        entities.append(
            Entity(
                _text(item["id"], f"{where}.id"), _text(item["revocation_list"], f"{where}.revocation_list"),
                _ca_names(item["ca"], f"{where}.ca") if "ca" in item else None,
                _text(item["client_list"], f"{where}.client_list") if "client_list" in item else None,
            )
        )  # fmt: skip
    return AuthorityConfig(
        authority_id=_text(top["authority_id"], "authority_id"),
        state=state,
        key_file=_path(base, top["key_file"], "key_file"),
        chain_file=_path(base, top["chain_file"], "chain_file"),
        ca=_ca_names(top["ca"], "ca"),
        purpose=_text(top["purpose"], "purpose") if "purpose" in top else None,
        regions=_regions(top["regions"], "regions"),
        boundary_maps=_pins(base, top["boundary_maps"]),
        testers=tuple(testers),
        policy_levels=tuple(levels),
        min_level=_text(top["min_level"], "min_level") if "min_level" in top else None,
        addresses=Addresses(
            _text(addresses["statement"], "addresses.statement"), _text(addresses["client_list"], "addresses.client_list"),
            _text(addresses["revocation_list"], "addresses.revocation_list"),
        ),  # fmt: skip
        ois_policy=policy,
        entities=tuple(entities),
        clients=_clients(top["clients"]),
        statement_next_update_s=_number(top["statement_next_update_s"], "statement_next_update_s", 1),
        clients_next_update_s=_number(top["clients_next_update_s"], "clients_next_update_s", 1),
        revocations_next_update_s=_number(top["revocations_next_update_s"], "revocations_next_update_s", 1),
        revocations_exp_s=_number(top["revocations_exp_s"], "revocations_exp_s", 1),
        statement_exp_s=_number(top["statement_exp_s"], "statement_exp_s", 1) if "statement_exp_s" in top else None,
        clients_exp_s=_number(top["clients_exp_s"], "clients_exp_s", 1) if "clients_exp_s" in top else None,
        first_seq=_number(top.get("first_seq", 1), "first_seq", 0),
        out_dir=_path(base, top["out_dir"], "out_dir"),
        ledger_file=_path(base, top["ledger_file"], "ledger_file"),
    )  # fmt: skip


_PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL)


def load_signer(config: AuthorityConfig, new_id: Callable[[], str]) -> ConfiguredSigner:
    """Read the key file and the chain file the config names. The key is held in memory for signing and is never
    written anywhere; a message about it never repeats its content."""
    try:
        chain_pem = config.chain_file.read_bytes()
    except OSError as exc:
        raise ConfigError("config: chain_file cannot be read") from exc
    certificates = [x509.load_pem_x509_certificate(block) for block in _PEM_CERT.findall(chain_pem)]
    if not certificates:
        raise ConfigError("config: chain_file holds no PEM certificate")
    try:
        key = serialization.load_pem_private_key(config.key_file.read_bytes(), password=None)
    except OSError as exc:
        raise ConfigError("config: key_file cannot be read") from exc
    except (ValueError, TypeError) as exc:
        raise ConfigError("config: key_file is not an unencrypted PEM private key") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ConfigError("config: key_file is not an elliptic-curve key (P-256 or P-384)")
    wanted = certificates[0].public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    given = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    if wanted != given:
        raise ConfigError("config: key_file is not the key of the first certificate of chain_file")
    if config.authority_id not in pki.participant_ids(certificates[0]):
        raise ConfigError("config: the first certificate of chain_file does not name authority_id")
    ders = tuple(cert.public_bytes(serialization.Encoding.DER) for cert in certificates)
    return ConfiguredSigner(config.authority_id, key, ders, new_id)

