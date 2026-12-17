"""Builds a receiver's holdings from a vector's context, as spec/test-vectors/README.md describes it."""

from __future__ import annotations

import json
from base64 import b64decode
from collections.abc import Callable
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from ..state import HeldFile, Holdings, Profile, StateUnit

_TYPED = ("time", "trust_anchors", "states", "lists", "crls", "boundary_maps", "supported_versions")


def _read(vector: dict, root: Path, relative: str) -> bytes:
    """Read a file named by a path relative to the vectors folder, naming the vector when it is missing."""
    path = root / relative
    if not path.is_file():
        raise FileNotFoundError(f"{vector.get('id', '?')}: {relative} does not exist")
    return path.read_bytes()


def _text(vector: dict, root: Path, relative: str) -> str:
    """A signed file's text, trailing whitespace stripped."""
    return _read(vector, root, relative).decode("utf-8").rstrip()


def _der(pem_loader: Callable[[bytes], object], data: bytes) -> bytes:
    """Re-encode a PEM object as DER."""
    return pem_loader(data).public_bytes(serialization.Encoding.DER)  # type: ignore[attr-defined]


def _certificate_der(vector: dict, root: Path, relative: str) -> bytes:
    """A PEM certificate file as DER."""
    return _der(x509.load_pem_x509_certificate, _read(vector, root, relative))


def _state_unit(vector: dict, root: Path, entry: dict) -> StateUnit:
    """One state's unit as the context writes it."""
    return StateUnit(
        code=entry["code"],
        authorities=tuple(entry["authorities"]),
        statements=tuple(_text(vector, root, path) for path in entry["statements"]),
        anchors=tuple(_certificate_der(vector, root, path) for path in entry["anchors"]),
        cas=tuple(entry["cas"]),
    )


def _profile(vector: dict, root: Path) -> Profile:
    """The certificate profile of fixtures/world.json, levels in the file's order."""
    pki = json.loads(_read(vector, root, "fixtures/world.json"))["pki"]
    return Profile(pki["message_signing_eku"], tuple((name, oid) for name, oid in pki["levels"].items()))


def load_holdings(vector: dict, vectors_root: Path) -> Holdings:
    """Build the receiver's holdings from vector["context"]; nothing is verified here."""
    ctx = vector["context"]
    root = Path(vectors_root)
    return Holdings(
        now=ctx["time"],
        profile=_profile(vector, root),
        trust_anchors=tuple(_certificate_der(vector, root, p) for p in ctx.get("trust_anchors", [])),
        states=tuple(_state_unit(vector, root, e) for e in ctx.get("states", [])),
        lists=tuple(HeldFile(_text(vector, root, p)) for p in ctx.get("lists", [])),
        crls=tuple(_der(x509.load_pem_x509_crl, _read(vector, root, p)) for p in ctx.get("crls", [])),
        boundary_maps={v: _read(vector, root, p) for v, p in ctx.get("boundary_maps", {}).items()},
        supported_versions=tuple(ctx.get("supported_versions", [])),
        extra={k: v for k, v in ctx.items() if k not in _TYPED},
    )


def _identity_name(participant_id: str) -> str:
    """The pki.json name of the identity for a participant ID: test IDs by name, others with the assigner."""
    parts = participant_id.split(":")
    if len(parts) != 4 or parts[:2] != ["urn", "sb"]:
        raise KeyError(participant_id)
    assigner, name = parts[2], parts[3]
    return name if assigner == "test" else f"{name}-{assigner}"


def own_key(participant_id: str, vectors_root: Path) -> tuple[ec.EllipticCurvePrivateKey, tuple[bytes, ...]]:
    """The receiver's own key and x5c (DER, own certificate first, root left out), from pki/pki.json."""
    wanted = _identity_name(participant_id)
    pki_dir = Path(vectors_root) / "pki"
    index = json.loads((pki_dir / "pki.json").read_text(encoding="utf-8"))
    for identity in index["identities"]:
        if identity.get("participant") == participant_id and identity["name"] == wanted:
            pem = (pki_dir / identity["key_file"]).read_bytes()
            key = serialization.load_pem_private_key(pem, password=None)
            return key, tuple(b64decode(item) for item in identity["x5c"])  # type: ignore[return-value]
    raise KeyError(participant_id)
