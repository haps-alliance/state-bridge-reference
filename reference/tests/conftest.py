"""Shared helpers: the real vectors folder, the test keys of its PKI, and a way to build objects that are wrong."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from sbref import jose
from sbref.conformance.context import own_key

REPO = Path(__file__).resolve().parents[2]
VECTORS = REPO / "spec" / "test-vectors"
MINI = Path(__file__).resolve().parent / "fixtures" / "mini"


@pytest.fixture(scope="session")
def vectors_root() -> Path:
    """The real vectors folder."""
    return VECTORS


def fixture_text(relative: str) -> str:
    """A signed fixture file's text, trailing whitespace stripped."""
    return (VECTORS / relative).read_text(encoding="utf-8").rstrip()


def keys_of(participant: str) -> tuple[ec.EllipticCurvePrivateKey, tuple[bytes, ...]]:
    """A test participant's key and its x5c, from the PKI of the vectors."""
    return own_key(participant, VECTORS)


def base_header(typ: str, x5c: tuple[bytes, ...], alg: str = "ES256") -> dict:
    """The four header members of section 1."""
    return {
        "alg": alg,
        "typ": typ,
        "x5c": [base64.b64encode(der).decode() for der in x5c],
        "x5t#S256": jose.sha256_b64url(x5c[0]),
    }


def forge(header: Mapping[str, object], claims: Mapping[str, object], key: ec.EllipticCurvePrivateKey) -> str:
    """Sign any header and claims as they are, with the key's own algorithm: for objects wrong on purpose."""
    head = jose.b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    body = jose.b64url_encode(json.dumps(claims, separators=(",", ":")).encode())
    p384 = isinstance(key.curve, ec.SECP384R1)
    digest = hashes.SHA384() if p384 else hashes.SHA256()
    r, s = decode_dss_signature(key.sign(f"{head}.{body}".encode(), ec.ECDSA(digest)))
    size = 48 if p384 else 32
    sig = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    return f"{head}.{body}.{jose.b64url_encode(sig)}"


def identity(name: str) -> tuple[ec.EllipticCurvePrivateKey, tuple[bytes, ...]]:
    """A test identity's key and x5c by its name in the index of the test PKI, such as authority-a-revoked."""
    index = json.loads((VECTORS / "pki" / "pki.json").read_text(encoding="utf-8"))
    entry = next(item for item in index["identities"] if item["name"] == name)
    key = serialization.load_pem_private_key((VECTORS / "pki" / entry["key_file"]).read_bytes(), password=None)
    return key, tuple(base64.b64decode(item) for item in entry["x5c"])  # type: ignore[return-value]


def base_vector() -> dict:
    """A plain area query with its context: one OIS, two states, one third-party client, one region asked."""
    return json.loads((VECTORS / "suites" / "aq" / "TV-AQ-001.json").read_text(encoding="utf-8"))


def fixture_claims(relative: str) -> dict:
    """The claims of a fixture, from its .claims.json file."""
    return json.loads((VECTORS / relative).read_text(encoding="utf-8"))


def root_crl_revoking_the_state_a_ca(
    reason: x509.ReasonFlags | None, revoked_at: int, next_update: int, invalidity: int | None = None
) -> bytes:
    """A CRL of the kit's root, newer than its own, that revokes the State A CA (serial 2) at the time given."""
    root = x509.load_pem_x509_certificate((VECTORS / "pki" / "TEST-ONLY-root-ca.cert.pem").read_bytes())
    key = serialization.load_pem_private_key((VECTORS / "pki" / "TEST-ONLY-root-ca.key.pem").read_bytes(), None)
    when = datetime.fromtimestamp(revoked_at, timezone.utc)
    entry = x509.RevokedCertificateBuilder().serial_number(2).revocation_date(when)
    if reason is not None:
        entry = entry.add_extension(x509.CRLReason(reason), critical=False)
    if invalidity is not None:
        entry = entry.add_extension(x509.InvalidityDate(datetime.fromtimestamp(invalidity, timezone.utc)), False)
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(root.subject)
        .last_update(when)
        .next_update(datetime.fromtimestamp(next_update, timezone.utc))
        .add_extension(x509.CRLNumber(9), critical=False)
        .add_revoked_certificate(entry.build())
        .sign(key, hashes.SHA256())
    )
    return crl.public_bytes(serialization.Encoding.DER)
