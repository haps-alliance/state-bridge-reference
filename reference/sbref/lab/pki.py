"""A mock PKI made on the spot, for a lab and for nothing else: a root, an issuing CA, and a signing certificate for each
participant, every one TEST-ONLY (section 2, SB-0220 to SB-0223).

The certificates follow the profile of the table of section 2: one participant ID as a URI, digitalSignature alone,
the message-signing usage alone, not a CA, the Doc 10169 levels as policies, the HTTP address of the issuing CA's CRL,
and 90 days (P-11). The authority tool (`sbref.authority`) makes no certificate; this module is the lab's alone.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ..run.config import DEFAULT_PROFILE

DAY = 86400
LEAF_DAYS = 90  # P-11
CA_DAYS = 365
BACK_S = 3600  # certificates start an hour before the lab's time, so that a clock a little behind still accepts them
CRL_HOURS = 24  # P-07: the longest next update of an issuing CA's CRL
_LEVELS = DEFAULT_PROFILE["levels"]
_ANY_POLICY = "2.5.29.32.0"


@dataclass(frozen=True)
class Identity:
    """A key and its certificate."""

    key: ec.EllipticCurvePrivateKey
    certificate: x509.Certificate


@dataclass(frozen=True)
class Pki:
    """The lab's root, its issuing CA and one signing identity for each participant ID."""

    root: Identity
    ca: Identity
    leaves: dict[str, Identity]


def _when(seconds: int) -> datetime:
    return datetime.fromtimestamp(seconds, timezone.utc)


def _name(common: str, unit: str | None, organization: str, country: str) -> x509.Name:
    parts = [x509.NameAttribute(NameOID.COUNTRY_NAME, country), x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization)]
    if unit:
        parts.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, unit))
    parts.append(x509.NameAttribute(NameOID.COMMON_NAME, common))
    return x509.Name(parts)


def _base(subject: x509.Name, issuer: x509.Name, public: object, now: int, days: int) -> x509.CertificateBuilder:
    return (
        x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(public)  # type: ignore[arg-type]
        .serial_number(int.from_bytes(secrets.token_bytes(8), "big") | 1)
        .not_valid_before(_when(now - BACK_S)).not_valid_after(_when(now - BACK_S + days * DAY))
    )  # fmt: skip


def _ca(subject: x509.Name, issuer: x509.Name, key: ec.EllipticCurvePrivateKey, signer: Identity | None, now: int,
        crl_address: str | None) -> Identity:  # fmt: skip
    builder = _base(subject, issuer, key.public_key(), now, CA_DAYS)
    builder = (
        builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(_ANY_POLICY), None)]), critical=False)
    )  # fmt: skip
    if signer is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.key.public_key()), critical=False
        )
    if crl_address is not None:
        builder = builder.add_extension(_distribution(crl_address), critical=False)
    certificate = builder.sign((signer.key if signer else key), hashes.SHA256())
    return Identity(key, certificate)


def _distribution(address: str) -> x509.CRLDistributionPoints:
    return x509.CRLDistributionPoints([x509.DistributionPoint([x509.UniformResourceIdentifier(address)], None, None, None)])


def _leaf(participant: str, host: str, ca: Identity, now: int, crl_address: str) -> Identity:
    key = ec.generate_private_key(ec.SECP256R1())
    label = participant.rsplit(":", 1)[-1]
    subject = _name(host, f"TEST-ONLY {label}", "Lab TEST", "XA")
    builder = _base(subject, ca.certificate.subject, key.public_key(), now, LEAF_DAYS)
    builder = (
        builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.ObjectIdentifier(DEFAULT_PROFILE["message_signing_eku"])]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(participant), x509.DNSName(host)]), critical=False
        )
        .add_extension(
            x509.CertificatePolicies(
                [x509.PolicyInformation(x509.ObjectIdentifier(_LEVELS[level]), None) for level in ("LowDevice", "MediumDevice")]
            ),
            critical=False,
        )
        .add_extension(_distribution(crl_address), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.key.public_key()), critical=False)
    )  # fmt: skip
    return Identity(key, builder.sign(ca.key, hashes.SHA256()))


def make_pki(now: int, participants: dict[str, str], ca_crl_address: str, root_crl_address: str) -> Pki:
    """A root, an issuing CA under it, and a signing certificate for each participant (ID to host name). The CA's
    certificate carries the address of the root's CRL, and each leaf that of the CA's."""
    root_key = ec.generate_private_key(ec.SECP256R1())
    root_name = _name("TEST-ONLY Lab Root CA", None, "Lab TEST", "XX")
    root = _ca(root_name, root_name, root_key, None, now, None)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = _ca(_name("TEST-ONLY Lab Issuing CA", None, "Lab TEST", "XA"), root.certificate.subject, ca_key, root, now, root_crl_address)
    return Pki(root, ca, {pid: _leaf(pid, host, ca, now, ca_crl_address) for pid, host in participants.items()})


def make_crl(issuer: Identity, number: int, now: int) -> bytes:
    """A CRL of one CA, DER, empty (the root's lists the CA as not revoked, so that SB-0243 and SB-0263 pass), whose
    next update is 24 h ahead (P-07) and whose number is `number` (RFC 5280, section 5.2.3)."""
    builder = (
        x509.CertificateRevocationListBuilder().issuer_name(issuer.certificate.subject)
        .last_update(_when(now)).next_update(_when(now + CRL_HOURS * 3600))
        .add_extension(x509.CRLNumber(number), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), critical=False)
    )  # fmt: skip
    return builder.sign(issuer.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def pem_certificate(identity: Identity) -> bytes:
    preamble = b"TEST-ONLY. Made by the lab kit. Never use for anything but the lab.\n"
    return preamble + identity.certificate.public_bytes(serialization.Encoding.PEM)


def pem_key(identity: Identity) -> bytes:
    return identity.key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def pem_crl(der: bytes) -> bytes:
    preamble = b"TEST-ONLY. Made by the lab kit. Never use for anything but the lab.\n"
    return preamble + x509.load_der_x509_crl(der).public_bytes(serialization.Encoding.PEM)


def crl_number(der_or_pem: bytes) -> int:
    loaded = x509.load_pem_x509_crl(der_or_pem) if b"-----BEGIN" in der_or_pem[:4096] else x509.load_der_x509_crl(der_or_pem)
    return loaded.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
