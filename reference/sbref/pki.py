"""The certificate check of section 2 and the revocation rules of sections 2 and 10; everything is an argument."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import SignatureAlgorithmOID

from . import params
from .state import Holdings, Profile, StateUnit

FAILURES: tuple[str, ...] = (
    "path",  # SB-0240
    "dates",  # SB-0241, with the leeway of SB-0153
    "algorithm",  # SB-0242
    "key",  # SB-0256
    "revoked",  # SB-0243, SB-1015
    "crl-stale",  # SB-0262, SB-0263
    "usage",  # SB-0244
    "level",  # SB-0245, SB-0230
    "participant-id",  # SB-0246
    "ca",  # SB-0247
)

_ID_FORM = re.compile(r"urn:sb:(?P<assigner>[a-z]{2}|test):(?P<name>[a-z0-9-]{1,64})")  # SB-0110
_CURVES = (ec.SECP256R1, ec.SECP384R1)
_CA_SIGNING_ALGORITHMS = (  # decision 0039, point 2: RSA PKCS #1 v1.5 and ECDSA with the listed hashes, Ed25519, Ed448
    SignatureAlgorithmOID.RSA_WITH_SHA256,
    SignatureAlgorithmOID.RSA_WITH_SHA384,
    SignatureAlgorithmOID.RSA_WITH_SHA512,
    SignatureAlgorithmOID.ECDSA_WITH_SHA224,
    SignatureAlgorithmOID.ECDSA_WITH_SHA256,
    SignatureAlgorithmOID.ECDSA_WITH_SHA384,
    SignatureAlgorithmOID.ED25519,
    SignatureAlgorithmOID.ED448,
)
_CA_CURVES = (ec.SECP224R1, ec.SECP256R1, ec.SECP384R1)
_CA_RSA_MIN_BITS = 2048
_MAX_PATH = 10
_SHORT_NAMES = {
    "CN": "2.5.4.3", "C": "2.5.4.6", "L": "2.5.4.7", "ST": "2.5.4.8", "O": "2.5.4.10", "OU": "2.5.4.11",
    "STREET": "2.5.4.9", "SERIALNUMBER": "2.5.4.5", "DC": "0.9.2342.19200300.100.1.25",
    "UID": "0.9.2342.19200300.100.1.1",
}  # fmt: skip


@dataclass(frozen=True)
class PolicyLevel:
    """One entry of a statement's policy_levels (decision 0040)."""

    ca: str
    policy: str
    level: str


@dataclass(frozen=True)
class Demands:
    """What the caller, who knows the list concerned, asks of a signer."""

    issuer: str
    anchors: tuple[bytes, ...]
    cas: tuple[str, ...] | None = None
    min_level: str | None = None
    policy_levels: tuple[PolicyLevel, ...] = ()


@dataclass(frozen=True)
class Revocation:
    """The CRL entry of a revoked certificate."""

    serial: int
    revoked_at: int
    invalidity_date: int | None
    reason: str | None


@dataclass(frozen=True)
class CrlUsed:
    """A CRL the check relied on."""

    issuer: str
    number: int


@dataclass(frozen=True)
class Checked:
    """The outcome of the certificate check."""

    failures: frozenset[str]
    path: tuple[bytes, ...]
    level: str | None
    crls: tuple[CrlUsed, ...]
    revocations: tuple[Revocation, ...]
    signer_revocation: Revocation | None
    not_before: int | None
    not_after: int | None

    @property
    def ok(self) -> bool:
        """True when no check failed."""
        return not self.failures


def _crl_number(crl: x509.CertificateRevocationList) -> int:
    """RFC 5280 section 5.2.3: the CRL number, 0 when the CRL carries none."""
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        return 0


def _authority_key_id(crl: x509.CertificateRevocationList) -> bytes | None:
    """The key identifier a CRL names as its signer's, when it names one."""
    try:
        return crl.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier
    except x509.ExtensionNotFound:
        return None


class CrlStore:
    """The last good CRL of each CA (SB-0262, SB-0267, SB-0268)."""

    def __init__(self, crls: Iterable[bytes] = ()) -> None:
        self._held: dict[tuple[bytes, bytes | None], x509.CertificateRevocationList] = {}
        for crl in crls:
            self.offer(crl)

    def offer(self, crl: bytes) -> bool:
        """SB-0267, SB-0268, SB-0262: take a CRL unless the store holds a newer or equal one from that issuer. A CRL
        that gives no next update counts as a failed fetch: it replaces nothing, and stands for nothing."""
        try:
            parsed = x509.load_der_x509_crl(crl)
            key = (parsed.issuer.public_bytes(), _authority_key_id(parsed))
            no_next_update = parsed.next_update_utc is None
        except Exception:  # not a CRL
            return False
        if no_next_update:
            return False
        held = self._held.get(key)
        if held is not None and _crl_number(held) >= _crl_number(parsed):
            return False
        self._held[key] = parsed
        return True

    def held(self) -> tuple[x509.CertificateRevocationList, ...]:
        """SB-0264: every last good CRL held, one per issuer, for the caller's own alerts."""
        return tuple(self._held.values())

    def for_ca(self, ca_certificate: x509.Certificate) -> x509.CertificateRevocationList | None:
        """SB-0262: the held CRL that this CA signed, or None."""
        best = None
        for crl in self._held.values():
            if crl.issuer != ca_certificate.subject:
                continue
            try:
                signed = crl.is_signature_valid(ca_certificate.public_key())
            except Exception:  # a key that cannot verify
                signed = False
            if signed and (best is None or _crl_number(crl) > _crl_number(best)):
                best = crl
        return best


def participant_ids(certificate: x509.Certificate) -> tuple[str, ...]:
    """SB-0110, SB-0221: every subjectAltName URI that has the form of a participant ID."""
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return ()
    return tuple(uri for uri in san.get_values_for_type(x509.UniformResourceIdentifier) if _ID_FORM.fullmatch(uri))


def _fold(value: str) -> str:
    """RFC 5280 section 7.1: compare case-insensitively, with inner white space collapsed and the ends trimmed."""
    return " ".join(value.casefold().split())


def _split_unescaped(text: str, separator: str) -> list[str]:
    """Split on a separator that no backslash escapes."""
    parts, current, i = [], "", 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            current += text[i : i + 2]
            i += 2
            continue
        if text[i] == separator:
            parts.append(current)
            current = ""
        else:
            current += text[i]
        i += 1
    parts.append(current)
    return parts


def _unescape(value: str) -> str:
    """RFC 4514 section 3: undo backslash escapes, hexadecimal pairs included."""
    out, i = bytearray(), 0
    while i < len(value):
        if value[i] == "\\" and i + 2 < len(value) and re.fullmatch(r"[0-9A-Fa-f]{2}", value[i + 1 : i + 3]):
            out.append(int(value[i + 1 : i + 3], 16))
            i += 3
        elif value[i] == "\\" and i + 1 < len(value):
            out.extend(value[i + 1].encode("utf-8"))
            i += 2
        else:
            out.extend(value[i].encode("utf-8"))
            i += 1
    return out.decode("utf-8")


def _written_rdns(written: str) -> list[frozenset[tuple[str, str]]]:
    """Parse an RFC 4514 string into its RDNs, most specific first; raises ValueError when it cannot."""
    rdns = []
    for rdn_text in _split_unescaped(written, ","):
        attributes = set()
        for attribute in _split_unescaped(rdn_text, "+"):
            name, equals, value = attribute.partition("=")
            name = name.strip()
            oid = _SHORT_NAMES.get(name.upper(), name)
            if not equals or not re.fullmatch(r"[0-9]+(\.[0-9]+)+", oid):
                raise ValueError("not an attribute")
            attributes.add((oid, _fold(_unescape(value.strip()))))
        rdns.append(frozenset(attributes))
    return rdns


def name_matches(name: x509.Name, written: str) -> bool:
    """SB-0247: a written CA name compared as a parsed name, attribute by attribute, in order."""
    try:
        wanted = _written_rdns(written)
    except ValueError:
        return False
    actual = [
        frozenset((attribute.oid.dotted_string, _fold(str(attribute.value))) for attribute in rdn)
        for rdn in reversed(name.rdns)
    ]
    return actual == wanted


def _rank(level: str | None, profile: Profile) -> int:
    """The position of a level in the profile's ranking, lowest first; -1 when it has none."""
    names = [name for name, _oid in profile.levels]
    return names.index(level) if level in names else -1


def _policies(certificate: x509.Certificate) -> set[str]:
    """The policy OIDs a certificate carries."""
    try:
        ext = certificate.extensions.get_extension_for_class(x509.CertificatePolicies).value
    except x509.ExtensionNotFound:
        return set()
    return {info.policy_identifier.dotted_string for info in ext}


def level_of(path: Sequence[x509.Certificate], profile: Profile, policy_levels: Sequence[PolicyLevel]) -> str | None:
    """SB-0230: the highest level the signing certificate asserts, by Doc 10169 policy or by a mapped policy."""
    if not path:
        return None
    policies = _policies(path[0])
    found = [name for name, oid in profile.levels if oid in policies]
    for entry in policy_levels:
        if entry.policy in policies and any(name_matches(ca.subject, entry.ca) for ca in path[1:]):
            found.append(entry.level)
    ranked = [name for name in found if _rank(name, profile) >= 0]
    return max(ranked, key=lambda name: _rank(name, profile)) if ranked else None


def at_least(level: str | None, minimum: str | None, profile: Profile) -> bool:
    """SB-0245: the level is at or above the minimum; true when no minimum is set."""
    if minimum is None:
        return True
    return level is not None and _rank(level, profile) >= 0 and _rank(level, profile) >= _rank(minimum, profile) >= 0


def _load(der: bytes) -> x509.Certificate | None:
    """A certificate, or None when the bytes are not one."""
    try:
        return x509.load_der_x509_certificate(der)
    except Exception:
        return None


def _der(certificate: x509.Certificate) -> bytes:
    """The DER of a certificate."""
    return certificate.public_bytes(serialization.Encoding.DER)


def _spki(certificate: x509.Certificate) -> bytes:
    """The DER of a certificate's public key, as a key to compare."""
    return certificate.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _is_anchor(certificate: x509.Certificate, anchors: Sequence[x509.Certificate]) -> x509.Certificate | None:
    """SB-0240: the anchor this certificate is, byte for byte or by subject and public key."""
    for anchor in anchors:
        if _der(anchor) == _der(certificate):
            return anchor
    try:
        key = _spki(certificate)
        for anchor in anchors:
            if anchor.subject == certificate.subject and _spki(anchor) == key:
                return anchor
    except Exception:  # a key that cannot be written out is no anchor's
        return None
    return None


def _issued_by(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    """The issuer's subject is the certificate's issuer and its key verifies the signature."""
    try:
        certificate.verify_directly_issued_by(issuer)
    except Exception:
        return False
    return True


def _find_path(
    start: x509.Certificate, pool: Sequence[x509.Certificate], anchors: Sequence[x509.Certificate]
) -> list[x509.Certificate]:
    """SB-0240, SB-0135: from the first certificate, through the pool, to an anchor; empty when there is none."""

    def walk(current: x509.Certificate, seen: tuple[bytes, ...]) -> list[x509.Certificate] | None:
        anchor = _is_anchor(current, anchors)
        if anchor is not None:
            return [anchor]
        if len(seen) >= _MAX_PATH:
            return None
        for candidate in [*pool, *anchors]:
            if _der(candidate) in seen or not _issued_by(current, candidate):
                continue
            rest = walk(candidate, (*seen, _der(current)))
            if rest is not None:
                return [current, *rest]
        return None

    return walk(start, ()) or []


def _timestamp(moment) -> int:  # noqa: ANN001 - a datetime
    """Seconds since 1970, UTC."""
    return int(moment.timestamp())


def _in_date(certificate: x509.Certificate, now: int) -> bool:
    """SB-0241, SB-0153: in date, with the leeway of P-01 on both ends."""
    leeway = params.CLOCK_WINDOW_S
    first, last = _timestamp(certificate.not_valid_before_utc), _timestamp(certificate.not_valid_after_utc)
    return first - leeway <= now <= last + leeway


def _ca_key_ok(key: object) -> bool:
    """Decision 0039, point 2: RSA of 2048 bits or more, an elliptic curve on P-224, P-256 or P-384, Ed25519 or Ed448."""
    if isinstance(key, rsa.RSAPublicKey):
        return key.key_size >= _CA_RSA_MIN_BITS
    if isinstance(key, ec.EllipticCurvePublicKey):
        return isinstance(key.curve, _CA_CURVES)
    return isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey))


def _algorithm_ok(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    """SB-0242, decision 0039, points 2 and 3: a listed signature algorithm by a listed issuer key; the anchor's key is
    tested as the issuer of the certificate below it, its own signature not at all."""
    try:
        key = issuer.public_key()
    except Exception:
        return False
    return certificate.signature_algorithm_oid in _CA_SIGNING_ALGORITHMS and _ca_key_ok(key)


def _key_ok(certificate: x509.Certificate) -> bool:
    """SB-0256: the certificate's own public key is on P-256 or P-384."""
    try:
        key = certificate.public_key()
    except Exception:
        return False
    return isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, _CURVES)


def _usage_ok(certificate: x509.Certificate, profile: Profile) -> bool:
    """SB-0244: not a CA, digitalSignature alone, and the message-signing usage alone."""
    try:
        constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
        if constraints.ca:
            return False
    except x509.ExtensionNotFound:
        pass
    try:
        ku = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return False
    others = [ku.content_commitment, ku.key_encipherment, ku.data_encipherment, ku.key_agreement, ku.key_cert_sign,
              ku.crl_sign]  # fmt: skip
    if ku.key_agreement:
        others += [ku.encipher_only, ku.decipher_only]
    wanted = [x509.ObjectIdentifier(profile.message_signing_eku)]
    return ku.digital_signature and not any(others) and list(eku) == wanted


def _entry_of(crl: x509.CertificateRevocationList, serial: int) -> Revocation | None:
    """The CRL's entry for a serial number, as a Revocation."""
    entry = crl.get_revoked_certificate_by_serial_number(serial)
    if entry is None:
        return None
    invalidity = reason = None
    try:
        invalidity = _timestamp(entry.extensions.get_extension_for_class(x509.InvalidityDate).value.invalidity_date_utc)
    except x509.ExtensionNotFound:
        pass
    try:
        reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason.value
    except x509.ExtensionNotFound:
        pass
    return Revocation(serial, _timestamp(entry.revocation_date_utc), invalidity, reason)


def _crl_is_stale(crl: x509.CertificateRevocationList, now: int) -> bool:
    """SB-0263: more than P-08 past its next update (the store holds none that gives no next update, SB-0262)."""
    if crl.next_update_utc is None:
        return True
    return now > _timestamp(crl.next_update_utc) + params.CRL_GRACE_S


def _revocation_findings(
    path: Sequence[x509.Certificate], crls: CrlStore, now: int
) -> tuple[set[str], list[CrlUsed], list[tuple[int, Revocation]]]:
    """SB-0243, SB-0262, SB-0263, SB-1015: for each certificate but the anchor, its CA's CRL and its own entry."""
    failures: set[str] = set()
    used: list[CrlUsed] = []
    found: list[tuple[int, Revocation]] = []
    for index, (certificate, issuer) in enumerate(zip(path[:-1], path[1:])):
        crl = crls.for_ca(issuer)
        if crl is None:
            failures.add("crl-stale")
            continue
        used.append(CrlUsed(crl.issuer.rfc4514_string(), _crl_number(crl)))
        if _crl_is_stale(crl, now):
            failures.add("crl-stale")
        entry = _entry_of(crl, certificate.serial_number)
        if entry is not None:
            failures.add("revoked")
            found.append((index, entry))
    return failures, used, found


def _judge_signer(certificate: x509.Certificate, demands: Demands, profile: Profile, now: int) -> set[str]:
    """The checks that look at the signing certificate alone: dates, key, usage and participant ID."""
    failures = set()
    if not _in_date(certificate, now):
        failures.add("dates")
    if not _key_ok(certificate):
        failures.add("key")
    if not _usage_ok(certificate, profile):
        failures.add("usage")
    if participant_ids(certificate) != (demands.issuer,):
        failures.add("participant-id")
    return failures


def check(x5c: Sequence[bytes], demands: Demands, crls: CrlStore, profile: Profile, now: int) -> Checked:
    """SB-0240 to SB-0257: the certificate check of a signed object, every failing check reported."""
    parsed = [_load(der) for der in x5c]
    signer = parsed[0] if parsed else None
    if signer is None:
        return Checked(frozenset({"path"}), (), None, (), (), None, None, None)
    anchors = [c for c in (_load(der) for der in demands.anchors) if c is not None]
    pool = [c for c in parsed[1:] if c is not None]
    path = _find_path(signer, pool, anchors)
    failures = _judge_signer(signer, demands, profile, now)
    not_before, not_after = _timestamp(signer.not_valid_before_utc), _timestamp(signer.not_valid_after_utc)
    if not path:
        return Checked(frozenset(failures | {"path"}), (), None, (), (), None, not_before, not_after)
    if not all(_in_date(c, now) for c in path):
        failures.add("dates")
    if not all(_algorithm_ok(c, i) for c, i in zip(path[:-1], path[1:])):
        failures.add("algorithm")
    revocation_failures, used, found = _revocation_findings(path, crls, now)
    failures |= revocation_failures
    level = level_of(path, profile, demands.policy_levels)
    if demands.min_level is not None and not at_least(level, demands.min_level, profile):
        failures.add("level")
    if demands.cas is not None and not any(name_matches(ca.subject, want) for ca in path[1:] for want in demands.cas):
        failures.add("ca")
    signer_entry = next((entry for index, entry in found if index == 0), None)
    return Checked(
        frozenset(failures), tuple(_der(c) for c in path), level, tuple(used), tuple(e for _i, e in found),
        signer_entry, not_before, not_after,
    )  # fmt: skip


def kept_despite_revocation(revocation: Revocation, held_since: int | None) -> bool:
    """SB-1022, SB-1023, SB-0265: whether something held since that time survives the revocation."""
    if held_since is None:
        return False
    if revocation.invalidity_date is not None:
        return held_since < revocation.invalidity_date
    if revocation.reason in ("superseded", "cessationOfOperation"):
        return held_since < revocation.revoked_at
    return False


def anchors_for_participant(holdings: Holdings, participant_id: str) -> tuple[bytes, ...]:
    """SB-0257: the anchors of the state a participant ID names; the shared mock root for the assigner test."""
    match = _ID_FORM.fullmatch(participant_id)
    if match is None:
        return ()
    if match["assigner"] == "test":
        return holdings.trust_anchors
    return tuple(anchor for unit in holdings.states if unit.code == match["assigner"] for anchor in unit.anchors)


def state_of_authority(holdings: Holdings, authority_id: str) -> StateUnit | None:
    """SB-0255: the state whose configuration names that authority."""
    return next((unit for unit in holdings.states if authority_id in unit.authorities), None)


def runs_through(path: Sequence[bytes], cas: Sequence[str]) -> bool:
    """SB-0247, SB-0355: a path that passed the check runs through a CA that one of the written names names."""
    above = [c for c in (_load(der) for der in path[1:]) if c is not None]
    return any(name_matches(ca.subject, want) for ca in above for want in cas)
