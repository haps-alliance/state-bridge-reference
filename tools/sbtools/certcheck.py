"""The certificate check of section 2 (design rules 2.38 to 2.43), as one function."""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.x509.oid import SignatureAlgorithmOID

LEEWAY_S = 30  # P-01
CRL_GRACE_S = 24 * 3600  # P-08: a CRL later than next-update plus 24 h is stale, and the check fails closed
TABLE_7A = {
    SignatureAlgorithmOID.RSA_WITH_SHA256, SignatureAlgorithmOID.RSA_WITH_SHA384, SignatureAlgorithmOID.RSA_WITH_SHA512,
    SignatureAlgorithmOID.ECDSA_WITH_SHA224, SignatureAlgorithmOID.ECDSA_WITH_SHA256, SignatureAlgorithmOID.ECDSA_WITH_SHA384,
    SignatureAlgorithmOID.ED25519, SignatureAlgorithmOID.ED448,
}
_CA_CURVES = ("secp224r1", "secp256r1", "secp384r1")
_LEAF_CURVES = ("secp256r1", "secp384r1")
MIN_RSA_BITS = 2048
_USAGE_FLAGS = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
                "key_agreement", "key_cert_sign", "crl_sign")


@dataclass
class CertResult:
    ok: bool
    reason: str | None
    path: list[x509.Certificate] = field(default_factory=list)
    crls_used: list[tuple[str, int]] = field(default_factory=list)
    # When the check fails with `revoked`: each certificate of the path its CRL lists, as {"serial", "issuer"
    # (RFC 4514), "revoked_at", "invalidity_date" (epoch seconds or None), "reason" (the CRL reason's name or None)}.
    revoked: list[dict] = field(default_factory=list)


class ExcusingCrl:
    """A CRL that does not list the given serial numbers, to find out whether the rest of the check passes."""

    def __init__(self, crl: x509.CertificateRevocationList, serials: set[int]):
        self._crl, self._serials = crl, serials

    def __getattr__(self, name):
        return getattr(self._crl, name)

    def get_revoked_certificate_by_serial_number(self, serial: int):
        return None if serial in self._serials else self._crl.get_revoked_certificate_by_serial_number(serial)


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def decode_x5c(x5c: list[str]) -> list[x509.Certificate]:
    certs = []
    for item in x5c:
        certs.append(x509.load_der_x509_certificate(base64.b64decode(item, validate=True)))
    return certs


def _build_path(chain: list[x509.Certificate], anchors: list[x509.Certificate]) -> list[x509.Certificate] | None:
    anchor_ders = {_der(a) for a in anchors}
    path = [chain[0]]
    current = chain[0]
    for _ in range(10):
        if _der(current) in anchor_ders:
            return path
        found = None
        for candidate in [*anchors, *chain[1:]]:
            if candidate is current or candidate.subject != current.issuer:
                continue
            try:
                current.verify_directly_issued_by(candidate)
            except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
                continue
            found = candidate
            break
        if found is None:
            return None
        path.append(found)
        current = found
    return None


def _usage_ok(leaf: x509.Certificate, eku_oid: str) -> bool:
    try:
        bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        if bc.ca:
            return False
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        flags = {name for name in _USAGE_FLAGS if getattr(ku, name)}
        if ku.key_agreement:
            flags |= {n for n in ("encipher_only", "decipher_only") if getattr(ku, n)}
        if flags != {"digital_signature"}:
            return False
        eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        return [o.dotted_string for o in eku] == [eku_oid]
    except x509.ExtensionNotFound:
        return False


def _ca_key_ok(key) -> bool:
    if isinstance(key, rsa.RSAPublicKey):
        return key.key_size >= MIN_RSA_BITS
    if isinstance(key, ec.EllipticCurvePublicKey):
        return key.curve.name in _CA_CURVES
    return isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey))


def _leaf_key_ok(key) -> bool:
    return isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name in _LEAF_CURVES


def _level_ok(path: list[x509.Certificate], min_level: str, levels: dict[str, str],
              policy_levels: list[dict] | None) -> bool:
    """SB-0230, decision 0040: an OID counts at its own level, or at the level a statement maps it to for a
    CA on the path."""
    order = list(levels)
    if min_level not in levels:
        return False
    needed = order.index(min_level)
    by_oid = {oid: order.index(name) for name, oid in levels.items()}
    try:
        policies = path[0].extensions.get_extension_for_class(x509.CertificatePolicies).value
    except x509.ExtensionNotFound:
        return False
    subjects = [c.subject for c in path[1:]]
    mapped: dict[str, int] = {}
    for entry in policy_levels or []:
        try:
            ca = x509.Name.from_rfc4514_string(entry["ca"])
        except ValueError:
            continue
        if entry.get("level") not in levels or ca not in subjects:
            continue
        mapped[entry["policy"]] = max(mapped.get(entry["policy"], -1), order.index(entry["level"]))
    reached = -1
    for p in policies:
        oid = p.policy_identifier.dotted_string
        if oid in by_oid:
            reached = max(reached, by_oid[oid])
        elif oid in mapped:
            reached = max(reached, mapped[oid])
    return reached >= needed


PARTICIPANT_ID_PREFIX = "urn:sb:"  # decision 0003


def _participant_ok(leaf: x509.Certificate, participant: str) -> bool:
    """Exactly one participant ID among the subjectAltName's URIs, equal to the signer's (SB-0221, SB-0246,
    design 2.25). Other names the CA's profile requires, such as a host name (Doc 10169 §10.2.4), may appear."""
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    ids = [n.value for n in san if isinstance(n, x509.UniformResourceIdentifier) and n.value.startswith(PARTICIPANT_ID_PREFIX)]
    return ids == [participant]


def _named_ok(path: list[x509.Certificate], named_cas: list[str]) -> bool:
    """The path runs through a named CA (design 2.43): some CA above the leaf, compared as a parsed name."""
    names = []
    for text in named_cas:
        try:
            names.append(x509.Name.from_rfc4514_string(text))
        except ValueError:
            continue
    return any(ca.subject in names for ca in path[1:])


def _extension(entry: x509.RevokedCertificate, cls):
    try:
        return entry.extensions.get_extension_for_class(cls).value
    except x509.ExtensionNotFound:
        return None


def revoked_entry(cert: x509.Certificate, entry: x509.RevokedCertificate) -> dict:
    reason = _extension(entry, x509.CRLReason)
    date = _extension(entry, x509.InvalidityDate)
    return {
        "serial": cert.serial_number, "issuer": cert.issuer.rfc4514_string(),
        "revoked_at": int(entry.revocation_date_utc.timestamp()),
        "invalidity_date": int(date.invalidity_date_utc.timestamp()) if date is not None else None,
        "reason": reason.reason.name if reason is not None else None,
    }


# Decision 0058: the reasons of a CRL entry (RFC 5280, section 5.3.1) after which a receiver keeps what it held before the
# revocation time. Key compromise, CA compromise, any other reason and no reason keep nothing.
KEEPING_REASONS = ("superseded", "cessation_of_operation")


def kept_before(entry: dict) -> int | None:
    """The time before which a receiver keeps the list copies it fetched and the authorizations it first verified and
    cached, for one revoked entry as `revoked_entry` gives it, or None when it keeps nothing (SB-1022, SB-1023, decision
    0058): the invalidity date when the entry carries one, whatever its reason; else the revocation time when the reason
    is superseded or cessation of operation; else None."""
    if entry["invalidity_date"] is not None:
        return entry["invalidity_date"]
    if entry["reason"] in KEEPING_REASONS:
        return entry["revoked_at"]
    return None


def excused_check(result: CertResult, first_verified: int | None, rerun):
    """SB-1022, SB-1023: a revoked certificate's authorization still counts when every revoked entry on the path
    keeps what was held before some time (`kept_before`) and the receiver first verified and cached it before the
    earliest of them.
    `result` is the failed check; `first_verified` is when the receiver first verified this authorization (None if
    it did not); `rerun(wrap)` runs the same check again with `wrap(crls)` for the CRL map. Returns the rerun's
    result, with the revoked entries not counted, or `result` itself when the exception does not apply."""
    entries = result.revoked
    if result.reason != "revoked" or not entries or first_verified is None:
        return result
    times = [kept_before(e) for e in entries]
    if any(t is None for t in times) or not first_verified < min(times):
        return result
    excused: dict[str, set[int]] = {}
    for e in entries:
        excused.setdefault(e["issuer"], set()).add(e["serial"])
    return rerun(lambda crls: [ExcusingCrl(crl, excused[crl.issuer.rfc4514_string()]) if crl.issuer.rfc4514_string() in excused else crl
                               for crl in crls])


def check_certificate(
    x5c: list[str], at: int, anchors: list[x509.Certificate],
    crls: list[x509.CertificateRevocationList], *,
    participant: str, named_cas: list[str] | None, min_level: str | None, eku_oid: str, levels: dict[str, str],
    policy_levels: list[dict] | None = None,
) -> CertResult:
    """Check the certificate in x5c[0]. The thumbprint comparison is the caller's."""
    fail = lambda reason, used=(): CertResult(False, reason, [], list(used))  # noqa: E731
    try:
        chain = decode_x5c(x5c)
    except (ValueError, binascii.Error, TypeError):
        return fail("path")
    if not chain:
        return fail("path")
    path = _build_path(chain, anchors)
    if path is None:
        return fail("path")

    def failed(reason: str, used=()) -> CertResult:
        return CertResult(False, reason, path, list(used))

    for cert in path:
        if at < cert.not_valid_before_utc.timestamp() - LEEWAY_S or at > cert.not_valid_after_utc.timestamp() + LEEWAY_S:
            return failed("dates")
    anchor_ders = {_der(a) for a in anchors}
    if not _leaf_key_ok(path[0].public_key()):
        return failed("algorithm")
    for cert in path[1:]:
        if not _ca_key_ok(cert.public_key()):
            return failed("algorithm")
    for cert in path:
        if _der(cert) not in anchor_ders and cert.signature_algorithm_oid not in TABLE_7A:
            return failed("algorithm")

    # CRLs, in path order: each non-anchor certificate against its issuer's CRL. A CA for which no CRL is held counts as
    # one whose CRL is past its grace (decision 0055, point 34): the certificates it issued are refused. A certificate of
    # the path that a CRL lists, the signer's or a CA's, is `revoked` before any other CRL failure (point 32).
    pairs = [(path[i], path[i + 1]) for i in range(len(path) - 1)]
    consulted: list[tuple[x509.Certificate, x509.CertificateRevocationList]] = []
    used: list[tuple[str, int]] = []
    missing_used: list[tuple[str, int]] | None = None
    for cert, issuer in pairs:
        crl = crl_for(crls, issuer)
        if crl is None:
            if missing_used is None:
                missing_used = list(used)
            continue
        consulted.append((cert, crl))
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        used.append((crl.issuer.rfc4514_string(), number))
    listed = [(cert, entry) for cert, crl in consulted
              if (entry := crl.get_revoked_certificate_by_serial_number(cert.serial_number)) is not None]
    if listed:
        result = failed("revoked", used)
        result.revoked = [revoked_entry(cert, entry) for cert, entry in listed]
        return result
    if missing_used is not None:
        return failed("crl-missing", missing_used)
    for _, crl in consulted:
        next_update = crl.next_update_utc
        if next_update is None or at > next_update.timestamp() + CRL_GRACE_S:
            return failed("crl-stale", used)

    leaf = path[0]
    if not _usage_ok(leaf, eku_oid):
        return failed("usage", used)
    if min_level is not None and not _level_ok(path, min_level, levels, policy_levels):
        return failed("level", used)
    if not _participant_ok(leaf, participant):
        return failed("participant", used)
    if named_cas is not None and not _named_ok(path, named_cas):
        return failed("ca-not-named", used)
    return CertResult(True, None, path, used)


def load_certificate(pem: bytes) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem)


def load_crl(pem: bytes) -> x509.CertificateRevocationList:
    return x509.load_pem_x509_crl(pem)


def crl_for(crls: list[x509.CertificateRevocationList], ca: x509.Certificate) -> x509.CertificateRevocationList | None:
    """The CRL of a CA among those held (SB-0262): one whose issuer is the CA's subject name and whose signature verifies
    with the CA's key, so that the CRL of another CA of the same name never stands in for it. Two CRLs of one name may be
    held at once; of several that qualify (issues of one CA) the one with the highest CRL number."""
    best, best_number = None, -1
    for crl in crls:
        if crl.issuer != ca.subject or not crl.is_signature_valid(ca.public_key()):
            continue
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        if number > best_number:
            best, best_number = crl, number
    return best
